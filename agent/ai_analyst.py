"""AI Analyst — Universal Multi-Provider dengan Dual-Key Failover.

Mendeteksi provider AI secara otomatis dari prefiks API key:

    sk-or-  -> OpenRouter   https://openrouter.ai/api/v1   (model: openrouter/free)
    AIza    -> Google Gemini (endpoint OpenAI-compatible)
    gsk_    -> Groq         https://api.groq.com/openai/v1
    csk-    -> Cerebras     https://api.cerebras.ai/v1
    sk-     -> OpenAI       https://api.openai.com/v1
    lainnya -> endpoint OpenAI-compatible kustom (ai_base_url + ai_model)

Kunci disimpan opsional di netguard_settings.json melalui Settings:
    ai_enabled, ai_primary_key, ai_backup_key, ai_base_url, ai_model

Fitur:
    - Failover otomatis Primary -> Backup saat rate limit/error.
    - Memori perilaku SQLite 7 hari (netguard_ai.db).
    - Skor keyakinan: "Tingkat Keyakinan: XX%".
    - Cache respons untuk prompt berulang (hemat kuota API).
    - Fallback instan bawaan bila tidak ada key / semua provider gagal.
"""

import hashlib
import json
import logging
import sqlite3
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Dict, List, Optional

import requests

from . import config

logger = logging.getLogger("netguard.ai")

AI_DB_PATH = config.ROOT_DIR / "netguard_ai.db"
NETGUARD_DB_PATH = config.ROOT_DIR / "netguard.db"
_MEMORY_TTL_DAYS = 7
_RESPONSE_CACHE_TTL = 900.0   # 15 menit
_REQUEST_TIMEOUT = 25.0
_ROTATION_TIMEOUT = 14.0      # timeout lebih ketat saat rotasi model free

# Rotasi model gratis OpenRouter (v14) — dipakai bila model = openrouter/free.
# "openrouter/free" = router otomatis OpenRouter; sisanya model :free yang
# terverifikasi aktif (model :free lama sering dirotasi provider).
OPENROUTER_FREE_MODELS = [
    "openrouter/free",
    "nvidia/nemotron-3-ultra-550b-a55b:free",
    "z-ai/glm-5.3:free",
    "google/gemma-4-31b-it:free",
    "liquid/lfm-3-1.7b:free",
]

_LOCK = threading.Lock()
_RESPONSE_CACHE: Dict[str, Dict] = {}  # hash -> {ts, result}


# ---------------------------------------------------------------------
# Deteksi provider dari prefiks key
# ---------------------------------------------------------------------
def detect_provider(api_key: str) -> Dict:
    """Tentukan provider, base URL, dan model default dari prefiks key."""
    key = (api_key or "").strip()
    if key.startswith("sk-or-"):
        return {
            "provider": "openrouter",
            "base_url": "https://openrouter.ai/api/v1",
            "model": "openrouter/free",
        }
    if key.startswith("AIza"):
        return {
            "provider": "gemini",
            "base_url": "https://generativelanguage.googleapis.com/v1beta/openai",
            "model": "gemini-2.0-flash",
        }
    if key.startswith("gsk_"):
        return {
            "provider": "groq",
            "base_url": "https://api.groq.com/openai/v1",
            "model": "llama-3.3-70b-versatile",
        }
    if key.startswith("csk-"):
        return {
            "provider": "cerebras",
            "base_url": "https://api.cerebras.ai/v1",
            "model": "llama-3.3-70b",
        }
    if key.startswith("sk-"):
        return {
            "provider": "openai",
            "base_url": "https://api.openai.com/v1",
            "model": "gpt-4o-mini",
        }
    return {"provider": "custom", "base_url": "", "model": ""}


def _resolve_endpoint(api_key: str, settings: Dict) -> Dict:
    """Gabungkan deteksi prefiks dengan override base_url/model kustom."""
    info = detect_provider(api_key)
    custom_url = (settings.get("ai_base_url") or "").strip().rstrip("/")
    custom_model = (settings.get("ai_model") or "").strip()
    if custom_url:
        info["base_url"] = custom_url
        info["provider"] = info.get("provider") if info.get("provider") != "custom" else "custom"
    if custom_model:
        info["model"] = custom_model
    elif not info.get("model"):
        info["model"] = "gpt-4o-mini"
    return info


def _key_label(api_key: str) -> str:
    """Label aman untuk key (hanya 4 karakter awal + suffix)."""
    key = (api_key or "").strip()
    if len(key) <= 10:
        return "••••"
    return f"{key[:4]}…{key[-4:]}"


# ---------------------------------------------------------------------
# Memori perilaku SQLite (retensi 7 hari)
# ---------------------------------------------------------------------
def _memory_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(str(AI_DB_PATH), check_same_thread=False)
    conn.execute(
        "CREATE TABLE IF NOT EXISTS ai_memory ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "kind TEXT DEFAULT 'general',"
        "prompt TEXT NOT NULL,"
        "response TEXT NOT NULL,"
        "created_at TEXT NOT NULL)"
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_ai_memory_ts ON ai_memory(created_at)"
    )
    return conn


def _prune_memory(conn: sqlite3.Connection) -> None:
    cutoff = (datetime.now(timezone.utc) - timedelta(days=_MEMORY_TTL_DAYS)).isoformat()
    conn.execute("DELETE FROM ai_memory WHERE created_at < ?", (cutoff,))
    conn.commit()


def remember(kind: str, prompt: str, response: str) -> None:
    """Simpan interaksi ke memori perilaku (otomatis dipangkas >7 hari)."""
    try:
        with _LOCK:
            conn = _memory_conn()
            try:
                conn.execute(
                    "INSERT INTO ai_memory (kind, prompt, response, created_at) VALUES (?,?,?,?)",
                    (kind or "general", (prompt or "")[:2000],
                     (response or "")[:8000],
                     datetime.now(timezone.utc).isoformat()),
                )
                _prune_memory(conn)
            finally:
                conn.close()
    except Exception as exc:
        logger.debug("Gagal menyimpan memori AI: %s", exc)


def recall(kind: str, limit: int = 5) -> List[Dict]:
    """Ambil N memori terakhir untuk konteks (maks 7 hari)."""
    try:
        cutoff = (datetime.now(timezone.utc) - timedelta(days=_MEMORY_TTL_DAYS)).isoformat()
        conn = _memory_conn()
        try:
            rows = conn.execute(
                "SELECT kind, prompt, response, created_at FROM ai_memory "
                "WHERE created_at >= ? ORDER BY id DESC LIMIT ?",
                (cutoff, limit),
            ).fetchall()
            return [
                {"kind": r[0], "prompt": r[1], "response": r[2], "created_at": r[3]}
                for r in rows
            ]
        finally:
            conn.close()
    except Exception as exc:
        logger.debug("Gagal membaca memori AI: %s", exc)
        return []


# ---------------------------------------------------------------------
# Cache respons (hemat kuota saat prompt berulang / rate limit)
# ---------------------------------------------------------------------
def _cache_key(prompt: str, model: str) -> str:
    return hashlib.sha256(f"{model}|{prompt}".encode("utf-8")).hexdigest()


def _cache_get(key: str) -> Optional[Dict]:
    entry = _RESPONSE_CACHE.get(key)
    if entry and time.time() - entry["ts"] < _RESPONSE_CACHE_TTL:
        return entry["result"]
    _RESPONSE_CACHE.pop(key, None)
    return None


def _cache_put(key: str, result: Dict) -> None:
    if len(_RESPONSE_CACHE) > 200:
        _RESPONSE_CACHE.clear()
    _RESPONSE_CACHE[key] = {"ts": time.time(), "result": result}


# ---------------------------------------------------------------------
# Panggilan API OpenAI-compatible (chat completions)
# ---------------------------------------------------------------------
def _call_chat(base_url: str, api_key: str, model: str,
               messages: List[Dict], timeout: float = _REQUEST_TIMEOUT) -> str:
    """POST /chat/completions ke endpoint OpenAI-compatible."""
    url = f"{base_url.rstrip('/')}/chat/completions"
    resp = requests.post(
        url,
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        },
        json={
            "model": model,
            "messages": messages,
            "temperature": 0.4,
            "max_tokens": 700,
        },
        timeout=timeout,
    )
    if resp.status_code == 429:
        raise RuntimeError("Rate limit provider tercapai (HTTP 429)")
    if resp.status_code in (401, 403):
        raise RuntimeError(f"API key ditolak provider (HTTP {resp.status_code})")
    resp.raise_for_status()
    data = resp.json()
    try:
        return data["choices"][0]["message"]["content"].strip()
    except (KeyError, IndexError, TypeError) as exc:
        raise RuntimeError(f"Format respons provider tidak dikenal: {exc}")


def _is_failover_error(exc: Exception) -> bool:
    """True untuk error yang layak memicu failover ke key cadangan."""
    msg = str(exc).lower()
    return any(k in msg for k in (
        "rate limit", "429", "402", "401", "403", "timeout", "timed out",
        "connection", "502", "503", "504", "quota", "overloaded",
        "insufficient", "exceeded",
    ))


def is_quota_error(text: str) -> bool:
    """True bila error menunjukkan kuota/token provider habis (HTTP 402/429)."""
    t = (text or "").lower()
    return any(k in t for k in (
        "402", "429", "quota", "rate limit", "rate_limit", "insufficient",
        "exceeded", "billing", "credit", "too many requests",
    ))


def _candidate_models(info: Dict, settings: Dict) -> List[str]:
    """Daftar model untuk dicoba berurutan (rotasi free OpenRouter v14)."""
    model = (info.get("model") or "").strip()
    custom_model = (settings.get("ai_model") or "").strip()
    # Hormati override model kustom secara eksplisit
    if custom_model:
        return [custom_model]
    if info.get("provider") == "openrouter" and model in ("", "openrouter/free"):
        return list(OPENROUTER_FREE_MODELS)
    return [model or "gpt-4o-mini"]


# ---------------------------------------------------------------------
# API utama
# ---------------------------------------------------------------------
def ai_configured(settings: Dict) -> bool:
    """True jika minimal satu API key (primary/backup) terisi."""
    return bool(
        (settings.get("ai_primary_key") or "").strip()
        or (settings.get("ai_backup_key") or "").strip()
    )


def provider_status(settings: Dict) -> Dict:
    """Ringkasan konfigurasi provider untuk dashboard/doctor."""
    primary = (settings.get("ai_primary_key") or "").strip()
    backup = (settings.get("ai_backup_key") or "").strip()
    out = {
        "enabled": bool(settings.get("ai_enabled", True)),
        "configured": ai_configured(settings),
        "primary": None,
        "backup": None,
        "custom_base_url": (settings.get("ai_base_url") or "").strip(),
        "custom_model": (settings.get("ai_model") or "").strip(),
    }
    for slot, key in (("primary", primary), ("backup", backup)):
        if key:
            info = _resolve_endpoint(key, settings)
            out[slot] = {
                "label": _key_label(key),
                "provider": info["provider"],
                "base_url": info["base_url"],
                "model": info["model"],
            }
    return out


def _build_messages(prompt: str, context: str = "", kind: str = "general") -> List[Dict]:
    """Susun system+user prompt dengan memori perilaku sebagai konteks."""
    system = (
        "Anda adalah NetGuard AI, asisten analisis jaringan untuk "
        "NetGuard Monitor. Jawab SELALU dalam Bahasa Indonesia yang "
        "natural dan profesional, ringkas (maks 120 kata), tanpa emoji. "
        "Berikan wawasan praktis dan rekomendasi keamanan yang jelas."
    )
    memories = recall(kind, limit=4)
    memory_block = ""
    if memories:
        lines = ["Konteks memori interaksi sebelumnya:"]
        for m in reversed(memories):
            lines.append(f"- ({m['kind']}) {m['prompt'][:120]} -> {m['response'][:160]}")
        memory_block = "\n\n" + "\n".join(lines)

    user = f"{context}\n\nInstruksi: {prompt}".strip() + memory_block
    return [
        {"role": "system", "content": system},
        {"role": "user", "content": user[:6000]},
    ]


def analyze(settings: Dict, prompt: str, context: str = "",
            kind: str = "general", use_cache: bool = True) -> Dict:
    """Analisis AI dengan auto-detect provider & dual-key failover.

    Return dict: ok, text, provider, model, key_label, confidence,
    cached, fallback, error.
    """
    prompt = (prompt or "").strip()
    if not prompt:
        return {"ok": False, "error": "Instruksi kosong.", "fallback": True}

    # Cek cache respons terlebih dahulu (hemat kuota & rate limit)
    settings_keys = (
        (settings.get("ai_primary_key") or "").strip(),
        (settings.get("ai_backup_key") or "").strip(),
    )
    if use_cache and ai_configured(settings):
        probe = _resolve_endpoint(settings_keys[0] or settings_keys[1], settings)
        ck = _cache_key(prompt + "|" + context[:200], probe["model"])
        hit = _cache_get(ck)
        if hit:
            hit = dict(hit)
            hit["cached"] = True
            return hit
    else:
        ck = ""

    # Susun kandidat (key x model) — rotasi model free OpenRouter & failover key
    candidates: List[tuple] = []
    for label, key in (("primary", settings_keys[0]), ("backup", settings_keys[1])):
        if key:
            info = _resolve_endpoint(key, settings)
            if info.get("base_url"):
                for model in _candidate_models(info, settings):
                    candidates.append((label, key, dict(info, model=model)))

    if not candidates:
        text = local_expert(prompt, context, settings)
        result = {
            "ok": True, "text": text, "provider": "local-expert",
            "model": "rule-engine", "key_label": "-",
            "confidence": 55, "cached": False, "fallback": True,
            "quota_exhausted": False,
        }
        return result

    messages = _build_messages(prompt, context, kind)
    errors: List[str] = []
    quota_hit = False
    rotating = len({c[2]["model"] for c in candidates}) > 1

    for label, key, info in candidates:
        try:
            timeout = _ROTATION_TIMEOUT if rotating else _REQUEST_TIMEOUT
            text = _call_chat(info["base_url"], key, info["model"], messages,
                              timeout=timeout)
            if not text:
                raise RuntimeError("Respons kosong dari provider")
            result = {
                "ok": True,
                "text": text,
                "provider": info["provider"],
                "model": info["model"],
                "key_label": f"{label}:{_key_label(key)}",
                "confidence": _confidence_score(provider_ok=True, cached=False),
                "cached": False,
                "fallback": False,
                "quota_exhausted": False,
            }
            remember(kind, prompt, text)
            if ck:
                _cache_put(ck, result)
            return result
        except Exception as exc:
            err = str(exc)
            errors.append(f"{label}:{info['provider']}:{info['model']}: {err}")
            if is_quota_error(err):
                quota_hit = True
            logger.warning("AI provider %s/%s gagal: %s",
                           info["provider"], info["model"], exc)
            continue

    # Semua kandidat gagal -> Local Expert Engine (<5ms, tetap proteksi aktif)
    if quota_hit and isinstance(settings, dict):
        settings["ai_quota_exhausted"] = True
    elif not quota_hit and isinstance(settings, dict) \
            and settings.get("ai_quota_exhausted"):
        settings["ai_quota_exhausted"] = False
    text = local_expert(prompt, context, settings)
    note = ""
    if quota_hit:
        note = ("\n\n(Mode Local Expert aktif: kuota AI sedang habis — "
                "perlindungan lokal tetap berjalan penuh.)")
    elif errors:
        note = ("\n\n(Catatan: provider AI tidak terjangkau — "
                + "; ".join(errors[:2]) + ")")
    result = {
        "ok": True,
        "text": text + note,
        "provider": "local-expert",
        "model": "rule-engine",
        "key_label": "-",
        "confidence": 45,
        "cached": False,
        "fallback": True,
        "error": "; ".join(errors[:3]),
        "quota_exhausted": quota_hit,
    }
    return result


def _confidence_score(provider_ok: bool, cached: bool) -> int:
    """Skor keyakinan heuristik 40-98."""
    score = 60 if provider_ok else 40
    if cached:
        score += 5
    return max(40, min(98, score))


# ---------------------------------------------------------------------
# Local Expert Engine — rule-based Risk Scoring & Anomaly Engine (<5ms)
# ---------------------------------------------------------------------
_WIB = timezone(timedelta(hours=7))
_RISKY_PORT_NAMES = {23: "Telnet", 21: "FTP", 3389: "RDP", 445: "SMB",
                     5900: "VNC", 8080: "HTTP-alt", 7547: "TR-069"}


def _telemetry_snapshot() -> Dict:
    """Kumpulkan telemetri SQLite untuk Local Expert (read-only, cepat)."""
    snap: Dict = {"ok": False}
    try:
        conn = sqlite3.connect(f"file:{NETGUARD_DB_PATH}?mode=ro", uri=True,
                               check_same_thread=False)
        conn.row_factory = sqlite3.Row
        try:
            now_local = datetime.now(_WIB).replace(tzinfo=None)
            night_start = now_local.replace(hour=0, minute=0, second=0)
            # join malam (22:00-06:00) 7 hari terakhir
            week_ago = (datetime.now(timezone.utc) - timedelta(days=7))\
                .replace(tzinfo=None).isoformat()
            rows = conn.execute(
                "SELECT mac, ip, hostname, event_type, created_at "
                "FROM connection_events WHERE created_at >= ?",
                (week_ago,)).fetchall()
            night_joins = []
            day_joins = 0
            for r in rows:
                if r["event_type"] != "join":
                    continue
                try:
                    ts = datetime.fromisoformat(str(r["created_at"]))
                except ValueError:
                    continue
                # created_at disimpan UTC-naive; konversi ke WIB
                ts_wib = ts + timedelta(hours=7)
                if ts_wib.hour >= 22 or ts_wib.hour < 6:
                    night_joins.append(dict(r))
                else:
                    day_joins += 1
            # device counts
            devs = conn.execute(
                "SELECT COUNT(*) total, "
                "SUM(CASE WHEN is_known=0 THEN 1 ELSE 0 END) unknown, "
                "SUM(CASE WHEN is_blocked=1 THEN 1 ELSE 0 END) blocked "
                "FROM devices").fetchone()
            # latency spike 24 jam terakhir
            day_ago = (datetime.now(timezone.utc) - timedelta(days=1))\
                .replace(tzinfo=None).isoformat()
            lat = conn.execute(
                "SELECT AVG(latency_ms) avg_ms, MAX(latency_ms) max_ms, "
                "SUM(CASE WHEN latency_ms > 150 THEN 1 ELSE 0 END) spikes "
                "FROM ping_logs WHERE created_at >= ? AND reachable=1",
                (day_ago,)).fetchone()
            alerts = conn.execute(
                "SELECT COUNT(*) c FROM alerts WHERE timestamp >= ?",
                (week_ago,)).fetchone()
            snap.update({
                "ok": True,
                "night_joins": night_joins[:10],
                "night_join_count": len(night_joins),
                "day_joins": day_joins,
                "total_devices": devs["total"] or 0,
                "unknown_devices": devs["unknown"] or 0,
                "blocked_devices": devs["blocked"] or 0,
                "avg_latency_ms": round(lat["avg_ms"] or 0, 1),
                "max_latency_ms": round(lat["max_ms"] or 0, 1),
                "latency_spikes": lat["spikes"] or 0,
                "alerts_7d": alerts["c"] or 0,
            })
        finally:
            conn.close()
    except Exception as exc:
        logger.debug("Local Expert telemetry gagal: %s", exc)
        snap["error"] = str(exc)
    return snap


def _risk_score(snap: Dict, context: str = "") -> int:
    """Risk score deterministik 0-100 dari telemetri."""
    score = 10
    score += min(30, snap.get("night_join_count", 0) * 6)
    score += min(20, snap.get("unknown_devices", 0) * 3)
    score += min(15, snap.get("latency_spikes", 0) * 2)
    score += min(15, snap.get("alerts_7d", 0) * 2)
    ctx = (context or "").lower()
    for port, name in _RISKY_PORT_NAMES.items():
        if str(port) in ctx:
            score += 8
    return max(0, min(100, score))


def local_expert(prompt: str, context: str = "", settings: Dict = None) -> str:
    """Local Expert Engine: analisis rule-based <5ms dari telemetri SQLite.

    Dipakai saat tidak ada API key, kuota habis, atau provider tidak
    terjangkau — perlindungan & insight tetap berjalan tanpa AI cloud.
    """
    p = (prompt or "").lower()
    snap = _telemetry_snapshot()
    score = _risk_score(snap, context)
    level = ("RENDAH" if score < 35 else
             "SEDANG" if score < 65 else "TINGGI")

    # --- Keyword routing ke insight spesifik ---
    if "cleanup" in p or "bersih" in p or "prune" in p or "maintenance" in p:
        return (
            f"Local Expert: maintenance database siap dijalankan "
            "(perintah cleanup / tombol Bersihkan Otomatis).\n"
            f"Risk score saat ini: {score}/100 ({level}). "
            "Ping log >24 jam, event & alert >30 hari, dan entri Private MAC "
            "(Acak) offline >7 hari akan dipangkas aman — perangkat Dikenal "
            "dan Diblokir tidak pernah disentuh."
        )
    if "audit" in p or "keamanan" in p or "security" in p or "risiko" in p:
        lines = [
            f"Local Expert — Risk Score: {score}/100 ({level})",
            f"• Perangkat terdaftar: {snap.get('total_devices', 0)} "
            f"(asing: {snap.get('unknown_devices', 0)}, diblokir: {snap.get('blocked_devices', 0)})",
            f"• Join malam 22:00-06:00 (7 hari): {snap.get('night_join_count', 0)}",
            f"• Lonjakan latency >150ms (24 jam): {snap.get('latency_spikes', 0)}",
            f"• Rata-rata latency: {snap.get('avg_latency_ms', 0)} ms "
            f"(maks {snap.get('max_latency_ms', 0)} ms)",
            f"• Alert 7 hari: {snap.get('alerts_7d', 0)}",
        ]
        risky = [n for n in _RISKY_PORT_NAMES.values()
                 if n.lower() in (context or "").lower()]
        if risky:
            lines.append(f"• Port berisiko terdeteksi di konteks: {', '.join(risky)}")
        advice = (
            "Rekomendasi: verifikasi join malam yang tidak dikenal, "
            "update firmware perangkat IoT, dan nonaktifkan port admin "
            "yang tidak dipakai."
            if score >= 35 else
            "Jaringan dalam kondisi baik. Pertahankan kebiasaan verifikasi "
            "perangkat baru dan update berkala."
        )
        lines.append(advice)
        return "\n".join(lines)
    if "malam" in p or "night" in p or "aneh" in p or "anomali" in p:
        nj = snap.get("night_join_count", 0)
        detail = ""
        if snap.get("night_joins"):
            sample = snap["night_joins"][0]
            detail = (f" Contoh: {sample.get('hostname') or sample.get('mac')} "
                      f"@ {sample.get('ip')}.")
        return (
            f"Local Expert: {nj} perangkat bergabung pada jam malam "
            f"(22:00-06:00) dalam 7 hari terakhir.{detail} "
            + ("Aktifkan Mode Waspada Penyusup untuk alarm instan."
               if nj > 0 else "Tidak ada anomali malam yang signifikan.")
        )
    if "latency" in p or "lambat" in p or "ping" in p or "lemot" in p:
        return (
            f"Local Expert: rata-rata latency {snap.get('avg_latency_ms', 0)} ms, "
            f"maks {snap.get('max_latency_ms', 0)} ms, lonjakan >150ms: "
            f"{snap.get('latency_spikes', 0)} per 24 jam. "
            "Bila tinggi: cek interferensi WiFi, jarak ke Access Point, "
            "atau congestion ISP."
        )
    if "asing" in p or "unknown" in p or "intruder" in p or "penyusup" in p:
        return (
            f"Local Expert: {snap.get('unknown_devices', 0)} perangkat "
            "belum dikenal di jaringan. Verifikasi identitasnya; tandai "
            "Dikenal bila milik Anda, atau blokir via router (sesi router "
            "terverifikasi diperlukan). Perangkat is_known=1 tidak pernah "
            "diblokir otomatis."
        )
    if "block" in p or "blokir" in p:
        return (
            "Local Expert: pemblokiran v14 bersifat Router-Only — wajib "
            "sesi router terverifikasi (Pengaturan > Router > Hubungkan). "
            "Mode MikroTik memblokir via API firewall; Mode Universal "
            "memberikan panduan manual per-brand. Host monitor & gateway "
            "tidak akan pernah diblokir (anti-lockout)."
        )
    if "doctor" in p or "diagnos" in p or "sistem" in p or "status" in p:
        return (
            f"Local Expert — Status Sistem\n"
            f"• Risk score: {score}/100 ({level})\n"
            f"• Perangkat: {snap.get('total_devices', 0)} total, "
            f"{snap.get('unknown_devices', 0)} asing\n"
            f"• Database telemetri: OK\n"
            "Jalankan /doctor untuk audit subsistem lengkap."
        )
    # Default: ringkasan risk score
    return (
        f"Local Expert — Ringkasan Keamanan Jaringan\n"
        f"Risk Score: {score}/100 ({level})\n"
        f"• {snap.get('total_devices', 0)} perangkat terdaftar, "
        f"{snap.get('unknown_devices', 0)} belum dikenal\n"
        f"• {snap.get('night_join_count', 0)} join malam (7 hari), "
        f"{snap.get('latency_spikes', 0)} lonjakan latency (24 jam)\n"
        f"• {snap.get('alerts_7d', 0)} alert dalam 7 hari\n\n"
        "Untuk insight AI penuh, tambahkan API key di Pengaturan > AI. "
        "Local Expert tetap melindungi tanpa AI cloud."
    )


# ---------------------------------------------------------------------
# Fallback instan bawaan (tanpa API key)
# ---------------------------------------------------------------------
def fallback_insight(prompt: str, context: str = "", settings: Dict = None) -> str:
    """Analisis bawaan deterministik saat AI provider tidak tersedia."""
    p = (prompt or "").lower()
    ctx = (context or "").lower()

    if "asing" in p or "unknown" in p or "intruder" in p or "penyusup" in p:
        return (
            "Perangkat asing terdeteksi di jaringan. Rekomendasi: verifikasi "
            "apakah perangkat tersebut milik Anda; jika tidak, blokir via "
            "dashboard atau aktifkan Mode Waspada Penyusup untuk alarm instan. "
            "Perangkat dengan status Dikenal (is_known) tidak akan pernah "
            "diblokir otomatis."
        )
    if "keamanan" in p or "security" in p or "audit" in p:
        return (
            "Audit keamanan jaringan: periksa port berisiko tinggi yang "
            "terbuka (Telnet/FTP/RDP/SMB), pastikan firmware router & "
            "perangkat IoT selalu diperbarui, dan gunakan kata sandi WiFi "
            "WPA2/WPA3 yang kuat. Aktifkan notifikasi Telegram untuk alert "
            "real-time."
        )
    if "lambat" in p or "latency" in p or "lemot" in p or "ping" in p:
        return (
            "Latency tinggi biasanya berasal dari interferensi WiFi, "
            "perangkat terlalu jauh dari Access Point, atau ISP yang "
            "padat. Coba pindahkan perangkat lebih dekat ke router, "
            "gunakan kanal WiFi yang kosong, atau jalankan speedtest "
            "untuk memastikan bottleneck ada di jalur mana."
        )
    if "speed" in p or "kecepatan" in p or "bandwidth" in p:
        return (
            "Untuk mengukur kecepatan internet, gunakan fitur Speedtest "
            "pada dashboard atau perintah /speedtest di Telegram. "
            "Pastikan tidak ada unduhan besar berjalan saat pengukuran "
            "agar hasil akurat."
        )
    if "block" in p or "blokir" in p:
        return (
            "Blokir perangkat dilakukan 1-klik dari dashboard atau via "
            "Telegram /block <ip>. Mode hybrid mencoba rule firewall "
            "MikroTik (MAC+IP) terlebih dahulu, lalu fallback ke Isolasi "
            "ARP lokal. Perangkat is_known=1 tidak diblokir kecuali "
            "ada perintah eksplisit."
        )
    if "doctor" in p or "diagnos" in p or "sistem" in p:
        return (
            "Jalankan AI System Doctor (/doctor) untuk audit menyeluruh: "
            "status AI provider, database, scanner, blocker, dan saran "
            "upgrade UI/fitur."
        )
    return (
        "Saya adalah NetGuard AI bawaan (mode offline). Untuk analisis "
        "mendalam, tambahkan API key AI di Pengaturan > AI Provider — "
        "mendukung OpenRouter, Gemini, Groq, Cerebras, OpenAI, atau "
        "endpoint OpenAI-compatible kustom dengan failover kunci cadangan."
    )


def format_ai_response(result: Dict) -> str:
    """Format respons AI untuk Telegram (HTML, Bahasa Indonesia)."""
    if not result.get("ok"):
        return f"Gagal menganalisis: {result.get('error', 'tidak diketahui')}"
    conf = result.get("confidence", 0)
    badge = " (cache)" if result.get("cached") else ""
    provider = result.get("provider", "-")
    model = result.get("model", "-")
    text = result.get("text", "")
    # Escapes minimal untuk HTML Telegram
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return (
        f"{text}\n\n"
        f"<i>Tingkat Keyakinan: {conf}% | Provider: {provider} "
        f"({model}){badge}</i>"
    )
