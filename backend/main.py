"""NetGuard Monitor - Backend Utama (FastAPI).

Menjalankan:
    - REST API untuk dashboard (devices, status, alerts, scan, speedtest)
    - WebSocket /ws untuk data real-time ke frontend
    - Orkestrasi agent: scanner ARP, diagnostik ping, IDS Scapy,
      dan bot Telegram — semuanya berjalan di background task.
    - Static file server untuk frontend/index.html

Aplikasi dapat dijalankan langsung:
    uvicorn backend.main:app --host 0.0.0.0 --port 8080
atau melalui run.py di root proyek.
"""

import asyncio
import atexit
import csv
import hashlib
import io
import ipaddress
import json
import logging
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Dict, List, Optional

from fastapi import FastAPI, Request, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from agent import ai_analyst
from agent import blocker as blocker_mod
from agent import config
from agent import diagnostics as diag
from agent import ids as ids_module
from agent import notifier
from agent import router_control
from agent import scanner
from agent import wol
from backend import database as db_mod
from backend.database import (
    Alert,
    ConnectionEvent,
    Device,
    PingLog,
    SpeedTestResult,
)

# ---------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("netguard.backend")

# ---------------------------------------------------------------------
# State global (thread-safe-ish; asyncio single-threaded untuk task,
# IDS berjalan di thread terpisah -> gunakan lock untuk alert queue)
# ---------------------------------------------------------------------
_state_lock = threading.Lock()

_devices_cache: List[Dict] = []
_diagnostics_cache: Dict = {}
_speedtest_cache: Dict = {}

# Riwayat latency untuk grafik: target_name -> deque[{t, ms}]
_latency_history: Dict[str, deque] = {
    "router": deque(maxlen=120),
    "cloudflare": deque(maxlen=120),
    "google": deque(maxlen=120),
}

# Status internet sebelumnya (untuk deteksi transisi putus/pulih)
_prev_internet_status: str = "unknown"

# Penanda speedtest sedang berjalan (untuk sinkron UI multi-klien)
_speedtest_running: bool = False

# Cache alamat LAN (TTL 60 detik — syscall socket tidak tiap snapshot)
_lan_cache: Dict = {"ts": 0.0, "ip": "127.0.0.1"}


def _lan_ipv4() -> str:
    """Tebak IPv4 LAN aktif mesin ini (untuk URL akses HP/perangkat lain)."""
    now = time.time()
    if now - _lan_cache["ts"] < 60:
        return _lan_cache["ip"]
    ip = "127.0.0.1"
    try:
        import socket

        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(("8.8.8.8", 80))
            ip = sock.getsockname()[0]
    except OSError:
        pass
    _lan_cache["ts"] = now
    _lan_cache["ip"] = ip
    return ip


def _access_info() -> Dict:
    """Info akses dashboard dari perangkat lain di LAN yang sama."""
    port = config.BACKEND_PORT
    ip = _lan_ipv4()
    return {
        "lan_ip": ip,
        "port": port,
        "lan_url": f"http://{ip}:{port}" if ip != "127.0.0.1" else f"http://localhost:{port}",
    }

# Smart Lag Guard: streak latensi tinggi gateway/ISP (bertahan >150ms)
_lag_streak: int = 0
_lag_alerted: bool = False

# Antrian event WebSocket
_ws_event_queue: "asyncio.Queue" = None  # diinisialisasi di lifespan

# Referensi komponen agent
_notifier: Optional[notifier.Notifier] = None
_ids_detector = None

# ---------------------------------------------------------------------
# Pengaturan terpadu (persisten via file JSON):
#   - Mode Waspata Penyusup
#   - Notifikasi Telegram (token, chat_id, enabled)
# ---------------------------------------------------------------------
SETTINGS_PATH = config.ROOT_DIR / "netguard_settings.json"

DEFAULT_SETTINGS: Dict = {
    "intruder_enabled": True,
    "telegram_enabled": False,
    "telegram_token": "",
    "telegram_chat_id": "",
    "scan_interval": config.SCAN_INTERVAL,
    "router_mode": "standard",          # standard | mikrotik
    "router_brand": "auto",             # brand Mode Universal Multi-Router
    "router_url": "",                   # URL login router standar
    "router_ip": "",                    # IP API MikroTik / IP admin universal
    "router_api_port": 8728,
    "router_username": "",
    "router_password": "",
    "router_profiles": {},              # profil multi-lokasi {key: profile}
    "private_mac_alerts": True,         # sensitivitas alert utk Private MAC (Acak)
    "daily_report_enabled": False,     # laporan ringkas harian via Telegram
    "gateway_mac_baseline": "",        # baseline MAC gateway (deteksi ARP spoofing)
    "monitoring_enabled": True,        # False = mode hemat daya (pause scan/diagnostik)
    "dashboard_pin_hash": "",          # SHA-256 PIN dashboard (kosong = nonaktif)
    # AI Analyst — multi-provider + dual-key failover
    "ai_enabled": True,
    "ai_primary_key": "",              # API key utama (opsional)
    "ai_backup_key": "",               # API key cadangan (failover)
    "ai_base_url": "",                 # override endpoint OpenAI-compatible
    "ai_model": "",                    # override nama model
    "ai_quota_exhausted": False,       # True saat kuota/provider AI habis
    "ai_quota_alerted_at": 0.0,        # timestamp alert kuota terakhir (6 jam)
}

_settings: Dict = dict(DEFAULT_SETTINGS)


def _load_settings() -> None:
    """Muat pengaturan dari file JSON (jika ada)."""
    try:
        if SETTINGS_PATH.exists():
            data = json.loads(SETTINGS_PATH.read_text(encoding="utf-8"))
            # Kompatibilitas format lama: {"enabled": bool} -> intruder_enabled
            if "enabled" in data and "intruder_enabled" not in data:
                data["intruder_enabled"] = data.pop("enabled")
            _settings.update({k: v for k, v in data.items() if k in DEFAULT_SETTINGS})
    except Exception as exc:
        logger.warning("Gagal memuat pengaturan: %s", exc)


def _save_settings() -> None:
    """Simpan pengaturan ke file JSON."""
    try:
        SETTINGS_PATH.write_text(
            json.dumps(_settings, indent=2), encoding="utf-8"
        )
    except Exception as exc:
        logger.warning("Gagal menyimpan pengaturan: %s", exc)


# ---------------------------------------------------------------------
# WebSocket manager
# ---------------------------------------------------------------------
class ConnectionManager:
    """Mengelola koneksi WebSocket dan broadcast ke semua klien."""

    def __init__(self):
        self.active: List[WebSocket] = []

    async def connect(self, websocket: WebSocket) -> None:
        await websocket.accept()
        self.active.append(websocket)
        logger.info("WebSocket client terhubung (%d total)", len(self.active))

    def disconnect(self, websocket: WebSocket) -> None:
        if websocket in self.active:
            self.active.remove(websocket)
        logger.info("WebSocket client terputus (%d total)", len(self.active))

    async def broadcast(self, message: Dict) -> None:
        """Kirim pesan JSON ke semua klien yang terhubung."""
        if not self.active:
            return
        payload = json.dumps(message)
        dead: List[WebSocket] = []
        for ws in list(self.active):
            try:
                await ws.send_text(payload)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.disconnect(ws)


manager = ConnectionManager()


# ---------------------------------------------------------------------
# Helper state
# ---------------------------------------------------------------------
def _health_score() -> Dict:
    """Hitung Skor Kesehatan Jaringan 0-100.

    Faktor: latency & packet loss target diagnostik (router/ISP),
    jumlah perangkat asing online, dan kondisi gateway.
    """
    with _state_lock:
        diag_data = dict(_diagnostics_cache)
        devices = list(_devices_cache)

    score = 100
    reasons = []

    targets = diag_data.get("targets", {})
    if targets:
        unreachable = 0
        for name, t in targets.items():
            if not t.get("reachable"):
                unreachable += 1
                continue
            lat = t.get("latency_ms")
            loss = t.get("packet_loss") or 0
            if lat is not None:
                if lat > 150:
                    score -= 10
                    reasons.append("latency tinggi")
                elif lat > 80:
                    score -= 5
            if loss > 20:
                score -= 12
                reasons.append("packet loss tinggi")
            elif loss > 5:
                score -= 5
        if unreachable:
            score -= 25 * unreachable
            reasons.append(f"{unreachable} target tidak terjangkau")
    else:
        score -= 10  # belum ada data diagnostik
        reasons.append("diagnostik belum tersedia")

    unknown_online = [
        d for d in devices
        if d.get("is_online") and d.get("status") == "Perangkat Asing"
    ]
    if unknown_online:
        penalty = min(24, 8 * len(unknown_online))
        score -= penalty
        reasons.append(f"{len(unknown_online)} perangkat asing online")

    score = max(0, min(100, score))
    if score >= 85:
        label = "Sangat Prima"
    elif score >= 65:
        label = "Cukup Stabil"
    elif score >= 40:
        label = "Perlu Perhatian"
    else:
        label = "Kritis"

    return {
        "score": score,
        "label": label,
        "reasons": reasons[:3],
    }


def _speedtest_history(limit: int = 5) -> List[Dict]:
    """Ambil N hasil speedtest terakhir (ok) untuk grafik tren."""
    try:
        with db_mod.db_session() as session:
            rows = (
                session.query(SpeedTestResult)
                .filter(SpeedTestResult.ok == 1)
                .order_by(SpeedTestResult.id.desc())
                .limit(limit)
                .all()
            )
            out = [r.to_dict() for r in rows]
            out.reverse()  # urut lama -> baru
            for r in out:
                ts = r.get("timestamp") or ""
                try:
                    r["timestamp"] = (
                        datetime.fromisoformat(ts)
                        .replace(tzinfo=timezone.utc)
                        .astimezone()
                        .isoformat()
                    )
                except Exception:
                    pass
            return out
    except Exception as exc:
        logger.debug("Gagal membaca speedtest history: %s", exc)
        return []


def _snapshot_state() -> Dict:
    """Ambil snapshot state terkini untuk dikirim ke klien."""
    with _state_lock:
        devices = list(_devices_cache)
        diagnostics = dict(_diagnostics_cache)
        speedtest = dict(_speedtest_cache)
        history = {
            k: list(v) for k, v in _latency_history.items()
        }

    return {
        "type": "state",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "devices": devices,
        "diagnostics": diagnostics,
        "speedtest": {**speedtest, "running": _speedtest_running},
        "access": _access_info(),
        "remote": _remote_snapshot(),
        "latency_history": history,
        "intruder_mode": {"enabled": _settings.get("intruder_enabled", True)},
        "monitoring": {"enabled": bool(_settings.get("monitoring_enabled", True))},
        "events": _recent_events(20),
        "health": _health_score(),
        "speedtest_history": _speedtest_history(5),
        "ai_quota_exhausted": bool(_settings.get("ai_quota_exhausted")),
        "upstream": _upstream_snapshot(),
        "settings": {
            "telegram_enabled": _settings.get("telegram_enabled", False),
            "telegram_token": _settings.get("telegram_token", ""),
            "telegram_chat_id": _settings.get("telegram_chat_id", ""),
            "private_mac_alerts": _settings.get("private_mac_alerts", True),
        },
    }


def _push_ws_event(event: Dict) -> None:
    """Masukkan event ke antrian WebSocket (dipanggil dari thread manapun)."""
    loop = getattr(_push_ws_event, "_loop", None)
    if loop is None:
        return
    try:
        asyncio.run_coroutine_threadsafe(
            _ws_event_queue.put(event), loop
        )
    except Exception as exc:
        logger.debug("Gagal push event WS: %s", exc)


# ---------------------------------------------------------------------
# Fungsi database (blocking -> dijalankan di thread executor)
# ---------------------------------------------------------------------
def _known_macs_from_db() -> Dict[str, str]:
    """Ambil kamus {mac: device_id_str} dari database."""
    try:
        with db_mod.db_session() as session:
            rows = session.query(Device).all()
            return {d.mac.upper(): str(d.id) for d in rows}
    except Exception as exc:
        logger.error("Gagal membaca devices dari DB: %s", exc)
        return {}


def _known_identities_from_db() -> Dict[str, Dict]:
    """Kamus identitas hostname/alias ternormalisasi -> info perangkat
    is_known=1, untuk Smart Identity Continuity (HP rotasi MAC acak)."""
    out: Dict[str, Dict] = {}
    try:
        with db_mod.db_session() as session:
            rows = session.query(Device).filter(Device.is_known == 1).all()
            for d in rows:
                info = {
                    "id": d.id,
                    "mac": d.mac,
                    "hostname": d.hostname or "",
                    "alias": d.alias or "",
                    "status": d.status or "Perangkat Dikenal",
                    "device_type": d.device_type or "",
                }
                for raw in (d.hostname or "", d.alias or ""):
                    key = scanner.normalize_identity_name(raw)
                    if key and key not in out:
                        out[key] = info
    except Exception as exc:
        logger.debug("Gagal membaca identitas dikenal: %s", exc)
    return out


_local_identity_cache: Dict = {"ts": 0.0, "ip": "", "mac": ""}


def _local_identity() -> tuple:
    """Identitas mesin lokal (di-cache 60 detik)."""
    now = time.time()
    if now - _local_identity_cache["ts"] > 60:
        try:
            ip, mac = scanner.local_identity()
            _local_identity_cache.update({"ts": now, "ip": ip, "mac": (mac or "").upper()})
        except Exception:
            pass
    return _local_identity_cache["ip"], _local_identity_cache["mac"]


# ---------------------------------------------------------------------
# Pelacakan durasi online harian (reset tengah malam WIB)
# ---------------------------------------------------------------------
def _wib_today() -> str:
    """Tanggal hari ini menurut WIB (UTC+7) format YYYY-MM-DD."""
    return (datetime.now(timezone.utc) + timedelta(hours=7)).strftime("%Y-%m-%d")


def _update_online_durations(merged: List[Dict]) -> None:
    """Akumulasi detik online per perangkat untuk hari ini (WIB).

    Dipanggil setiap siklus scan. Online -> tambah delta sejak update
    terakhir; semua perangkat -> perbarui penanda waktu agar periode
    offline tidak ikut terhitung. Reset otomatis saat ganti hari WIB.
    """
    today = _wib_today()
    now = datetime.now(timezone.utc)
    online_macs = {
        (d.get("mac") or "").upper() for d in merged if d.get("is_online")
    }
    try:
        with db_mod.db_session() as session:
            for row in session.query(Device).all():
                is_online = (row.mac or "").upper() in online_macs
                base = row.online_seconds or 0
                upd = row.online_updated_at
                if upd is not None:
                    # SQLite menyimpan datetime naive UTC
                    upd_aware = upd if upd.tzinfo else upd.replace(tzinfo=timezone.utc)
                    delta = max(0.0, (now - upd_aware).total_seconds())
                else:
                    delta = 0.0
                if row.online_date != today:
                    base = 0
                    row.online_date = today
                if is_online:
                    base += int(delta)
                row.online_seconds = base
                row.online_updated_at = now
    except Exception as exc:
        logger.debug("Gagal update durasi online: %s", exc)


def _online_today_seconds(row: Dict, is_online: bool) -> int:
    """Detik online hari ini (WIB) dari record DB + delta berjalan."""
    if (row.get("online_date") or "") != _wib_today():
        return 0
    base = int(row.get("online_seconds") or 0)
    if not is_online:
        return base
    upd_raw = row.get("online_updated_at") or ""
    try:
        upd = datetime.fromisoformat(upd_raw)
        if upd.tzinfo is None:
            upd = upd.replace(tzinfo=timezone.utc)
        extra = max(0.0, (datetime.now(timezone.utc) - upd).total_seconds())
        return base + int(extra)
    except Exception:
        return base


def _format_duration(seconds: int) -> str:
    """Format detik -> '2j 15m' / '45m' / '35d'."""
    seconds = max(0, int(seconds or 0))
    if seconds >= 3600:
        h, rem = divmod(seconds, 3600)
        m = rem // 60
        return f"{h}j {m}m" if m else f"{h}j"
    if seconds >= 60:
        return f"{seconds // 60}m"
    return f"{seconds}d"


def _save_devices(devices: List[Dict], known_macs: Dict[str, str]) -> List[Dict]:
    """Simpan/update perangkat ke DB; kembalikan daftar yang baru.

    Perangkat milik mesin lokal otomatis ditandai
    "Perangkat Utama (Server)" dan tidak pernah dianggap asing.
    """
    new_devices: List[Dict] = []
    local_ip, local_mac = _local_identity()
    # Gateway selalu dipercaya agar tidak pernah memicu alert palsu
    gw_ip = scanner.detect_gateway()
    try:
        with db_mod.db_session() as session:
            for dev in devices:
                mac = dev["mac"].upper()
                is_local = (
                    (local_ip and dev["ip"] == local_ip)
                    or (local_mac and local_mac != "00:00:00:00:00:00" and mac == local_mac)
                )
                is_gateway = bool(gw_ip and dev["ip"] == gw_ip)
                existing = session.query(Device).filter(Device.mac == mac).first()
                if existing:
                    # Identitas primer = MAC (bukan IP DHCP yang dinamis).
                    # Perubahan IP pada MAC yang sama dicatat informatif,
                    # status/is_known/alias/device_type/is_blocked dipertahankan.
                    if (existing.ip or "") != dev["ip"] and mac != "00:00:00:00:00:00":
                        logger.info(
                            "Perubahan IP perangkat dikenal: %s -> %s",
                            existing.ip, dev["ip"],
                        )
                    existing.ip = dev["ip"]
                    new_hostname = dev.get("hostname", "")
                    if new_hostname:
                        existing.hostname = new_hostname
                    new_vendor = dev.get("vendor", "")
                    if new_vendor:
                        existing.vendor = new_vendor
                    if is_local:
                        existing.status = "Perangkat Utama (Server)"
                        existing.is_known = 1
                    elif is_gateway or existing.is_known:
                        existing.status = "Perangkat Dikenal"
                        existing.is_known = 1
                    else:
                        # Perangkat belum dipercaya tetap "Perangkat Asing"
                        # hingga pemilik menandainya Dikenal — tidak ada
                        # auto-trust dan tidak ada alert ulang.
                        existing.status = "Perangkat Asing"
                    existing.last_seen = datetime.now(timezone.utc)
                else:
                    identity = dev.get("identity_match") or {}
                    if is_local:
                        status = "Perangkat Utama (Server)"
                    elif is_gateway or identity:
                        # Gateway & kecocokan identitas (Smart Identity) tepercaya
                        status = "Perangkat Dikenal"
                    else:
                        status = "Perangkat Asing"
                    row = Device(
                        mac=mac,
                        ip=dev["ip"],
                        hostname=dev.get("hostname", "") or identity.get("hostname", ""),
                        vendor=dev.get("vendor", ""),
                        status=status,
                        alias=identity.get("alias", ""),
                        device_type=identity.get("device_type", ""),
                        is_known=0 if status == "Perangkat Asing" else 1,
                        first_seen=datetime.now(timezone.utc),
                        last_seen=datetime.now(timezone.utc),
                    )
                    session.add(row)
                    session.flush()
                    if status == "Perangkat Asing":
                        entry = dict(dev)
                        entry["is_new"] = True
                        entry["status"] = "Perangkat Asing"
                        entry["device_id"] = row.id
                        new_devices.append(entry)
    except Exception as exc:
        logger.error("Gagal menyimpan devices: %s", exc)
    return new_devices


def _save_ping_logs(diagnostics: Dict) -> None:
    """Simpan hasil ping ke tabel ping_logs."""
    try:
        targets = diagnostics.get("targets", {})
        with db_mod.db_session() as session:
            for name, t in targets.items():
                session.add(
                    PingLog(
                        target_name=name,
                        target_ip=t.get("ip", ""),
                        latency_ms=t.get("latency_ms"),
                        packet_loss=t.get("packet_loss", 0.0),
                        reachable=1 if t.get("reachable") else 0,
                        created_at=datetime.now(timezone.utc),
                    )
                )
    except Exception as exc:
        logger.error("Gagal menyimpan ping logs: %s", exc)


def _save_alert(alert: Dict) -> int:
    """Simpan alert ke DB; kembalikan id baris."""
    try:
        with db_mod.db_session() as session:
            row = Alert(
                kind=alert.get("kind", "info"),
                severity=alert.get("severity", "info"),
                title=alert.get("title", ""),
                description=alert.get("description", ""),
                attacker_ip=alert.get("attacker_ip") or "",
                attacker_mac=alert.get("attacker_mac") or "",
                extra_json=json.dumps(alert.get("extra", {})),
                timestamp=datetime.now(timezone.utc),
            )
            session.add(row)
            session.flush()
            return row.id or 0
    except Exception as exc:
        logger.error("Gagal menyimpan alert: %s", exc)
        return 0


def _save_speedtest(result: Dict) -> int:
    """Simpan hasil speedtest ke DB."""
    try:
        with db_mod.db_session() as session:
            row = SpeedTestResult(
                download_mbps=result.get("download_mbps"),
                upload_mbps=result.get("upload_mbps"),
                ping_ms=result.get("ping_ms"),
                server=result.get("server", ""),
                ok=1 if result.get("ok") else 0,
                error=result.get("error", ""),
                created_at=datetime.now(timezone.utc),
            )
            session.add(row)
            session.flush()
            return row.id or 0
    except Exception as exc:
        logger.error("Gagal menyimpan speedtest: %s", exc)
        return 0


def _cleanup_infra_alerts() -> None:
    """Hapus alert palsu lama yang melibatkan gateway/host lokal."""
    try:
        infra_ips = set()
        gw = scanner.detect_gateway()
        if gw:
            infra_ips.add(gw)
        local_ip, _ = _local_identity()
        if local_ip:
            infra_ips.add(local_ip)
        if not infra_ips:
            return
        with db_mod.db_session() as session:
            deleted = (
                session.query(Alert)
                .filter(Alert.attacker_ip.in_(infra_ips))
                .delete(synchronize_session=False)
            )
            if deleted:
                logger.info("Membersihkan %d alert palsu infrastruktur lama", deleted)
    except Exception as exc:
        logger.debug("Cleanup alert infrastruktur gagal: %s", exc)


# ---------------------------------------------------------------------
# Maintenance: auto cleanup database & cache
# ---------------------------------------------------------------------
def _db_file_path():
    """Path file SQLite lokal (untuk cek ukuran/VACUUM)."""
    url = config.DATABASE_URL or ""
    if url.startswith("sqlite:///"):
        p = url[len("sqlite:///"):]
        path = Path(p)
        if not path.is_absolute():
            path = config.ROOT_DIR / path
        return path
    return None


def _is_private_mac(mac: str) -> bool:
    """True bila MAC randomized/locally-administered (bit ke-2 oktet pertama)."""
    try:
        first = int(str(mac).split(":")[0], 16)
        return bool(first & 0x02)
    except (ValueError, IndexError):
        return False


def auto_cleanup_db() -> Dict:
    """Prune data lama & VACUUM SQLite bila perlu (v14 autonomous).

    - PingLog: >24 jam / maks 1000 sampel terbaru, DAN hard-delete >30 hari.
    - ConnectionEvent & Alert: hapus yang lebih tua dari 30 hari.
    - Device: hapus entri transient Private MAC (Acak) offline >7 hari —
      TIDAK menyentuh perangkat Dikenal (is_known=1) atau Diblokir.
    - VACUUM jika ukuran file > 5 MB atau ada baris terpangkas.
    Nama/alias perangkat tepercaya TIDAK pernah dihapus.
    """
    stats = {
        "ping_pruned": 0, "events_pruned": 0, "alerts_pruned": 0,
        "private_mac_pruned": 0,
        "vacuumed": False, "freed_mb": 0.0, "db_size_mb": 0.0,
    }
    now_utc = datetime.now(timezone.utc).replace(tzinfo=None)
    cutoff_24h = now_utc - timedelta(hours=24)
    cutoff_30d = now_utc - timedelta(days=30)
    cutoff_private_7d = now_utc - timedelta(days=7)

    try:
        with db_mod.db_session() as session:
            # PingLog: pertahankan maks 1000 sampel terbaru DAN <=24 jam,
            # plus hard-delete semua sampel >30 hari
            total = session.query(PingLog).count()
            if total > 1000:
                keep = (
                    session.query(PingLog.id)
                    .order_by(PingLog.id.desc())
                    .offset(999)
                    .first()
                )
                q = session.query(PingLog).filter(PingLog.created_at < cutoff_24h)
                if keep:
                    q = q.filter(PingLog.id < keep[0])
                stats["ping_pruned"] = q.delete(synchronize_session=False)
            else:
                stats["ping_pruned"] = (
                    session.query(PingLog)
                    .filter(PingLog.created_at < cutoff_24h)
                    .delete(synchronize_session=False)
                )
            stats["ping_pruned"] += (
                session.query(PingLog)
                .filter(PingLog.created_at < cutoff_30d)
                .delete(synchronize_session=False)
            )

            stats["events_pruned"] = (
                session.query(ConnectionEvent)
                .filter(ConnectionEvent.created_at < cutoff_30d)
                .delete(synchronize_session=False)
            )
            stats["alerts_pruned"] = (
                session.query(Alert)
                .filter(Alert.timestamp < cutoff_30d)
                .delete(synchronize_session=False)
            )

            # Private MAC (Acak) transient: offline >7 hari, bukan Dikenal/Diblokir
            candidates = (
                session.query(Device)
                .filter(
                    Device.is_known == 0,
                    Device.is_blocked == 0,
                    Device.last_seen < cutoff_private_7d,
                )
                .all()
            )
            for dev in candidates:
                if _is_private_mac(dev.mac or ""):
                    session.delete(dev)
                    stats["private_mac_pruned"] += 1
            session.flush()
    except Exception as exc:
        logger.error("Auto cleanup DB gagal: %s", exc)
        stats["error"] = str(exc)
        return stats

    # VACUUM bila file > 5MB atau ada pemangkasan
    pruned_total = (stats["ping_pruned"] + stats["events_pruned"]
                    + stats["alerts_pruned"] + stats["private_mac_pruned"])
    db_path = _db_file_path()
    try:
        size_before = db_path.stat().st_size if db_path and db_path.exists() else 0
        if db_path and (size_before > 5 * 1024 * 1024 or pruned_total > 0):
            with db_mod.engine.connect() as conn:
                conn.exec_driver_sql("VACUUM")
                conn.commit()
            stats["vacuumed"] = True
        size_after = db_path.stat().st_size if db_path and db_path.exists() else 0
        stats["db_size_mb"] = round(size_after / (1024 * 1024), 2)
        stats["freed_mb"] = round(max(0, size_before - size_after) / (1024 * 1024), 2)
    except Exception as exc:
        logger.debug("VACUUM gagal: %s", exc)

    if pruned_total or stats["vacuumed"]:
        logger.info(
            "Auto cleanup: -%d ping, -%d events, -%d alerts, -%d private-mac, vacuum=%s",
            stats["ping_pruned"], stats["events_pruned"],
            stats["alerts_pruned"], stats["private_mac_pruned"], stats["vacuumed"],
        )
        # Notifikasi Telegram saat maintenance otomatis memangkas data
        try:
            if _notifier and _notifier.enabled:
                _notifier.send_text(
                    "<b>Maintenance Database Otomatis</b>\n\n"
                    f"• Ping log dihapus: <b>{stats['ping_pruned']}</b>\n"
                    f"• Event join/leave dihapus: <b>{stats['events_pruned']}</b>\n"
                    f"• Alert lama dihapus: <b>{stats['alerts_pruned']}</b>\n"
                    f"• Entri Private MAC (Acak) dihapus: <b>{stats['private_mac_pruned']}</b>\n"
                    f"• Database: <b>{stats['db_size_mb']} MB</b>"
                    + (" (VACUUM)" if stats["vacuumed"] else "")
                )
        except Exception as exc:
            logger.debug("Notifikasi cleanup TG gagal: %s", exc)
    return stats


async def cleanup_loop() -> None:
    """Jalankan auto_cleanup_db tiap 6 jam (maintenance harian tercakup)."""
    while True:
        try:
            await asyncio.sleep(6 * 3600)
            await asyncio.get_event_loop().run_in_executor(None, auto_cleanup_db)
        except asyncio.CancelledError:
            break
        except Exception as exc:
            logger.error("cleanup_loop error: %s", exc)
            await asyncio.sleep(300)


async def watchdog_loop() -> None:
    """Self-healing watchdog (v14): pulihkan sesi router & Telegram.

    - Setiap 60 detik cek sesi router terverifikasi; bila konfigurasi
      MikroTik aktif tapi sesi mati, coba reconnect diam-diam.
    - Telegram bot punya retry internal; watchdog memastikan flag
      enabled tetap konsisten dan memicu reconnect bila perlu.
    """
    router_fail_streak = 0
    while True:
        try:
            await asyncio.sleep(60)
            # 1) Router session self-heal
            sess = router_control.session_status(_settings)
            if router_control.mikrotik_configured(_settings):
                if not sess.get("verified"):
                    router_fail_streak += 1
                    # reconnect tiap ~5 menit (5x60s)
                    if router_fail_streak >= 5:
                        router_fail_streak = 0
                        try:
                            await asyncio.get_event_loop().run_in_executor(
                                None, router_control.test_connection, _settings)
                            logger.info("Watchdog: reconnect router dicoba.")
                        except Exception as exc:
                            logger.debug("Watchdog router reconnect gagal: %s", exc)
                else:
                    router_fail_streak = 0
            elif _settings.get("router_mode") != "mikrotik" and not sess.get("verified"):
                # Mode Universal: verifikasi ulang otomatis (tanpa kredensial)
                try:
                    await asyncio.get_event_loop().run_in_executor(
                        None, router_control.verify_session, _settings)
                except Exception as exc:
                    logger.debug("Watchdog verify universal gagal: %s", exc)
            # 2) Telegram: pastikan bot masih berjalan; notifier punya retry
            #    internal, di sini cukup catat status untuk diagnosis.
            tg_bot = _notifier.bot if _notifier else None
            tg_alive = bool(tg_bot and tg_bot.is_running())
            if _notifier and _notifier.enabled and not tg_alive:
                logger.warning("Watchdog: bot Telegram tampak mati, menunggu retry internal.")
        except asyncio.CancelledError:
            break
        except Exception as exc:
            logger.error("watchdog_loop error: %s", exc)
            await asyncio.sleep(120)


# ---------------------------------------------------------------------
# Callback Telegram tambahan (monitor/block/shutdown)
# ---------------------------------------------------------------------
def _tg_monitor_text(arg: str = "") -> str:
    """Pause/resume pemindaian via /monitor on|off."""
    arg = (arg or "").strip().lower()
    current = bool(_settings.get("monitoring_enabled", True))
    if arg in ("on", "aktif", "1", "resume", "mulai"):
        new_state = True
    elif arg in ("off", "nonaktif", "0", "pause", "jeda", "hemat"):
        new_state = False
    elif arg == "":
        new_state = not current
    else:
        return (
            "Penggunaan: /monitor on atau /monitor off\n"
            f"Status saat ini: <b>{'AKTIF' if current else 'Dijeda'}</b>"
        )

    _settings["monitoring_enabled"] = new_state
    _save_settings()
    _push_ws_event(_snapshot_state())
    if new_state:
        return (
            "▶ <b>Pemindaian Dilanjutkan</b>\n\n"
            "NetGuard Monitor kembali aktif memindai jaringan."
        )
    return (
        "<b>Mode Hemat Daya Aktif</b>\n\n"
        "Pemindaian dijeda. Bot Telegram tetap mendengarkan — "
        "kirim /monitor on untuk bangunkan kembali."
    )


def _tg_shutdown_text() -> str:
    """Hentikan server NetGuard Monitor dari Telegram."""
    import os
    import signal

    def _shutdown():
        time.sleep(1.0)
        try:
            if blocker_mod.blocker:
                blocker_mod.blocker.release_all()
        except Exception:
            pass
        try:
            signal.raise_signal(signal.SIGINT)
        except Exception:
            try:
                os._exit(0)
            except Exception:
                pass

    threading.Thread(target=_shutdown, daemon=True).start()
    return (
        "<b>NetGuard Monitor dimatikan</b>\n\n"
        "Server akan berhenti dalam beberapa detik. "
        "Jalankan ulang dengan run.py atau Pasang_AutoStart.bat."
    )


def _find_device_id_by_ip(ip: str) -> int:
    """Cari device_id dari IP di cache devices."""
    with _state_lock:
        devices = list(_devices_cache)
    for d in devices:
        if d.get("ip") == ip:
            return d.get("id") or 0
    # fallback: DB langsung
    resolved = _get_device_ids(ip=ip)
    return resolved[0] if resolved else 0


def _tg_block_text(ip: str) -> str:
    """Blokir perangkat berdasarkan IP via /block <ip>."""
    ip = (ip or "").strip()
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return "Format IP tidak valid. Contoh: /block 192.168.18.50"
    device_id = _find_device_id_by_ip(ip)
    if not device_id:
        return f"Perangkat dengan IP <code>{ip}</code> tidak ditemukan di jaringan."
    result = _block_device_core(ip=ip, mac="", device_id=device_id)
    if result.get("ok"):
        mode = result.get("mode", "")
        if mode == "universal_manual":
            return result.get("message", "")
        label = {"mikrotik": "MikroTik API"}.get(mode, mode)
        return (
            f"<b>Perangkat {ip} Diblokir</b>\n\n"
            f"Mode: <b>{label}</b>\n{result.get('message','')}\n\n"
            "Gunakan /unblock " + ip + " untuk membuka blokir."
        )
    return f"Gagal memblokir {ip}: {result.get('error') or result.get('message','')}"


def _tg_unblock_text(ip: str) -> str:
    """Buka blokir perangkat berdasarkan IP via /unblock <ip>."""
    ip = (ip or "").strip()
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return "Format IP tidak valid. Contoh: /unblock 192.168.18.50"
    device_id = _find_device_id_by_ip(ip)
    if not device_id:
        return f"Perangkat dengan IP <code>{ip}</code> tidak ditemukan."
    result = _unblock_device_core(ip=ip, mac="", device_id=device_id)
    if result.get("ok"):
        return f"<b>Blokir untuk {ip} dibuka.</b>\n\n{result.get('message','')}"
    return f"Gagal membuka blokir {ip}: {result.get('error') or result.get('message','')}"


def _quality_label(latency_ms) -> str:
    """Label kualitas koneksi berdasarkan latency (ms)."""
    if latency_ms is None:
        return ""
    if latency_ms <= 15:
        return "Sangat Cepat"
    if latency_ms <= 50:
        return "Stabil"
    if latency_ms <= 100:
        return "Cukup"
    return "Lambat"


# ---------------------------------------------------------------------
# Riwayat koneksi perangkat (join/leave)
# ---------------------------------------------------------------------
def _save_connection_event(mac: str, ip: str, hostname: str, event_type: str) -> None:
    """Simpan satu event join/leave ke database."""
    try:
        with db_mod.db_session() as session:
            session.add(
                ConnectionEvent(
                    mac=mac or "",
                    ip=ip or "",
                    hostname=hostname or "",
                    event_type=event_type,
                )
            )
    except Exception as exc:
        logger.debug("Gagal simpan connection event: %s", exc)


def _recent_events(limit: int = 30) -> List[Dict]:
    """Ambil event join/leave terbaru dari DB."""
    try:
        with db_mod.db_session() as session:
            rows = (
                session.query(ConnectionEvent)
                .order_by(ConnectionEvent.id.desc())
                .limit(limit)
                .all()
            )
            return [r.to_dict() for r in rows]
    except Exception as exc:
        logger.debug("Gagal membaca events: %s", exc)
        return []


def _record_connection_events(previous: List[Dict], current: List[Dict]) -> None:
    """Deteksi transisi online/offline lalu simpan event join/leave.

    Dipanggil setiap siklus scan dengan daftar device sebelum & sesudah.
    Scan pertama (previous kosong) dianggap baseline — tidak dicatat.
    """
    if not previous:
        return
    prev_online = {
        (d.get("mac") or d.get("ip") or "").upper(): d
        for d in previous
        if d.get("is_online")
    }
    cur_online = {
        (d.get("mac") or d.get("ip") or "").upper(): d
        for d in current
        if d.get("is_online")
    }

    # Bergabung: online sekarang, tidak online sebelumnya
    for key, d in cur_online.items():
        if key not in prev_online:
            _save_connection_event(
                d.get("mac", ""), d.get("ip", ""),
                d.get("alias") or d.get("hostname") or "", "join",
            )
            logger.info("Event JOIN: %s (%s)", d.get("ip"), d.get("hostname"))

    # Terputus: online sebelumnya, tidak online sekarang
    for key, d in prev_online.items():
        if key not in cur_online:
            _save_connection_event(
                d.get("mac", ""), d.get("ip", ""),
                d.get("alias") or d.get("hostname") or "", "leave",
            )
            logger.info("Event LEAVE: %s (%s)", d.get("ip"), d.get("hostname"))


# Signature konflik IP yang sudah pernah dialertkan (anti-spam)
_reported_conflicts: set = set()


def _emit_security_alert(
    title: str,
    description: str,
    severity: str = "high",
    extra: Optional[Dict] = None,
) -> None:
    """Simpan alert keamanan, broadcast ke UI, dan kirim ke Telegram."""
    alert = {
        "kind": "security",
        "severity": severity,
        "title": title,
        "description": description,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "extra": extra or {},
    }
    alert["id"] = _save_alert(alert)
    _push_ws_event({"type": "alert", "alert": alert})
    if _notifier and _notifier.enabled:
        _notifier.alert_security(title, description, severity)


def _handle_scan_anomalies(
    current_devices: List[Dict],
    scan_anomalies: List[Dict],
) -> None:
    """Proses anomali scan: IP conflict & perubahan MAC gateway (ARP spoofing)."""
    # --- IP Conflict dari scanner ---
    for anom in scan_anomalies or []:
        if anom.get("type") != "ip_conflict":
            continue
        ip = anom.get("ip", "")
        macs = anom.get("macs", [])
        sig = f"{ip}:{':'.join(sorted(macs))}"
        if sig in _reported_conflicts:
            continue
        _reported_conflicts.add(sig)
        if len(_reported_conflicts) > 200:
            _reported_conflicts.clear()
        _emit_security_alert(
            "Konflik Alamat IP Terdeteksi",
            f"IP {ip} diklaim oleh 2 alamat MAC berbeda "
            f"({' vs '.join(macs[:2])}). Kemungkinan kesalahan konfigurasi "
            "statis atau perangkat spoofing.",
            severity="critical",
            extra={"ip": ip, "macs": macs, "anomaly": "ip_conflict"},
        )

    # --- Perubahan MAC Gateway -> potensi ARP Spoofing ---
    gw_ip = scanner.detect_gateway()
    if not gw_ip:
        return
    gw_dev = next((d for d in current_devices if d.get("ip") == gw_ip), None)
    if not gw_dev:
        return
    cur_mac = (gw_dev.get("mac") or "").upper()
    if not cur_mac or cur_mac == "00:00:00:00:00:00":
        return
    baseline = (_settings.get("gateway_mac_baseline") or "").upper()
    if not baseline:
        _settings["gateway_mac_baseline"] = cur_mac
        _save_settings()
        return
    if cur_mac != baseline:
        _emit_security_alert(
            "Potensi ARP Spoofing Terdeteksi!",
            f"MAC address Gateway {gw_ip} berubah dari {baseline} "
            f"menjadi {cur_mac}. Ini indikasi kuat serangan ARP spoofing / "
            "MITM. Periksa perangkat di jaringan segera.",
            severity="critical",
            extra={"ip": gw_ip, "old_mac": baseline, "new_mac": cur_mac,
                   "anomaly": "arp_spoof"},
        )
        _settings["gateway_mac_baseline"] = cur_mac
        _save_settings()


# Anti-spam lonjakan latency: mac -> timestamp alert terakhir
_spike_alert_ts: Dict[str, float] = {}
_SPIKE_COOLDOWN = 600.0  # detik


def _measure_device_latencies(devices: List[Dict]) -> None:
    """Ukur latency live tiap perangkat online (hybrid TCP/ICMP, paralel).

    Smart Lag Guard: bila latency melonjak >150 ms dari baseline <120 ms,
    catat advisory keamanan (dedupe 10 menit per perangkat).
    """
    targets = [d for d in devices if d.get("is_online") and d.get("ip")]
    if not targets:
        return

    # Latency siklus sebelumnya (cache masih berisi data lama saat ini)
    with _state_lock:
        prev_lat = {
            (d.get("mac") or "").upper(): d.get("latency_ms")
            for d in _devices_cache
        }
    spikes: List[str] = []
    now_ts = time.time()

    def _ping_one(d):
        try:
            return d, scanner.probe_device_latency(d["ip"])
        except Exception:
            return d, {"latency_ms": None, "open_ports": []}

    workers = min(24, len(targets))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for d, result in pool.map(_ping_one, targets):
            lat = (result or {}).get("latency_ms")
            mac_key = (d.get("mac") or "").upper()
            prev = prev_lat.get(mac_key)
            if lat is not None and lat > 150 and (prev is None or prev < 120):
                if now_ts - _spike_alert_ts.get(mac_key, 0) > _SPIKE_COOLDOWN:
                    _spike_alert_ts[mac_key] = now_ts
                    spikes.append(
                        f"{d.get('ip')} ({d.get('alias') or d.get('hostname') or 'Perangkat'}) "
                        f"{prev if prev is not None else '--'} -> {round(lat)} ms"
                    )
            if lat is not None:
                d["latency_ms"] = round(lat)
                d["quality"] = _quality_label(d["latency_ms"])
            else:
                d["latency_ms"] = None
                d["quality"] = "Tidak Terjangkau"
            open_ports = (result or {}).get("open_ports") or d.get("open_ports") or []
            if open_ports:
                d["open_ports"] = open_ports
            # Fingerprint OS/brand dari sinyal port + hostname + vendor
            try:
                d["os_hint"] = scanner.fingerprint_device(
                    d.get("device_type") or "other",
                    d.get("hostname") or "",
                    d.get("vendor") or "",
                    open_ports,
                    d.get("is_private_mac", False),
                )
            except Exception:
                d["os_hint"] = ""

    # Kirim advisory lonjakan latency (maks 3 perangkat per alert)
    if spikes:
        shown = "; ".join(spikes[:3])
        _emit_security_alert(
            "Lonjakan Latensi Perangkat Terdeteksi",
            f"Latency melonjak >150 ms: {shown}. "
            "Kemungkinan interferensi WiFi atau perangkat sibuk.",
            severity="warning",
            extra={"anomaly": "latency_spike", "devices": spikes[:5]},
        )


def _notify_new_devices(new_devices: List[Dict]) -> None:
    """Tangani perangkat asing yang baru terdeteksi.

    Jika Mode Waspada Penyusup aktif -> alert severity 'critical'
    dengan flag 'intruder' agar frontend menampilkan alarm merah.
    """
    if not new_devices:
        return
    intruder = _settings.get("intruder_enabled", True)
    private_alerts = bool(_settings.get("private_mac_alerts", True))
    for dev in new_devices:
        # Sensitivitas Private MAC (Acak): opsional menekan alert untuk
        # perangkat dengan MAC randomized (HP modern berganti MAC terus)
        is_private = bool(dev.get("is_private_mac"))
        if is_private and not private_alerts:
            continue
        alert = {
            "kind": "device",
            "severity": "critical" if intruder else "info",
            "title": "Perangkat Asing Terdeteksi",
            "description": (
                f"Perangkat baru {dev.get('ip')} ({dev.get('mac')}) "
                f"bergabung ke jaringan. Vendor: {dev.get('vendor', '-')}"
            ),
            "attacker_ip": dev.get("ip", ""),
            "attacker_mac": dev.get("mac", ""),
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "extra": {"intruder": intruder},
        }
        alert["id"] = _save_alert(alert)
        _push_ws_event({"type": "alert", "alert": alert})
        if _notifier and _notifier.enabled:
            _notifier.alert_security(
                alert["title"], alert["description"], alert["severity"]
            )


def _maybe_autoload_router_profile() -> None:
    """Auto-switch profil router multi-lokasi saat gateway berubah (v14)."""
    try:
        gw_ip, gw_mac = router_control.active_gateway(_settings)
        if not gw_ip:
            return
        profiles = _settings.get("router_profiles") or {}
        if not isinstance(profiles, dict):
            return
        key = router_control._profile_key(gw_ip, gw_mac)
        prof = profiles.get(key)
        if not prof:
            return
        changed = (
            _settings.get("router_mode") != prof.get("mode")
            or _settings.get("router_ip") != prof.get("ip")
            or _settings.get("router_url") != prof.get("url")
            or _settings.get("router_brand") != prof.get("brand")
            or _settings.get("router_api_port") != prof.get("port")
            or _settings.get("router_username") != prof.get("username")
        )
        if changed:
            _settings["router_mode"] = prof.get("mode", "standard")
            _settings["router_brand"] = prof.get("brand", "auto")
            _settings["router_url"] = prof.get("url", "")
            _settings["router_ip"] = prof.get("ip", "")
            _settings["router_api_port"] = prof.get("port", 8728)
            _settings["router_username"] = prof.get("username", "")
            _settings["router_password"] = prof.get("password", "")
            _save_settings()
            logger.info("Profil router multi-lokasi dimuat: %s", key)
    except Exception as exc:
        logger.debug("Auto-load profil router gagal: %s", exc)


# ---------------------------------------------------------------------
# Fingerprint upstream (sumber koneksi) — di-refresh di background
# ---------------------------------------------------------------------
_upstream_state: Dict = {"at": 0.0, "data": {}}
_UPSTREAM_REFRESH_SEC = 120


def _upstream_snapshot() -> Dict:
    """Snapshot fingerprint upstream terakhir (non-blocking)."""
    data = _upstream_state.get("data") or {}
    if data.get("ok"):
        return dict(data)
    return {"ok": False, "source_category": "unknown",
            "source_label": "Sumber Tidak Diketahui",
            "brand_model": "", "topology_path": "",
            "connection_medium": "", "confidence": 0,
            "signals_detected": []}


def _maybe_refresh_upstream() -> None:
    """Picu fingerprint upstream di thread latar bila cache basi."""
    if time.time() - _upstream_state.get("at", 0) < _UPSTREAM_REFRESH_SEC:
        return
    _upstream_state["at"] = time.time()  # anti-stampede

    def _worker() -> None:
        try:
            data = router_control.fingerprint_upstream()
            _upstream_state["data"] = data
        except Exception as exc:
            logger.debug("Refresh fingerprint upstream gagal: %s", exc)

    threading.Thread(target=_worker, name="netguard-upstream", daemon=True).start()


def _perform_scan() -> List[Dict]:
    """Jalankan satu siklus scan ARP + simpan hasil (blocking, untuk thread)."""
    _maybe_autoload_router_profile()
    _maybe_refresh_upstream()
    known_macs = _known_macs_from_db()
    known_hosts = _known_identities_from_db()
    result = scanner.scan_and_classify(known_macs, known_hosts)
    new_devices = _save_devices(result.get("all", []), known_macs)
    merged = _merged_devices(result.get("all", []))
    _update_online_durations(merged)
    _measure_device_latencies(merged)
    with _state_lock:
        global _devices_cache
        prev_devices = list(_devices_cache)
        _devices_cache = merged
    _record_connection_events(prev_devices, merged)
    _handle_scan_anomalies(merged, result.get("anomalies", []))
    _notify_new_devices(new_devices)
    return merged


# ---------------------------------------------------------------------
# Background tasks agent
# ---------------------------------------------------------------------
async def scan_loop() -> None:
    """Loop pemindaian ARP berkala."""
    loop = asyncio.get_event_loop()
    while True:
        try:
            # Mode hemat daya: /monitor off -> skip scan, bot tetap aktif
            if not _settings.get("monitoring_enabled", True):
                await asyncio.sleep(10)
                continue

            # Interval scan dapat diubah runtime dari dashboard/Telegram
            interval = int(_settings.get("scan_interval", config.SCAN_INTERVAL))
            await asyncio.sleep(max(10, interval))

            # Auto-switch profil router multi-lokasi (v14)
            await loop.run_in_executor(None, _maybe_autoload_router_profile)
            await loop.run_in_executor(None, _maybe_refresh_upstream)

            # Jalankan scan di thread terpisah (blocking I/O)
            known_macs = await loop.run_in_executor(None, _known_macs_from_db)
            known_hosts = await loop.run_in_executor(None, _known_identities_from_db)
            result = await loop.run_in_executor(
                None, scanner.scan_and_classify, known_macs, known_hosts
            )

            all_devices = result.get("all", [])
            new_devices = await loop.run_in_executor(
                None, _save_devices, all_devices, known_macs
            )

            # Bangun daftar device final untuk cache (gabung DB + hasil scan)
            merged = await loop.run_in_executor(None, _merged_devices, all_devices)
            await loop.run_in_executor(None, _update_online_durations, merged)
            await loop.run_in_executor(None, _measure_device_latencies, merged)
            with _state_lock:
                global _devices_cache
                prev_devices = list(_devices_cache)
                _devices_cache = merged
            await loop.run_in_executor(None, _record_connection_events, prev_devices, merged)
            await loop.run_in_executor(
                None, _handle_scan_anomalies, merged, result.get("anomalies", [])
            )

            # Tangani perangkat asing baru (alarm intruder / Telegram)
            _notify_new_devices(new_devices)

            _push_ws_event(_snapshot_state())
        except asyncio.CancelledError:
            break
        except Exception as exc:
            logger.error("Error pada scan_loop: %s", exc)
            await asyncio.sleep(5)


def _merged_devices(scanned: List[Dict]) -> List[Dict]:
    """Gabungkan hasil scan terbaru dengan data historis dari DB.

    Status "Perangkat Asing" hanya berlaku pada scan pertama kali
    perangkat terlihat; setelah itu DB menandainya "Perangkat Dikenal".
    """
    try:
        with db_mod.db_session() as session:
            rows = session.query(Device).all()
            db_map = {d.mac.upper(): d.to_dict() for d in rows}
    except Exception:
        db_map = {}

    merged: Dict[str, Dict] = {}
    for dev in scanned:
        mac = dev["mac"].upper()
        row = db_map.get(mac)
        status = (row or {}).get("status", "Perangkat Dikenal")
        entry = dict(row) if row else {}
        entry.update(
            {
                "ip": dev["ip"],
                "mac": mac,
                "hostname": dev.get("hostname", ""),
                "vendor": dev.get("vendor", ""),
                "status": status,
                "alias": (row or {}).get("alias", ""),
                "last_seen": dev.get("last_seen", ""),
                "is_new": status == "Perangkat Asing",
                "is_online": True,
                "device_type": (row or {}).get("device_type") or dev.get("device_type", "other"),
                "is_private_mac": dev.get("is_private_mac", False),
                "is_known": bool((row or {}).get("is_known", True)),
                "is_blocked": bool((row or {}).get("is_blocked")),
                "os_hint": dev.get("os_hint", ""),
                "open_ports": dev.get("open_ports", []),
            }
        )
        entry["online_today_seconds"] = _online_today_seconds(entry, True)
        merged[mac] = entry
    # Sertakan perangkat DB yang tidak muncul di scan terakhir (offline)
    for mac, row in db_map.items():
        if mac not in merged:
            row = dict(row)
            row["is_online"] = False
            row["online_today_seconds"] = _online_today_seconds(row, False)
            merged[mac] = row
    return sorted(merged.values(), key=lambda d: d.get("ip", ""))


async def diagnostics_loop() -> None:
    """Loop ping diagnostik berkala."""
    loop = asyncio.get_event_loop()
    global _prev_internet_status, _lag_streak, _lag_alerted

    while True:
        try:
            await asyncio.sleep(config.PING_INTERVAL)

            if not _settings.get("monitoring_enabled", True):
                continue  # mode hemat daya: lewati siklus diagnostik

            result = await loop.run_in_executor(None, diag.collect_diagnostics)
            await loop.run_in_executor(None, _save_ping_logs, result)

            # Update riwayat latency untuk grafik
            ts = result.get("timestamp", "")
            with _state_lock:
                global _diagnostics_cache
                _diagnostics_cache = result
                for name, t in result.get("targets", {}).items():
                    # "Cloudflare DNS" -> "cloudflare", "Google DNS" -> "google"
                    key = name.lower().split()[0]
                    if key in _latency_history and t.get("latency_ms") is not None:
                        _latency_history[key].append(
                            {"t": ts, "ms": round(t["latency_ms"], 1)}
                        )

            # Deteksi transisi status internet -> alert Telegram
            current_status = result.get("overall_status", "unknown")
            if _notifier and _notifier.enabled:
                if current_status == "critical" and _prev_internet_status not in ("critical", "unknown"):
                    _notifier.alert_internet_down(
                        result.get("root_cause", ""), result.get("detail", "")
                    )
                elif current_status == "ok" and _prev_internet_status == "critical":
                    _notifier.alert_internet_restored()
            _prev_internet_status = current_status

            # Smart Lag Guard: latensi gateway/ISP >150ms bertahan
            # >=2 siklus -> advisory keamanan (sekali per episode)
            lat_vals = [
                t.get("latency_ms") for t in result.get("targets", {}).values()
                if t.get("reachable") and t.get("latency_ms") is not None
            ]
            peak = max(lat_vals) if lat_vals else 0
            if peak > 150:
                _lag_streak += 1
            else:
                _lag_streak = 0
                _lag_alerted = False
            if _lag_streak >= 2 and not _lag_alerted:
                _lag_alerted = True
                _emit_security_alert(
                    "Lonjakan Latensi Internet Terdeteksi",
                    f"Latency gateway/ISP {peak:.0f} ms bertahan tinggi "
                    "selama beberapa siklus pengukuran. Kemungkinan "
                    "kemacetan jalur atau interferensi ISP.",
                    severity="warning",
                    extra={"anomaly": "isp_latency_spike", "peak_ms": peak},
                )

            _push_ws_event(_snapshot_state())
        except asyncio.CancelledError:
            break
        except Exception as exc:
            logger.error("Error pada diagnostics_loop: %s", exc)
            await asyncio.sleep(3)


# ---------------------------------------------------------------------
# IDS callback
# ---------------------------------------------------------------------
def _on_ids_alert(alert: Dict) -> None:
    """Dipanggil dari thread IDS saat serangan terdeteksi."""
    alert_id = _save_alert(alert)
    enriched = dict(alert)
    enriched["id"] = alert_id

    _push_ws_event({"type": "alert", "alert": enriched})

    if _notifier and _notifier.enabled:
        _notifier.alert_security(
            alert.get("title", "Peringatan Keamanan"),
            alert.get("description", ""),
            alert.get("severity", "high"),
        )


# ---------------------------------------------------------------------
# Callback Telegram (untuk perintah /status /devices /speedtest)
# ---------------------------------------------------------------------
def _tg_status_text() -> str:
    """Format status jaringan untuk balasan /status."""
    with _state_lock:
        diag_data = dict(_diagnostics_cache)
        devices = list(_devices_cache)

    if not diag_data:
        return "Data status belum tersedia. Tunggu beberapa detik."

    health = _health_score()
    lines = ["<b>Status Jaringan NetGuard</b>\n"]
    lines.append(
        f"<b>Skor Kesehatan:</b> {health['score']}/100 — {health['label']}"
    )
    root = diag_data.get("root_cause", "Tidak Diketahui")
    lines.append(f"• Diagnosis: <b>{root}</b>")
    lines.append(f"• Detail: {diag_data.get('detail', '')}\n")

    for name, t in diag_data.get("targets", {}).items():
        label = {"router": "Router", "Cloudflare DNS": "Cloudflare DNS", "Google DNS": "Google DNS"}.get(name, name)
        lat = t.get("latency_ms")
        loss = t.get("packet_loss", 0)
        if t.get("reachable"):
            lines.append(f"• {label}: {lat:.0f} ms | loss {loss:.0f}%")
        else:
            lines.append(f"• {label}: <b>TIDAK TERJANGKAU</b>")

    online = [d for d in devices if d.get("is_online")]
    unknown = [d for d in devices if d.get("status") == "Perangkat Asing"]
    intruder = "AKTIF" if _settings.get("intruder_enabled", True) else "nonaktif"
    lines.append(f"\n• Perangkat terhubung: {len(devices)} ({len(online)} online)")
    lines.append(f"• Perangkat asing: {len(unknown)}")
    lines.append(f"• Mode Waspada Penyusup: <b>{intruder}</b>")
    return "\n".join(lines)


_TYPE_LABELS = {
    "router": "Router/Modem",
    "repeater": "WiFi Repeater/AP",
    "phone": "Smartphone/HP",
    "pc": "Laptop/PC",
    "tv": "Smart TV/STB",
    "cctv": "Kamera CCTV",
    "printer": "Printer",
    "console": "Konsol Game",
    "iot": "Smart Home/IoT",
    "other": "Perangkat",
}


def _tg_devices_text() -> str:
    """Format daftar perangkat untuk balasan /devices."""
    with _state_lock:
        devices = list(_devices_cache)

    if not devices:
        return "Belum ada data perangkat. Scan sedang berjalan..."

    lines = [f"<b>Perangkat Terhubung ({len(devices)})</b>\n"]
    for d in devices[:30]:  # batasi 30 perangkat agar pesan tidak terlalu panjang
        is_asing = d.get("status") == "Perangkat Asing"
        icon = "" if is_asing else ("" if d.get("is_online") else "")
        name = d.get("alias") or d.get("hostname") or _TYPE_LABELS.get(d.get("device_type"), "Perangkat")
        dtype = _TYPE_LABELS.get(d.get("device_type"), "Perangkat")
        dur = _format_duration(d.get("online_today_seconds") or 0)
        dur_txt = f"\n    Aktif hari ini: <b>{dur}</b>" if dur not in ("0d", "") else ""
        lines.append(
            f"{icon} <b>{name}</b>\n"
            f"   <code>{d.get('ip','')}</code> | {dtype}{dur_txt}\n"
            f"   Vendor: {d.get('vendor','-')} | Status: {'Asing' if is_asing else 'Dikenal'}"
        )
    if len(devices) > 30:
        lines.append(f"\n... dan {len(devices) - 30} perangkat lainnya.")
    return "\n".join(lines)


def _tg_scan_text() -> str:
    """Jalankan scan langsung dan kirim daftar perangkat terbaru."""
    try:
        _perform_scan()
        _push_ws_event(_snapshot_state())
        return "<b>Scan ulang selesai!</b>\n\n" + _tg_devices_text()
    except Exception as exc:
        logger.error("Scan via Telegram gagal: %s", exc)
        return f"Scan jaringan gagal: {exc}"


def _tg_speedtest_text() -> str:
    """Jalankan speedtest dan format hasilnya."""
    global _speedtest_running
    try:
        _speedtest_running = True
        _push_ws_event(_snapshot_state())
        result = diag.run_speedtest(timeout=120)
        _save_speedtest(result)
        with _state_lock:
            global _speedtest_cache
            _speedtest_cache = dict(result)
            _speedtest_cache["timestamp"] = datetime.now(timezone.utc).isoformat()
        _push_ws_event(_snapshot_state())

        if not result.get("ok"):
            return f"Speedtest gagal: {result.get('error', 'tidak diketahui')}"

        dl = result.get("download_mbps")
        ul = result.get("upload_mbps")
        ping = result.get("ping_ms")
        return (
            "<b>Hasil Speedtest</b>\n\n"
            f"• Download: <b>{dl:.2f} Mbps</b>\n"
            f"• Upload: <b>{ul:.2f} Mbps</b>\n"
            f"• Ping: <b>{ping:.0f} ms</b>\n"
            f"• Server: {result.get('server','-')}"
        )
    except Exception as exc:
        logger.error("Speedtest via Telegram gagal: %s", exc)
        return f"Speedtest error: {exc}"
    finally:
        _speedtest_running = False
        _push_ws_event(_snapshot_state())


def _tg_unknown_text() -> str:
    """Daftar perangkat asing / belum dipercaya untuk /unknown."""
    with _state_lock:
        devices = list(_devices_cache)

    unknown = [d for d in devices if d.get("status") == "Perangkat Asing"]
    if not unknown:
        return "<b>Tidak ada perangkat asing.</b>\n\nSemua perangkat di jaringan sudah dipercaya."

    lines = [f"<b>Perangkat Asing ({len(unknown)})</b>\n"]
    for d in unknown[:20]:
        icon = "" if d.get("is_online") else ""
        name = d.get("alias") or d.get("hostname") or _TYPE_LABELS.get(d.get("device_type"), "Perangkat")
        lines.append(
            f"{icon} <b>{name}</b>\n"
            f"   <code>{d.get('ip','')}</code> | {d.get('vendor','-')}\n"
            f"   MAC: <code>{d.get('mac','')}</code>"
        )
    return "\n".join(lines)


def _tg_intruder_text(arg: str = "") -> str:
    """Atur Mode Waspada Penyusup via /intruder [on|off]."""
    arg = (arg or "").strip().lower()
    current = bool(_settings.get("intruder_enabled", True))

    if arg in ("on", "aktif", "1", "ya"):
        new_state = True
    elif arg in ("off", "nonaktif", "mati", "0", "tidak"):
        new_state = False
    elif arg == "":
        # Tanpa argumen -> toggle status saat ini
        new_state = not current
    else:
        return (
            "Penggunaan: /intruder on atau /intruder off\n"
            f"Status saat ini: <b>{'AKTIF' if current else 'nonaktif'}</b>"
        )

    _settings["intruder_enabled"] = new_state
    _save_settings()
    state_text = "AKTIF" if new_state else "nonaktif"
    emoji = "" if new_state else ""
    return (
        f"{emoji} <b>Mode Waspada Penyusup {state_text}</b>\n\n"
        + (
            "Perangkat asing baru akan memicu alarm merah & notifikasi segera."
            if new_state
            else "Notifikasi perangkat asing kembali ke mode standar."
        )
    )


def _tg_ping_text(ip: str) -> str:
    """Ping IP tertentu dan laporkan latency (ms) + status."""
    ip = (ip or "").strip()
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return "Format IP tidak valid. Contoh: /ping 192.168.18.1"

    result = diag.ping_target("device", ip, count=4)
    if result.reachable:
        lat = f"{result.latency_ms:.0f} ms" if result.latency_ms is not None else "-"
        return (
            f"<b>Hasil Ping ke {ip}</b>\n\n"
            f"• Status: <b>TERJANGKAU</b>\n"
            f"• Latency: <b>{lat}</b>\n"
            f"• Packet Loss: <b>{result.packet_loss:.0f}%</b>"
        )
    return (
        f"<b>Hasil Ping ke {ip}</b>\n\n"
        f"• Status: <b>TIDAK TERJANGKAU</b>\n"
        f"• Packet Loss: <b>{result.packet_loss:.0f}%</b>\n"
        "Perangkat mungkin mati atau memblokir ICMP."
    )


def _tg_history_text() -> str:
    """Riwayat join/leave perangkat untuk /history."""
    events = _recent_events(15)
    if not events:
        return "<b>Riwayat Koneksi</b>\n\nBelum ada catatan keluar/masuk perangkat."

    lines = ["<b>Riwayat Keluar-Masuk Perangkat</b>\n"]
    for e in events:
        when = ""
        try:
            when = datetime.fromisoformat(e["timestamp"]).astimezone().strftime("%d/%m %H:%M")
        except Exception:
            when = e.get("timestamp", "")[:16]
        name = e.get("hostname") or e.get("ip") or "Perangkat"
        icon = "" if e.get("event_type") == "join" else ""
        label = "Bergabung" if e.get("event_type") == "join" else "Terputus"
        lines.append(f"{icon} <b>{label}</b> — {name} (<code>{e.get('ip','')}</code>)\n    {when}")
    return "\n".join(lines)


def _daily_report_text() -> str:
    """Susun laporan ringkas harian jaringan (untuk /report & scheduler)."""
    with _state_lock:
        devices = list(_devices_cache)
        diag_data = dict(_diagnostics_cache)
        speedtest = dict(_speedtest_cache)

    online = [d for d in devices if d.get("is_online")]
    unknown = [d for d in devices if d.get("status") == "Perangkat Asing"]
    by_type: Dict[str, int] = {}
    for d in online:
        t = d.get("device_type") or "other"
        by_type[t] = by_type.get(t, 0) + 1

    # Event join/leave 24 jam terakhir
    day_ago = datetime.now(timezone.utc).timestamp() - 86400
    recent = _recent_events(100)
    joins = leaves = 0
    for e in recent:
        try:
            ts = datetime.fromisoformat(e["timestamp"]).timestamp()
        except Exception:
            continue
        if ts >= day_ago:
            if e.get("event_type") == "join":
                joins += 1
            else:
                leaves += 1

    # Rata-rata latency target internet
    latencies = []
    for t in diag_data.get("targets", {}).values():
        if t.get("reachable") and t.get("latency_ms") is not None:
            latencies.append(t["latency_ms"])
    avg_lat = sum(latencies) / len(latencies) if latencies else None

    lines = ["<b>Laporan Ringkas Harian NetGuard</b>\n"]
    lines.append(f" {datetime.now().strftime('%d %B %Y')}\n")
    health = _health_score()
    lines.append(f" Skor Kesehatan Jaringan: <b>{health['score']}/100</b> — {health['label']}")
    lines.append(f"• Perangkat online: <b>{len(online)}</b> dari {len(devices)} tercatat")
    lines.append(f"• Perangkat asing: <b>{len(unknown)}</b>")
    lines.append(f"• Perangkat join/leave 24 jam: <b>{joins}</b> / <b>{leaves}</b>")
    if by_type:
        comp = ", ".join(f"{_TYPE_LABELS.get(k, k)}: {v}" for k, v in sorted(by_type.items(), key=lambda x: -x[1]))
        lines.append(f"• Komposisi: {comp}")
    lines.append(f"• Diagnosis jaringan: <b>{diag_data.get('root_cause', '-')}</b>")
    if avg_lat is not None:
        lines.append(f"• Rata-rata latency internet: <b>{avg_lat:.0f} ms</b>")
    if speedtest.get("download_mbps"):
        lines.append(
            f"• Speedtest terakhir:  {speedtest['download_mbps']:.1f} Mbps / "
            f" {speedtest.get('upload_mbps') or 0:.1f} Mbps"
        )
    lines.append("\n_Generated by NetGuard Monitor_")
    return "\n".join(lines)


def _tg_report_text() -> str:
    """Jawaban /report: kirim laporan ringkas saat ini."""
    try:
        return _daily_report_text()
    except Exception as exc:
        logger.error("Report via Telegram gagal: %s", exc)
        return f"Gagal menyusun laporan: {exc}"


async def daily_report_loop() -> None:
    """Kirim laporan ringkas harian pukul 21:00 WIB (14:00 UTC)."""
    last_sent_date = ""
    while True:
        try:
            now = datetime.now(timezone.utc)
            # Target: 14:00 UTC = 21:00 WIB
            target = now.replace(hour=14, minute=0, second=0, microsecond=0)
            if now >= target:
                target += timedelta(days=1)
            await asyncio.sleep((target - now).total_seconds())

            if not _settings.get("daily_report_enabled", False):
                continue
            today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
            if today == last_sent_date:
                continue
            if _notifier and _notifier.enabled:
                await asyncio.get_event_loop().run_in_executor(
                    None, _notifier.send_text, _daily_report_text()
                )
                last_sent_date = today
                logger.info("Laporan harian terkirim ke Telegram.")
        except asyncio.CancelledError:
            break
        except Exception as exc:
            logger.error("daily_report_loop error: %s", exc)
            await asyncio.sleep(300)


# ---------------------------------------------------------------------
# Background broadcaster
# ---------------------------------------------------------------------
async def broadcast_loop() -> None:
    """Kirim snapshot state ke WebSocket secara berkala."""
    while True:
        try:
            await asyncio.sleep(config.BROADCAST_INTERVAL)
            await manager.broadcast(_snapshot_state())
        except asyncio.CancelledError:
            break
        except Exception as exc:
            logger.error("Error broadcast_loop: %s", exc)


async def ws_event_loop() -> None:
    """Teruskan event dari antrian ke semua WebSocket client."""
    while True:
        try:
            event = await _ws_event_queue.get()
            await manager.broadcast(event)
        except asyncio.CancelledError:
            break
        except Exception as exc:
            logger.error("Error ws_event_loop: %s", exc)


# ---------------------------------------------------------------------
# Lifespan & startup
# ---------------------------------------------------------------------
@asynccontextmanager
async def lifespan(app: FastAPI):
    """Startup & shutdown orchestrator."""
    global _notifier, _ids_detector

    logger.info("=== NetGuard Monitor memulai ===")
    db_mod.init_db()
    _load_settings()
    _cleanup_infra_alerts()
    logger.info("Database siap: %s", config.DATABASE_URL)

    # Inisialisasi antrian event WebSocket & loop referensi
    # (agar thread IDS/Telegram bisa push event dengan aman)
    global _ws_event_queue
    _ws_event_queue = asyncio.Queue()
    _push_ws_event._loop = asyncio.get_event_loop()  # type: ignore[attr-defined]

    if not config.running_as_admin():
        if config.is_windows():
            logger.warning(
                "Aplikasi berjalan TANPA hak Administrator. "
                "Untuk hasil optimal: install Npcap (npcap.com) lalu "
                "jalankan ulang sebagai Administrator."
            )
        else:
            logger.warning(
                "Aplikasi berjalan TANPA root. "
                "Jalankan 'sudo python run.py' untuk ARP scan & IDS optimal."
            )

    # --- IDS (thread terpisah) ---
    loop = asyncio.get_event_loop()
    _ids_detector = ids_module.get_detector(on_alert=_on_ids_alert)

    def _start_ids():
        from agent.scanner import detect_gateway
        gw = detect_gateway()
        _ids_detector.start(interface=config.interface_hint() or None, gateway_ip=gw)

    await loop.run_in_executor(None, _start_ids)

    # --- Notifier (Telegram via agent/notifier.py) ---
    _notifier = notifier.Notifier(
        on_status=_tg_status_text,
        on_devices=_tg_devices_text,
        on_speedtest=_tg_speedtest_text,
        on_scan=_tg_scan_text,
        on_unknown=_tg_unknown_text,
        on_intruder=_tg_intruder_text,
        on_ping=_tg_ping_text,
        on_history=_tg_history_text,
        on_report=_tg_report_text,
        on_monitor=_tg_monitor_text,
        on_shutdown=_tg_shutdown_text,
        on_block=_tg_block_text,
        on_unblock=_tg_unblock_text,
        on_top=_tg_top_text,
        on_audit=_tg_audit_text,
        on_trust=_tg_trust_text,
        on_alias=_tg_alias_text,
        on_wake=_tg_wake_text,
        on_cleanup=_tg_cleanup_text,
        on_doctor=_tg_doctor_text,
        on_ai=_tg_ai_text,
        on_remote=_tg_remote_text,
    )
    # Snapshot settings untuk AI Analyst (failover & provider detect)
    _notifier.ai_settings = _settings
    # Terapkan kredensial dari file .env (fallback) lalu file settings
    _notifier.apply_settings(
        token=config.TELEGRAM_BOT_TOKEN or _settings.get("telegram_token", ""),
        chat_id=config.TELEGRAM_CHAT_ID or _settings.get("telegram_chat_id", ""),
        enabled=_settings.get("telegram_enabled", False)
        or bool(config.TELEGRAM_BOT_TOKEN and config.TELEGRAM_CHAT_ID),
    )

    # --- Background tasks ---
    tasks = [
        asyncio.create_task(scan_loop(), name="scan_loop"),
        asyncio.create_task(diagnostics_loop(), name="diagnostics_loop"),
        asyncio.create_task(broadcast_loop(), name="broadcast_loop"),
        asyncio.create_task(ws_event_loop(), name="ws_event_loop"),
        asyncio.create_task(daily_report_loop(), name="daily_report_loop"),
        asyncio.create_task(cleanup_loop(), name="cleanup_loop"),
        asyncio.create_task(watchdog_loop(), name="watchdog_loop"),
    ]

    # Trigger scan awal segera (tanpa menunggu interval)
    async def initial_scan():
        await asyncio.sleep(2)
        try:
            await loop.run_in_executor(None, _perform_scan)
            _push_ws_event(_snapshot_state())
        except Exception as exc:
            logger.error("Initial scan gagal: %s", exc)

    tasks.append(asyncio.create_task(initial_scan(), name="initial_scan"))

    logger.info("Semua service background aktif. Dashboard: http://localhost:%d", config.BACKEND_PORT)

    yield

    # --- Shutdown ---
    logger.info("NetGuard Monitor shutdown...")
    try:
        _stop_tunnel()
    except Exception:
        pass
    try:
        blocker_mod.blocker.release_all()
    except Exception:
        pass
    for t in tasks:
        t.cancel()
    if _ids_detector:
        _ids_detector.stop()
    if _notifier:
        _notifier.stop()


# ---------------------------------------------------------------------
# Aplikasi FastAPI
# ---------------------------------------------------------------------
app = FastAPI(title="NetGuard Monitor API", version="1.0.0", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ---------------------------------------------------------------------
# REST API Endpoints
# ---------------------------------------------------------------------
@app.get("/api/state")
async def api_state():
    """Info akses cepat: URL LAN untuk HP/perangkat satu Wi-Fi."""
    return {"ok": True, "version": "15.0", "access": _access_info()}


@app.get("/api/status")
async def api_status():
    """Status kesehatan jaringan terkini."""
    health = _health_score()
    with _state_lock:
        return {
            "access": _access_info(),
            "diagnostics": _diagnostics_cache,
            "overall_status": _diagnostics_cache.get("overall_status", "unknown"),
            "root_cause": _diagnostics_cache.get("root_cause", "Tidak Diketahui"),
            "health": health,
            "detail": _diagnostics_cache.get("detail", ""),
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }


@app.get("/api/devices")
async def api_devices():
    """Daftar perangkat yang terhubung."""
    with _state_lock:
        return {"devices": list(_devices_cache), "count": len(_devices_cache)}


@app.get("/api/events")
async def api_events(limit: int = 50):
    """Riwayat perangkat bergabung/terputus dari jaringan."""
    loop = asyncio.get_event_loop()
    events = await loop.run_in_executor(None, _recent_events, min(limit, 200))
    return {"events": events}


@app.get("/api/alerts")
async def api_alerts(limit: int = 100):
    """Riwayat alert keamanan (terbaru dulu)."""
    try:
        with db_mod.db_session() as session:
            rows = (
                session.query(Alert)
                .order_by(Alert.timestamp.desc())
                .limit(min(limit, 500))
                .all()
            )
            return {"alerts": [r.to_dict() for r in rows]}
    except Exception as exc:
        logger.error("Gagal mengambil alerts: %s", exc)
        return {"alerts": [], "error": str(exc)}


@app.get("/api/speedtest/latest")
async def api_speedtest_latest():
    """Hasil speedtest terakhir."""
    with _state_lock:
        return _speedtest_cache or {"ok": False, "error": "Belum ada data speedtest"}


@app.post("/api/scan")
async def api_trigger_scan():
    """Picu pemindaian ARP ulang secara manual."""
    loop = asyncio.get_event_loop()

    try:
        merged = await loop.run_in_executor(None, _perform_scan)
        _push_ws_event(_snapshot_state())
        return {"ok": True, "scanned": len(merged)}
    except Exception as exc:
        logger.error("Manual scan gagal: %s", exc)
        return {"ok": False, "error": str(exc)}


@app.post("/api/speedtest")
async def api_trigger_speedtest():
    """Jalankan speedtest secara manual."""
    loop = asyncio.get_event_loop()

    def _do_speedtest():
        global _speedtest_running
        _speedtest_running = True
        _push_ws_event(_snapshot_state())
        try:
            result = diag.run_speedtest(timeout=120)
            _save_speedtest(result)
            with _state_lock:
                global _speedtest_cache
                _speedtest_cache = dict(result)
                _speedtest_cache["timestamp"] = datetime.now(timezone.utc).isoformat()
            _push_ws_event(_snapshot_state())
            return result
        finally:
            _speedtest_running = False
            _push_ws_event(_snapshot_state())

    try:
        result = await loop.run_in_executor(None, _do_speedtest)
        return {"ok": True, "result": result}
    except Exception as exc:
        logger.error("Manual speedtest gagal: %s", exc)
        return {"ok": False, "error": str(exc)}


@app.get("/api/ping-history")
async def api_ping_history():
    """Riwayat latency untuk grafik."""
    with _state_lock:
        return {
            "latency_history": {k: list(v) for k, v in _latency_history.items()}
        }


@app.delete("/api/alerts")
async def api_clear_alerts(all: bool = False):
    """Bersihkan log peringatan.

    Default: hapus hanya alert simulasi/uji (kind='test').
    ?all=true : hapus seluruh riwayat alert.
    """
    loop = asyncio.get_event_loop()

    def _do_clear():
        with db_mod.db_session() as session:
            query = session.query(Alert)
            if not all:
                query = query.filter(Alert.kind == "test")
            count = query.delete(synchronize_session=False)
            return count

    try:
        count = await loop.run_in_executor(None, _do_clear)
        return {"ok": True, "deleted": count}
    except Exception as exc:
        logger.error("Gagal membersihkan alerts: %s", exc)
        return {"ok": False, "error": str(exc)}


# ---------------------------------------------------------------------
# Manajemen Perangkat (alias, tandai dikenal, hapus)
# ---------------------------------------------------------------------
class DevicePatch(BaseModel):
    """Payload update perangkat."""

    alias: Optional[str] = None
    mark_known: Optional[bool] = None
    device_type: Optional[str] = None  # router|phone|pc|tv|other|""


VALID_DEVICE_TYPES = {
    "", "router", "repeater", "phone", "pc", "tv",
    "cctv", "printer", "console", "iot", "other",
}


@app.patch("/api/devices/{device_id}")
async def api_update_device(device_id: int, patch: DevicePatch):
    """Perbarui alias atau tandai perangkat sebagai dikenal."""
    loop = asyncio.get_event_loop()

    def _do_update():
        with db_mod.db_session() as session:
            dev = session.query(Device).filter(Device.id == device_id).first()
            if not dev:
                return None
            if patch.alias is not None:
                dev.alias = patch.alias.strip()[:255]
            if patch.mark_known:
                dev.status = "Perangkat Dikenal"
                dev.is_known = 1
            if patch.device_type is not None:
                dev.device_type = (
                    patch.device_type.strip().lower()
                    if patch.device_type.strip().lower() in VALID_DEVICE_TYPES
                    else ""
                )
            session.flush()
            return dev.to_dict()

    try:
        updated = await loop.run_in_executor(None, _do_update)
        if updated is None:
            return {"ok": False, "error": "Perangkat tidak ditemukan"}

        # Sinkronkan cache & broadcast ke dashboard
        with _state_lock:
            global _devices_cache
            for i, d in enumerate(_devices_cache):
                if d.get("id") == device_id or d.get("mac") == updated.get("mac"):
                    _devices_cache[i] = {**d, **updated}
                    break
        _push_ws_event(_snapshot_state())
        return {"ok": True, "device": updated}
    except Exception as exc:
        logger.error("Update device gagal: %s", exc)
        return {"ok": False, "error": str(exc)}


@app.delete("/api/devices/{device_id}")
async def api_delete_device(device_id: int):
    """Hapus perangkat dari database (mis. perangkat usang)."""
    loop = asyncio.get_event_loop()

    def _do_delete():
        with db_mod.db_session() as session:
            dev = session.query(Device).filter(Device.id == device_id).first()
            if not dev:
                return None
            mac = dev.mac
            session.delete(dev)
            return mac

    try:
        mac = await loop.run_in_executor(None, _do_delete)
        if mac is None:
            return {"ok": False, "error": "Perangkat tidak ditemukan"}
        with _state_lock:
            global _devices_cache
            _devices_cache = [d for d in _devices_cache if d.get("mac") != mac]
        _push_ws_event(_snapshot_state())
        return {"ok": True}
    except Exception as exc:
        logger.error("Hapus device gagal: %s", exc)
        return {"ok": False, "error": str(exc)}


# ---------------------------------------------------------------------
# Pengaturan (Mode Waspada + Telegram)
# ---------------------------------------------------------------------
class IntruderSetting(BaseModel):
    enabled: bool


class TelegramSetting(BaseModel):
    token: str = ""
    chat_id: str = ""
    enabled: bool = False
    daily_report: bool = False


@app.get("/api/settings")
async def api_get_settings():
    """Ambil seluruh pengaturan (untuk modal pengaturan)."""
    return {
        "intruder_enabled": _settings.get("intruder_enabled", True),
        "private_mac_alerts": _settings.get("private_mac_alerts", True),
        "router_brand": _settings.get("router_brand", "auto"),
        "router_profiles_count": len(_settings.get("router_profiles") or {}),
        "telegram_enabled": _settings.get("telegram_enabled", False),
        "telegram_token": _settings.get("telegram_token", ""),
        "telegram_chat_id": _settings.get("telegram_chat_id", ""),
        "telegram_configured": bool(
            _settings.get("telegram_token") and _settings.get("telegram_chat_id")
        ),
        "scan_interval": _settings.get("scan_interval", config.SCAN_INTERVAL),
        "router_mode": _settings.get("router_mode", "standard"),
        "router_url": _settings.get("router_url", ""),
        "router_ip": _settings.get("router_ip", ""),
        "router_api_port": _settings.get("router_api_port", 8728),
        "router_username": _settings.get("router_username", ""),
        "router_password": _settings.get("router_password", ""),
        "mikrotik_configured": router_control.mikrotik_configured(_settings),
        "daily_report_enabled": _settings.get("daily_report_enabled", False),
        "monitoring_enabled": _settings.get("monitoring_enabled", True),
        "pin_enabled": bool(_settings.get("dashboard_pin_hash")),
        "ai_enabled": _settings.get("ai_enabled", True),
        "ai_primary_key": _settings.get("ai_primary_key", ""),
        "ai_backup_key": _settings.get("ai_backup_key", ""),
        "ai_base_url": _settings.get("ai_base_url", ""),
        "ai_model": _settings.get("ai_model", ""),
        "ai_quota_exhausted": bool(_settings.get("ai_quota_exhausted")),
        "ai_status": ai_analyst.provider_status(_settings),
    }


@app.post("/api/settings/intruder")
async def api_set_intruder(payload: IntruderSetting):
    """Aktif/nonaktifkan Mode Waspada Penyusup."""
    _settings["intruder_enabled"] = bool(payload.enabled)
    _save_settings()
    return {"ok": True, "enabled": _settings["intruder_enabled"]}


class PrivateMacSetting(BaseModel):
    enabled: bool = True


@app.post("/api/settings/private-mac")
async def api_set_private_mac(payload: PrivateMacSetting):
    """Sensitivitas alert untuk perangkat Private MAC (Acak)."""
    _settings["private_mac_alerts"] = bool(payload.enabled)
    _save_settings()
    return {"ok": True, "private_mac_alerts": _settings["private_mac_alerts"]}


@app.post("/api/settings/telegram")
async def api_set_telegram(payload: TelegramSetting):
    """Simpan pengaturan Telegram & terapkan langsung (restart bot)."""
    loop = asyncio.get_event_loop()

    def _apply():
        _settings["telegram_token"] = payload.token.strip()
        _settings["telegram_chat_id"] = payload.chat_id.strip()
        _settings["telegram_enabled"] = bool(payload.enabled)
        _settings["daily_report_enabled"] = bool(payload.daily_report)
        _save_settings()
        if _notifier:
            _notifier.apply_settings(
                token=_settings["telegram_token"],
                chat_id=_settings["telegram_chat_id"],
                enabled=_settings["telegram_enabled"],
            )

    await loop.run_in_executor(None, _apply)
    return {
        "ok": True,
        "enabled": _settings["telegram_enabled"],
        "configured": bool(_settings["telegram_token"] and _settings["telegram_chat_id"]),
    }


@app.post("/api/settings/telegram/test")
async def api_test_telegram():
    """Kirim pesan uji ke Telegram untuk verifikasi real-time."""
    loop = asyncio.get_event_loop()
    if not _notifier:
        return {"ok": False, "message": "Layanan notifikasi belum siap."}
    ok, message = await loop.run_in_executor(None, _notifier.test_message)
    return {"ok": ok, "message": message}


# ---------------------------------------------------------------------
# AI Analyst — Settings, Ask, Commander & System Doctor (v13)
# ---------------------------------------------------------------------
class AISetting(BaseModel):
    enabled: Optional[bool] = None
    primary_key: Optional[str] = None
    backup_key: Optional[str] = None
    base_url: Optional[str] = None
    model: Optional[str] = None


@app.post("/api/settings/ai")
async def api_set_ai(payload: AISetting):
    """Simpan konfigurasi AI Provider (primary/backup key + override)."""
    def _apply():
        if payload.enabled is not None:
            _settings["ai_enabled"] = bool(payload.enabled)
        if payload.primary_key is not None:
            _settings["ai_primary_key"] = payload.primary_key.strip()
        if payload.backup_key is not None:
            _settings["ai_backup_key"] = payload.backup_key.strip()
        if payload.base_url is not None:
            _settings["ai_base_url"] = payload.base_url.strip().rstrip("/")
        if payload.model is not None:
            _settings["ai_model"] = payload.model.strip()
        _save_settings()

    loop = asyncio.get_event_loop()
    await loop.run_in_executor(None, _apply)
    return {"ok": True, "ai_status": ai_analyst.provider_status(_settings)}


@app.get("/api/ai/status")
async def api_ai_status():
    """Status konfigurasi AI provider (auto-detect prefiks key)."""
    return ai_analyst.provider_status(_settings)


def _handle_ai_result(result: Dict) -> Dict:
    """Tangani flag kuota AI + alert Telegram (cooldown 6 jam)."""
    if result.get("quota_exhausted"):
        _settings["ai_quota_exhausted"] = True
        _save_settings()
        _maybe_alert_ai_quota()
    elif result.get("ok") and not result.get("fallback"):
        if _settings.get("ai_quota_exhausted"):
            _settings["ai_quota_exhausted"] = False
            _save_settings()
    return result


def _maybe_alert_ai_quota() -> None:
    """Kirim alert Telegram saat kuota AI habis (cooldown 6 jam)."""
    try:
        now = time.time()
        last = float(_settings.get("ai_quota_alerted_at") or 0)
        if now - last < 6 * 3600:
            return
        _settings["ai_quota_alerted_at"] = now
        _save_settings()
        if _notifier and _notifier.enabled:
            _notifier.send_text(
                "<b>Peringatan: Kuota AI Habis</b>\n\n"
                "Semua provider AI (Primary/Backup) sedang kehabisan "
                "kuota atau tidak terjangkau.\n\n"
                "NetGuard Monitor tetap melindungi penuh via Local Expert "
                "Engine (analisis rule-based <5ms dari telemetri lokal). "
                "Insight AI akan pulih otomatis saat kuota tersedia kembali "
                "atau API key baru ditambahkan di Pengaturan > AI."
            )
    except Exception as exc:
        logger.debug("Alert kuota AI gagal: %s", exc)


class AIAsk(BaseModel):
    prompt: str
    context: str = ""
    kind: str = "general"


@app.post("/api/ai/ask")
async def api_ai_ask(payload: AIAsk):
    """Tanya AI Analyst bebas (natural language)."""
    loop = asyncio.get_event_loop()

    def _do():
        if not _settings.get("ai_enabled", True):
            return {"ok": False, "error": "AI sedang nonaktif di pengaturan."}
        result = ai_analyst.analyze(
            _settings, payload.prompt, context=payload.context,
            kind=payload.kind or "general",
        )
        _handle_ai_result(result)
        return {
            "ok": result.get("ok", False),
            "text": ai_analyst.format_ai_response(result),
            "raw": result,
        }

    try:
        return await loop.run_in_executor(None, _do)
    except Exception as exc:
        logger.error("AI ask gagal: %s", exc)
        return {"ok": False, "error": str(exc)}


class AICommand(BaseModel):
    instruction: str


@app.post("/api/ai/command")
async def api_ai_command(payload: AICommand):
    """AI Commander dashboard — perintah terstruktur (scan/trust/block/dll)."""
    loop = asyncio.get_event_loop()
    text = await loop.run_in_executor(
        None, _ai_commander_text, payload.instruction or ""
    )
    return {"ok": True, "response": text}


@app.post("/api/system/doctor")
async def api_system_doctor():
    """Jalankan AI System Doctor + auto cleanup DB."""
    loop = asyncio.get_event_loop()
    text = await loop.run_in_executor(None, _system_doctor_text)
    return {"ok": True, "report": text}


# ---------------------------------------------------------------------
# Ping diagnostik per perangkat
# ---------------------------------------------------------------------
@app.post("/api/devices/{device_id}/ping")
async def api_device_ping(device_id: int):
    """Ukur latensi live ke perangkat tertentu (cek kualitas sinyal WiFi)."""
    loop = asyncio.get_event_loop()

    def _do_ping():
        with db_mod.db_session() as session:
            dev = session.query(Device).filter(Device.id == device_id).first()
            if not dev:
                return None
            ip = dev.ip
        result = diag.quick_ping(ip, count=4)
        return {
            "ip": ip,
            "latency_ms": result.latency_ms,
            "packet_loss": result.packet_loss,
            "reachable": result.reachable,
            "error": result.error,
        }

    try:
        outcome = await loop.run_in_executor(None, _do_ping)
        if outcome is None:
            return {"ok": False, "error": "Perangkat tidak ditemukan"}
        return {"ok": True, **outcome}
    except Exception as exc:
        logger.error("Ping device gagal: %s", exc)
        return {"ok": False, "error": str(exc)}


# ---------------------------------------------------------------------
# Wake-on-LAN
# ---------------------------------------------------------------------
@app.post("/api/devices/{device_id}/wol")
async def api_device_wol(device_id: int):
    """Kirim Magic Packet WoL untuk membangunkan perangkat."""
    loop = asyncio.get_event_loop()

    def _do_wol():
        with db_mod.db_session() as session:
            dev = session.query(Device).filter(Device.id == device_id).first()
            if not dev:
                return None
            return dev.mac, dev.ip

    try:
        info = await loop.run_in_executor(None, _do_wol)
        if info is None:
            return {"ok": False, "error": "Perangkat tidak ditemukan"}
        mac, _ip = info
        ok, message = wol.send_wol(mac)
        return {"ok": ok, "message": message}
    except Exception as exc:
        logger.error("WoL gagal: %s", exc)
        return {"ok": False, "error": str(exc)}


# ---------------------------------------------------------------------
# Audit Keamanan Port per-Perangkat
# ---------------------------------------------------------------------
@app.post("/api/devices/{device_id}/audit")
async def api_device_audit(device_id: int):
    """Audit port keamanan umum pada IP perangkat."""
    loop = asyncio.get_event_loop()

    def _do_audit():
        with db_mod.db_session() as session:
            dev = session.query(Device).filter(Device.id == device_id).first()
            if not dev:
                return None, None
            return dev.ip, dev.mac

    try:
        ip, _mac = await loop.run_in_executor(None, _do_audit)
        if ip is None:
            return {"ok": False, "error": "Perangkat tidak ditemukan"}
        result = await loop.run_in_executor(None, scanner.audit_device_ports, ip)
        return result
    except Exception as exc:
        logger.error("Audit port gagal: %s", exc)
        return {"ok": False, "error": str(exc)}


# ---------------------------------------------------------------------
# Pengaturan Router (Standar / MikroTik)
# ---------------------------------------------------------------------
class RouterSetting(BaseModel):
    mode: str = "standard"                 # standard | mikrotik
    brand: str = "auto"                    # brand Mode Universal Multi-Router
    gateway_url: str = ""
    router_ip: str = ""
    api_port: int = 8728
    username: str = ""
    password: str = ""


@app.get("/api/router/detect")
async def api_router_detect():
    """Auto-deteksi gateway, MAC vendor & port manajemen router (zero-config)."""
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(None, router_control.detect_gateway_info)


@app.get("/api/router/session")
async def api_router_session():
    """Status sesi router terverifikasi (guard fitur blokir)."""
    return router_control.session_status(_settings)


@app.post("/api/router/verify")
async def api_router_verify():
    """Hubungkan & verifikasi login ke router sesuai mode aktif."""
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(None, router_control.verify_session, _settings)


@app.post("/api/settings/router")
async def api_set_router(payload: RouterSetting):
    """Simpan pengaturan router (mode standar / MikroTik) + profil multi-lokasi."""
    loop = asyncio.get_event_loop()

    def _apply():
        mode = payload.mode.strip().lower()
        _settings["router_mode"] = "mikrotik" if mode == "mikrotik" else "standard"
        _settings["router_brand"] = payload.brand.strip().lower() or "auto"
        _settings["router_url"] = payload.gateway_url.strip()
        _settings["router_ip"] = payload.router_ip.strip()
        try:
            _settings["router_api_port"] = int(payload.api_port) or 8728
        except (TypeError, ValueError):
            _settings["router_api_port"] = 8728
        _settings["router_username"] = payload.username.strip()
        _settings["router_password"] = payload.password

        # Simpan sebagai profil lokasi ini (keyed gateway_ip + MAC)
        gw_ip, gw_mac = router_control.active_gateway(_settings)
        profile = {
            "mode": _settings["router_mode"],
            "brand": _settings["router_brand"],
            "url": _settings["router_url"],
            "ip": _settings["router_ip"],
            "port": _settings["router_api_port"],
            "username": _settings["router_username"],
            "password": _settings["router_password"],
        }
        router_control.save_profile(_settings, gw_ip, gw_mac, profile)
        _save_settings()

    await loop.run_in_executor(None, _apply)
    return {
        "ok": True,
        "mode": _settings["router_mode"],
        "brand": _settings["router_brand"],
        "mikrotik_configured": router_control.mikrotik_configured(_settings),
    }


@app.post("/api/settings/router/test")
async def api_test_router():
    """Uji koneksi login ke RouterOS MikroTik."""
    loop = asyncio.get_event_loop()
    result = await loop.run_in_executor(None, router_control.test_connection, _settings)
    return result


# ---------------------------------------------------------------------
# Blokir / Buka Blokir perangkat (manual, 1-klik)
# ---------------------------------------------------------------------
def _get_device_ids(ip: str = "", mac: str = "", device_id: int = 0):
    """Ambil (device_id, ip, mac) dari DB berdasarkan id/ip/mac."""
    with db_mod.db_session() as session:
        q = session.query(Device)
        if device_id:
            q = q.filter(Device.id == device_id)
        elif mac:
            # MAC adalah identitas primer — IP DHCP bersifat dinamis
            # dan dapat berpindah antar perangkat.
            q = q.filter(Device.mac == mac.upper())
        elif ip:
            q = q.filter(Device.ip == ip)
        else:
            return None
        dev = q.first()
        if not dev:
            return None
        return dev.id, dev.ip, dev.mac


def _set_blocked_flag(device_id: int, blocked: bool) -> None:
    try:
        with db_mod.db_session() as session:
            dev = session.query(Device).filter(Device.id == device_id).first()
            if dev:
                dev.is_blocked = 1 if blocked else 0
    except Exception as exc:
        logger.debug("Gagal update flag blocked: %s", exc)


def _block_device_core(ip: str, mac: str, device_id: int = 0) -> Dict:
    """Logika blokir bersama untuk REST & Telegram (v14: Router-Only).

    Hanya berjalan bila ada sesi router terverifikasi yang cocok dengan
    gateway aktif. Tanpa fallback ARP/palsu — fail-closed demi keamanan.
    """
    resolved = _get_device_ids(ip=ip, mac=mac, device_id=device_id)
    if resolved:
        device_id, ip, mac = resolved

    if not ip:
        return {"ok": False, "error": "IP perangkat tidak diketahui."}

    # Guard anti-lockout: sesi router terverifikasi + bukan host/gateway
    allowed, reason = router_control.block_allowed(_settings, ip)
    if not allowed:
        return {"ok": False, "error": reason, "code": "router_locked"}

    if _settings.get("router_mode") != "mikrotik":
        # Mode Universal: tanpa API — kembalikan panduan manual per-brand
        return router_control.universal_block_guide(_settings, ip, mac or "")

    result = router_control.block_device(_settings, ip, mac or "")
    if result.get("ok") and device_id:
        _set_blocked_flag(device_id, True)
    return {**result, "mode": "mikrotik"}


def _unblock_device_core(ip: str, mac: str = "", device_id: int = 0) -> Dict:
    """Logika buka blokir bersama untuk REST & Telegram."""
    resolved = _get_device_ids(ip=ip, mac=mac, device_id=device_id)
    if resolved:
        device_id, ip, mac = resolved
    if not ip:
        return {"ok": False, "error": "IP perangkat tidak diketahui."}

    allowed, reason = router_control.block_allowed(_settings, ip)
    if not allowed:
        return {"ok": False, "error": reason, "code": "router_locked"}

    # Bersihkan sisa isolasi ARP lawas (bukan fallback aktif)
    try:
        blocker_mod.blocker.unblock(ip, mac or "")
    except Exception:
        pass

    if _settings.get("router_mode") != "mikrotik":
        gw_ip, _ = router_control.active_gateway(_settings)
        admin_ip = (_settings.get("router_ip") or gw_ip or "").strip()
        return {
            "ok": True,
            "mode": "universal_manual",
            "message": (
                f"Mode Universal tidak memiliki API unblokir otomatis.\n"
                f"Buka {(_settings.get('router_url') or f'http://{admin_ip}')} "
                f"lalu hapus blokir untuk {ip} ({mac or '-'}) secara manual."
            ),
        }

    result = router_control.unblock_device(_settings, ip, mac or "")
    if device_id:
        _set_blocked_flag(device_id, False)
    return result


# ---------------------------------------------------------------------
# Callback Telegram tambahan v13 (/top /audit /trust /alias /wake /cleanup)
# ---------------------------------------------------------------------
def _find_device(ip: str = "", mac: str = "") -> Optional[Dict]:
    """Cari perangkat di cache — MAC diprioritaskan (identitas primer),
    IP DHCP hanya fallback karena dapat berpindah antar perangkat."""
    with _state_lock:
        devices = list(_devices_cache)
    if mac:
        mac_u = mac.upper()
        for d in devices:
            if (d.get("mac") or "").upper() == mac_u:
                return d
    if ip:
        for d in devices:
            if d.get("ip") == ip:
                return d
    return None


def _tg_top_text() -> str:
    """Ringkasan peta topologi untuk /top."""
    with _state_lock:
        devices = list(_devices_cache)
        diag_data = dict(_diagnostics_cache)
    gw = diag_data.get("gateway_ip") or scanner.detect_gateway() or "-"
    online = [d for d in devices if d.get("is_online")]
    clients = [d for d in online if d.get("ip") != gw]
    lines = [
        "<b>Peta Topologi Jaringan</b>\n",
        f" Internet (ISP)",
        f"   └─  Router/Gateway: <code>{gw}</code>",
        f"      └─ {len(clients)} perangkat aktif",
    ]
    for d in clients[:15]:
        name = d.get("alias") or d.get("hostname") or _TYPE_LABELS.get(d.get("device_type"), "Perangkat")
        icon = "" if d.get("is_online") else ""
        lines.append(f"         {icon} {name} — <code>{d.get('ip','')}</code>")
    if len(clients) > 15:
        lines.append(f"         ... +{len(clients) - 15} perangkat lainnya")
    return "\n".join(lines)


def _tg_audit_text(ip: str) -> str:
    """Audit port keamanan perangkat via /audit <ip>."""
    ip = (ip or "").strip()
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return "Format IP tidak valid. Contoh: /audit 192.168.18.50"
    dev = _find_device(ip=ip)
    name = (dev or {}).get("alias") or (dev or {}).get("hostname") or ip
    try:
        result = scanner.audit_device_ports(ip)
    except Exception as exc:
        return f"Audit {ip} gagal: {exc}"
    if not result.get("ok"):
        return f"Audit {ip} gagal: {result.get('error', 'tidak diketahui')}"
    ports = ", ".join(str(p["port"]) for p in result.get("open_ports", [])) or "tidak ada"
    return (
        f"<b>Hasil Audit Keamanan — {name}</b>\n\n"
        f"• Target: <code>{ip}</code>\n"
        f"• Rating: <b>{result.get('rating','-')}</b>\n"
        f"• Port terbuka: {ports}\n"
        f"• Saran: {result.get('advice','-')}"
    )


def _tg_trust_text(arg: str) -> str:
    """Tandai perangkat dikenal via /trust <ip|mac>."""
    arg = (arg or "").strip()
    dev = _find_device(ip=arg, mac=arg)
    if not dev:
        return f"Perangkat <code>{arg}</code> tidak ditemukan di jaringan."
    ip, mac = dev.get("ip", ""), dev.get("mac", "")
    try:
        with db_mod.db_session() as session:
            row = session.query(Device).filter(Device.mac == mac.upper()).first()
            if row:
                row.status = "Perangkat Dikenal"
                row.is_known = 1
        # Sinkronkan cache
        with _state_lock:
            for d in _devices_cache:
                if (d.get("mac") or "").upper() == mac.upper():
                    d["status"] = "Perangkat Dikenal"
                    d["is_new"] = False
        _push_ws_event(_snapshot_state())
    except Exception as exc:
        return f"Gagal menandai perangkat: {exc}"
    return (
        f"<b>{ip}</b> ({dev.get('hostname') or mac}) ditandai <b>Dikenal</b>.\n\n"
        "Perangkat tidak akan lagi dianggap asing."
    )


def _tg_alias_text(arg: str) -> str:
    """Beri nama alias perangkat via /alias <ip> <nama...>."""
    parts = (arg or "").strip().split(None, 1)
    if len(parts) < 2:
        return "Format: /alias <ip> <nama>\nContoh: /alias 192.168.18.50 HP Andi"
    ip, name = parts[0], parts[1].strip()[:100]
    dev = _find_device(ip=ip)
    if not dev:
        return f"Perangkat <code>{ip}</code> tidak ditemukan."
    try:
        with db_mod.db_session() as session:
            row = session.query(Device).filter(Device.mac == (dev.get("mac") or "").upper()).first()
            if row:
                row.alias = name
        with _state_lock:
            for d in _devices_cache:
                if d.get("ip") == ip:
                    d["alias"] = name
        _push_ws_event(_snapshot_state())
    except Exception as exc:
        return f"Gagal menyimpan alias: {exc}"
    return f"Alias untuk <code>{ip}</code> disimpan: <b>{name}</b>"


def _tg_wake_text(ip: str) -> str:
    """Bangunkan perangkat via WoL /wake <ip>."""
    ip = (ip or "").strip()
    dev = _find_device(ip=ip)
    if not dev:
        return f"Perangkat <code>{ip}</code> tidak ditemukan."
    mac = dev.get("mac") or ""
    ok, message = wol.send_wol(mac)
    return (
        f"<b>Wake-on-LAN ke {ip}</b>\n\n{message}"
        if ok else f" WoL gagal untuk {ip}: {message}"
    )


def _tg_cleanup_text() -> str:
    """Jalankan pembersihan DB manual via /cleanup."""
    stats = auto_cleanup_db()
    total = (stats.get("ping_pruned", 0) + stats.get("events_pruned", 0)
             + stats.get("alerts_pruned", 0) + stats.get("private_mac_pruned", 0))
    return (
        "<b>Hasil Pembersihan Database</b>\n\n"
        f"• Ping log dihapus: <b>{stats.get('ping_pruned',0)}</b>\n"
        f"• Event join/leave dihapus: <b>{stats.get('events_pruned',0)}</b>\n"
        f"• Alert lama dihapus: <b>{stats.get('alerts_pruned',0)}</b>\n"
        f"• Entri Private MAC (Acak) dihapus: <b>{stats.get('private_mac_pruned',0)}</b>\n"
        f"• Total: <b>{total}</b>\n"
        f"• Ukuran DB: <b>{stats.get('db_size_mb',0)} MB</b>"
        + (" (VACUUM)" if stats.get("vacuumed") else "")
    )


def _tg_remote_text(arg: str = "") -> str:
    """Tangani /remote [start|stop|status] dari Telegram."""
    arg = (arg or "").strip().lower()
    if not _settings.get("dashboard_pin_hash"):
        return ("Akses jarak jauh belum bisa diaktifkan. "
                "Atur PIN Dashboard terlebih dahulu di dashboard "
                "(ikon gembok di topbar), lalu coba lagi.")

    if arg in ("stop", "stop", "off", "mati"):
        _stop_tunnel()
        return "Akses jarak jauh (tunnel) telah <b>dihentikan</b>."

    if arg in ("tailscale", "ts"):
        ip = _tailscale_ip()
        if not ip:
            return ("Tailscale tidak terdeteksi di laptop ini. "
                    "Pastikan Tailscale terinstal & sudah login.")
        return ("<b>Akses via Tailscale</b>\n\n"
                f"• IP: <code>{ip}</code>\n"
                f"• URL: <code>http://{ip}:{config.BACKEND_PORT}</code>\n\n"
                "Aktifkan Tailscale di HP dengan akun yang sama, lalu buka URL di atas.")

    if arg in ("", "status", "cek", "check"):
        snap = _remote_snapshot()
        if snap["active"] and snap["url"]:
            return ("<b>Akses Jarak Jauh AKTIF</b>\n\n"
                    f"• Mode: {snap['mode']}\n"
                    f"• URL: <code>{snap['url']}</code>\n\n"
                    "Gunakan /remote stop untuk mematikannya.")
        ts = snap.get("tailscale_ip") or ""
        msg = ("Akses jarak jauh saat ini <b>nonaktif</b>.\n\n"
               "Perintah:\n"
               "• /remote start — aktifkan Cloudflare Tunnel (URL HTTPS)\n"
               "• /remote tailscale — tampilkan IP Tailscale\n"
               "• /remote stop — hentikan tunnel\n"
               "• /remote — status")
        if ts:
            msg += f"\n\nTailscale terdeteksi: <code>{ts}</code>"
        return msg

    # start (default untuk arg lain)
    result = _start_tunnel()
    if result.get("ok"):
        return ("Cloudflare Tunnel sedang dimulai. "
                "URL HTTPS akan muncul di sini & dashboard "
                "begitu cloudflared siap (±5-10 detik).")
    return f"Gagal memulai tunnel: {result.get('error', 'tidak diketahui')}"


# ---------------------------------------------------------------------
# AI System Doctor & AI Commander (v13)
# ---------------------------------------------------------------------
def _system_doctor_text() -> str:
    """Audit menyeluruh subsistem + saran upgrade (untuk /doctor & dashboard)."""
    ai_status = ai_analyst.provider_status(_settings)
    lines = ["<b>AI System Doctor — Laporan Audit</b>\n"]

    # 1. AI Provider
    if ai_status["configured"]:
        p = ai_status.get("primary") or {}
        b = ai_status.get("backup") or {}
        lines.append(
            "• <b>AI Provider:</b> AKTIF — "
            f"Primary <code>{p.get('provider','-')}</code> ({p.get('model','-')}) "
            f"key {p.get('label','-')} | Backup "
            f"<code>{(b or {}).get('provider','-')}</code> "
            f"key {(b or {}).get('label','-')}"
        )
        if ai_status.get("custom_base_url"):
            lines.append(f"• Endpoint kustom: <code>{ai_status['custom_base_url']}</code>")
    else:
        lines.append(
            "• <b>AI Provider:</b> BELUM dikonfigurasi — tambahkan API key "
            "di Pengaturan > AI Provider (OpenRouter/Gemini/Groq/Cerebras/OpenAI)."
        )

    # 2. Database & cleanup
    stats = auto_cleanup_db()
    lines.append(
        f"• <b>Database:</b> {stats.get('db_size_mb', 0)} MB "
        f"(pruned: {stats.get('ping_pruned',0)} ping, "
        f"{stats.get('events_pruned',0)} events, "
        f"{stats.get('alerts_pruned',0)} alerts)"
        + (" — VACUUM " if stats.get("vacuumed") else "")
    )

    # 3. Scanner
    with _state_lock:
        dev_count = len(_devices_cache)
        online = sum(1 for d in _devices_cache if d.get("is_online"))
    lines.append(
        f"• <b>Scanner:</b> {dev_count} perangkat tercatat ({online} online), "
        f"interval {int(_settings.get('scan_interval', config.SCAN_INTERVAL))}s."
    )

    # 4. Router session & blocker (v14: Router-Only)
    sess = router_control.session_status(_settings)
    mt_ok = router_control.mikrotik_configured(_settings)
    mode = _settings.get("router_mode", "standard")
    lines.append(
        "• <b>Router:</b> "
        + ("sesi terverifikasi" if sess.get("verified") else "belum terverifikasi (Blokir terkunci)")
        + f" | mode {mode}"
        + (" | MikroTik API" if mt_ok else "")
        + f" | gateway {sess.get('gateway_ip') or '-'}"
    )

    # 5. Telegram
    tg_on = bool(_settings.get("telegram_enabled")) and bool(
        _settings.get("telegram_token") and _settings.get("telegram_chat_id")
    )
    lines.append(f"• <b>Telegram:</b> {'AKTIF' if tg_on else 'nonaktif'}")

    # 6. Saran upgrade
    suggestions = []
    if not ai_status["configured"]:
        suggestions.append("Aktifkan AI Provider untuk insight otomatis pada alert.")
    if not mt_ok:
        suggestions.append("Konfigurasi MikroTik API untuk blokir berbasis router (MAC+IP).")
    if not arp_ok:
        suggestions.append("Jalankan sebagai Administrator + install Npcap untuk Isolasi ARP.")
    if not tg_on:
        suggestions.append("Aktifkan notifikasi Telegram untuk alert keamanan real-time.")
    if not _settings.get("dashboard_pin_hash"):
        suggestions.append("Pertimbangkan PIN dashboard untuk proteksi akses lokal.")
    if not suggestions:
        suggestions.append("Semua subsistem optimal — pertahankan monitoring berkala.")
    lines.append("\n <b>Saran Upgrade:</b>")
    for s in suggestions[:5]:
        lines.append(f"• {s}")

    return "\n".join(lines)


_FORCE_WORDS = ("paksa", "force", "tetap", "yakin", "paksa blokir", "blokir saja")


def _ai_commander_text(instruction: str) -> str:
    """AI Commander: eksekusi perintah bahasa natural terstruktur.

    Perintah: scan_network, trust_device, rename_device, block_device,
    unblock_device, audit_device, cleanup_cache, run_speedtest,
    wake_device, system_doctor.
    Perangkat is_known=1 TIDAK diblokir kecuali perintah eksplisit
    memuat kata paksa (mis. 'block_device 1.2.3.4 paksa').
    """
    raw = (instruction or "").strip()
    if not raw:
        return (
            "Format: /ai <perintah>\n"
            "Contoh: /ai audit_device 192.168.18.50 atau /ai scan_network"
        )

    parts = raw.split()
    cmd = parts[0].lower().replace("-", "_")
    args = parts[1:]
    instr_l = raw.lower()

    try:
        if cmd in ("scan_network", "scan", "scannetwork"):
            return _tg_scan_text()

        if cmd in ("system_doctor", "doctor", "systemdoctor"):
            return _system_doctor_text()

        if cmd in ("cleanup_cache", "cleanup", "clean_cache", "run_cleanup"):
            return _tg_cleanup_text()

        if cmd in ("security_audit", "sec_audit", "risk_audit"):
            return _tg_ai_ask_text("audit keamanan jaringan saat ini")

        if cmd in ("run_speedtest", "speedtest", "speed_test"):
            return _tg_speedtest_text()

        if cmd in ("audit_device", "audit", "auditdevice") and args:
            return _tg_audit_text(args[0])

        if cmd in ("trust_device", "trust", "trustdevice") and args:
            return _tg_trust_text(" ".join(args))

        if cmd in ("rename_device", "rename", "alias", "rename_device") and len(args) >= 2:
            return _tg_alias_text(" ".join(args))

        if cmd in ("wake_device", "wake", "waked_device", "wakedevice") and args:
            return _tg_wake_text(args[0])

        if cmd in ("block_device", "block", "blockdevice") and args:
            target = args[0]
            dev = _find_device(ip=target, mac=target)
            forced = any(w in instr_l for w in _FORCE_WORDS)
            if dev and dev.get("is_known") and not forced:
                return (
                    f"Perangkat <code>{target}</code> berstatus <b>Dikenal</b> "
                    "(is_known=1) sehingga tidak diblokir otomatis.\n"
                    "Ulangi dengan perintah eksplisit paksa, mis: "
                    f"/ai block_device {target} paksa"
                )
            result = _block_device_core(target, (dev or {}).get("mac", ""))
            if result.get("ok"):
                return (
                    f"Perangkat <code>{target}</code> diblokir "
                    f"(mode {result.get('mode','-')}).\n{result.get('message','')}"
                )
            return f"Gagal memblokir {target}: {result.get('error') or result.get('message','-')}"

        if cmd in ("unblock_device", "unblock", "unblockdevice") and args:
            target = args[0]
            dev = _find_device(ip=target, mac=target)
            result = _unblock_device_core(target, (dev or {}).get("mac", ""))
            if result.get("ok"):
                return (
                    f"Blokir untuk <code>{target}</code> dibuka.\n"
                    f"{result.get('message','')}"
                )
            return f"Gagal membuka blokir {target}: {result.get('error') or result.get('message','-')}"

        # Perintah tidak dikenal -> teruskan ke AI Analyst natural language
        return _tg_ai_ask_text(raw)

    except Exception as exc:
        logger.error("AI Commander gagal: %s", exc)
        return f"Perintah gagal dieksekusi: {exc}"


def _tg_ai_ask_text(instruction: str) -> str:
    """Tanya AI Analyst bebas (natural language) dengan konteks jaringan."""
    try:
        with _state_lock:
            devices = list(_devices_cache)
            diag_data = dict(_diagnostics_cache)
        online = sum(1 for d in devices if d.get("is_online"))
        unknown = sum(1 for d in devices if d.get("status") == "Perangkat Asing")
        context = (
            f"Kondisi jaringan saat ini: {online} perangkat online dari "
            f"{len(devices)} tercatat, {unknown} perangkat asing, "
            f"diagnosis: {diag_data.get('root_cause','-')}."
        )
        if _notifier:
            return _notifier.ai_insight(instruction, context=context, kind="commander")
        result = ai_analyst.analyze(_settings, instruction, context=context, kind="commander")
        _handle_ai_result(result)
        return ai_analyst.format_ai_response(result)
    except Exception as exc:
        logger.error("AI ask gagal: %s", exc)
        return f"Analisis AI gagal: {exc}"


def _tg_doctor_text() -> str:
    """Callback /doctor — jalankan AI System Doctor."""
    try:
        return _system_doctor_text()
    except Exception as exc:
        logger.error("System doctor gagal: %s", exc)
        return f"AI System Doctor gagal: {exc}"


def _tg_ai_text(arg: str) -> str:
    """Callback /ai — AI Commander."""
    return _ai_commander_text(arg or "")


@app.post("/api/devices/{device_id}/block")
async def api_device_block(device_id: int):
    """Blokir perangkat secara manual (MikroTik / Isolasi ARP / panduan)."""
    loop = asyncio.get_event_loop()

    def _get_dev():
        with db_mod.db_session() as session:
            dev = session.query(Device).filter(Device.id == device_id).first()
            if not dev:
                return None
            return dev.ip, dev.mac

    try:
        info = await loop.run_in_executor(None, _get_dev)
        if info is None:
            return {"ok": False, "error": "Perangkat tidak ditemukan"}
        ip, mac = info
        result = await loop.run_in_executor(None, _block_device_core, ip, mac, device_id)
        if result.get("code") == "router_locked":
            return JSONResponse(status_code=403, content=result)
        return result
    except Exception as exc:
        logger.error("Block device gagal: %s", exc)
        return {"ok": False, "error": str(exc)}


@app.post("/api/devices/{device_id}/unblock")
async def api_device_unblock(device_id: int):
    """Buka blokir perangkat secara manual (1-klik restore akses)."""
    loop = asyncio.get_event_loop()

    def _get_dev():
        with db_mod.db_session() as session:
            dev = session.query(Device).filter(Device.id == device_id).first()
            if not dev:
                return None
            return dev.ip, dev.mac

    try:
        info = await loop.run_in_executor(None, _get_dev)
        if info is None:
            return {"ok": False, "error": "Perangkat tidak ditemukan"}
        ip, mac = info
        result = await loop.run_in_executor(None, _unblock_device_core, ip, mac, device_id)
        if result.get("code") == "router_locked":
            return JSONResponse(status_code=403, content=result)
        return result
    except Exception as exc:
        logger.error("Unblock device gagal: %s", exc)
        return {"ok": False, "error": str(exc)}


@app.post("/api/system/cleanup")
async def api_system_cleanup():
    """Jalankan pembersihan cache/database manual (1-klik)."""
    loop = asyncio.get_event_loop()
    stats = await loop.run_in_executor(None, auto_cleanup_db)
    return {"ok": True, **stats}


# ---------------------------------------------------------------------
# Remote Tunnel Manager (Cloudflare Quick Tunnel / Tailscale)
# Akses dashboard dari luar Wi-Fi lokal dengan tetap aman (PIN wajib).
# ---------------------------------------------------------------------
_tunnel_proc: Optional[subprocess.Popen] = None
_tunnel_url: str = ""
_tunnel_mode: str = ""  # "cloudflare" | "tailscale"
_tunnel_lock = threading.Lock()
_tunnel_log: "deque" = deque(maxlen=60)

_CF_URL_RE = re.compile(r"https://[a-zA-Z0-9-]+\.trycloudflare\.com")


def _cloudflared_path() -> Optional[str]:
    """Cari binary cloudflared: PATH dulu, lalu tools/ di samping runtime."""
    exe = "cloudflared.exe" if sys.platform.startswith("win") else "cloudflared"
    found = shutil.which(exe)
    if found:
        return found
    local = config.RUNTIME_DIR / "tools" / exe
    if local.exists():
        return str(local)
    return None


def _tailscale_ip() -> str:
    """Deteksi IP Tailscale (100.64.0.0/10) via CLI atau interface."""
    try:
        out = subprocess.run(
            ["tailscale", "ip", "-4"],
            capture_output=True, text=True, timeout=5,
        )
        for line in (out.stdout or "").splitlines():
            ip = line.strip()
            if ip:
                return ip
    except Exception:
        pass
    try:
        net = ipaddress.ip_network("100.64.0.0/10")
        for info in socket.getaddrinfo(
            socket.gethostname(), None, socket.AF_INET,
        ):
            ip = info[4][0]
            if ipaddress.ip_address(ip) in net:
                return ip
    except Exception:
        pass
    return ""


def _tunnel_reader() -> None:
    """Baca stdout cloudflared, tangkap URL trycloudflare.com."""
    global _tunnel_url
    proc = _tunnel_proc
    if proc is None or proc.stdout is None:
        return
    try:
        for line in proc.stdout:
            line = line.strip()
            if line:
                _tunnel_log.append(line)
            m = _CF_URL_RE.search(line)
            if m and not _tunnel_url:
                _tunnel_url = m.group(0)
                _tunnel_mode = "cloudflare"
                logger.info("Cloudflare Tunnel aktif: %s", _tunnel_url)
                try:
                    if _notifier and _notifier.enabled:
                        _notifier.send_text(
                            "<b>Akses Jarak Jauh Aktif</b>\n\n"
                            f"Buka dashboard dari mana saja:\n<code>{_tunnel_url}</n>\n\n"
                            "Link ini berlaku selama NetGuard Monitor menyala. "
                            "Dashboard tetap dilindungi PIN."
                        )
                except Exception as exc:
                    logger.debug("Notif Telegram tunnel gagal: %s", exc)
                _push_ws_event(_snapshot_state())
    except Exception:
        pass


def _remote_snapshot() -> Dict:
    running = bool(_tunnel_proc and _tunnel_proc.poll() is None)
    return {
        "active": running,
        "mode": _tunnel_mode if running else "",
        "url": _tunnel_url if running else "",
        "cloudflared": _cloudflared_path(),
        "tailscale_ip": _tailscale_ip(),
        "tailscale_url": (
            f"http://{_tailscale_ip()}:{config.BACKEND_PORT}"
            if _tailscale_ip() else ""
        ),
        "pin_configured": bool(_settings.get("dashboard_pin_hash")),
        "log_tail": list(_tunnel_log)[-5:],
    }


def _stop_tunnel() -> None:
    global _tunnel_proc, _tunnel_url, _tunnel_mode
    with _tunnel_lock:
        proc = _tunnel_proc
        _tunnel_proc = None
        _tunnel_url = ""
        _tunnel_mode = ""
    if proc and proc.poll() is None:
        try:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        except Exception:
            pass
    _push_ws_event(_snapshot_state())


# Pastikan tunnel ikut mati walau proses berakhir tidak lewat lifespan
atexit.register(_stop_tunnel)


def _start_tunnel() -> Dict:
    """Jalankan cloudflared quick tunnel (thread-safe)."""
    global _tunnel_proc, _tunnel_url, _tunnel_mode
    with _tunnel_lock:
        if _tunnel_proc and _tunnel_proc.poll() is None:
            return {"ok": True, "already": True, "url": _tunnel_url}
        exe = _cloudflared_path()
        if not exe:
            return {
                "ok": False,
                "error": "cloudflared belum terinstal. Gunakan tombol "
                         "'Unduh & Pasang Cloudflared' terlebih dahulu.",
            }
        _tunnel_url = ""
        _tunnel_mode = ""
        _tunnel_log.clear()
        try:
            _tunnel_proc = subprocess.Popen(
                [
                    exe, "tunnel", "--url",
                    f"http://127.0.0.1:{config.BACKEND_PORT}",
                    "--no-autoupdate",
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                stdin=subprocess.DEVNULL,
                text=True,
                bufsize=1,
            )
            _tunnel_mode = "cloudflare"
        except Exception as exc:
            _tunnel_proc = None
            return {"ok": False, "error": f"Gagal menjalankan cloudflared: {exc}"}
    threading.Thread(target=_tunnel_reader, daemon=True).start()
    return {"ok": True, "starting": True}


class RemoteTunnelAction(BaseModel):
    mode: str = "cloudflare"   # "cloudflare" | "tailscale" | "stop"
    pin: str = ""


def _verify_remote_pin(pin: str) -> Optional[Dict]:
    """Wajib: PIN dashboard terkonfigurasi & cocok untuk akses jarak jauh."""
    expected = _settings.get("dashboard_pin_hash") or ""
    if not expected:
        return {"ok": False, "error": "Atur PIN Dashboard terlebih dahulu "
                "(ikon gembok di topbar) sebelum mengaktifkan akses jarak jauh.",
                "pin_required": True}
    if _hash_pin(pin or "") != expected:
        return {"ok": False, "error": "PIN salah.", "pin_required": True}
    return None


@app.get("/api/system/remote-tunnel")
async def api_remote_tunnel_status():
    """Status tunnel jarak jauh + info Tailscale & cloudflared."""
    return {"ok": True, **_remote_snapshot()}


@app.post("/api/system/remote-tunnel")
async def api_remote_tunnel_action(payload: RemoteTunnelAction):
    """Mulai/ hentikan akses jarak jauh (wajib PIN dashboard)."""
    mode = (payload.mode or "").strip().lower()
    loop = asyncio.get_event_loop()

    if mode == "stop":
        err = _verify_remote_pin(payload.pin)
        if err:
            return JSONResponse(status_code=403, content=err)
        _stop_tunnel()
        return {"ok": True, "active": False, "message": "Akses jarak jauh dihentikan."}

    if mode == "tailscale":
        ip = _tailscale_ip()
        if not ip:
            return {"ok": False, "error": "Tailscale tidak terdeteksi. "
                    "Pastikan Tailscale terinstal & login di laptop ini."}
        return {"ok": True, "mode": "tailscale",
                "url": f"http://{ip}:{config.BACKEND_PORT}",
                "message": "Buka URL Tailscale ini dari HP (Tailscale juga harus aktif di HP)."}

    # mode cloudflare (default)
    err = _verify_remote_pin(payload.pin)
    if err:
        return JSONResponse(status_code=403, content=err)
    result = await loop.run_in_executor(None, _start_tunnel)
    if result.get("ok"):
        _push_ws_event(_snapshot_state())
        return {**result,
                "message": "Cloudflare Tunnel sedang dimulai — URL HTTPS akan "
                           "tampil otomatis & terkirim ke Telegram."}
    return result


@app.post("/api/system/remote-tunnel/install")
async def api_remote_tunnel_install(payload: RemoteTunnelAction):
    """Unduh binary cloudflared resmi ke tools/ (1-klik, butuh PIN)."""
    err = _verify_remote_pin(payload.pin)
    if err:
        return JSONResponse(status_code=403, content=err)

    is_win = sys.platform.startswith("win")
    asset = ("cloudflared-windows-amd64.exe" if is_win
             else "cloudflared-linux-amd64")
    url = ("https://github.com/cloudflare/cloudflared/releases/latest/download/"
           + asset)
    target_dir = config.RUNTIME_DIR / "tools"
    target = target_dir / ("cloudflared.exe" if is_win else "cloudflared")

    loop = asyncio.get_event_loop()

    def _download():
        import requests as _rq

        target_dir.mkdir(parents=True, exist_ok=True)
        tmp = target.with_suffix(target.suffix + ".tmp")
        try:
            with _rq.get(url, stream=True, timeout=30) as r:
                r.raise_for_status()
                with open(tmp, "wb") as f:
                    for chunk in r.iter_content(chunk_size=1024 * 256):
                        if chunk:
                            f.write(chunk)
            tmp.replace(target)
            if not is_win:
                target.chmod(0o755)
            return {"ok": True, "path": str(target)}
        except Exception as exc:
            try:
                tmp.unlink(missing_ok=True)
            except Exception:
                pass
            return {"ok": False, "error": f"Unduhan gagal: {exc}"}

    result = await loop.run_in_executor(None, _download)
    return result


# Guard PIN untuk trafik tunnel eksternal (header CF/X-Forwarded)
@app.middleware("http")
async def remote_tunnel_pin_guard(request: Request, call_next):
    """Wajibkan PIN dashboard untuk request /api/* yang datang via tunnel.

    Cloudflare Quick Tunnel & reverse proxy selalu menyisipkan header
    Cf-Connecting-IP / X-Forwarded-For. Request tersebut harus membawa
    PIN yang benar lewat header X-NetGuard-Pin.
    """
    path = request.url.path
    # Endpoint verifikasi PIN harus tetap terbuka — justru dipakai untuk
    # membuka lock screen sebelum header PIN tersedia.
    if path == "/api/settings/pin/verify":
        return await call_next(request)
    if path.startswith("/api/"):
        h = request.headers
        tunneled = ("cf-connecting-ip" in h) or ("x-forwarded-for" in h)
        if tunneled:
            expected = _settings.get("dashboard_pin_hash") or ""
            pin = h.get("x-netguard-pin", "")
            if not expected or _hash_pin(pin) != expected:
                return JSONResponse(
                    status_code=401,
                    content={
                        "ok": False,
                        "error": "PIN Dashboard diperlukan untuk akses jarak jauh.",
                        "pin_required": True,
                    },
                )
    return await call_next(request)


# ---------------------------------------------------------------------
# Pemeriksa pembaruan GitHub (rilis terbaru repo)
# ---------------------------------------------------------------------
GITHUB_REPO = "rizkyramayendra-tech/netguard-monitor"
CURRENT_VERSION = "15.0"
_update_check_cache: Dict = {"ts": 0.0, "data": None}
_UPDATE_CHECK_TTL = 6 * 3600  # cache 6 jam agar tidak spam GitHub API


def _fetch_latest_release() -> Dict:
    """Ambil rilis terbaru dari GitHub API (timeout pendek, thread-safe)."""
    import requests

    url = f"https://api.github.com/repos/{GITHUB_REPO}/releases/latest"
    resp = requests.get(
        url,
        headers={"Accept": "application/vnd.github+json"},
        timeout=4,
    )
    if resp.status_code == 404:
        # Repo belum punya rilis -> tidak ada pembaruan untuk dibandingkan
        return {"tag": "", "name": "", "url": "", "published_at": "", "no_release": True}
    resp.raise_for_status()
    data = resp.json()
    return {
        "tag": str(data.get("tag_name") or ""),
        "name": str(data.get("name") or ""),
        "url": str(data.get("html_url") or ""),
        "published_at": str(data.get("published_at") or ""),
    }


def _version_tuple(v: str):
    """Ubah 'v14.1.2' / '14.1' menjadi tuple angka untuk perbandingan."""
    digits = "".join(ch if (ch.isdigit() or ch == ".") else " " for ch in str(v))
    parts = []
    for tok in digits.split():
        try:
            parts.append(int(tok))
        except ValueError:
            pass
    return tuple(parts) or (0,)


@app.get("/api/system/update-check")
async def api_system_update_check():
    """Periksa apakah ada rilis NetGuard Monitor yang lebih baru di GitHub."""
    now = time.time()
    cached = _update_check_cache.get("data")
    if cached and now - _update_check_cache.get("ts", 0) < _UPDATE_CHECK_TTL:
        return cached

    loop = asyncio.get_event_loop()
    try:
        release = await loop.run_in_executor(None, _fetch_latest_release)
    except Exception as exc:
        logger.debug("Update check GitHub gagal: %s", exc)
        result = {
            "ok": False,
            "error": "Tidak dapat terhubung ke GitHub. Periksa koneksi internet.",
            "current_version": CURRENT_VERSION,
            "update_available": False,
        }
        return result

    if release.get("no_release"):
        result = {
            "ok": True,
            "current_version": CURRENT_VERSION,
            "latest_version": None,
            "update_available": False,
            "note": "Belum ada rilis GitHub; pemantauan versi nonaktif.",
        }
        _update_check_cache["ts"] = now
        _update_check_cache["data"] = result
        return result

    latest = _version_tuple(release["tag"] or release["name"])
    current = _version_tuple(CURRENT_VERSION)
    # Samakan panjang tuple agar perbandingan adil (14.0 vs 14 -> (14,0) > (14,))
    n = max(len(latest), len(current))
    latest += (0,) * (n - len(latest))
    current += (0,) * (n - len(current))
    update_available = latest > current

    result = {
        "ok": True,
        "current_version": CURRENT_VERSION,
        "latest_version": release["tag"] or release["name"],
        "release_name": release["name"],
        "release_url": release["url"],
        "published_at": release["published_at"],
        "update_available": update_available,
    }
    _update_check_cache["ts"] = now
    _update_check_cache["data"] = result
    return result


class MonitorSetting(BaseModel):
    enabled: bool = True


@app.post("/api/system/monitor")
async def api_set_monitor(payload: MonitorSetting):
    """Pause/lanjutkan pemindaian (mode hemat daya)."""
    _settings["monitoring_enabled"] = bool(payload.enabled)
    _save_settings()
    _push_ws_event(_snapshot_state())
    return {"ok": True, "monitoring_enabled": _settings["monitoring_enabled"]}


# ---------------------------------------------------------------------
# PIN Lock Dashboard (opsional)
# ---------------------------------------------------------------------
class PinSetting(BaseModel):
    pin: str = ""


def _hash_pin(pin: str) -> str:
    return hashlib.sha256(pin.strip().encode("utf-8")).hexdigest()


@app.post("/api/settings/pin")
async def api_set_pin(payload: PinSetting):
    """Atur/hapus PIN dashboard. Kosong = nonaktifkan lock."""
    pin = payload.pin.strip()
    if pin and not (pin.isdigit() and 4 <= len(pin) <= 6):
        return {"ok": False, "error": "PIN harus 4-6 digit angka."}
    _settings["dashboard_pin_hash"] = _hash_pin(pin) if pin else ""
    _save_settings()
    return {"ok": True, "pin_enabled": bool(_settings["dashboard_pin_hash"])}


@app.post("/api/settings/pin/verify")
async def api_verify_pin(payload: PinSetting):
    """Verifikasi PIN untuk membuka lock screen dashboard."""
    expected = _settings.get("dashboard_pin_hash") or ""
    if not expected:
        return {"ok": True}
    if _hash_pin(payload.pin) == expected:
        return {"ok": True}
    return {"ok": False, "error": "PIN salah. Coba lagi."}


# ---------------------------------------------------------------------
# Backup / Restore profil perangkat (JSON)
# ---------------------------------------------------------------------
@app.get("/api/backup")
async def api_backup_devices():
    """Ekspor profil perangkat tepercaya ke JSON (tanpa token rahasia)."""
    loop = asyncio.get_event_loop()

    def _do_backup():
        with db_mod.db_session() as session:
            rows = session.query(Device).order_by(Device.ip).all()
            return {
                "app": "netguard-monitor",
                "version": "15.0",
                "exported_at": datetime.now(timezone.utc).isoformat(),
                "devices": [
                    {
                        "mac": d.mac,
                        "ip": d.ip,
                        "hostname": d.hostname or "",
                        "alias": d.alias or "",
                        "vendor": d.vendor or "",
                        "device_type": d.device_type or "",
                        "status": d.status or "",
                    }
                    for d in rows
                ],
            }

    data = await loop.run_in_executor(None, _do_backup)
    return Response(
        content=json.dumps(data, indent=2, ensure_ascii=False).encode("utf-8"),
        media_type="application/json; charset=utf-8",
        headers={"Content-Disposition": "attachment; filename=netguard_backup.json"},
    )


class BackupRestore(BaseModel):
    devices: List[Dict] = []


@app.post("/api/backup/restore")
async def api_restore_devices(payload: BackupRestore):
    """Impor profil perangkat dari file backup JSON (merge by MAC)."""
    loop = asyncio.get_event_loop()

    def _do_restore():
        restored = 0
        with db_mod.db_session() as session:
            for item in payload.devices[:500]:
                mac = str(item.get("mac") or "").upper().strip()
                if not mac or mac == "00:00:00:00:00:00":
                    continue
                row = session.query(Device).filter(Device.mac == mac).first()
                if row is None:
                    row = Device(
                        mac=mac,
                        ip=str(item.get("ip") or "0.0.0.0"),
                        first_seen=datetime.now(timezone.utc),
                        last_seen=datetime.now(timezone.utc),
                    )
                    session.add(row)
                for field in ("hostname", "alias", "vendor", "device_type", "status"):
                    val = str(item.get(field) or "").strip()
                    if val:
                        setattr(row, field, val[:255])
                restored += 1
        return restored

    try:
        count = await loop.run_in_executor(None, _do_restore)
        _push_ws_event(_snapshot_state())
        return {"ok": True, "restored": count}
    except Exception as exc:
        logger.error("Restore backup gagal: %s", exc)
        return {"ok": False, "error": str(exc)}


# ---------------------------------------------------------------------
# Interval scan
# ---------------------------------------------------------------------
class ScanIntervalSetting(BaseModel):
    interval: int  # detik (10-3600)


@app.post("/api/settings/scan")
async def api_set_scan_interval(payload: ScanIntervalSetting):
    """Atur interval pemindaian jaringan (detik)."""
    interval = max(10, min(3600, int(payload.interval)))
    _settings["scan_interval"] = interval
    _save_settings()
    return {"ok": True, "interval": interval}


# ---------------------------------------------------------------------
# Ekspor CSV daftar perangkat
# ---------------------------------------------------------------------
@app.get("/api/devices/export")
async def api_export_devices():
    """Unduh laporan CSV seluruh perangkat terdeteksi."""
    try:
        with db_mod.db_session() as session:
            rows = session.query(Device).order_by(Device.ip).all()
            # Ekstrak data di dalam session (hindari detached instance)
            records = [
                (
                    d.ip,
                    d.alias or "",
                    d.hostname or "",
                    d.vendor or "",
                    d.mac,
                    d.status or "",
                    d.last_seen.isoformat() if d.last_seen else "",
                )
                for d in rows
            ]

        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(
            ["IP Address", "Nama/Alias", "Hostname", "Vendor", "MAC Address", "Status", "Terakhir Aktif"]
        )
        writer.writerows(records)

        # utf-8-sig agar Excel membaca karakter Indonesia dengan benar
        return Response(
            content=output.getvalue().encode("utf-8-sig"),
            media_type="text/csv; charset=utf-8",
            headers={
                "Content-Disposition": "attachment; filename=netguard_devices.csv"
            },
        )
    except Exception as exc:
        logger.error("Ekspor CSV gagal: %s", exc)
        return {"ok": False, "error": str(exc)}


# ---------------------------------------------------------------------
# Simulasi peringatan (untuk menguji notifikasi WebSocket/Telegram)
# ---------------------------------------------------------------------
class TestAlert(BaseModel):
    title: str = "Peringatan Uji Coba"
    description: str = "Ini adalah peringatan simulasi untuk menguji sistem notifikasi NetGuard Monitor."
    severity: str = "warning"


@app.post("/api/test-alert")
async def api_test_alert(payload: TestAlert):
    """Kirim peringatan uji coba ke WebSocket & Telegram."""
    alert = {
        "kind": "test",
        "severity": payload.severity if payload.severity in ("info", "warning", "high", "critical") else "warning",
        "title": payload.title,
        "description": payload.description,
        "attacker_ip": "",
        "attacker_mac": "",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "extra": {"simulasi": True},
    }
    alert_id = _save_alert(alert)
    alert["id"] = alert_id
    _push_ws_event({"type": "alert", "alert": alert})
    if _notifier and _notifier.enabled:
        _notifier.alert_security(alert["title"], alert["description"], alert["severity"])
    return {"ok": True, "alert": alert}


# ---------------------------------------------------------------------
# WebSocket
# ---------------------------------------------------------------------
@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    """Endpoint WebSocket untuk streaming data real-time."""
    # Guard PIN untuk koneksi WS via tunnel eksternal
    h = websocket.headers
    tunneled = ("cf-connecting-ip" in h) or ("x-forwarded-for" in h)
    if tunneled:
        expected = _settings.get("dashboard_pin_hash") or ""
        pin = websocket.query_params.get("pin", "")
        if not expected or _hash_pin(pin) != expected:
            await websocket.close(code=4401)
            return
    await manager.connect(websocket)
    try:
        # Kirim snapshot awal segera setelah connect
        await websocket.send_text(json.dumps(_snapshot_state()))
        while True:
            # Tunggu pesan dari klien (ping/pong sederhana)
            data = await websocket.receive_text()
            if data == "ping":
                await websocket.send_text(json.dumps({"type": "pong"}))
    except WebSocketDisconnect:
        manager.disconnect(websocket)
    except Exception as exc:
        logger.debug("WebSocket error: %s", exc)
        manager.disconnect(websocket)


# ---------------------------------------------------------------------
# Static files (frontend)
# ---------------------------------------------------------------------
FRONTEND_DIR = config.FRONTEND_DIR
ICONS_DIR = FRONTEND_DIR / "icons"

if FRONTEND_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(FRONTEND_DIR)), name="static")

if ICONS_DIR.exists():
    app.mount("/icons", StaticFiles(directory=str(ICONS_DIR)), name="icons")


@app.get("/manifest.json")
async def serve_manifest():
    """Sajikan Web App Manifest (PWA)."""
    return FileResponse(str(FRONTEND_DIR / "manifest.json"), media_type="application/manifest+json")


@app.get("/sw.js")
async def serve_service_worker():
    """Sajikan Service Worker (PWA offline shell)."""
    return FileResponse(str(FRONTEND_DIR / "sw.js"), media_type="application/javascript")


if FRONTEND_DIR.exists():

    @app.get("/")
    async def serve_index():
        """Sajikan dashboard utama."""
        return FileResponse(str(FRONTEND_DIR / "index.html"))
else:
    @app.get("/")
    async def no_frontend():
        return {
            "message": "Frontend tidak ditemukan. Pastikan folder frontend/ ada.",
            "api_docs": "/docs",
        }
