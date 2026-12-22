"""Kontrol router: MikroTik RouterOS API, SSH info & mode router universal.

Mode yang didukung (v14):
    1. Router Standar / Universal — brand apapun (TP-Link, Huawei, ZTE,
       FiberHome, Asus, OpenWrt, Ubiquiti, ISP). Tidak ada API publik,
       jadi blokir bersifat panduan manual via halaman admin router.
    2. MikroTik RouterOS — API TCP (default 8728/8729) untuk rule
       firewall drop otomatis + info SSH (port 22).

Blokir hanya boleh berjalan saat ada sesi router terverifikasi yang
cocok dengan gateway aktif (lihat router_control.session_status).
"""

import hashlib
import json
import logging
import socket
import time
from pathlib import Path
from typing import Dict, List, Optional, Tuple

logger = logging.getLogger("netguard.router")

DEFAULT_API_PORT = 8728
_TIMEOUT = 6.0

# Port manajemen yang di-probe saat auto-deteksi router
_MANAGE_PORTS = (8728, 8729, 22, 80, 443, 8291)
_PORT_NAMES = {
    8728: "MikroTik API", 8729: "MikroTik API-SSL", 22: "SSH",
    80: "Web Admin (HTTP)", 443: "Web Admin (HTTPS)", 8291: "Winbox",
}

# Brand router universal untuk Mode Universal Multi-Router
ROUTER_BRANDS = {
    "auto": "Auto-Deteksi",
    "tp-link": "TP-Link",
    "huawei": "Huawei",
    "zte": "ZTE",
    "fiberhome": "FiberHome",
    "asus": "ASUS",
    "openwrt": "OpenWrt",
    "ubiquiti": "Ubiquiti",
    "isp": "Router ISP / Umum",
}

# Petunjuk blokir manual per brand (Mode Universal — tanpa API)
_BRAND_BLOCK_GUIDE = {
    "tp-link": "Buka http://{ip} > Advanced > Security > Access Control > IP & MAC Binding, atau akses Control > HomeCare > Parental Controls untuk blokir per perangkat.",
    "huawei": "Buka http://{ip} > Advanced Settings > WLAN Settings > MAC Filter, atau Security > Access Control untuk memblokir MAC.",
    "zte": "Buka http://{ip} > Network > WLAN > MAC Filter / Access Control untuk memblokir perangkat.",
    "fiberhome": "Buka http://{ip} > Network > WLAN > Wireless MAC Filter untuk memblokir perangkat.",
    "asus": "Buka http://{ip} > Advanced Settings > Wireless > Wireless MAC Filter, set ke Enable.",
    "openwrt": "Buka http://{ip} > Network > Wireless > Wireless MAC Filter (luci) atau edit /etc/config/wireless.",
    "ubiquiti": "Buka UniFi Controller > Clients > pilih perangkat > Block (pengaturan blokir ada di controller, bukan halaman router).",
    "isp": "Buka halaman admin router (http://{ip} atau gateway dari label modem) > cari menu MAC Filter / Access Control / Parent Control.",
    "auto": "Buka http://{ip} > cari menu MAC Filter / Access Control / Parent Control / Device Blocklist di firmware router Anda.",
}


def _probe_tcp(ip: str, port: int, timeout: float = 0.6) -> bool:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            return sock.connect_ex((ip, port)) == 0
    except OSError:
        return False


def detect_gateway_info() -> Dict:
    """Deteksi gateway aktif + MAC vendor + port manajemen terbuka.

    Dipakai endpoint /api/router/detect — zero-config, tanpa input user.
    """
    out: Dict = {"ok": False, "gateway_ip": "", "gateway_mac": "", "ports": []}
    try:
        from agent import scanner as _scanner

        gw = _scanner.detect_gateway() or ""
        if not gw:
            return out
        out["gateway_ip"] = gw
        try:
            out["gateway_mac"] = (_scanner._get_arp_cache_mac(gw) or "").upper()
        except Exception:
            out["gateway_mac"] = ""
        try:
            out["gateway_vendor"] = _scanner.mac_vendor(out["gateway_mac"]) \
                if out["gateway_mac"] else ""
        except Exception:
            out["gateway_vendor"] = ""
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=len(_MANAGE_PORTS)) as pool:
            open_flags = list(pool.map(lambda p: _probe_tcp(gw, p), _MANAGE_PORTS))
        out["ports"] = [
            {"port": p, "name": _PORT_NAMES[p], "open": ok}
            for p, ok in zip(_MANAGE_PORTS, open_flags)
        ]
        open_ports = {p["port"] for p in out["ports"] if p["open"]}
        if 8728 in open_ports or 8729 in open_ports:
            out["suggested_mode"] = "mikrotik"
        elif open_ports & {22, 80, 443, 8291}:
            out["suggested_mode"] = "universal"
        else:
            out["suggested_mode"] = "universal"
        out["ok"] = True
    except Exception as exc:
        logger.warning("Deteksi router gagal: %s", exc)
        out["error"] = str(exc)
    return out


def _profile_key(gateway_ip: str, gateway_mac: str = "") -> str:
    """Kunci profil router multi-lokasi: gateway_ip + 3 oktet pertama MAC."""
    mac_part = (gateway_mac or "").upper().replace(":", "")[:6]
    return f"{gateway_ip}|{mac_part}"


def load_profile(settings: dict, gateway_ip: str = "", gateway_mac: str = "") -> Optional[Dict]:
    """Ambil profil router tersimpan untuk gateway aktif (multi-lokasi)."""
    profiles = settings.get("router_profiles") or {}
    if not isinstance(profiles, dict):
        return None
    key = _profile_key(gateway_ip, gateway_mac)
    prof = profiles.get(key)
    if prof:
        return dict(prof)
    # Fallback: profil lama (single) jika gateway cocok atau belum ada profil
    if settings.get("router_ip") == gateway_ip and gateway_ip:
        return {
            "mode": settings.get("router_mode", "standard"),
            "brand": settings.get("router_brand", "auto"),
            "url": settings.get("router_url", ""),
            "ip": settings.get("router_ip", ""),
            "port": settings.get("router_api_port", DEFAULT_API_PORT),
            "username": settings.get("router_username", ""),
            "password": settings.get("router_password", ""),
        }
    return None


def save_profile(settings: dict, gateway_ip: str, gateway_mac: str, profile: Dict) -> str:
    """Simpan/update profil router untuk lokasi gateway ini."""
    profiles = settings.setdefault("router_profiles", {})
    if not isinstance(profiles, dict):
        profiles = {}
        settings["router_profiles"] = profiles
    key = _profile_key(gateway_ip, gateway_mac)
    profiles[key] = dict(profile)
    return key


def active_gateway(settings: dict) -> Tuple[str, str]:
    """(gateway_ip, gateway_mac) dari scan terakhir / deteksi live."""
    gw_ip = ""
    gw_mac = ""
    try:
        from agent import scanner as _scanner
        gw_ip = _scanner.detect_gateway() or ""
        if gw_ip:
            gw_mac = (_scanner._get_arp_cache_mac(gw_ip) or "").upper()
    except Exception:
        pass
    if not gw_ip:
        gw_ip = (settings.get("router_ip") or "").strip()
    return gw_ip, gw_mac


# ---------------------------------------------------------------------
# Sesi router terverifikasi (wajib untuk blokir/unblokir — anti-lockout)
# ---------------------------------------------------------------------
_SESSION_TTL = 30 * 60  # sesi verifikasi berlaku 30 menit
_router_session: Dict = {"verified": False, "mode": "", "brand": "",
                         "gateway_ip": "", "gateway_mac": "",
                         "identity": "", "verified_at": 0.0}


def session_status(settings: dict) -> Dict:
    """Status sesi router terverifikasi untuk guard blokir."""
    gw_ip, gw_mac = active_gateway(settings)
    sess = dict(_router_session)
    fresh = (time.time() - sess.get("verified_at", 0)) < _SESSION_TTL
    sess["verified"] = bool(sess.get("verified") and fresh)
    sess["gateway_ip"] = gw_ip
    sess["gateway_mac"] = gw_mac
    sess["active_mode"] = settings.get("router_mode", "standard")
    return sess


def verify_session(settings: dict) -> Dict:
    """Verifikasi login nyata ke router sesuai mode aktif.

    - mikrotik: uji login API RouterOS sungguhan.
    - universal: tidak ada API publik — verifikasi = kredensial/alamat
      admin tersimpan + gateway terdeteksi (panduan manual tetap jalan).
    """
    gw_ip, gw_mac = active_gateway(settings)
    mode = settings.get("router_mode", "standard")
    result: Dict = {"ok": False, "mode": mode, "gateway_ip": gw_ip,
                    "gateway_mac": gw_mac, "identity": "", "message": ""}

    if mode == "mikrotik":
        res = test_connection(settings)
        if not res.get("ok"):
            result["message"] = res.get("message", "Login RouterOS gagal.")
            _router_session.update({"verified": False, "verified_at": 0})
            return result
        _router_session.update({
            "verified": True, "mode": "mikrotik",
            "brand": "mikrotik",
            "gateway_ip": gw_ip, "gateway_mac": gw_mac,
            "identity": res.get("identity", ""),
            "verified_at": time.time(),
        })
        result.update({"ok": True, "identity": res.get("identity", ""),
                       "message": res.get("message", "Sesi terverifikasi.")})
        return result

    # Mode universal: tidak ada API — anggap terverifikasi bila ada
    # URL/IP admin yang bisa dibuka (user tetap harus login manual).
    admin_ip = (settings.get("router_ip") or gw_ip or "").strip()
    if not admin_ip:
        result["message"] = "Gateway tidak terdeteksi — periksa koneksi LAN."
        _router_session.update({"verified": False, "verified_at": 0})
        return result
    result.update({
        "ok": True,
        "identity": f"{ROUTER_BRANDS.get(settings.get('router_brand','auto'), 'Router')} @ {admin_ip}",
        "message": (
            "Sesi router universal aktif. Blokir dilakukan manual via "
            "halaman admin router (panduan per-brand tersedia)."
        ),
    })
    _router_session.update({
        "verified": True, "mode": "universal",
        "brand": settings.get("router_brand", "auto"),
        "gateway_ip": gw_ip, "gateway_mac": gw_mac,
        "identity": result["identity"],
        "verified_at": time.time(),
    })
    return result


def block_allowed(settings: dict, target_ip: str) -> Tuple[bool, str]:
    """Guard anti-lockout: boleh blokir hanya via sesi router terverifikasi.

    Return (allowed, alasan_ditolak).
    """
    sess = session_status(settings)
    if not sess.get("verified"):
        return False, (
            "Fitur blokir terkunci: silakan masuk dan hubungkan ke Router "
            "terlebih dahulu di Pengaturan Router."
        )
    # Larang keras memblokir host sendiri atau gateway
    protected = set()
    try:
        from agent import scanner as _scanner
        protected.add(_scanner._local_ip())
        protected.add(_scanner.detect_gateway() or "")
    except Exception:
        pass
    protected.add((settings.get("router_ip") or "").strip())
    protected.discard("")
    if target_ip in protected:
        return False, (
            f"Tidak dapat memblokir {target_ip}: alamat ini adalah host "
            "monitor atau gateway router (anti-lockout)."
        )
    return True, ""


def universal_block_guide(settings: dict, ip: str, mac: str = "") -> Dict:
    """Panduan blokir manual untuk Mode Universal (tanpa API router)."""
    gw_ip, _ = active_gateway(settings)
    admin_ip = (settings.get("router_ip") or gw_ip or "").strip() or "<ip-router>"
    brand = settings.get("router_brand", "auto")
    steps = _BRAND_BLOCK_GUIDE.get(brand, _BRAND_BLOCK_GUIDE["auto"]).format(ip=admin_ip)
    mac_line = f"MAC target: <code>{mac}</code> — " if mac else ""
    return {
        "ok": True,
        "mode": "universal_manual",
        "ip": ip,
        "mac": mac,
        "router_url": (settings.get("router_url") or f"http://{admin_ip}"),
        "message": (
            f"Mode Universal tidak memiliki API blokir otomatis.\n\n"
            f"{mac_line}Langkah:\n1. Buka {settings.get('router_url') or f'http://{admin_ip}'}\n"
            f"2. {steps}\n"
            "3. Simpan perubahan, lalu verifikasi perangkat kehilangan koneksi."
        ),
    }


# ---------------------------------------------------------------------
# Encoding protokol RouterOS API
# ---------------------------------------------------------------------
def _encode_length(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    if n < 0x4000:
        return ((0x8000 | n) >> 8).to_bytes(1, "big") + ((0x8000 | n) & 0xFF).to_bytes(1, "big")
    if n < 0x200000:
        v = 0xC00000 | n
        return v.to_bytes(3, "big")
    v = 0xE0000000 | n
    return v.to_bytes(4, "big")


def _encode_word(word: str) -> bytes:
    data = word.encode("utf-8")
    return _encode_length(len(data)) + data


def _encode_sentence(words: List[str]) -> bytes:
    return b"".join(_encode_word(w) for w in words) + b"\x00"


def _read_exact(sock_file, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock_file.read(n - len(buf))
        if not chunk:
            raise ConnectionError("Koneksi API RouterOS terputus")
        buf += chunk
    return buf


def _decode_length(sock_file) -> int:
    b1 = _read_exact(sock_file, 1)[0]
    if b1 & 0x80 == 0:
        return b1
    if b1 & 0xC0 == 0x80:
        b2 = _read_exact(sock_file, 1)[0]
        return ((b1 & 0x3F) << 8) | b2
    if b1 & 0xE0 == 0xC0:
        rest = _read_exact(sock_file, 2)
        return ((b1 & 0x1F) << 16) | (rest[0] << 8) | rest[1]
    rest = _read_exact(sock_file, 3)
    return ((b1 & 0x0F) << 24) | (rest[0] << 16) | (rest[1] << 8) | rest[2]


def _recv_sentence(sock_file) -> List[str]:
    """Baca satu sentence (daftar word) hingga empty word."""
    words: List[str] = []
    while True:
        length = _decode_length(sock_file)
        if length == 0:
            return words
        data = _read_exact(sock_file, length)
        words.append(data.decode("utf-8", errors="replace"))


class RouterOSClient:
    """Klien API RouterOS minimal (login + perintah dasar)."""

    def __init__(self, host: str, port: int = DEFAULT_API_PORT, timeout: float = _TIMEOUT):
        self.host = host
        self.port = int(port)
        self.timeout = timeout
        self._sock = None
        self._file = None

    def __enter__(self):
        self.connect()
        return self

    def __exit__(self, *exc):
        self.close()

    def connect(self) -> None:
        self._sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
        self._sock.settimeout(self.timeout)
        self._file = self._sock.makefile("rb")

    def close(self) -> None:
        try:
            if self._file:
                self._file.close()
        except Exception:
            pass
        try:
            if self._sock:
                self._sock.close()
        except Exception:
            pass
        self._file = self._sock = None

    def _send(self, words: List[str]) -> None:
        self._sock.sendall(_encode_sentence(words))

    def _read_reply(self) -> List[List[str]]:
        """Baca balasan sampai !done / !trap / !fatal."""
        replies: List[List[str]] = []
        while True:
            sentence = _recv_sentence(self._file)
            if not sentence:
                continue
            tag = sentence[0]
            if tag in ("!done", "!trap", "!fatal"):
                replies.append(sentence)
                return replies
            replies.append(sentence)

    def login(self, username: str, password: str) -> Tuple[bool, str]:
        """Login ke RouterOS (mendukung API modern & legacy challenge)."""
        self._send(["/login", f"=name={username}", f"=password={password}"])
        replies = self._read_reply()

        # Cek !trap (login gagal langsung)
        for r in replies:
            if r[0] == "!trap":
                msg = next((w.split("=", 1)[1] for w in r if w.startswith("=message=")), "Login ditolak")
                return False, msg

        # Legacy challenge-response (RouterOS < 6.43)
        for r in replies:
            if r[0] == "!ret":
                challenge = next((w.split("=", 1)[1] for w in r if w.startswith("=ret=")), "")
                if challenge:
                    try:
                        chal_bytes = bytes.fromhex(challenge)
                    except ValueError:
                        return False, "Format challenge tidak valid"
                    resp = hashlib.md5(b"\x00" + password.encode() + chal_bytes).hexdigest()
                    self._send(["/login", f"=name={username}", f"=response={resp}"])
                    replies2 = self._read_reply()
                    for r2 in replies2:
                        if r2[0] == "!trap":
                            msg = next((w.split("=", 1)[1] for w in r2 if w.startswith("=message=")), "Login ditolak")
                            return False, msg
                    return True, "Login berhasil (legacy)"

        return True, "Login berhasil"

    def run(self, words: List[str]) -> Tuple[bool, List[List[str]], str]:
        """Kirim perintah API; return (ok, replies, error_message)."""
        self._send(words)
        replies = self._read_reply()
        for r in replies:
            if r[0] == "!trap":
                msg = next((w.split("=", 1)[1] for w in r if w.startswith("=message=")), "Perintah gagal")
                return False, replies, msg
            if r[0] == "!fatal":
                msg = next((w.split("=", 1)[1] for w in r if w.startswith("=message=")), "Kesalahan fatal API")
                return False, replies, msg
        return True, replies, ""


# ---------------------------------------------------------------------
# Fungsi tingkat tinggi (dipakai backend)
# ---------------------------------------------------------------------
def _credentials(settings: dict) -> Tuple[str, int, str, str]:
    return (
        settings.get("router_ip", "").strip(),
        int(settings.get("router_api_port") or DEFAULT_API_PORT),
        settings.get("router_username", "").strip(),
        settings.get("router_password", ""),
    )


def mikrotik_configured(settings: dict) -> bool:
    """True jika mode MikroTik aktif dan kredensial lengkap."""
    return (
        settings.get("router_mode") == "mikrotik"
        and bool(settings.get("router_ip", "").strip())
        and bool(settings.get("router_username", "").strip())
        and bool(settings.get("router_password", ""))
    )


def test_connection(settings: dict) -> dict:
    """Uji koneksi & login ke RouterOS. Return dict ok/message."""
    host, port, user, pwd = _credentials(settings)
    if not host or not user or not pwd:
        return {"ok": False, "message": "Lengkapi IP Router, Username, dan Password MikroTik."}
    try:
        with RouterOSClient(host, port) as client:
            ok, msg = client.login(user, pwd)
            if not ok:
                return {"ok": False, "message": f"Login gagal: {msg}"}
            # Verifikasi identitas router
            ok2, replies, err = client.run(["/system/identity/print"])
            identity = ""
            if ok2:
                for r in replies:
                    for w in r:
                        if w.startswith("=name="):
                            identity = w.split("=", 1)[1]
            return {
                "ok": True,
                "message": f"Koneksi berhasil! Router: {identity or host}",
                "identity": identity,
            }
    except (OSError, ConnectionError, TimeoutError) as exc:
        return {"ok": False, "message": f"Tidak dapat terhubung ke {host}:{port} — {exc}"}
    except Exception as exc:
        logger.error("Tes koneksi MikroTik error: %s", exc)
        return {"ok": False, "message": f"Error: {exc}"}


def _find_block_rules(client: RouterOSClient, ip: str, mac: str = "") -> List[str]:
    """Kumpulkan .id semua rule firewall 'NetGuard Block' untuk ip/mac.

    Pencocokan longgar berdasarkan komentar menjamin SEMUA rule yang
    cocok dihapus saat unblock (termasuk varian lama tanpa MAC).
    """
    rule_ids: List[str] = []
    for comment in (
        f"NetGuard Block {ip}" + (f" ({mac})" if mac else ""),
        f"NetGuard Block {ip}",
    ):
        ok, replies, _ = client.run(["/ip/firewall/filter/print", f"?comment={comment}"])
        if not ok:
            continue
        for r in replies:
            rid = next((w.split("=", 1)[1] for w in r if w.startswith("=.id=")), "")
            if rid and rid not in rule_ids:
                rule_ids.append(rid)
    return rule_ids


def _verify_block_rule(client: RouterOSClient, ip: str, mac: str = "",
                       wait: float = 2.0) -> bool:
    """Verifikasi pasca-blok: pastikan rule firewall benar-benar aktif.

    Poll selama `wait` detik (interval 0.5s) — RouterOS kadang butuh
    sesaat untuk mengaktifkan rule baru.
    """
    import time as _time

    deadline = _time.time() + wait
    while True:
        if _find_block_rules(client, ip, mac):
            return True
        if _time.time() >= deadline:
            return False
        _time.sleep(0.5)


def block_device(settings: dict, ip: str, mac: str = "") -> dict:
    """Tambahkan firewall drop rule untuk IP+MAC perangkat via RouterOS API."""
    host, port, user, pwd = _credentials(settings)
    if not host or not user or not pwd:
        return {"ok": False, "message": "Kredensial MikroTik belum lengkap."}
    if not ip:
        return {"ok": False, "message": "IP perangkat tidak diketahui."}

    comment = f"NetGuard Block {ip}" + (f" ({mac})" if mac else "")
    try:
        with RouterOSClient(host, port) as client:
            ok, msg = client.login(user, pwd)
            if not ok:
                return {"ok": False, "message": f"Login gagal: {msg}"}

            # Cek apakah rule sudah ada (anti-duplikat)
            if _find_block_rules(client, ip, mac):
                return {"ok": True, "message": f"Perangkat {ip} sudah diblokir sebelumnya.", "already": True}

            # Hybrid match: src-address (IP) + src-mac-address (MAC) —
            # rule hanya menjatuhkan paket yang cocok keduanya.
            rule_words = [
                "/ip/firewall/filter/add",
                "=chain=forward",
                f"=src-address={ip}",
                "=action=drop",
                f"=comment={comment}",
            ]
            if mac:
                rule_words.append(f"=src-mac-address={mac}")

            ok_add, _replies, err = client.run(rule_words)
            if not ok_add:
                return {"ok": False, "message": f"Gagal menambah rule blokir: {err}"}

            # Verifikasi 2 detik pasca-tambah rule
            if not _verify_block_rule(client, ip, mac, wait=2.0):
                return {
                    "ok": False,
                    "message": f"Rule blokir untuk {ip} tidak terverifikasi aktif di router.",
                }
            return {
                "ok": True,
                "message": f"Perangkat {ip} berhasil diblokir di router MikroTik (rule firewall drop aktif, terverifikasi).",
            }
    except (OSError, ConnectionError, TimeoutError) as exc:
        return {"ok": False, "message": f"Tidak dapat terhubung ke router {host}:{port} — {exc}"}
    except Exception as exc:
        logger.error("Block device via MikroTik error: %s", exc)
        return {"ok": False, "message": f"Error: {exc}"}


def unblock_device(settings: dict, ip: str, mac: str = "") -> dict:
    """Hapus firewall drop rule 'NetGuard Block <ip>' via RouterOS API."""
    host, port, user, pwd = _credentials(settings)
    if not host or not user or not pwd:
        return {"ok": False, "message": "Kredensial MikroTik belum lengkap."}
    if not ip:
        return {"ok": False, "message": "IP perangkat tidak diketahui."}

    try:
        with RouterOSClient(host, port) as client:
            ok, msg = client.login(user, pwd)
            if not ok:
                return {"ok": False, "message": f"Login gagal: {msg}"}

            # Hapus SEMUA rule yang cocok (MAC+IP / IP saja / varian lama)
            rule_ids = _find_block_rules(client, ip, mac)

            if not rule_ids:
                return {"ok": True, "already": True,
                        "message": f"Tidak ada rule blokir aktif untuk {ip}."}

            for rid in rule_ids:
                ok_del, _r, err = client.run(["/ip/firewall/filter/remove", f"=.id={rid}"])
                if not ok_del:
                    return {"ok": False,
                            "message": f"Gagal menghapus rule {rid}: {err}"}
            return {
                "ok": True,
                "message": f"Blokir untuk {ip} dibuka — rule firewall dihapus dari MikroTik.",
            }
    except (OSError, ConnectionError, TimeoutError) as exc:
        return {"ok": False, "message": f"Tidak dapat terhubung ke router {host}:{port} — {exc}"}
    except Exception as exc:
        logger.error("Unblock device via MikroTik error: %s", exc)
        return {"ok": False, "message": f"Error: {exc}"}


def unblock_hint(settings: dict) -> str:
    """Petunjuk membuka blokir manual via API (untuk masa depan)."""
    return "Blokir dibuat via rule firewall 'chain=forward action=drop'. Hapus rule dengan comment 'NetGuard Block <ip>' di /ip firewall filter."
