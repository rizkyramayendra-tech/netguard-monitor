"""Pemindaian perangkat jaringan (Device Discovery).

Melakukan ARP scan pada subnet lokal untuk mendeteksi semua perangkat
aktif beserta alamat MAC dan vendor-nya. Perangkat yang belum pernah
tercatat sebelumnya ditandai sebagai "Perangkat Asing" (Unknown Device).

Catatan:
    - Linux : jalankan sebagai root (sudo) agar Scapy bisa mengirim
              paket ARP mentah.
    - Windows: jalankan sebagai Administrator dan pastikan Npcap
              (https://npcap.com) terinstal; Scapy memerlukan WinPcap/Npcap
              untuk pembuatan paket mentah.
"""

import ipaddress
import logging
import platform
import re
import socket
import struct
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from typing import Dict, List, Optional

from . import config

logger = logging.getLogger("netguard.scanner")

# ---------------------------------------------------------------------
# Deteksi subnet lokal
# ---------------------------------------------------------------------
def _local_ip() -> str:
    """Tebak alamat IP lokal mesin pada interface utama."""
    try:
        # Membuka socket UDP "palsu" untuk mengetahui IP keluar tanpa
        # benar-benar mengirim data apa pun.
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(("8.8.8.8", 80))
            return sock.getsockname()[0]
    except OSError:
        return "127.0.0.1"


def detect_subnet() -> str:
    """Tentukan subnet yang akan dipindai.

    Urutan prioritas:
        1. SCAN_SUBNET dari file .env
        2. Subnet /24 dari IP lokal
        3. Fallback ke 192.168.1.0/24
    """
    if config.SCAN_SUBNET:
        try:
            return str(ipaddress.ip_network(config.SCAN_SUBNET, strict=False))
        except ValueError:
            logger.warning("SCAN_SUBNET tidak valid: %s", config.SCAN_SUBNET)

    try:
        ip = ipaddress.ip_address(_local_ip())
        return str(ipaddress.ip_network(f"{ip}/24", strict=False))
    except ValueError:
        return "192.168.1.0/24"


# ---------------------------------------------------------------------
# Pencarian vendor MAC (OUI lookup)
# ---------------------------------------------------------------------
# Database vendor MAC besar (mac-vendor-lookup / IEEE OUI).
# Diinisialisasi di thread latar belakang agar tidak memblokir startup;
# sampai siap, fallback ke MANUFDB Scapy & kamus lokal tetap dipakai.
_MACVENDOR_LOCK = threading.Lock()
_MACVENDOR_LOOKUP = None  # callable(mac) -> str | None
_MACVENDOR_READY = False


def _init_macvendor_db() -> None:
    """Unduh/unduh-cache database vendor IEEE secara non-blocking."""
    global _MACVENDOR_LOOKUP, _MACVENDOR_READY

    def _worker() -> None:
        global _MACVENDOR_LOOKUP, _MACVENDOR_READY
        try:
            import mac_vendor_lookup as mvl  # type: ignore

            lookup = mvl.MacLookup()
            # Warm-up: picu unduhan & parse database vendor sekali saja
            try:
                lookup.lookup("3C:5A:B4:00:00:00")
            except Exception:
                pass
            with _MACVENDOR_LOCK:
                _MACVENDOR_LOOKUP = lambda mac: _safe_vendor_lookup(lookup, mac)
                _MACVENDOR_READY = True
            logger.info("Database vendor MAC (IEEE OUI) siap dimuat.")
        except Exception as exc:
            logger.info("mac-vendor-lookup tidak tersedia, pakai fallback: %s", exc)

    threading.Thread(target=_worker, name="netguard-vendor-db", daemon=True).start()


def _safe_vendor_lookup(lookup_obj, mac: str) -> Optional[str]:
    """Panggil lookup vendor dengan penanganan error aman."""
    try:
        vendor = lookup_obj.lookup(mac)
        return str(vendor).strip() if vendor else None
    except Exception:
        return None


_init_macvendor_db()


def _load_manuf_db():
    """Muat database OUI (MANUFDB) bawaan Scapy.

    Scapy >= 2.6 menyediakan `scapy.data.MANUFDB` (dict prefix OUI
    -> (nama_pendek, nama_lengkap)).
    """
    for module_name in ("scapy.data", "scapy.all"):
        try:
            module = __import__(module_name, fromlist=["MANUFDB", "manuf"])
            manuf = getattr(module, "MANUFDB", None) or getattr(module, "manuf", None)
            if manuf is not None:
                return manuf
        except Exception:
            continue
    return None


_MANUF = _load_manuf_db()


def mac_vendor(mac: str) -> str:
    """Cari nama vendor dari alamat MAC menggunakan database OUI Scapy.

    Mengembalikan "Vendor Tidak Diketahui" jika tidak ditemukan.
    """
    if not mac or mac == "00:00:00:00:00:00":
        return "Vendor Tidak Diketahui"

    normalized = mac.upper().replace("-", ":")
    oui_colon = ":".join(normalized.split(":")[:3])  # "AA:BB:CC"
    oui_hex = oui_colon.replace(":", "")             # "AABBCC"

    # Prioritas 1: database IEEE lengkap (mac-vendor-lookup)
    with _MACVENDOR_LOCK:
        mvl_lookup = _MACVENDOR_LOOKUP
    if mvl_lookup is not None:
        for candidate in (mac, oui_colon, oui_hex):
            vendor = mvl_lookup(candidate)
            if vendor:
                return vendor

    if _MANUF is not None:
        for key in (oui_colon, oui_hex, mac.upper()):
            try:
                info = _MANUF[key]
            except Exception:
                info = None
            if not info:
                continue
            # MANUFDB mengembalikan tuple (nama_pendek, nama_lengkap)
            if isinstance(info, (tuple, list)):
                return str(info[1] or info[0])
            return str(info)

    # Tabel vendor umum (fallback tanpa database Scapy)
    common = {
        "3C:5A:B4": "Google",
        "F0:9F:C2": "TP-Link",
        "B8:27:EB": "Raspberry Pi",
        "DC:A6:32": "Raspberry Pi",
        "00:50:56": "VMware",
        "08:00:27": "VirtualBox",
        "52:54:00": "QEMU/KVM",
        "A4:83:E7": "TP-Link",
        "28:6C:07": "Intel Corporate",
        "3C:D9:2B": "Intel Corporate",
    }
    return common.get(oui_colon, "Vendor Tidak Diketahui")


# ---------------------------------------------------------------------
# Ping Sweep + System ARP Cache (fallback tanpa Npcap/root)
# ---------------------------------------------------------------------
def _tcp_seed_once(ip: str, port: int = 80, timeout: float = 0.3) -> bool:
    """TCP connect cepat ke satu port — sekalian 'men-seed' tabel ARP
    kernel untuk IP target tanpa perlu spawn proses ping."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            return sock.connect_ex((ip, port)) == 0
    except OSError:
        return False


def _get_arp_table() -> Dict[str, str]:
    """Baca tabel ARP sistem operasi -> {ip: mac}.

    Mendukung format Windows (`arp -a`: "IP  mac  dynamic") dan
    Linux (`arp -a` / `ip neigh`: "host (ip) at mac [ether] on iface").
    """
    table: Dict[str, str] = {}
    try:
        out = subprocess.check_output(["arp", "-a"], text=True, timeout=8)
    except Exception:
        # Linux alternatif: ip neigh show
        try:
            out = subprocess.check_output(["ip", "neigh"], text=True, timeout=8)
        except Exception:
            return table

    ip_re = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3})")
    mac_re = re.compile(r"([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}")

    for line in out.splitlines():
        mac_match = mac_re.search(line)
        if not mac_match:
            continue
        mac = mac_match.group(0).replace("-", ":").upper()
        # Windows: IP ada di awal baris; Linux: IP di dalam kurung
        ip_match = ip_re.search(line)
        if ip_match:
            ip = ip_match.group(1)
            # Abaikan broadcast/multicast & MAC invalid
            if not ip.endswith(".255") and mac != "FF:FF:FF:FF:FF:FF":
                table[ip] = mac
    return table


# Cache fingerprint per MAC: hostname & vendor tidak berubah sering,
# jadi scan berikutnya nyaris instan untuk perangkat yang sama.
_FP_CACHE: Dict[str, Dict] = {}
_FP_TTL = 900.0  # detik
_FP_LOCK = threading.Lock()


def _fp_get(mac: str) -> Optional[Dict]:
    with _FP_LOCK:
        entry = _FP_CACHE.get((mac or "").upper())
        if entry and time.time() - entry.get("ts", 0) < _FP_TTL:
            return entry
        return None


def _fp_set(mac: str, hostname: str = "", vendor: str = "") -> None:
    mac = (mac or "").upper()
    if not mac or mac == "00:00:00:00:00:00":
        return
    with _FP_LOCK:
        if len(_FP_CACHE) > 500:
            _FP_CACHE.clear()
        _FP_CACHE[mac] = {
            "hostname": hostname or "",
            "vendor": vendor or "",
            "ts": time.time(),
        }


def ping_sweep_devices(subnet: str, max_hosts: int = 254) -> List[Dict]:
    """Ping sweep seluruh host subnet secara konkuren, lalu cocokkan
    dengan tabel ARP OS untuk mendapatkan alamat MAC.

    v13: pembacaan tabel ARP dilakukan SEBELUM & SESUDAH sweep — IP yang
    hanya merespons ARP (HP tidur yang memblokir ICMP) tetap terdeteksi
    (zero-miss). Hostname/vendor di-cache per MAC agar scan ulang cepat.
    """
    try:
        network = ipaddress.ip_network(subnet, strict=False)
    except ValueError:
        return []

    hosts = []
    for ip in network.hosts():
        hosts.append(str(ip))
        if len(hosts) >= max_hosts:
            break
    if not hosts:
        return []

    host_set = set(hosts)

    # Snapshot ARP sebelum sweep (perangkat tidur yang sudah dikenal)
    arp_pre = _get_arp_table()

    # Seed ARP super cepat: TCP connect ke port 80 untuk seluruh host
    # secara paralel (murni socket — tanpa spawn proses ping.exe).
    # Kernel tetap mengirim ARP request, sehingga host hidup mengisi
    # tabel ARP walau port 80 difilter; host mati tidak merespons.
    alive_set: set = set()
    workers = min(254, len(hosts))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(_tcp_seed_once, ip): ip for ip in hosts}
        for fut in as_completed(futures):
            ip = futures[fut]
            try:
                if fut.result():
                    alive_set.add(ip)
            except Exception:
                pass

    # Snapshot ARP sesudah seed: SEMUA entry subnet pada tabel ARP
    # dianggap hidup — TCP seed baru saja memicu ARP request, jadi
    # host yang memblokir ICMP/TCP (HP tidur) tetap terdeteksi.
    # Entry stale otomatis gugur saat cache ARP OS kedaluwarsa.
    arp_post = _get_arp_table()
    post_ips = {ip for ip in arp_post if ip in host_set}
    alive_set |= post_ips

    alive_ips = sorted(
        alive_set, key=lambda x: tuple(int(p) for p in x.split("."))
    )

    if not alive_ips:
        return []

    now = datetime.now(timezone.utc).isoformat()
    devices: List[Dict] = []
    for ip in sorted(alive_set, key=lambda x: tuple(int(p) for p in x.split("."))):
        mac = arp_post.get(ip) or arp_pre.get(ip, "00:00:00:00:00:00")
        cached = _fp_get(mac)
        # Hostname sengaja dikosongkan di sini — resolusi (NetBIOS/reverse
        # DNS) dilakukan paralel di enrich_devices agar scan tetap cepat.
        hostname = (cached or {}).get("hostname") or ""
        vendor = (cached or {}).get("vendor") or ""
        if not vendor or vendor == "Vendor Tidak Diketahui":
            vendor = mac_vendor(mac) if mac != "00:00:00:00:00:00:00" else "Vendor Tidak Diketahui"
        if mac != "00:00:00:00:00:00:00":
            _fp_set(mac, hostname, vendor)
        devices.append(
            {
                "ip": ip,
                "mac": mac,
                "hostname": hostname,
                "vendor": vendor,
                "last_seen": now,
            }
        )
    return devices


# ---------------------------------------------------------------------
# Deteksi Private MAC & Klasifikasi Perangkat
# ---------------------------------------------------------------------
def is_private_mac(mac: str) -> bool:
    """Deteksi MAC lokal-diadministrasikan (randomized MAC).

    Android & iOS modern menggunakan MAC acak dengan bit
    "locally administered" (0x02) pada oktet pertama — karakter hex
    kedua bernilai 2, 6, A, atau E.
    """
    try:
        first = int(mac.split(":")[0], 16)
        return bool(first & 0x02)
    except (ValueError, IndexError):
        return False


# ---------------------------------------------------------------------
# Klasifikasi multi-signal: hostname + vendor OUI + probing port
# ---------------------------------------------------------------------
# Tipe yang didukung (10 kategori + fallback)
DEVICE_TYPES = (
    "router", "repeater", "phone", "pc", "tv",
    "cctv", "printer", "console", "iot", "other",
)

# Pola hostname -> tipe (diperiksa berurutan, first-match)
_HOSTNAME_RULES = [
    ("cctv",    ("cam-", "cam_", "ipc-", "nvr", "dvr", "cctv")),
    ("printer", ("prn-", "print", "epson", "canon")),
    ("console", ("xbox", "ps4", "ps5", "playstation", "nintendo", "steam deck")),
    ("pc",      ("desktop-", "desk-", "pc-", "laptop", "notebook", "thinkpad",
                 "macbook", "imac", "win-", "window")),
    ("phone",   ("android-", "iphone", "ipad", "galaxy", "sm-", "redmi", "poco",
                 "oppo", "vivo", "realme", "infinix", "tecno", "honor", "pixel",
                 "oneplus", "mobile")),
    ("tv",      ("bravia", "mibox", "android tv", "smart tv", "tv-", "stb",
                 "mag ", "formuler", "roku", "firetv", "aft")),
    ("repeater",("repeater", "extender", "range-ext")),
    ("iot",     ("tuya", "sonoff", "shelly", "tasmota", "smart-plug", "smartbulb")),
]

# Kata kunci vendor OUI -> tipe (first-match, huruf kecil)
_VENDOR_RULES = [
    ("cctv",    ("hikvision", "dahua", "ezviz", "uniview", "axis communications",
                 "vivotek", "tiandy", "xm", "cp plus", "imou")),
    ("printer", ("epson", "canon", "brother", "lexmark", "kyocera", "ricoh",
                 "xerox", "okidata", "zebra", "hewlett", "hp inc", "teracopy")),
    ("console", ("microsoft", "sony interactive", "nintendo", "valve")),
    ("iot",     ("tuya", "espressif", "broadlink", "sonoff", "tasmota", "shelly",
                 "aqara", "signify", "hue ", "wemo", "kasa", "smartlife",
                 "lumi ", "imou", "gosund", "meross", "teckin")),
    # Vendor perangkat jaringan non-gateway -> kemungkinan repeater/AP
    ("repeater",("tp-link", "tenda", "totolink", "earda", "mikrotik",
                 "routerboard", "ubiquiti", "netgear", "d-link", "linksys", "mercusys",
                 "cudy", "keenetic", "huawei", "zte", "fiberhome", "draytek",
                 "zyxel", "asus", "netis", "toto link")),
]

# Port TCP yang di-probe untuk perangkat belum terklasifikasi
_PROBE_PORTS = (445, 135, 139, 554, 8008, 8009, 7000, 9100, 515, 631)
_PROBE_TIMEOUT = 0.5

# Port layanan MikroTik — di-probe pada latency check agar router/gateway
# terukur akurat (Winbox 8291, API 8728, DNS 53).
MIKROTIK_PORTS = (8291, 8728, 53)


def probe_mikrotik_ports(ip: str, timeout: float = 0.5) -> List[int]:
    """Cek port layanan MikroTik yang terbuka pada sebuah IP."""
    open_ports: List[int] = []
    with ThreadPoolExecutor(max_workers=len(MIKROTIK_PORTS)) as pool:
        futures = {pool.submit(_port_open, ip, p): p for p in MIKROTIK_PORTS}
        for fut in as_completed(futures):
            try:
                if fut.result():
                    open_ports.append(futures[fut])
            except Exception:
                pass
    return sorted(open_ports)


def _port_open(ip: str, port: int) -> bool:
    """Cek satu port TCP dengan timeout sangat singkat."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(_PROBE_TIMEOUT)
            return sock.connect_ex((ip, port)) == 0
    except OSError:
        return False


def _probe_ports(ip: str) -> set:
    """Probe semua port kandidat secara paralel -> set port terbuka."""
    open_ports: set = set()
    with ThreadPoolExecutor(max_workers=len(_PROBE_PORTS)) as pool:
        futures = {pool.submit(_port_open, ip, p): p for p in _PROBE_PORTS}
        for fut in as_completed(futures):
            if fut.result():
                open_ports.add(futures[fut])
    return open_ports


def _type_from_ports(open_ports) -> Optional[str]:
    """Petakan port terbuka ke tipe perangkat (prioritas tinggi->rendah)."""
    ports = set(open_ports or ())
    if ports & {9100, 515, 631}:      # JetDirect/IPP/LDP -> Printer
        return "printer"
    if 554 in ports:                  # RTSP -> CCTV
        return "cctv"
    if ports & {8008, 8009, 7000}:    # Chromecast/AirPlay -> Smart TV
        return "tv"
    if ports & {445, 135, 139}:       # SMB/RPC -> Windows PC
        return "pc"
    return None


def classify_device(
    ip: str,
    hostname: str,
    vendor: str = "",
    gateway_ip: Optional[str] = None,
    is_private: bool = False,
    open_ports=None,
) -> str:
    """Klasifikasikan tipe perangkat multi-signal.

    Urutan sinyal: gateway -> hostname -> port tinggi -> vendor OUI
    -> port umum -> Private MAC -> other.
    """
    if gateway_ip and ip == gateway_ip:
        return "router"

    h = (hostname or "").lower()
    for dtype, keywords in _HOSTNAME_RULES:
        if any(k in h for k in keywords):
            return dtype

    # Port dengan sinyal sangat khas dicek sebelum vendor
    ports = set(open_ports or ())
    if ports & {9100, 515, 631}:
        return "printer"
    if 554 in ports:
        return "cctv"

    v = (vendor or "").lower()
    for dtype, keywords in _VENDOR_RULES:
        if any(k in v for k in keywords):
            return dtype

    hinted = _type_from_ports(ports)
    if hinted:
        return hinted

    if is_private:
        return "phone"
    return "other"


def _probe_unclassified(devices: List[Dict], gateway_ip: Optional[str]) -> None:
    """Probe port TCP untuk perangkat yang masih 'other' (paralel).

    v14: dipertahankan untuk kompatibilitas — enrich_devices kini
    mem-probe semua kandidat di awal dan mengoper open_ports langsung
    ke classify_device, jadi fungsi ini tidak lagi dipanggil.
    """
    targets = [
        d for d in devices
        if d.get("device_type") == "other"
        and d.get("ip")
        and d.get("ip") != gateway_ip
        and d.get("mac") != "00:00:00:00:00:00"
        and not d.get("open_ports")
    ]
    if not targets:
        return

    workers = min(24, len(targets))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(_probe_ports, d["ip"]): d for d in targets}
        for fut in as_completed(futures):
            d = futures[fut]
            try:
                open_ports = fut.result()
            except Exception:
                continue
            if not open_ports:
                continue
            refined = _type_from_ports(open_ports)
            if refined:
                logger.debug("Port probe %s -> %s (%s)", d["ip"], refined, sorted(open_ports))
                d["device_type"] = refined
            d["open_ports"] = sorted(open_ports)


# ---------------------------------------------------------------------
# Pengukuran Latency Hybrid (TCP RTT + ICMP fallback)
# ---------------------------------------------------------------------
# Port umum yang merespons pada HP/router modern walau ICMP di-drop.
# 62078 = Apple (iOS lockdownd), 5555 = Android ADB, 8008/8009 = Cast,
# 5353 = mDNS, 9100 = printer, 445/135/139 = Windows, 80/443/22/8080 umum,
# 8291/8728/53 = MikroTik (Winbox/API/DNS).
_LATENCY_PORTS = (
    8291, 8728, 53,
    62078, 5555, 8008, 8009, 5353, 80, 443, 22, 8080, 445, 9100,
)
_TCP_PROBE_TIMEOUT = 0.55


def _tcp_probe_timed(ip: str, port: int, timeout: float = _TCP_PROBE_TIMEOUT) -> Optional[float]:
    """Connect TCP ke (ip,port), ukur RTT handshake dalam milidetik."""
    try:
        t0 = time.perf_counter()
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            if sock.connect_ex((ip, port)) == 0:
                return (time.perf_counter() - t0) * 1000.0
    except OSError:
        pass
    return None


def _icmp_quick_ping(ip: str, timeout_ms: int = 800) -> Optional[float]:
    """Ping 1 paket cepat via subprocess OS; return ms atau None."""
    try:
        if platform.system() == "Windows":
            cmd = ["ping", "-n", "1", "-w", str(timeout_ms), ip]
        else:
            cmd = ["ping", "-c", "1", "-W", str(max(1, timeout_ms // 1000)), ip]
        out = subprocess.run(cmd, capture_output=True, text=True,
                             timeout=2.5).stdout or ""
        m = re.search(r"time[=<](\d+(?:\.\d+)?)\s*ms", out)
        if m:
            return float(m.group(1))
        m = re.search(r"(?:min/avg/max|rtt)[^=]*=\s*[\d.]+/([\d.]+)/", out)
        if m:
            return float(m.group(1))
    except Exception:
        pass
    return None


def probe_device_latency(ip: str) -> Dict:
    """Ukur latency hybrid satu perangkat.

    Strategi: probe TCP paralel ke port umum (RTT handshake) — akurat
    untuk HP/router yang memblokir ICMP. Jika semua port gagal, fallback
    ke ping ICMP 1 paket. Return {"latency_ms": float|None,
    "open_ports": [int,...]}.
    """
    result: Dict = {"latency_ms": None, "open_ports": []}
    if not ip:
        return result

    rtts: Dict[int, float] = {}
    ports = list(_LATENCY_PORTS)
    workers = min(16, len(ports))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(_tcp_probe_timed, ip, p): p for p in ports}
        for fut in as_completed(futures):
            rtt = fut.result()
            if rtt is not None:
                rtts[futures[fut]] = rtt

    if rtts:
        result["latency_ms"] = round(min(rtts.values()), 1)
        result["open_ports"] = sorted(rtts.keys())
        return result

    # Semua port TCP gagal -> coba ICMP ping cepat
    icmp = _icmp_quick_ping(ip)
    if icmp is not None:
        result["latency_ms"] = round(icmp, 1)
    return result


# ---------------------------------------------------------------------
# Fingerprint OS / Brand Perangkat
# ---------------------------------------------------------------------
def fingerprint_device(
    device_type: str,
    hostname: str,
    vendor: str = "",
    open_ports=None,
    is_private: bool = False,
) -> str:
    """Tentukan label OS/brand perangkat (Bahasa Indonesia).

    Sinyal: port signature -> hostname -> vendor OUI -> device_type.
    """
    ports = set(open_ports or ())
    h = (hostname or "").lower()
    v = (vendor or "").lower()

    # --- Port signature sangat khas -----------------------------------
    if 62078 in ports:                       # Apple iOS device sync
        return "Perangkat Apple (iOS)"
    if 5555 in ports or h.startswith("android"):
        return "Perangkat Android"
    if ports & {445, 135, 139} or h.startswith(("desktop-", "laptop-", "desk-", "win-")):
        return "PC Windows"
    if "macbook" in h or "imac" in h or h.startswith("mac-"):
        return "Apple Mac (macOS)"

    # --- Hostname ------------------------------------------------------
    if "iphone" in h or "ipad" in h:
        return "Perangkat Apple (iOS)"
    if "android" in h or any(k in h for k in ("redmi", "poco", "galaxy s", "oppo", "vivo", "realme", "infinix", "tecno")):
        return "Perangkat Android"

    # --- Vendor + tipe -------------------------------------------------
    if "apple" in v and device_type == "phone":
        return "Perangkat Apple (iOS)"
    if device_type == "tv" and ("android" in h or ports & {8008, 8009}):
        return "Smart TV Android / Chromecast"
    if device_type == "tv":
        return "Smart TV / Streaming Box"

    labels = {
        "router": "Router / Gateway",
        "repeater": "WiFi Repeater / Access Point",
        "phone": "Smartphone / HP",
        "pc": "Laptop / PC",
        "cctv": "Kamera CCTV",
        "printer": "Printer",
        "console": "Konsol Game",
        "iot": "Perangkat Smart Home (IoT)",
    }
    if device_type in labels:
        return labels[device_type]
    if is_private:
        return "Smartphone (Private MAC)"
    return "Perangkat Lainnya"


# ---------------------------------------------------------------------
# Discovery nama perangkat: SSDP (UPnP) & mDNS
# ---------------------------------------------------------------------
_DISCOVERY_CACHE: Dict[str, tuple] = {}   # ip -> (nama, timestamp)
_DISCOVERY_TTL = 300                      # detik
_LAST_DISCOVERY = 0.0

# Service mDNS yang umum dipakai perangkat rumah
_MDNS_SERVICES = [
    "_googlecast._tcp.local",
    "_airplay._tcp.local",
    "_ipp._tcp.local",
    "_spotify-connect._tcp.local",
    "_raop._tcp.local",
    "_smb._tcp.local",
    "_device-info._tcp.local",
]


def _ssdp_discover(timeout: float = 1.6) -> Dict[str, str]:
    """Kirim SSDP M-SEARCH, ambil friendlyName dari deskripsi UPnP.

    Return {ip: nama_perangkat} untuk perangkat yang merespons.
    """
    result: Dict[str, str] = {}
    try:
        msg = (
            "M-SEARCH * HTTP/1.1\r\n"
            "HOST: 239.255.255.250:1900\r\n"
            'MAN: "ssdp:discover"\r\n'
            "MX: 2\r\n"
            "ST: ssdp:all\r\n\r\n"
        ).encode()
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        sock.settimeout(timeout)
        sock.sendto(msg, ("239.255.255.250", 1900))

        responders: Dict[str, str] = {}
        while True:
            try:
                data, addr = sock.recvfrom(4096)
            except socket.timeout:
                break
            text = data.decode("utf-8", errors="replace")
            headers = {}
            for line in text.splitlines()[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip().lower()] = v.strip()
            loc = headers.get("location", "")
            ip = addr[0]
            if loc and ip not in responders:
                responders[ip] = loc
        sock.close()

        if not responders:
            return result

        def _fetch(ip_url):
            ip, url = ip_url
            try:
                import urllib.request

                req = urllib.request.Request(url, headers={"User-Agent": "NetGuard/1.0"})
                xml = urllib.request.urlopen(req, timeout=1.5).read(65536).decode(
                    "utf-8", errors="replace"
                )
                m = re.search(r"<friendlyName>(.*?)</friendlyName>", xml, re.S | re.I)
                if m:
                    return ip, m.group(1).strip()
            except Exception:
                pass
            return ip, ""

        with ThreadPoolExecutor(max_workers=min(16, len(responders))) as pool:
            for fut in as_completed({pool.submit(_fetch, kv): kv for kv in responders.items()}):
                try:
                    ip, name = fut.result()
                    if name:
                        result[ip] = name
                except Exception:
                    pass
    except Exception as exc:
        logger.debug("SSDP discovery gagal: %s", exc)
    return result


def _dns_name(buf: bytes, off: int):
    """Dekode nama DNS (mendukung compression pointer). Return (nama, offset_baru)."""
    labels = []
    jumped = False
    end = off
    while off < len(buf):
        length = buf[off]
        if length == 0:
            off += 1
            if not jumped:
                end = off
            break
        if length & 0xC0 == 0xC0:
            if off + 1 >= len(buf):
                break
            ptr = ((length & 0x3F) << 8) | buf[off + 1]
            if not jumped:
                end = off + 2
            off = ptr
            jumped = True
            continue
        off += 1
        if off + length > len(buf):
            break
        labels.append(buf[off:off + length].decode("utf-8", errors="replace"))
        off += length
    return ".".join(labels), end


def _mdns_query_packet() -> bytes:
    """Bangun paket query mDNS PTR untuk semua service kandidat."""
    tid = 0x4E47  # 'NG'
    header = (
        tid.to_bytes(2, "big")
        + b"\x00\x00"                       # flags: standard query
        + len(_MDNS_SERVICES).to_bytes(2, "big")
        + b"\x00\x00\x00\x00\x00\x00"       # an/ns/ar = 0
    )
    questions = b""
    for svc in _MDNS_SERVICES:
        qname = b"".join(bytes([len(p)]) + p.encode() for p in svc.split(".")) + b"\x00"
        questions += qname + struct.pack(">HH", 12, 1)  # PTR, IN
    return header + questions


def _parse_mdns_response(data: bytes):
    """Parse respons mDNS -> (instance_names, {instance_fqdn: ip})."""
    if len(data) < 12:
        return [], {}
    try:
        _tid, _flags, qd, an, ns, ar = struct.unpack(">HHHHHH", data[:12])
    except struct.error:
        return [], {}
    off = 12
    # Lewati section pertanyaan
    for _ in range(qd):
        _, off = _dns_name(data, off)
        off += 4
    instance_ips: Dict[str, str] = {}
    ptr_instances: List[str] = []
    for _ in range(an + ns + ar):
        name, off = _dns_name(data, off)
        if off + 10 > len(data):
            break
        rtype, _rclass, _ttl, rdlen = struct.unpack(">HHIH", data[off:off + 10])
        off += 10
        rdata_off = off
        off += rdlen
        if rdata_off + rdlen > len(data):
            break
        if rtype == 12:  # PTR -> nama instance service
            inst, _ = _dns_name(data, rdata_off)
            if inst:
                ptr_instances.append(inst)
        elif rtype == 1 and rdlen == 4:  # A -> IP instance
            ip = ".".join(str(b) for b in data[rdata_off:rdata_off + 4])
            if name:
                instance_ips[name] = ip
    return ptr_instances, instance_ips


def _friendly_from_instance(fqdn: str) -> str:
    """'Nama TV._googlecast._tcp.local' -> 'Nama TV'."""
    for svc in _MDNS_SERVICES:
        suffix = "." + svc
        if fqdn.endswith(suffix):
            return fqdn[: -len(suffix)].strip()
    # Fallback: buang 3 label terakhir (_type._tcp.local)
    parts = fqdn.split(".")
    if len(parts) > 3:
        return ".".join(parts[:-3]).strip()
    return fqdn.strip()


def _mdns_discover(timeout: float = 1.8) -> Dict[str, str]:
    """Query mDNS multicast untuk menemukan nama perangkat.

    Return {ip: nama_perangkat} (mis. "BRAVIA-4K", "Living Room TV").
    """
    result: Dict[str, str] = {}
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
        sock.settimeout(0.5)
        sock.sendto(_mdns_query_packet(), ("224.0.0.251", 5353))

        instance_ips: Dict[str, str] = {}
        ptr_instances: List[str] = []
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                data, _addr = sock.recvfrom(9000)
            except socket.timeout:
                continue
            except OSError:
                break
            ptrs, ips = _parse_mdns_response(data)
            ptr_instances.extend(ptrs)
            instance_ips.update(ips)
        sock.close()

        for inst in ptr_instances:
            ip = instance_ips.get(inst)
            name = _friendly_from_instance(inst)
            if ip and name and ip not in result:
                result[ip] = name
    except Exception as exc:
        logger.debug("mDNS discovery gagal: %s", exc)
    return result


def _run_discovery() -> Dict[str, str]:
    """Jalankan SSDP + mDNS secara paralel -> {ip: nama}."""
    names: Dict[str, str] = {}
    with ThreadPoolExecutor(max_workers=2) as pool:
        f_ssdp = pool.submit(_ssdp_discover)
        f_mdns = pool.submit(_mdns_discover)
        for fut in (f_mdns, f_ssdp):  # mDNS prioritas (nama lebih rapi)
            try:
                names.update(fut.result())
            except Exception:
                pass
    return names


def _refresh_discovery_cache() -> None:
    """Worker latar belakang: segarkan cache nama SSDP/mDNS (non-blocking)."""
    global _DISCOVERY_CACHE
    try:
        discovered = _run_discovery()
        now = time.time()
        for ip, name in discovered.items():
            if name:
                with _FP_LOCK:
                    _DISCOVERY_CACHE[ip] = (name, now)
    except Exception as exc:
        logger.debug("Refresh discovery cache gagal: %s", exc)


def _apply_discovery_names(devices: List[Dict]) -> None:
    """Isi hostname kosong memakai hasil SSDP/mDNS (cache TTL, non-blocking).

    Refresh cache berjalan di thread latar belakang agar waktu scan
    tetap di bawah target 1.5 detik; nama hasil discovery baru
    dipakai pada siklus scan berikutnya.
    """
    global _LAST_DISCOVERY
    need = [d for d in devices if not d.get("hostname") and d.get("ip")]
    if not need:
        return

    now = time.time()
    if (now - _LAST_DISCOVERY) > _DISCOVERY_TTL:
        _LAST_DISCOVERY = now
        threading.Thread(
            target=_refresh_discovery_cache,
            name="netguard-discovery", daemon=True,
        ).start()

    with _FP_LOCK:
        cache_snapshot = dict(_DISCOVERY_CACHE)
    for d in need:
        cached = cache_snapshot.get(d["ip"])
        if cached and (now - cached[1]) < _DISCOVERY_TTL * 2 and not d.get("hostname"):
            d["hostname"] = cached[0]


# ---------------------------------------------------------------------
# Resolusi hostname paralel (reverse DNS + NetBIOS)
# ---------------------------------------------------------------------
def _nbtstat_name(ip: str) -> str:
    """Cari nama NetBIOS host via `nbtstat -A` (Windows saja)."""
    if platform.system() != "Windows":
        return ""
    try:
        out = subprocess.check_output(
            ["nbtstat", "-A", ip], text=True, stderr=subprocess.DEVNULL, timeout=1.5
        )
        # Baris tabel nama: "<00>  UNIQUE      Registered" -> nama di kolom pertama
        for line in out.splitlines():
            m = re.match(r"\s*([A-Za-z0-9][A-Za-z0-9_\- ]{0,14})\s+<00>\s+UNIQUE", line)
            if m:
                name = m.group(1).strip()
                if name and name.upper() not in ("WORKGROUP", "MSBROWSE"):
                    return name
    except Exception:
        pass
    return ""


def _run_bounded(fn, timeout: float, *args):
    """Jalankan fn di thread daemon dengan batas waktu — subprocess
    seperti nbtstat bisa mengabaikan timeout kill di Windows."""
    result: List = []

    def _work() -> None:
        try:
            result.append(fn(*args))
        except Exception:
            pass

    t = threading.Thread(target=_work, daemon=True)
    t.start()
    t.join(timeout=timeout)
    return result[0] if result else None


def _resolve_hostname_parallel(ip: str, current: str) -> str:
    """Perkaya hostname: pertahankan hasil lama, fallback ke NetBIOS
    dan reverse DNS secara PARALEL (batas waktu = yang terlambat)."""
    if current:
        return current
    with ThreadPoolExecutor(max_workers=2) as pool:
        f_nbt = pool.submit(_run_bounded, _nbtstat_name, 0.7, ip)
        f_dns = pool.submit(_resolve_hostname, ip)
        return f_nbt.result() or f_dns.result() or ""


def enrich_devices(devices: List[Dict], gateway_ip: Optional[str] = None) -> List[Dict]:
    """Perkaya setiap perangkat secara paralel:

    - hostname (NetBIOS/reverse DNS)
    - deteksi Private MAC (HP modern)
    - klasifikasi device_type (router/phone/pc/tv/other)
    - label vendor untuk Private MAC tanpa vendor dikenal
    """
    if not devices:
        return devices

    # Terapkan cache fingerprint per MAC (hostname/vendor stabil)
    for d in devices:
        mac = (d.get("mac") or "").upper()
        cached = _fp_get(mac)
        if not cached:
            continue
        if not d.get("hostname") and cached.get("hostname"):
            d["hostname"] = cached["hostname"]
        if (not d.get("vendor") or d.get("vendor") == "Vendor Tidak Diketahui") \
                and cached.get("vendor"):
            d["vendor"] = cached["vendor"]
        _fp_set(mac, d.get("hostname", ""), d.get("vendor", ""))

    workers = min(32, len(devices))
    # Probe port untuk SEMUA kandidat non-gateway berjalan PARALEL dengan
    # resolusi hostname — hasil port langsung dipakai classify_device
    # (satu tahap, bukan dua berturut-turut).
    probe_targets = [
        d for d in devices
        if d.get("ip") and d.get("ip") != gateway_ip
        and d.get("mac") not in ("", "00:00:00:00:00:00")
    ]
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {
            pool.submit(
                _resolve_hostname_parallel, d["ip"], d.get("hostname", "")
            ): d
            for d in devices
        }
        probe_futs = {
            pool.submit(_probe_ports, d["ip"]): d for d in probe_targets
        }
        for fut in as_completed(futures):
            d = futures[fut]
            try:
                d["hostname"] = fut.result()
            except Exception:
                pass
        for fut in as_completed(probe_futs):
            d = probe_futs[fut]
            try:
                ports = fut.result()
            except Exception:
                continue
            if ports:
                d["open_ports"] = sorted(ports)

    # Discovery nama via SSDP/mDNS untuk perangkat tanpa hostname
    try:
        _apply_discovery_names(devices)
    except Exception as exc:
        logger.debug("Apply discovery names gagal: %s", exc)

    for d in devices:
        mac = d.get("mac", "")
        private = is_private_mac(mac) if mac != "00:00:00:00:00:00" else False
        vendor = d.get("vendor", "")
        if private and vendor in ("", "Vendor Tidak Diketahui"):
            vendor = "Private MAC (Acak)"
        d["vendor"] = vendor
        d["is_private_mac"] = private
        d["device_type"] = classify_device(
            d["ip"],
            d.get("hostname", ""),
            vendor=vendor,
            gateway_ip=gateway_ip,
            is_private=private,
            open_ports=d.get("open_ports"),
        )

    return devices


# ---------------------------------------------------------------------
# ARP Scan utama
# ---------------------------------------------------------------------
def _warn_privileges() -> None:
    """Cetak peringatan jika tidak berjalan sebagai admin/root."""
    if not config.running_as_admin():
        if config.is_windows():
            logger.warning(
                "NetGuard berjalan TANPA hak Administrator. "
                "Pasang Npcap (https://npcap.com) dan jalankan ulang "
                "dengan 'Run as Administrator' agar ARP scan & IDS bekerja optimal."
            )
        else:
            logger.warning(
                "NetGuard berjalan TANPA hak root. "
                "Jalankan 'sudo python run.py' agar ARP scan & IDS bekerja optimal."
            )


def arp_scan(
    subnet: Optional[str] = None,
    timeout: int = 3,
    anomalies: Optional[List[Dict]] = None,
) -> List[Dict]:
    """Pindai jaringan dan kembalikan daftar perangkat.

    Strategi ganda:
        1. ARP scan Scapy (primer, akurat) — butuh Npcap/root.
        2. Ping sweep konkuren + tabel ARP OS (fallback andal di
           Windows tanpa Npcap). Hasil keduanya digabung berdasarkan IP.

    Setiap item berisi: ip, mac, hostname, vendor, last_seen.

    anomalies (opsional): list yang diisi deteksi keamanan seperti
    IP conflict (satu IP diklaim 2 MAC berbeda) selama pemindaian.
    """
    subnet = subnet or detect_subnet()
    _warn_privileges()

    devices: List[Dict] = []
    seen_ips = set()
    ip_macs: Dict[str, str] = {}  # ip -> mac (untuk deteksi IP conflict)
    now = datetime.now(timezone.utc).isoformat()
    scapy_ok = False

    def _note_ip_mac(ip: str, mac: str) -> None:
        """Catat klaim IP->MAC; laporkan konflik bila MAC berbeda."""
        prev = ip_macs.get(ip)
        if prev and prev != mac:
            if anomalies is not None:
                anomalies.append({
                    "type": "ip_conflict",
                    "ip": ip,
                    "macs": sorted({prev, mac}),
                    "detail": (
                        f"Konflik IP terdeteksi: {ip} diklaim oleh "
                        f"2 alamat MAC berbeda ({prev} vs {mac})."
                    ),
                })
                logger.warning("IP CONFLICT: %s -> %s vs %s", ip, prev, mac)
        else:
            ip_macs[ip] = mac

    # --- Metode 1 & 2 PARALEL ----------------------------------------
    # Scapy ARP scan dan ping-sweep TCP-seed berjalan konkuren di dua
    # thread — total waktu = max(keduanya), bukan jumlah. Hasil digabung
    # berdasarkan IP (Scapy diprioritaskan untuk entry yang sama).
    scapy_ok = False
    scapy_error: Optional[str] = None

    def _scapy_arp() -> List[Dict]:
        nonlocal scapy_ok, scapy_error
        try:
            from scapy.all import ARP, Ether, srp, conf
        except ImportError:
            logger.error("Scapy belum terinstal. Jalankan: pip install scapy")
            scapy_error = "scapy_missing"
            return []
        conf.verb = 0
        try:
            packet = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=subnet)
            # Timeout ketat agar total scan < 1.5 detik; host yang terlewat
            # tetap ditangkap oleh ping sweep + tabel ARP OS di bawah.
            answered, _unanswered = srp(packet, timeout=0.9, retry=0, verbose=0)
            scapy_ok = True
            out: List[Dict] = []
            for _sent, received in answered:
                ip = received.psrc
                mac = received.hwsrc.upper()
                _note_ip_mac(ip, mac)
                out.append(
                    {
                        "ip": ip,
                        "mac": mac,
                        "hostname": "",
                        "vendor": mac_vendor(mac),
                        "last_seen": now,
                    }
                )
            return out
        except PermissionError as exc:
            scapy_error = str(exc)
            logger.warning(
                "ARP scan Scapy ditolak (butuh Npcap/root): %s. "
                "Beralih ke ping sweep + ARP cache.",
                exc,
            )
        except Exception as exc:
            scapy_error = str(exc)
            logger.warning("ARP scan Scapy gagal: %s. Beralih ke ping sweep.", exc)
        return []

    def _sweep_arp() -> List[Dict]:
        try:
            return ping_sweep_devices(subnet)
        except Exception as exc:
            logger.error("Ping sweep gagal: %s", exc)
            return []

    _t0_scan = time.perf_counter()
    pool = ThreadPoolExecutor(max_workers=2)
    f_scapy = pool.submit(_scapy_arp)
    f_sweep = pool.submit(_sweep_arp)
    sweep_devices = f_sweep.result()
    # Sweep TCP-seed sudah mengisi tabel ARP OS dengan data setara Scapy.
    # Bila sweep sehat (>=3 perangkat), Scapy hanya diberi grace 0.25 dtk —
    # bila tidak, Scapy menjadi fallback utama dan ditunggu lebih lama.
    # Proses Scapy yang terlambat tetap selesai di background.
    _t_scan = time.perf_counter()
    _scapy_budget = 1.6 if len(sweep_devices) < 3 else 0.25
    try:
        scapy_devices = f_scapy.result(
            timeout=max(0.0, _scapy_budget - (_t_scan - _t0_scan))
        )
    except Exception:
        scapy_devices = []
        logger.debug("Scapy ARP timeout — hasil sweep sudah mencukupi.")
    pool.shutdown(wait=False)

    for dev in scapy_devices:
        if dev["ip"] not in seen_ips:
            devices.append(dev)
            seen_ips.add(dev["ip"])

    # --- Metode 2 hasil: Ping sweep + ARP cache OS --------------------
    # Selalu dijalankan sebagai pelengkap; jika Scapy gagal total,
    # metode ini tetap menjamin perangkat terdeteksi.
    added = 0
    for dev in sweep_devices:
        mac = (dev.get("mac") or "").upper()
        if mac and mac != "00:00:00:00:00:00":
            _note_ip_mac(dev["ip"], mac)
        if dev["ip"] in seen_ips:
            continue
        devices.append(dev)
        seen_ips.add(dev["ip"])
        added += 1
    if added:
        logger.info("Ping sweep menemukan %d perangkat tambahan", added)

    # --- Host lokal & gateway ----------------------------------------
    _merge_local_host(devices, now)

    # Beri label "Router/Gateway" pada perangkat gateway
    gw = detect_gateway()
    if gw:
        for dev in devices:
            if dev["ip"] == gw and not dev.get("hostname"):
                dev["hostname"] = "Router/Gateway"

    # Pastikan MAC host lokal terisi (bisa kosong jika ditemukan via ping sweep)
    local_ip = _local_ip()
    for dev in devices:
        if dev["ip"] == local_ip and dev.get("mac") in ("", "00:00:00:00:00:00"):
            dev["mac"] = _get_local_mac()
            if dev["mac"] != "00:00:00:00:00:00":
                dev["vendor"] = mac_vendor(dev["mac"])

    # Perkaya: hostname paralel, Private MAC, klasifikasi tipe perangkat
    try:
        devices = enrich_devices(devices, gateway_ip=gw)
    except Exception as exc:
        logger.warning("Enrich devices gagal: %s", exc)

    logger.info(
        "Scan %s selesai: %d perangkat (scapy=%s)", subnet, len(devices), scapy_ok
    )
    return devices


def local_identity() -> tuple:
    """Identitas mesin lokal: (ip, mac).

    Digunakan backend untuk menandai perangkat sendiri sebagai
    "Perangkat Utama (Server)" sehingga tidak pernah dianggap asing.
    """
    return (_local_ip(), _get_local_mac())


def _merge_local_host(devices: List[Dict], now: str) -> None:
    """Pastikan host lokal dan gateway ikut tercatat."""
    existing_ips = {d["ip"] for d in devices}

    local_ip = _local_ip()
    if local_ip not in existing_ips:
        try:
            mac = _get_local_mac()
        except Exception:
            mac = "00:00:00:00:00:00"
        devices.append(
            {
                "ip": local_ip,
                "mac": mac,
                "hostname": socket.gethostname(),
                "vendor": mac_vendor(mac) if mac != "00:00:00:00:00:00" else "Host Ini",
                "last_seen": now,
            }
        )

    gateway = detect_gateway()
    if gateway and gateway not in existing_ips:
        # Coba ambil MAC gateway dari cache ARP OS
        mac = _get_arp_cache_mac(gateway) or "00:00:00:00:00:00"
        devices.append(
            {
                "ip": gateway,
                "mac": mac,
                "hostname": "Router/Gateway",
                "vendor": mac_vendor(mac) if mac != "00:00:00:00:00:00" else "Router",
                "last_seen": now,
            }
        )


_LOCAL_MAC_CACHE: Optional[str] = None
_LOCAL_MAC_TRIED = False


def _get_local_mac() -> str:
    """Ambil MAC address interface utama (di-cache — lookup scapy lambat)."""
    global _LOCAL_MAC_CACHE, _LOCAL_MAC_TRIED
    if _LOCAL_MAC_TRIED:
        return _LOCAL_MAC_CACHE or "00:00:00:00:00:00"
    _LOCAL_MAC_TRIED = True
    try:
        from scapy.all import get_if_hwaddr, conf

        mac = get_if_hwaddr(conf.iface)
        if mac and mac != "00:00:00:00:00:00":
            _LOCAL_MAC_CACHE = mac.upper()
            return _LOCAL_MAC_CACHE
    except Exception:
        pass
    # Fallback: MAC node pertama yang dilaporkan OS (uuid.getnode)
    try:
        import uuid

        node = uuid.getnode()
        if node and (node >> 40) % 2 == 0:  # bukan multicast
            _LOCAL_MAC_CACHE = ":".join(
                f"{(node >> s) & 0xFF:02X}" for s in range(40, -1, -8)
            )
            return _LOCAL_MAC_CACHE
    except Exception:
        pass
    return "00:00:00:00:00:00"


def _resolve_hostname(ip: str) -> str:
    """Reverse DNS lookup dengan timeout ketat — gethostbyaddr tidak
    menerima parameter timeout sehingga dibatasi via thread."""
    result: List[str] = []

    def _lookup() -> None:
        try:
            result.append(socket.gethostbyaddr(ip)[0])
        except Exception:
            pass

    t = threading.Thread(target=_lookup, daemon=True)
    t.start()
    t.join(timeout=0.7)
    return result[0] if result else ""


# ---------------------------------------------------------------------
# Audit Keamanan Port per-Perangkat
# ---------------------------------------------------------------------
# Port umum yang diaudit + nama layanannya
AUDIT_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 80: "HTTP",
    443: "HTTPS", 445: "SMB", 3389: "RDP", 8080: "HTTP Alt",
}
_AUDIT_TIMEOUT = 0.6

# Port berisiko tinggi (protokol plaintext / remote access berbahaya)
_RISKY_PORTS = {21, 23, 3389, 445}
# Port yang perlu perhatian (remote access / layanan non-standar)
_ATTENTION_PORTS = {22, 8080}


def _tcp_open(ip: str, port: int, timeout: float = _AUDIT_TIMEOUT) -> bool:
    """Cek satu port TCP terbuka (non-blocking, timeout singkat)."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            return sock.connect_ex((ip, port)) == 0
    except OSError:
        return False


def audit_device_ports(ip: str) -> Dict:
    """Audit port keamanan umum pada sebuah IP.

    Mengembalikan dict: ok, ip, open_ports [{port, name}], closed_count,
    rating ("Aman"|"Perlu Perhatian"|"Berisiko Tinggi"|"Tidak Terjangkau"),
    advice (Bahasa Indonesia).
    """
    if not ip:
        return {"ok": False, "error": "Alamat IP tidak valid."}

    open_ports: List[int] = []
    workers = min(16, len(AUDIT_PORTS))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(_tcp_open, ip, p): p for p in AUDIT_PORTS}
        for fut in as_completed(futures):
            port = futures[fut]
            try:
                if fut.result():
                    open_ports.append(port)
            except Exception:
                pass
    open_ports.sort()

    if not open_ports:
        return {
            "ok": True,
            "ip": ip,
            "open_ports": [],
            "closed_count": len(AUDIT_PORTS),
            "rating": "Tidak Terjangkau",
            "advice": (
                "Tidak ada port umum yang merespons. Perangkat mungkin "
                "mati, memblokir probe, atau hanya menjalankan layanan "
                "non-standar. Coba cek secara manual bila diperlukan."
            ),
        }

    open_set = set(open_ports)
    if open_set & _RISKY_PORTS:
        rating = "Berisiko Tinggi"
        advice = (
            "Port berisiko tinggi terbuka (FTP/Telnet/RDP/SMB). Protokol "
            "ini rentan terhadap penyadapan & eksploitasi. Nonaktifkan "
            "layanan yang tidak diperlukan dan gunakan SSH/HTTPS."
        )
    elif open_set & _ATTENTION_PORTS or len(open_ports) > 4:
        rating = "Perlu Perhatian"
        advice = (
            "Layanan remote atau port non-standar terbuka. Pastikan "
            "layanan ini memang diperlukan, lindungi dengan kata sandi "
            "kuat, dan batasi akses hanya dari jaringan tepercaya."
        )
    else:
        rating = "Aman"
        advice = (
            "Hanya port umum yang terbuka (HTTP/HTTPS/dll). Tidak ada "
            "layanan berisiko terdeteksi. Pertahankan pembaruan firmware "
            "secara berkala."
        )

    return {
        "ok": True,
        "ip": ip,
        "open_ports": [{"port": p, "name": AUDIT_PORTS[p]} for p in open_ports],
        "closed_count": len(AUDIT_PORTS) - len(open_ports),
        "rating": rating,
        "advice": advice,
    }


# ---------------------------------------------------------------------
# Deteksi Gateway
# ---------------------------------------------------------------------
_GW_CACHE: Dict[str, object] = {"ip": None, "ts": 0.0}
_GW_TTL = 20.0  # detik — gateway praktis tidak berubah antar-scan


def detect_gateway() -> Optional[str]:
    """Deteksi alamat IP default gateway secara otomatis (cache 20 dtk)."""
    if config.GATEWAY_IP:
        return config.GATEWAY_IP
    now = time.time()
    if _GW_CACHE["ip"] and now - float(_GW_CACHE["ts"]) < _GW_TTL:
        return _GW_CACHE["ip"]  # type: ignore[return-value]

    system = platform.system()

    try:
        if system == "Windows":
            out = subprocess.check_output(
                ["route", "print", "0.0.0.0"],
                text=True,
                stderr=subprocess.DEVNULL,
                timeout=5,
            )
            for line in out.splitlines():
                parts = line.split()
                # Baris rute default: Network Destination 0.0.0.0 ...
                if parts and parts[0] == "0.0.0.0" and len(parts) >= 3:
                    gateway = parts[2]
                    if gateway.count(".") == 3:
                        _GW_CACHE["ip"] = gateway
                        _GW_CACHE["ts"] = time.time()
                        return gateway
        else:
            out = subprocess.check_output(
                ["ip", "route"], text=True, stderr=subprocess.DEVNULL, timeout=5
            )
            for line in out.splitlines():
                if line.startswith("default"):
                    parts = line.split()
                    for i, tok in enumerate(parts):
                        if tok == "via" and i + 1 < len(parts):
                            _GW_CACHE["ip"] = parts[i + 1]
                            _GW_CACHE["ts"] = time.time()
                            return parts[i + 1]
    except Exception as exc:
        logger.debug("Gagal deteksi gateway: %s", exc)

    return None


def _get_arp_cache_mac(ip: str) -> Optional[str]:
    """Ambil MAC dari tabel ARP sistem operasi (fallback ringan)."""
    try:
        if platform.system() == "Windows":
            out = subprocess.check_output(["arp", "-a"], text=True, timeout=5)
            for line in out.splitlines():
                parts = line.split()
                for i, p in enumerate(parts):
                    if p == ip and i + 1 < len(parts):
                        cand = parts[i + 1]
                        # Format MAC bisa "aa:bb:cc:dd:ee:ff" atau "aa-bb-cc-dd-ee-ff"
                        if cand.count(":") == 5 or cand.count("-") == 5:
                            return cand.replace("-", ":").upper()
        else:
            out = subprocess.check_output(["ip", "neigh", "show", ip], text=True, timeout=5)
            parts = out.split()
            for i, p in enumerate(parts):
                if p == "lladdr" and i + 1 < len(parts):
                    return parts[i + 1].upper()
    except Exception:
        pass
    return None


def normalize_identity_name(name: str) -> str:
    """Normalisasi hostname untuk pencocokan identitas (Smart Identity).

    DHCP/mDNS/NetBIOS kadang mengubah kapitalisasi, spasi, atau sufiks
    domain ("HP-ANDI.local" -> "hp-andi").
    """
    name = (name or "").strip().lower()
    for suffix in (".local", ".lan", ".home"):
        if name.endswith(suffix):
            name = name[: -len(suffix)]
    return re.sub(r"[^a-z0-9\-]+", "-", name).strip("-")


# Nama hostname generik bawaan OS/DHCP — TIDAK boleh dipakai untuk
# Smart Identity Continuity karena terlalu umum (banyak perangkat
# berbeda bisa berbagi nama yang sama -> warisan trust palsu).
_GENERIC_IDENTITY_NAMES = {
    "", "localhost", "unknown", "unknown-device", "device", "android",
    "iphone", "ipad", "ipod", "phone", "mobile", "windows", "desktop",
    "android-tv", "bravia", "stb", "smart-tv", "tv", "camera", "ipc",
    "gateway", "router", "access-point", "repeater",
}
_GENERIC_IDENTITY_RE = re.compile(
    r"^(android|iphone|ipad|ipod)[-_]?[0-9a-f]{4,}$"
)


def _is_generic_identity_name(key: str) -> bool:
    """True bila nama ternormalisasi terlalu generik untuk identitas."""
    return key in _GENERIC_IDENTITY_NAMES or bool(_GENERIC_IDENTITY_RE.match(key))


def _match_known_identity(
    hostname: str, alias: str, known_hosts: Dict[str, Dict]
) -> Optional[Dict]:
    """Cari perangkat dikenal (is_known=1) berdasarkan hostname/alias.

    Dipakai agar HP yang merotasi MAC acak tetap mewarisi status
    dipercaya & alias kustom pemiliknya. Nama generik bawaan OS
    (mis. "iPhone", "android-1a2b3c") ditolak agar tidak ada warisan
    trust palsu antar perangkat berbeda.
    """
    for candidate in (hostname, alias):
        key = normalize_identity_name(candidate)
        if key and not _is_generic_identity_name(key) and key in known_hosts:
            return known_hosts[key]
    return None


def scan_and_classify(
    known_macs: Dict[str, str],
    known_hosts: Optional[Dict[str, Dict]] = None,
) -> Dict[str, List[Dict]]:
    """Pindai jaringan lalu klasifikasikan perangkat.

    known_macs : kamus {mac_address: device_id} yang sudah dikenal sistem.
    known_hosts: kamus {hostname ternormalisasi: info perangkat is_known=1}
                 untuk Smart Identity Continuity (MAC rotasi).

    Mengembalikan {"known": [...], "unknown": [...]} di mana setiap item
    sudah memiliki kunci 'is_new' dan 'status' berbahasa Indonesia.
    """
    import time as _time

    _t0 = _time.perf_counter()
    anomalies: List[Dict] = []
    devices = arp_scan(anomalies=anomalies)
    known_list: List[Dict] = []
    unknown_list: List[Dict] = []

    for dev in devices:
        mac = dev["mac"]
        is_new = mac not in known_macs
        entry = dict(dev)

        # Smart Identity Continuity: MAC baru tapi hostname cocok dengan
        # perangkat is_known=1 -> warisi status & alias tepercaya.
        identity_match = None
        if is_new and known_hosts:
            identity_match = _match_known_identity(
                dev.get("hostname", ""), "", known_hosts
            )
            if identity_match is None:
                identity_match = _match_known_identity("", dev.get("alias", ""), known_hosts)
        if identity_match:
            is_new = False
            entry["identity_match"] = identity_match
            dev["identity_match"] = identity_match  # propagasi ke list "all"

        entry["is_new"] = is_new
        entry["status"] = "Perangkat Asing" if is_new else "Perangkat Dikenal"
        if is_new:
            unknown_list.append(entry)
        else:
            known_list.append(entry)

    logger.info(
        "scan_and_classify: %d perangkat dalam %.2fs",
        len(devices), _time.perf_counter() - _t0,
    )
    return {
        "known": known_list,
        "unknown": unknown_list,
        "all": devices,
        "anomalies": anomalies,
    }
