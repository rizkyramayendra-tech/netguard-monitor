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
import subprocess
import threading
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
def _ping_once(ip: str, timeout_ms: int = 500) -> bool:
    """Ping satu host; kembalikan True jika merespons."""
    if platform.system() == "Windows":
        cmd = ["ping", "-n", "1", "-w", str(timeout_ms), ip]
    else:
        cmd = ["ping", "-c", "1", "-W", "1", ip]
    try:
        proc = subprocess.run(
            cmd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=3,
        )
        return proc.returncode == 0
    except Exception:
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


def ping_sweep_devices(subnet: str, max_hosts: int = 254) -> List[Dict]:
    """Ping sweep seluruh host subnet secara konkuren, lalu cocokkan
    dengan tabel ARP OS untuk mendapatkan alamat MAC.

    Metode ini andal di Windows biasa tanpa Npcap/Administrator.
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

    alive_ips: List[str] = []
    workers = min(128, len(hosts))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(_ping_once, ip): ip for ip in hosts}
        for fut in as_completed(futures):
            ip = futures[fut]
            try:
                if fut.result():
                    alive_ips.append(ip)
            except Exception:
                pass

    if not alive_ips:
        return []

    # Beri ARP cache sedikit waktu untuk terisi, lalu baca tabel
    arp_table = _get_arp_table()

    now = datetime.now(timezone.utc).isoformat()
    devices: List[Dict] = []
    for ip in sorted(alive_ips, key=lambda x: tuple(int(p) for p in x.split("."))):
        mac = arp_table.get(ip, "00:00:00:00:00:00")
        devices.append(
            {
                "ip": ip,
                "mac": mac,
                "hostname": _resolve_hostname(ip),
                "vendor": mac_vendor(mac) if mac != "00:00:00:00:00:00" else "Vendor Tidak Diketahui",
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


def classify_device(
    ip: str,
    hostname: str,
    gateway_ip: Optional[str] = None,
    is_private: bool = False,
) -> str:
    """Klasifikasikan tipe perangkat: router|phone|pc|tv|other."""
    if gateway_ip and ip == gateway_ip:
        return "router"
    h = (hostname or "").lower()
    if is_private or any(k in h for k in ("android", "iphone", "ipad", "phone", "mobile")):
        return "phone"
    if any(k in h for k in ("tv", "samsung", "lg webos", "webos", "bravia", "roku", "fire tv", "android tv")):
        return "tv"
    if any(k in h for k in ("desktop", "laptop", "notebook", "pc-", "windows", "thinkpad", "macbook", "imac")):
        return "pc"
    return "other"


# ---------------------------------------------------------------------
# Resolusi hostname paralel (reverse DNS + NetBIOS)
# ---------------------------------------------------------------------
def _nbtstat_name(ip: str) -> str:
    """Cari nama NetBIOS host via `nbtstat -A` (Windows saja)."""
    if platform.system() != "Windows":
        return ""
    try:
        out = subprocess.check_output(
            ["nbtstat", "-A", ip], text=True, stderr=subprocess.DEVNULL, timeout=4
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


def _resolve_hostname_parallel(ip: str, current: str) -> str:
    """Perkaya hostname: pertahankan hasil lama, fallback ke NetBIOS."""
    if current:
        return current
    # Coba NetBIOS dulu (cepat di LAN Windows), lalu reverse DNS
    name = _nbtstat_name(ip)
    if name:
        return name
    return _resolve_hostname(ip)


def enrich_devices(devices: List[Dict], gateway_ip: Optional[str] = None) -> List[Dict]:
    """Perkaya setiap perangkat secara paralel:

    - hostname (NetBIOS/reverse DNS)
    - deteksi Private MAC (HP modern)
    - klasifikasi device_type (router/phone/pc/tv/other)
    - label vendor untuk Private MAC tanpa vendor dikenal
    """
    if not devices:
        return devices

    workers = min(32, len(devices))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {
            pool.submit(
                _resolve_hostname_parallel, d["ip"], d.get("hostname", "")
            ): d
            for d in devices
        }
        for fut in as_completed(futures):
            d = futures[fut]
            try:
                d["hostname"] = fut.result()
            except Exception:
                pass

    for d in devices:
        mac = d.get("mac", "")
        private = is_private_mac(mac) if mac != "00:00:00:00:00:00" else False
        vendor = d.get("vendor", "")
        if private and vendor in ("", "Vendor Tidak Diketahui"):
            vendor = "Perangkat Mobile (Private MAC)"
        d["vendor"] = vendor
        d["is_private_mac"] = private
        d["device_type"] = classify_device(
            d["ip"], d.get("hostname", ""), gateway_ip=gateway_ip, is_private=private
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


def arp_scan(subnet: Optional[str] = None, timeout: int = 3) -> List[Dict]:
    """Pindai jaringan dan kembalikan daftar perangkat.

    Strategi ganda:
        1. ARP scan Scapy (primer, akurat) — butuh Npcap/root.
        2. Ping sweep konkuren + tabel ARP OS (fallback andal di
           Windows tanpa Npcap). Hasil keduanya digabung berdasarkan IP.

    Setiap item berisi: ip, mac, hostname, vendor, last_seen.
    """
    subnet = subnet or detect_subnet()
    _warn_privileges()

    devices: List[Dict] = []
    seen_ips = set()
    now = datetime.now(timezone.utc).isoformat()
    scapy_ok = False

    # --- Metode 1: ARP scan Scapy ------------------------------------
    try:
        from scapy.all import ARP, Ether, srp, conf
    except ImportError:
        logger.error("Scapy belum terinstal. Jalankan: pip install scapy")
    else:
        conf.verb = 0
        try:
            packet = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=subnet)
            answered, _unanswered = srp(packet, timeout=timeout, retry=1, verbose=0)
            scapy_ok = True
            for _sent, received in answered:
                ip = received.psrc
                mac = received.hwsrc.upper()
                devices.append(
                    {
                        "ip": ip,
                        "mac": mac,
                        "hostname": _resolve_hostname(ip),
                        "vendor": mac_vendor(mac),
                        "last_seen": now,
                    }
                )
                seen_ips.add(ip)
        except PermissionError as exc:
            logger.warning(
                "ARP scan Scapy ditolak (butuh Npcap/root): %s. "
                "Beralih ke ping sweep + ARP cache.",
                exc,
            )
        except Exception as exc:
            logger.warning("ARP scan Scapy gagal: %s. Beralih ke ping sweep.", exc)

    # --- Metode 2: Ping sweep + ARP cache OS --------------------------
    # Selalu dijalankan sebagai pelengkap; jika Scapy gagal total,
    # metode ini tetap menjamin perangkat terdeteksi.
    try:
        sweep = ping_sweep_devices(subnet)
        added = 0
        for dev in sweep:
            if dev["ip"] in seen_ips:
                continue
            devices.append(dev)
            seen_ips.add(dev["ip"])
            added += 1
        if added:
            logger.info("Ping sweep menemukan %d perangkat tambahan", added)
    except Exception as exc:
        logger.error("Ping sweep gagal: %s", exc)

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


def _get_local_mac() -> str:
    """Ambil MAC address interface utama."""
    try:
        from scapy.all import get_if_hwaddr, conf

        mac = get_if_hwaddr(conf.iface)
        if mac and mac != "00:00:00:00:00:00":
            return mac.upper()
    except Exception:
        pass
    # Fallback: MAC node pertama yang dilaporkan OS (uuid.getnode)
    try:
        import uuid

        node = uuid.getnode()
        if node and (node >> 40) % 2 == 0:  # bukan multicast
            return ":".join(f"{(node >> s) & 0xFF:02X}" for s in range(40, -1, -8))
    except Exception:
        pass
    return "00:00:00:00:00:00"


def _resolve_hostname(ip: str) -> str:
    """Reverse DNS lookup ringan dengan timeout singkat."""
    try:
        return socket.gethostbyaddr(ip)[0]
    except (socket.herror, socket.gaierror, OSError):
        return ""


# ---------------------------------------------------------------------
# Deteksi Gateway
# ---------------------------------------------------------------------
def detect_gateway() -> Optional[str]:
    """Deteksi alamat IP default gateway secara otomatis."""
    if config.GATEWAY_IP:
        return config.GATEWAY_IP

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


def scan_and_classify(known_macs: Dict[str, str]) -> Dict[str, List[Dict]]:
    """Pindai jaringan lalu klasifikasikan perangkat.

    known_macs : kamus {mac_address: device_id} yang sudah dikenal sistem.
    Mengembalikan {"known": [...], "unknown": [...]} di mana setiap item
    sudah memiliki kunci 'is_new' dan 'status' berbahasa Indonesia.
    """
    devices = arp_scan()
    known_list: List[Dict] = []
    unknown_list: List[Dict] = []

    for dev in devices:
        mac = dev["mac"]
        is_new = mac not in known_macs
        entry = dict(dev)
        entry["is_new"] = is_new
        entry["status"] = "Perangkat Asing" if is_new else "Perangkat Dikenal"
        if is_new:
            unknown_list.append(entry)
        else:
            known_list.append(entry)

    return {"known": known_list, "unknown": unknown_list, "all": devices}
