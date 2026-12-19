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
import socket
import subprocess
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
    """Lakukan ARP scan pada subnet dan kembalikan daftar perangkat.

    Setiap item berisi: ip, mac, hostname, vendor, last_seen.
    """
    subnet = subnet or detect_subnet()
    _warn_privileges()

    try:
        from scapy.all import ARP, Ether, srp, conf
    except ImportError:
        logger.error("Scapy belum terinstal. Jalankan: pip install scapy")
        return []

    # Scapy kadang mencetak banner/noise; matikan verbosity
    conf.verb = 0

    answered = []
    try:
        # Ether()/ARP() request broadcast pada seluruh subnet
        packet = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=subnet)
        answered, _unanswered = srp(packet, timeout=timeout, retry=1, verbose=0)
    except PermissionError as exc:
        logger.error(
            "Izin ditolak saat ARP scan: %s. "
            "Di Windows pasang Npcap & jalankan sebagai Administrator; "
            "di Linux jalankan dengan sudo.",
            exc,
        )
    except Exception as exc:
        logger.error("Gagal melakukan ARP scan pada %s: %s", subnet, exc)

    devices: List[Dict] = []
    now = datetime.now(timezone.utc).isoformat()

    for _sent, received in answered:
        ip = received.psrc
        mac = received.hwsrc.upper()
        hostname = _resolve_hostname(ip)

        devices.append(
            {
                "ip": ip,
                "mac": mac,
                "hostname": hostname,
                "vendor": mac_vendor(mac),
                "last_seen": now,
            }
        )

    # Tambahkan gateway dan host lokal jika belum muncul di hasil scan
    # (misalnya karena device tidak merespons ARP broadcast)
    _merge_local_host(devices, now)

    logger.info("ARP scan %s menemukan %d perangkat", subnet, len(devices))
    return devices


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

        return get_if_hwaddr(conf.iface).upper()
    except Exception:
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
