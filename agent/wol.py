"""Wake-on-LAN (WoL) - Pengiriman Magic Packet.

Mengirim paket ajaib WoL standar (6x 0xFF + MAC diulang 16 kali)
via UDP ke port 9 (dan 7) pada alamat broadcast subnet, untuk
membangunkan perangkat yang mendukung WoL (PC, laptop, TV, dll).
"""

import logging
import socket
from typing import Optional, Tuple

logger = logging.getLogger("netguard.wol")


def _broadcast_addresses(local_ip: str) -> list:
    """Tentukan alamat broadcast yang mungkin untuk subnet lokal."""
    addrs = ["255.255.255.255", "<broadcast>"]
    try:
        parts = local_ip.split(".")
        if len(parts) == 4:
            addrs.append(f"{parts[0]}.{parts[1]}.{parts[2]}.255")
    except Exception:
        pass
    return addrs


def send_wol(mac: str, local_ip: Optional[str] = None, port: int = 9) -> Tuple[bool, str]:
    """Kirim Magic Packet WoL ke MAC address target.

    Mengembalikan (sukses, pesan) dalam Bahasa Indonesia.
    """
    mac = (mac or "").strip().upper().replace("-", ":")
    parts = mac.split(":")
    if len(parts) != 6:
        return False, "Format MAC address tidak valid."
    try:
        mac_bytes = bytes(int(p, 16) for p in parts)
    except ValueError:
        return False, "Format MAC address tidak valid."

    if mac_bytes == b"\x00" * 6:
        return False, "MAC address tidak diketahui untuk perangkat ini."

    # Magic packet: 6x 0xFF + MAC diulang 16 kali (102 byte)
    packet = b"\xff" * 6 + mac_bytes * 16

    if not local_ip:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.connect(("8.8.8.8", 80))
                local_ip = s.getsockname()[0]
        except OSError:
            local_ip = "192.168.1.10"

    sent = 0
    errors = []
    for bcast in _broadcast_addresses(local_ip):
        for p in (port, 7):  # port 9 standar, 7 fallback umum
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
                    sock.sendto(packet, (bcast, p))
                    sent += 1
            except OSError as exc:
                errors.append(str(exc))

    if sent == 0:
        return False, f"Gagal mengirim paket WoL: {'; '.join(errors[:2])}"

    logger.info("WoL magic packet terkirim ke %s (%d broadcast)", mac, sent)
    return True, f"Packet WoL terkirim ke {mac}. Pastikan perangkat target mendukung Wake-on-LAN dan BIOS/WiFi-nya aktif."
