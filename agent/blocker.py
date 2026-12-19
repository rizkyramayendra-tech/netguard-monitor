"""BlockerManager — mesin blokir/perangkat 1-klik untuk NetGuard Monitor.

Dua mode blokir (dipicu manual oleh pengguna):

    Mode A — MikroTik RouterOS API (ditangani backend via router_control).
    Mode B — Isolasi ARP aktif di LAN: thread latar belakang yang terus
             mengirim balasan ARP palsu ke perangkat target sehingga
             cache ARP-nya menganggap IP gateway dimiliki MAC kita.
             Paket keluar dari target dibuang -> internet terputus,
             sementara aplikasi tetap berjalan. Berhenti otomatis saat
             unblock / shutdown.

Mode B memerlukan hak Administrator/root + Scapy/Npcap. Jika tidak
tersedia, pemanggil harus fallback ke mode bantuan router standar.
"""

import logging
import threading
import time
from dataclasses import dataclass, field
from typing import Dict, Optional

logger = logging.getLogger("netguard.blocker")

_ARP_INTERVAL = 2.0        # detik antar balasan ARP palsu
_MAX_SEND_ERRORS = 15      # berhenti worker setelah sekian kegagalan kirim


@dataclass
class _BlockEntry:
    ip: str
    mac: str
    gateway_ip: str
    mode: str = "arp"
    stop: threading.Event = field(default_factory=threading.Event)
    thread: Optional[threading.Thread] = None
    errors: int = 0
    active: bool = True


class BlockerManager:
    """Mengelola blokir ARP isolation secara thread-safe."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._blocks: Dict[str, _BlockEntry] = {}  # key: "ip|mac"
        self._our_mac: Optional[str] = None
        self._iface = None

    # -----------------------------------------------------------------
    # Kemampuan
    # ------------------------------------------------------------------
    @staticmethod
    def arp_available() -> bool:
        """True jika Scapy tersedia dan privilege mencukupi untuk kirim paket."""
        try:
            from scapy.all import conf, sendp  # noqa: F401
            import agent.config as _cfg
            return bool(_cfg.running_as_admin())
        except Exception:
            return False

    def _ensure_identity(self) -> bool:
        """Siapkan MAC & interface lokal untuk spoofing ARP."""
        if self._our_mac:
            return True
        try:
            from scapy.all import conf, get_if_hwaddr
            self._iface = conf.iface
            mac = get_if_hwaddr(self._iface)
            if mac and mac != "00:00:00:00:00:00":
                self._our_mac = mac.upper()
                return True
        except Exception as exc:
            logger.debug("Gagal ambil identitas interface: %s", exc)
        try:
            from agent.scanner import _get_local_mac
            mac = _get_local_mac()
            if mac and mac != "00:00:00:00:00:00":
                self._our_mac = mac
                return True
        except Exception:
            pass
        return False

    # -----------------------------------------------------------------
    # API publik
    # -----------------------------------------------------------------
    def block(self, ip: str, mac: str, gateway_ip: str) -> Dict:
        """Mulai isolasi ARP untuk (ip, mac). Return dict status."""
        if not ip or not gateway_ip:
            return {"ok": False, "mode": "arp",
                    "error": "IP target atau gateway tidak diketahui."}
        if not self._ensure_identity():
            return {"ok": False, "mode": "arp",
                    "error": "Identitas MAC lokal tidak dapat ditentukan."}

        key = f"{ip}|{(mac or '').upper()}"
        with self._lock:
            existing = self._blocks.get(key)
            if existing and existing.active:
                return {"ok": True, "mode": "arp", "already": True,
                        "message": f"Perangkat {ip} sudah diblokir (Isolasi ARP aktif)."}

            entry = _BlockEntry(ip=ip, mac=(mac or "").upper(), gateway_ip=gateway_ip)
            entry.thread = threading.Thread(
                target=self._worker, args=(entry,),
                name=f"netguard-block-{ip}", daemon=True,
            )
            self._blocks[key] = entry
            entry.thread.start()

        logger.info("Isolasi ARP dimulai untuk %s (MAC %s) via gateway %s",
                    ip, mac, gateway_ip)
        return {
            "ok": True,
            "mode": "arp",
            "message": (
                f"Perangkat {ip} diblokir via Isolasi ARP — akses internet "
                "terputus selama aplikasi berjalan."
            ),
        }

    def unblock(self, ip: str, mac: str = "") -> Dict:
        """Hentikan isolasi ARP untuk (ip, mac)."""
        with self._lock:
            keys = [k for k in self._blocks
                    if k.startswith(f"{ip}|") and (not mac or k.endswith(mac.upper()))]
            if not keys:
                # coba cocokkan hanya by IP
                keys = [k for k in self._blocks if k.startswith(f"{ip}|")]
            entries = [self._blocks.pop(k) for k in keys]

        if not entries:
            return {"ok": False, "mode": "arp",
                    "error": f"Perangkat {ip} tidak dalam daftar blokir aktif."}

        for e in entries:
            e.stop.set()
            e.active = False
        logger.info("Isolasi ARP dihentikan untuk %s", ip)
        return {"ok": True, "mode": "arp",
                "message": f"Blokir untuk {ip} dibuka. Perangkat dapat kembali online."}

    def is_blocked(self, ip: str, mac: str = "") -> bool:
        """Cek apakah (ip,mac) sedang diblokir via Mode B."""
        with self._lock:
            for k, e in self._blocks.items():
                if e.active and e.ip == ip and (not mac or e.mac == mac.upper()):
                    return True
        return False

    def active_blocks(self) -> list:
        """Daftar blokir aktif: [{ip, mac, mode}]."""
        with self._lock:
            return [{"ip": e.ip, "mac": e.mac, "mode": e.mode}
                    for e in self._blocks.values() if e.active]

    def release_all(self) -> int:
        """Hentikan semua blokir (dipanggil saat shutdown). Return jumlah."""
        with self._lock:
            entries = list(self._blocks.values())
            self._blocks.clear()
        for e in entries:
            e.stop.set()
            e.active = False
        if entries:
            logger.info("Semua %d blokir ARP dilepas saat shutdown.", len(entries))
        return len(entries)

    # -----------------------------------------------------------------
    # Worker isolasi ARP
    # -----------------------------------------------------------------
    def _worker(self, entry: _BlockEntry) -> None:
        """Loop pengiriman ARP reply palsu hingga stop/error limit."""
        try:
            from scapy.all import ARP, Ether, conf, sendp
        except Exception as exc:
            logger.error("Scapy tidak tersedia untuk isolasi ARP: %s", exc)
            entry.active = False
            return

        victim_ip = entry.ip
        victim_mac = entry.mac
        gw_ip = entry.gateway_ip
        our_mac = self._our_mac

        # Target L2: MAC korban jika diketahui, else broadcast
        dst_mac = victim_mac if victim_mac and victim_mac != "00:00:00:00:00:00" else "ff:ff:ff:ff:ff:ff"

        # Paket: "gateway_ip is-at our_mac" — diracuni ke korban
        # (hwdst=victim_mac) dan broadcast untuk jaga-jaga.
        pkt_victim = Ether(dst=dst_mac) / ARP(
            op=2, pdst=victim_ip, hwdst=victim_mac or "00:00:00:00:00:00",
            psrc=gw_ip, hwsrc=our_mac,
        )
        pkt_bcast = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(
            op=2, pdst=victim_ip, hwdst="ff:ff:ff:ff:ff:ff",
            psrc=gw_ip, hwsrc=our_mac,
        )

        iface = self._iface or conf.iface
        while not entry.stop.is_set():
            try:
                sendp([pkt_victim, pkt_bcast], iface=iface, verbose=0, timeout=1)
                entry.errors = 0
            except Exception as exc:
                entry.errors += 1
                logger.debug("Isolasi ARP %s gagal (%d): %s", victim_ip, entry.errors, exc)
                if entry.errors >= _MAX_SEND_ERRORS:
                    logger.warning(
                        "Isolasi ARP untuk %s berhenti setelah %d kegagalan berturut-turut.",
                        victim_ip, entry.errors,
                    )
                    entry.active = False
                    return
            entry.stop.wait(_ARP_INTERVAL)

        # Lepaskan racun: kirim ARP asli gateway -> MAC gateway asli
        # (best-effort agar cache korban pulih lebih cepat)
        try:
            real_mac = _real_gateway_mac(gw_ip)
            if real_mac:
                heal = Ether(dst=dst_mac) / ARP(
                    op=2, pdst=victim_ip, hwdst=victim_mac or "00:00:00:00:00:00",
                    psrc=gw_ip, hwsrc=real_mac,
                )
                sendp(heal, iface=iface, verbose=0, timeout=1)
        except Exception:
            pass


def _real_gateway_mac(gateway_ip: str) -> Optional[str]:
    """Coba dapat MAC asli gateway dari cache ARP OS (untuk heal)."""
    try:
        from agent.scanner import _get_arp_cache_mac
        return _get_arp_cache_mac(gateway_ip)
    except Exception:
        return None


# Singleton yang dipakai backend
blocker = BlockerManager()
