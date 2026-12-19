"""Intrusion Detection System (IDS) berbasis Scapy.

Mendeteksi dua jenis serangan umum di jaringan lokal:

1. ARP Spoofing / Man-in-the-Middle (MITM)
   - Satu alamat MAC mengklaim beberapa alamat IP berbeda
   - MAC gateway dibajak oleh perangkat lain

2. Port Scanning / SYN Flood
   - Satu IP sumber mengirim lonjakan paket SYN dalam jendela waktu
     pendek (kemungkinan port scan atau SYN flood)

Hasil deteksi dikirim ke backend melalui fungsi callback
`on_alert(alert_dict)` sehingga dapat disimpan ke database dan
ditampilkan di dashboard / dikirim ke Telegram.
"""

import logging
import threading
import time
from collections import defaultdict, deque
from datetime import datetime, timezone
from typing import Callable, Deque, Dict, Optional

from . import config

logger = logging.getLogger("netguard.ids")

# Tipe alert yang dihasilkan IDS
ALERT_ARP_SPOOF = "arp_spoofing"
ALERT_SYN_FLOOD = "syn_flood"
ALERT_GATEWAY_HIJACK = "gateway_hijack"


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class IntrusionDetector:
    """Mesin deteksi intrusi berbasis sniffing paket Scapy."""

    def __init__(self, on_alert: Optional[Callable[[Dict], None]] = None):
        self.on_alert = on_alert or (lambda alert: None)

        # gateway_ip -> mac yang sah (dipelajari dari traffic normal)
        self.gateway_ip: Optional[str] = None
        self.gateway_mac: Optional[str] = None

        # ip -> set(mac) : deteksi satu IP diklaim banyak MAC (MITM)
        self.ip_to_macs: Dict[str, set] = defaultdict(set)

        # ip -> deque(timestamp SYN) : deteksi SYN flood / port scan
        self.syn_counts: Dict[str, Deque[float]] = defaultdict(deque)

        self._lock = threading.Lock()
        self._running = False
        self._thread: Optional[threading.Thread] = None

        # Status alert yang sudah terkirim (untuk deduplikasi)
        self._alerted: Dict[str, float] = {}
        self._alert_cooldown = 60.0  # detik

    # -----------------------------------------------------------------
    # Kontrol lifecycle
    # -----------------------------------------------------------------
    def start(self, interface: Optional[str] = None, gateway_ip: Optional[str] = None) -> bool:
        """Mulai thread sniffer di background. Kembalikan True jika berhasil."""
        if self._running:
            return True

        try:
            from scapy.all import sniff  # noqa: F401
        except ImportError:
            logger.error("Scapy tidak terinstal; IDS tidak dapat berjalan.")
            return False

        self.gateway_ip = gateway_ip
        self._running = True
        self._thread = threading.Thread(
            target=self._sniff_loop,
            args=(interface,),
            name="netguard-ids",
            daemon=True,
        )
        self._thread.start()
        logger.info("IDS Sniffer dimulai pada interface: %s", interface or "default")
        return True

    def stop(self) -> None:
        """Hentikan sniffer."""
        self._running = False
        if self._thread and self._thread.is_alive():
            # Scapy sniff berjalan blocking; kita andalkan daemon thread
            pass

    # -----------------------------------------------------------------
    # Loop sniffing
    # -----------------------------------------------------------------
    def _sniff_loop(self, interface: Optional[str]) -> None:
        """Loop utama sniffing paket."""
        try:
            from scapy.all import sniff, ARP, TCP, IP, Ether, conf
        except ImportError:
            logger.error("Scapy tidak tersedia.")
            self._running = False
            return

        conf.verb = 0

        # Filter: paket ARP + paket TCP dengan flag SYN aktif & ACK nonaktif
        # (permulaan koneksi / port scan / SYN flood)
        bpf_filter = "arp or (tcp[tcpflags] & tcp-syn != 0 and tcp[tcpflags] & tcp-ack == 0)"

        def packet_handler(pkt):
            try:
                self._process_packet(pkt)
            except Exception as exc:
                logger.debug("IDS packet handler error: %s", exc)

        try:
            sniff(
                iface=interface,
                filter=bpf_filter,
                prn=packet_handler,
                store=False,
                timeout=None,
                started_callback=None,
            )
        except PermissionError:
            logger.error(
                "IDS gagal: izin ditolak. Di Linux jalankan dengan sudo; "
                "di Windows jalankan sebagai Administrator dengan Npcap terinstal."
            )
        except Exception as exc:
            logger.error("IDS sniffer berhenti dengan error: %s", exc)
        finally:
            self._running = False

    # -----------------------------------------------------------------
    # Pemrosesan paket
    # -----------------------------------------------------------------
    def _process_packet(self, pkt) -> None:
        """Analisis satu paket dan picu alert jika terdeteksi serangan."""
        try:
            from scapy.all import ARP, TCP, IP, Ether
        except ImportError:
            return

        # ---- Deteksi ARP (Spoofing / MITM) --------------------------
        if pkt.haslayer(ARP):
            self._check_arp(pkt)

        # ---- Deteksi SYN flood / port scan --------------------------
        if pkt.haslayer(TCP) and pkt.haslayer(IP):
            tcp = pkt[TCP]
            ip = pkt[IP]
            # Hanya paket SYN tanpa ACK (permulaan koneksi)
            if tcp.flags & 0x02 and not (tcp.flags & 0x10):
                self._check_syn(ip.src)

    # -----------------------------------------------------------------
    # ARP Spoofing / MITM
    # -----------------------------------------------------------------
    def _check_arp(self, pkt) -> None:
        """Periksa paket ARP untuk anomali spoofing."""
        try:
            from scapy.all import ARP
        except ImportError:
            return

        arp = pkt[ARP]
        # Hanya perhatikan balasan ARP (bukan request)
        if arp.op != 2:  # ARP reply / gratuitous ARP
            return

        sender_ip = arp.psrc
        sender_mac = arp.hwsrc.upper()

        if not sender_ip or not sender_mac or sender_mac == "00:00:00:00:00:00":
            return

        # Pelajari MAC gateway yang sah (pertama kali terlihat)
        if self.gateway_ip and sender_ip == self.gateway_ip:
            if self.gateway_mac is None:
                self.gateway_mac = sender_mac
                logger.info("MAC gateway sah dipelajari: %s -> %s", sender_ip, sender_mac)
            elif sender_mac != self.gateway_mac:
                # Gateway IP diklaim oleh MAC berbeda -> hijack/MITM
                self._emit_alert(
                    kind=ALERT_GATEWAY_HIJACK,
                    severity="critical",
                    title="Percobaan Pembajakan Gateway (ARP Spoofing)",
                    description=(
                        f"IP gateway {sender_ip} diklaim oleh MAC {sender_mac} "
                        f"yang berbeda dari MAC sah {self.gateway_mac}. "
                        "Kemungkinan serangan Man-in-the-Middle."
                    ),
                    attacker_ip=sender_ip,
                    attacker_mac=sender_mac,
                    extra={"expected_mac": self.gateway_mac},
                )
                return

        # Satu IP diklaim oleh banyak MAC berbeda -> ARP spoofing umum
        with self._lock:
            macs = self.ip_to_macs[sender_ip]
            if sender_mac not in macs:
                macs.add(sender_mac)

            if len(macs) > 1:
                self._emit_alert(
                    kind=ALERT_ARP_SPOOF,
                    severity="high",
                    title="Terdeteksi ARP Spoofing",
                    description=(
                        f"IP {sender_ip} diklaim oleh {len(macs)} alamat MAC berbeda: "
                        f"{', '.join(sorted(macs))}. Kemungkinan serangan MITM."
                    ),
                    attacker_ip=sender_ip,
                    attacker_mac=sender_mac,
                    extra={"macs": sorted(macs)},
                )

    # -----------------------------------------------------------------
    # SYN Flood / Port Scan
    # -----------------------------------------------------------------
    def _check_syn(self, src_ip: str) -> None:
        """Deteksi lonjakan paket SYN dari satu IP sumber."""
        if not src_ip:
            return

        now = time.time()
        window = float(config.SYN_WINDOW)
        threshold = int(config.SYN_THRESHOLD)

        with self._lock:
            dq = self.syn_counts[src_ip]
            dq.append(now)
            # Buang entri di luar jendela waktu
            while dq and now - dq[0] > window:
                dq.popleft()
            count = len(dq)

        if count >= threshold:
            self._emit_alert(
                kind=ALERT_SYN_FLOOD,
                severity="high",
                title="Terdeteksi SYN Flood / Port Scanning",
                description=(
                    f"IP {src_ip} mengirim {count} paket SYN dalam "
                    f"{window:.0f} detik (ambang: {threshold}). "
                    "Kemungkinan port scanning atau SYN flood."
                ),
                attacker_ip=src_ip,
                attacker_mac=None,
                extra={"syn_count": count, "window_sec": window},
            )
            # Reset counter untuk IP ini setelah alert
            with self._lock:
                self.syn_counts[src_ip].clear()

    # -----------------------------------------------------------------
    # Pengiriman alert
    # -----------------------------------------------------------------
    def _emit_alert(
        self,
        kind: str,
        severity: str,
        title: str,
        description: str,
        attacker_ip: Optional[str],
        attacker_mac: Optional[str],
        extra: Optional[Dict] = None,
    ) -> None:
        """Bangun payload alert dan teruskan ke callback dengan deduplikasi."""
        key = f"{kind}:{attacker_ip or ''}:{attacker_mac or ''}"
        now = time.time()

        # Deduplikasi: jangan kirim alert yang sama dalam cooldown
        with self._lock:
            last = self._alerted.get(key, 0.0)
            if now - last < self._alert_cooldown:
                return
            self._alerted[key] = now

            # Bersihkan entri lama
            stale = [k for k, t in self._alerted.items() if now - t > 3600]
            for k in stale:
                del self._alerted[k]

        alert = {
            "kind": kind,
            "severity": severity,
            "title": title,
            "description": description,
            "attacker_ip": attacker_ip,
            "attacker_mac": attacker_mac,
            "timestamp": _now_iso(),
            "extra": extra or {},
        }

        logger.warning("IDS ALERT [%s] %s - %s", severity.upper(), kind, title)

        try:
            self.on_alert(alert)
        except Exception as exc:
            logger.error("Gagal mengirim alert IDS ke callback: %s", exc)


# ---------------------------------------------------------------------
# Instance global (singleton) agar backend mudah mengaksesnya
# ---------------------------------------------------------------------
_detector: Optional[IntrusionDetector] = None
_detector_lock = threading.Lock()


def get_detector(on_alert: Optional[Callable[[Dict], None]] = None) -> IntrusionDetector:
    """Dapatkan instance IntrusionDetector global (lazy singleton)."""
    global _detector
    with _detector_lock:
        if _detector is None:
            _detector = IntrusionDetector(on_alert=on_alert)
        return _detector
