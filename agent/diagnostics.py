"""Diagnostik jaringan: ping, latency, packet loss, dan speedtest.

Memantau konektivitas ke Gateway (Router) dan DNS publik
(Cloudflare 1.1.1.1 & Google 8.8.8.8), lalu mendiagnosis akar masalah
secara otomatis dalam Bahasa Indonesia:

    - "Router/WiFi Bermasalah"  : gateway tidak terjangkau
    - "ISP/Internet Terputus"   : gateway OK tapi internet tidak jalan
    - "Jaringan Normal"         : semua target terjangkau
"""

import logging
import platform
import re
import shutil
import statistics
import subprocess
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Dict, List, Optional

from . import config

logger = logging.getLogger("netguard.diagnostics")


# ---------------------------------------------------------------------
# Struktur data hasil pengukuran
# ---------------------------------------------------------------------
@dataclass
class PingResult:
    """Hasil satu kali pengukuran ping ke sebuah target."""

    target_name: str
    target_ip: str
    latency_ms: Optional[float]
    packet_loss: float          # persen 0-100
    reachable: bool
    timestamp: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    error: str = ""


# ---------------------------------------------------------------------
# Utilitas ping lintas platform
# ---------------------------------------------------------------------
def _ping_command(target: str, count: int = 4) -> List[str]:
    """Bangun perintah ping sesuai OS."""
    if platform.system() == "Windows":
        # -n = jumlah, -w = timeout per paket (ms)
        return ["ping", "-n", str(count), "-w", "2000", target]
    # Linux/macOS: -c = jumlah, -W = timeout per paket (detik)
    return ["ping", "-c", str(count), "-W", "2", target]


def _parse_ping_output(output: str, is_windows: bool) -> tuple:
    """Ekstrak latency rata-rata (ms) dan packet loss (%) dari output ping.

    Mengembalikan (avg_latency_ms atau None, packet_loss_percent).
    """
    avg_latency: Optional[float] = None
    loss_pct = 100.0

    text = output.replace("\r", "")

    # --- Packet loss -------------------------------------------------
    if is_windows:
        m = re.search(r"Lost\s*=\s*(\d+)(?:\s*\((\d+)%\))?", text)
        if m:
            pct = m.group(2)
            loss_pct = float(pct) if pct is not None else 0.0
        else:
            m = re.search(r"(\d+)%\s*loss", text, re.IGNORECASE)
            if m:
                loss_pct = float(m.group(1))
    else:
        m = re.search(r"(\d+(?:\.\d+)?)%\s*packet loss", text)
        if m:
            loss_pct = float(m.group(1))

    # --- Latency rata-rata ------------------------------------------
    if is_windows:
        # "Average = 12ms", "Rata-rata = 12ms", atau statistik per paket
        m = re.search(r"(?:Average|Rata-rata|Rata-rata)\s*=\s*(\d+(?:\.\d+)?)\s*ms", text)
        if m:
            avg_latency = float(m.group(1))
        else:
            # Fallback: ambil rata-rata dari "time<12ms" / "time=12ms"
            times = [float(t) for t in re.findall(r"time[=<](\d+(?:\.\d+)?)\s*ms", text)]
            if times:
                avg_latency = statistics.mean(times)
    else:
        m = re.search(r"(?:rtt|round-trip).*?=\s*([\d.]+)/([\d.]+)/([\d.]+)/([\d.]+)\s*ms", text)
        if m:
            avg_latency = float(m.group(2))  # rata-rata = field kedua
        else:
            m = re.search(r"min/avg/max[^=]*=\s*([\d.]+)/([\d.]+)/([\d.]+)/([\d.]+)", text)
            if m:
                avg_latency = float(m.group(2))

    reachable = loss_pct < 100.0 and avg_latency is not None
    return avg_latency, loss_pct, reachable


def ping_target(name: str, ip: str, count: int = 4) -> PingResult:
    """Ping satu target dan kembalikan PingResult terstruktur."""
    is_windows = platform.system() == "Windows"
    cmd = _ping_command(ip, count)

    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=count * 3 + 5,
        )
        output = proc.stdout + proc.stderr
    except FileNotFoundError:
        return PingResult(name, ip, None, 100.0, False, error="Perintah ping tidak ditemukan")
    except subprocess.TimeoutExpired:
        return PingResult(name, ip, None, 100.0, False, error="Ping timeout")
    except Exception as exc:
        return PingResult(name, ip, None, 100.0, False, error=str(exc))

    avg_latency, loss_pct, reachable = _parse_ping_output(output, is_windows)

    return PingResult(
        target_name=name,
        target_ip=ip,
        latency_ms=avg_latency,
        packet_loss=loss_pct,
        reachable=reachable,
        error="" if reachable else "Target tidak dapat dijangkau",
    )


def check_internet(timeout: float = 3.0) -> Dict:
    """Cek integritas internet nyata (bukan sekadar ping).

    - TCP connect ke 1.1.1.1:443 -> bukti jalur internet HTTPS hidup
    - DNS resolve 'one.one.one.one' -> bukti resolver DNS berfungsi

    Return {"ok": bool, "tcp_ms": float|None, "dns_ok": bool}.
    """
    import socket

    out = {"ok": False, "tcp_ms": None, "dns_ok": False}
    try:
        t0 = time.perf_counter()
        sock = socket.create_connection(("1.1.1.1", 443), timeout=timeout)
        out["tcp_ms"] = round((time.perf_counter() - t0) * 1000, 1)
        sock.close()
        out["ok"] = True
    except OSError:
        pass
    try:
        socket.getaddrinfo("one.one.one.one", 443)
        out["dns_ok"] = True
    except OSError:
        pass
    # Internet dianggap hidup bila TCP HTTPS atau DNS resolve berhasil
    out["ok"] = bool(out["ok"] or out["dns_ok"])
    return out


# ---------------------------------------------------------------------
# Diagnosa otomatis dalam Bahasa Indonesia
# ---------------------------------------------------------------------
def _status_level(result: PingResult) -> str:
    """Klasifikasi status target: 'ok' | 'warning' | 'critical'."""
    if not result.reachable:
        return "critical"
    if result.packet_loss >= 20 or (result.latency_ms and result.latency_ms > 150):
        return "warning"
    return "ok"


def diagnose(results: Dict[str, PingResult],
            internet: Optional[Dict] = None) -> Dict[str, str]:
    """Tentukan akar masalah jaringan dari hasil ping.

    Logika:
        - Gateway gagal  -> "Router/WiFi Bermasalah"
        - Gateway OK, internet publik gagal -> "WiFi Terhubung • Tanpa Akses Internet"
        - Semua OK       -> "Jaringan Normal"
    """
    gateway = next((r for r in results.values() if r.target_name == "router"), None)

    public_dns = [r for r in results.values() if r.target_name != "router"]

    if gateway is None:
        return {"root_cause": "Tidak Diketahui", "detail": "Target gateway tidak ditemukan."}

    if not gateway.reachable or _status_level(gateway) == "critical":
        return {
            "root_cause": "Router/WiFi Bermasalah",
            "detail": (
                f"Gateway {gateway.target_ip} tidak dapat dijangkau "
                f"(packet loss {gateway.packet_loss:.0f}%). "
                "Periksa kabel LAN, sinyal WiFi, atau restart router."
            ),
        }

    # Gateway OK -> periksa internet publik
    dns_ok = [r for r in public_dns if r.reachable]
    if not dns_ok:
        inet_ok = bool(internet and internet.get("ok"))
        if inet_ok:
            # ICMP/DNS ping dibatasi ISP, tetapi internet nyata masih hidup
            return {
                "root_cause": "Jaringan Normal",
                "detail": (
                    "Router & internet aktif (HTTPS/DNS resolve OK). "
                    "Ping ICMP ke DNS publik dibatasi provider — bukan gangguan."
                ),
            }
        return {
            "root_cause": "WiFi Terhubung • Tanpa Akses Internet",
            "detail": (
                "Router masih merespons (WiFi terhubung), tetapi akses "
                "internet publik terputus — DNS & HTTPS ke 1.1.1.1 gagal. "
                "Masalah kemungkinan pada ISP/Modem. Coba restart modem "
                "atau hubungi provider.",
            ),
        }

    worst = max((_status_level(r) for r in public_dns), key=lambda s: {"ok": 0, "warning": 1, "critical": 2}[s])
    if worst == "warning":
        return {
            "root_cause": "Koneksi Lambat/ Tidak Stabil",
            "detail": "Internet terhubung tetapi latency/packet loss tinggi.",
        }

    return {
        "root_cause": "Jaringan Normal",
        "detail": "Semua target (Router, Cloudflare DNS, Google DNS) terjangkau normal.",
    }


# ---------------------------------------------------------------------
# Speedtest - Rantai fallback yang andal
# ---------------------------------------------------------------------
def _empty_result(error: str) -> Dict:
    return {
        "ok": False,
        "download_mbps": None,
        "upload_mbps": None,
        "ping_ms": None,
        "server": "",
        "error": error,
    }


def _try_speedtest_cli(timeout: int) -> Dict:
    """Metode 1: speedtest-cli (jika terinstal)."""
    cli = shutil.which("speedtest-cli")
    if not cli:
        return _empty_result("speedtest-cli tidak ditemukan")
    try:
        proc = subprocess.run(
            [cli, "--simple"],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        output = proc.stdout + proc.stderr
        if proc.returncode != 0:
            return _empty_result(f"speedtest-cli error: {output.strip()[:200]}")

        download = upload = ping = None
        for line in output.splitlines():
            line = line.strip()
            m = re.search(r"Ping:\s*([\d.]+)\s*ms", line, re.IGNORECASE)
            if m:
                ping = float(m.group(1))
            m = re.search(r"Download:\s*([\d.]+)\s*Mbit/s", line, re.IGNORECASE)
            if m:
                download = float(m.group(1))
            m = re.search(r"Upload:\s*([\d.]+)\s*Mbit/s", line, re.IGNORECASE)
            if m:
                upload = float(m.group(1))
        if download is None:
            m = re.search(r"Download:\s*([\d.]+)\s*([KMG]?)bps", output, re.IGNORECASE)
            if m:
                val = float(m.group(1))
                factor = {"K": 1e-3, "M": 1.0, "G": 1e3}.get(m.group(2).upper(), 1e-6)
                download = val * factor
        if download is None and upload is None:
            return _empty_result("Output speedtest-cli tidak dikenali")
        return {
            "ok": True,
            "download_mbps": download,
            "upload_mbps": upload,
            "ping_ms": ping,
            "server": "speedtest-cli",
            "error": "",
        }
    except subprocess.TimeoutExpired:
        return _empty_result("speedtest-cli timeout")
    except Exception as exc:
        return _empty_result(f"speedtest-cli error: {exc}")


def _try_speedtest_module() -> Dict:
    """Metode 2: modul Python 'speedtest' (jika terinstal)."""
    try:
        import speedtest as st_module  # type: ignore
    except ImportError:
        return _empty_result("modul speedtest tidak terinstal")
    try:
        st = st_module.Speedtest()
        st.get_best_server()
        st.download()
        st.upload()
        return {
            "ok": True,
            "download_mbps": round(st.results.download / 1_000_000, 2),
            "upload_mbps": round(st.results.upload / 1_000_000, 2),
            "ping_ms": round(st.results.ping, 1),
            "server": st.results.server.get("name", "speedtest.net"),
            "error": "",
        }
    except Exception as exc:
        return _empty_result(f"modul speedtest gagal: {exc}")


def _cloudflare_ping(samples: int = 3) -> Optional[float]:
    """Ukur latensi TCP ke 1.1.1.1:443 (ms)."""
    import socket

    times = []
    for _ in range(samples):
        try:
            t0 = time.perf_counter()
            sock = socket.create_connection(("1.1.1.1", 443), timeout=3)
            times.append((time.perf_counter() - t0) * 1000)
            sock.close()
        except OSError:
            continue
    return round(statistics.mean(times), 1) if times else None


def _cloudflare_speedtest() -> Dict:
    """Metode 3 (fallback andal): ukur throughput via endpoint publik
    Cloudflare speed test (speed.cloudflare.com).

    Tidak memerlukan instalasi apa pun — hanya HTTP(S) biasa.
    """
    try:
        import os

        import requests
    except ImportError:
        return _empty_result("library 'requests' tidak tersedia")

    result = _empty_result("")
    server = "Cloudflare (speed.cloudflare.com)"

    # --- Ping (TCP handshake ke 1.1.1.1:443) ---
    result["ping_ms"] = _cloudflare_ping()

    # --- Download: GET /__down?bytes=N (streaming) ---
    download_bytes = 25_000_000  # ~25 MB
    try:
        url = f"https://speed.cloudflare.com/__down?bytes={download_bytes}"
        t0 = time.perf_counter()
        with requests.get(url, stream=True, timeout=30) as resp:
            resp.raise_for_status()
            received = 0
            for chunk in resp.iter_content(chunk_size=1024 * 1024):
                received += len(chunk)
        elapsed = time.perf_counter() - t0
        if elapsed > 0 and received > 0:
            result["download_mbps"] = round((received * 8) / elapsed / 1_000_000, 2)
    except Exception as exc:
        logger.warning("Cloudflare download test gagal: %s", exc)

    # --- Upload: POST /__up dengan data acak ~8 MB ---
    try:
        url = "https://speed.cloudflare.com/__up"
        payload = os.urandom(8_000_000)
        t0 = time.perf_counter()
        resp = requests.post(url, data=payload, timeout=60)
        elapsed = time.perf_counter() - t0
        resp.raise_for_status()
        if elapsed > 0:
            result["upload_mbps"] = round((len(payload) * 8) / elapsed / 1_000_000, 2)
    except Exception as exc:
        logger.warning("Cloudflare upload test gagal: %s", exc)

    if result["download_mbps"] is None and result["upload_mbps"] is None:
        result["error"] = "Pengukuran Cloudflare gagal (jaringan mungkin lambat/terbatas)"
        return result

    result["ok"] = True
    result["server"] = server
    result["error"] = ""
    return result


def run_speedtest(timeout: int = 120) -> Dict:
    """Jalankan pengukuran kecepatan internet dengan rantai fallback.

    Urutan: speedtest-cli -> modul speedtest -> Cloudflare HTTP test.
    Tidak pernah gagal secara diam-diam: jika semua metode gagal,
    error dijelaskan dalam Bahasa Indonesia.

    Mengembalikan dict: ok, download_mbps, upload_mbps, ping_ms,
    server, error.
    """
    attempts = [
        ("speedtest-cli", lambda: _try_speedtest_cli(timeout)),
        ("modul speedtest", _try_speedtest_module),
        ("cloudflare", _cloudflare_speedtest),
    ]
    errors = []
    for name, fn in attempts:
        try:
            res = fn()
        except Exception as exc:
            res = _empty_result(f"{name}: {exc}")
        if res.get("ok"):
            logger.info("Speedtest berhasil via %s", name)
            return res
        errors.append(f"{name}: {res.get('error', 'gagal')}")
        logger.info("Speedtest %s gagal, mencoba metode berikutnya", name)

    return _empty_result("Semua metode speedtest gagal. " + " | ".join(errors))


# ---------------------------------------------------------------------
# Orkestrasi satu siklus diagnostik
# ---------------------------------------------------------------------
def collect_diagnostics() -> Dict:
    """Kumpulkan ping ke gateway & DNS publik lalu buat diagnosa."""
    from .scanner import detect_gateway

    gateway_ip = detect_gateway() or "192.168.1.1"

    targets: Dict[str, str] = {"router": gateway_ip}
    targets.update(config.PUBLIC_DNS_TARGETS)

    results: Dict[str, PingResult] = {}
    for name, ip in targets.items():
        results[name] = ping_target(name, ip, count=4)

    # Integritas internet nyata (TCP/HTTPS + DNS resolve)
    internet = check_internet()

    diagnosis = diagnose(results, internet)

    # Overall status: jika internet nyata hidup, jangan anggap critical
    # hanya karena ping ICMP ke DNS publik diblokir provider.
    overall = _overall_status(results)
    if overall == "critical":
        gateway = results.get("router")
        dns_targets = [r for n, r in results.items() if n != "router"]
        if (gateway and gateway.reachable and internet.get("ok")
                and not any(r.reachable for r in dns_targets)):
            overall = "ok"

    return {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "gateway_ip": gateway_ip,
        "targets": {
            name: {
                "ip": r.target_ip,
                "latency_ms": r.latency_ms,
                "packet_loss": r.packet_loss,
                "reachable": r.reachable,
                "status": _status_level(r),
                "error": r.error,
            }
            for name, r in results.items()
        },
        "root_cause": diagnosis["root_cause"],
        "detail": diagnosis["detail"],
        "overall_status": overall,
        "internet": internet,
    }


def _overall_status(results: Dict[str, PingResult]) -> str:
    """Status keseluruhan: ok | warning | critical."""
    levels = [_status_level(r) for r in results.values()]
    if "critical" in levels:
        return "critical"
    if "warning" in levels:
        return "warning"
    return "ok"


def quick_ping(ip: str, count: int = 2) -> PingResult:
    """Ping cepat satu target (untuk keperluan internal)."""
    return ping_target("target", ip, count=count)
