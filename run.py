"""NetGuard Monitor - Entry Point Utama.

Menjalankan seluruh aplikasi (Agent + Backend API + Frontend Dashboard)
dalam satu proses:

    Linux   : sudo python run.py
    Windows : jalankan sebagai Administrator -> python run.py

Setelah berjalan, buka dashboard di: http://localhost:8080
"""

import os
import sys
import webbrowser
from pathlib import Path

# Root proyek: saat frozen (.exe), file runtime berada di samping executable;
# mode Python normal tetap di folder skrip ini.
FROZEN = getattr(sys, "frozen", False)
ROOT_DIR = (
    Path(sys.executable).resolve().parent
    if FROZEN
    else Path(__file__).resolve().parent
)
sys.path.insert(0, str(ROOT_DIR))

# Mode --noconsole: sys.stdout/sys.stderr bisa None -> arahkan ke devnull
# agar print() tidak memicu AttributeError.
if sys.stdout is None:
    sys.stdout = open(os.devnull, "w", encoding="utf-8")
if sys.stderr is None:
    sys.stderr = open(os.devnull, "w", encoding="utf-8")

# Konsol Windows default cp1252 tidak dapat mencetak karakter Unicode;
# alihkan ke UTF-8 dengan fallback aman.
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass


def _print_banner() -> None:
    banner = r"""
    ╔══════════════════════════════════════════════════════════╗
    ║                                                          ║
    ║              NETGUARD MONITOR  v14.0                   ║
    ║        Network Security & Diagnostics Dashboard          ║
    ║                                                          ║
    ╚══════════════════════════════════════════════════════════╝
    """
    print(banner)


def _check_dependencies() -> bool:
    """Periksa dependensi penting dan beri petunjuk instalasi."""
    missing = []
    for module in ("fastapi", "uvicorn", "sqlalchemy", "scapy", "requests", "dotenv"):
        try:
            __import__(module)
        except ImportError:
            missing.append(module)

    if missing:
        print("[!] Dependensi berikut belum terinstal:")
        for m in missing:
            print(f"    - {m}")
        print("\n    Jalankan:  pip install -r requirements.txt")
        print("    (Opsional untuk speedtest: pip install speedtest-cli)\n")
        return False
    return True


def _lan_ip() -> str:
    """Tebak alamat IP LAN mesin (untuk URL akses dari perangkat lain)."""
    import socket

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(("8.8.8.8", 80))
            return sock.getsockname()[0]
    except OSError:
        return "127.0.0.1"


def _port_in_use(port: int) -> bool:
    """True bila port sudah di-bind proses lain (instance ganda)."""
    import socket

    for host in ("127.0.0.1", "0.0.0.0"):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(0.5)
                if sock.connect_ex((host, port)) == 0:
                    return True
        except OSError:
            pass
    return False


def main() -> None:
    _print_banner()

    if not _check_dependencies():
        sys.exit(1)

    # Impor dilakukan di sini agar pesan dependensi di atas muncul duluan
    import uvicorn

    from agent import config

    host = os.getenv("BACKEND_HOST", "0.0.0.0")
    port = config.BACKEND_PORT

    # Single-instance guard: bila NetGuard sudah berjalan, cukup buka
    # dashboard di browser lalu keluar bersih (tanpa crash/traceback).
    if _port_in_use(port):
        print(f"[*] NetGuard Monitor sudah berjalan di port {port}.")
        print(f"[*] Membuka http://localhost:{port} di browser...\n")
        try:
            webbrowser.open(f"http://localhost:{port}")
        except Exception:
            pass
        sys.exit(0)

    lan_ip = _lan_ip()
    print(f"[*] Dashboard lokal : http://localhost:{port}")
    if lan_ip != "127.0.0.1":
        print(f"[*] Dashboard LAN   : http://{lan_ip}:{port}  <- buka dari HP/perangkat lain")
    print("[*] Tekan Ctrl+C untuk menghentikan.\n")

    # Buka browser otomatis (hanya jika diminta & bukan di server headless)
    if os.getenv("NETGUARD_NO_BROWSER") != "1":
        try:
            webbrowser.open(f"http://localhost:{port}")
        except Exception:
            pass

    uvicorn.run(
        "backend.main:app",
        host=host,
        port=port,
        log_level="info",
        reload=False,
    )


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[*] NetGuard Monitor dihentikan oleh pengguna.")
    except PermissionError as exc:
        print(f"\n[!] Izin ditolak: {exc}")
        if sys.platform.startswith("win"):
            print("    -> Di Windows, jalankan terminal sebagai Administrator.")
        else:
            print("    -> Di Linux, jalankan dengan: sudo python run.py")
        sys.exit(1)
