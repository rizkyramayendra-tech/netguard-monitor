"""Konfigurasi terpusat NetGuard Monitor.

Seluruh parameter dibaca dari file .env (atau variabel lingkungan)
melalui python-dotenv. Modul ini aman diimpor dari agent maupun backend.
"""

import os
import sys
from pathlib import Path

from dotenv import load_dotenv

# Direktori proyek (sumber) vs direktori runtime (file yang bisa ditulis).
# Saat dibekukan PyInstaller (--onefile):
#   - BUNDLE_DIR  = sys._MEIPASS  -> aset read-only yang dibundel (frontend/)
#   - RUNTIME_DIR = folder .exe   -> netguard.db, netguard_ai.db,
#                                    netguard_settings.json, log
# Mode Python normal: keduanya = root proyek.
PROJECT_DIR = Path(__file__).resolve().parent.parent
FROZEN = getattr(sys, "frozen", False)
BUNDLE_DIR = Path(getattr(sys, "_MEIPASS", str(PROJECT_DIR)))
RUNTIME_DIR = (
    Path(sys.executable).resolve().parent if FROZEN else PROJECT_DIR
)
ROOT_DIR = RUNTIME_DIR
FRONTEND_DIR = BUNDLE_DIR / "frontend"

load_dotenv(PROJECT_DIR / ".env")


def _get(key: str, default: str = "") -> str:
    """Ambil nilai environment dengan fallback aman."""
    value = os.getenv(key, default)
    return value.strip() if value else default


def _get_int(key: str, default: int) -> int:
    """Ambil nilai integer dengan fallback aman."""
    try:
        return int(_get(key, str(default)))
    except ValueError:
        return default


# ---------------------------------------------------------------------
# Telegram
# ---------------------------------------------------------------------
TELEGRAM_BOT_TOKEN = _get("TELEGRAM_BOT_TOKEN")
TELEGRAM_CHAT_ID = _get("TELEGRAM_CHAT_ID")

# ---------------------------------------------------------------------
# Backend / Database
# ---------------------------------------------------------------------
BACKEND_PORT = _get_int("BACKEND_PORT", 8080)
DATABASE_URL = _get(
    "DATABASE_URL",
    f"sqlite:///{RUNTIME_DIR.as_posix()}/netguard.db",
)

# ---------------------------------------------------------------------
# Pemindaian Jaringan
# ---------------------------------------------------------------------
SCAN_SUBNET = _get("SCAN_SUBNET")  # kosong = deteksi otomatis
SCAN_INTERVAL = _get_int("SCAN_INTERVAL", 60)

# ---------------------------------------------------------------------
# Diagnostik Jaringan
# ---------------------------------------------------------------------
PING_INTERVAL = _get_int("PING_INTERVAL", 5)
GATEWAY_IP = _get("GATEWAY_IP")  # kosong = deteksi otomatis

# Target DNS publik yang dipantau
PUBLIC_DNS_TARGETS = {
    "Cloudflare DNS": "1.1.1.1",
    "Google DNS": "8.8.8.8",
}

# ---------------------------------------------------------------------
# IDS
# ---------------------------------------------------------------------
SYN_THRESHOLD = _get_int("SYN_THRESHOLD", 50)
SYN_WINDOW = _get_int("SYN_WINDOW", 10)

BROADCAST_INTERVAL = _get_int("BROADCAST_INTERVAL", 2)

# ---------------------------------------------------------------------
# Utilitas
# ---------------------------------------------------------------------
def is_windows() -> bool:
    """True jika sistem operasi adalah Windows."""
    return sys.platform.startswith("win")


def running_as_admin() -> bool:
    """Periksa apakah proses berjalan dengan hak administrator/root.

    Tanpa hak istimewa, Scapy tidak dapat melakukan raw socket sniffing
    dan ARP scan menyeluruh dapat dibatasi oleh firewall OS.
    """
    if is_windows():
        try:
            import ctypes

            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    try:
        return os.geteuid() == 0  # type: ignore[attr-defined]
    except AttributeError:
        return False


def interface_hint() -> str:
    """Kembalikan nama interface jaringan utama untuk Scapy."""
    try:
        from scapy.all import conf

        return conf.iface.name if conf.iface else ""
    except Exception:
        return ""
