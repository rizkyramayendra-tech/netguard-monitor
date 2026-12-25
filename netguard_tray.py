"""NetGuard Monitor - Peluncur System Tray (Windows).

Menjalankan backend NetGuard sebagai proses latar dan menampilkan ikon
tray dengan menu:
    - Buka Dashboard
    - Scan Ulang Sekarang
    - Cek Pembaruan
    - Keluar

Bila pystray/Pillow tidak tersedia, jatuh ke mode server langsung +
browser (perilaku run.py biasa).
"""

import os
import socket
import subprocess
import sys
import threading
import time
import webbrowser
from pathlib import Path

FROZEN = getattr(sys, "frozen", False)
ROOT_DIR = (
    Path(sys.executable).resolve().parent
    if FROZEN
    else Path(__file__).resolve().parent
)
sys.path.insert(0, str(ROOT_DIR))

DASHBOARD_URL = "http://localhost:8080"
ICON_PATH = ROOT_DIR / "frontend" / "app-icon.ico"
if not ICON_PATH.exists():
    # Mode frozen: ikon ikut ter-bundle di _MEIPASS/frontend
    bundle = Path(getattr(sys, "_MEIPASS", str(ROOT_DIR)))
    cand = bundle / "frontend" / "app-icon.ico"
    if cand.exists():
        ICON_PATH = cand


def _port_in_use(port: int = 8080) -> bool:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(0.5)
            return sock.connect_ex(("127.0.0.1", port)) == 0
    except OSError:
        return False


def _wait_server(timeout: float = 20.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if _port_in_use(8080):
            return True
        time.sleep(0.5)
    return False


def _start_server() -> subprocess.Popen:
    """Jalankan run.py sebagai proses anak (tanpa jendela konsol)."""
    if FROZEN:
        cmd = [sys.executable]
        kwargs = {"creationflags": subprocess.CREATE_NO_WINDOW} if os.name == "nt" else {}
    else:
        cmd = [sys.executable, str(ROOT_DIR / "run.py")]
        kwargs = {}
    env = dict(os.environ)
    env["NETGUARD_NO_BROWSER"] = "1"
    return subprocess.Popen(cmd, cwd=str(ROOT_DIR), env=env, **kwargs)


def _open_dashboard(_icon=None, _item=None) -> None:
    webbrowser.open(DASHBOARD_URL)


def _rescan(_icon=None, _item=None) -> None:
    """Picu pemindaian jaringan ulang lewat REST API."""
    import urllib.request

    def _do():
        try:
            req = urllib.request.Request(
                DASHBOARD_URL + "/api/scan", method="POST", data=b"{}",
                headers={"Content-Type": "application/json"},
            )
            urllib.request.urlopen(req, timeout=5).read()
        except Exception:
            pass

    threading.Thread(target=_do, daemon=True).start()


def _check_update(icon) -> None:
    """Cek rilis terbaru GitHub lalu tampilkan notifikasi tray."""
    import json
    import urllib.request

    def _do():
        try:
            with urllib.request.urlopen(
                DASHBOARD_URL + "/api/system/update-check", timeout=6
            ) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            if data.get("update_available"):
                msg = (
                    f"Pembaruan NetGuard Monitor {data.get('latest_version')} "
                    "tersedia di GitHub."
                )
            elif data.get("ok"):
                msg = "NetGuard Monitor sudah versi terbaru."
            else:
                msg = data.get("error") or "Pemeriksaan pembaruan gagal."
            icon.notify(msg, "NetGuard Monitor")
        except Exception:
            icon.notify("Tidak dapat memeriksa pembaruan saat ini.", "NetGuard Monitor")

    threading.Thread(target=_do, daemon=True).start()


def _quit(icon, _item=None) -> None:
    icon.stop()


def _load_icon_image():
    """Muat ikon tray; butuh Pillow, fallback ke gambar default pystray."""
    try:
        from PIL import Image

        if ICON_PATH.exists():
            return Image.open(str(ICON_PATH))
    except Exception:
        pass
    return None


def run_tray() -> None:
    """Mode tray penuh: butuh pystray (+ Pillow untuk ikon kustom)."""
    import pystray

    if not _port_in_use(8080):
        _start_server()
        _wait_server()

    image = _load_icon_image()
    menu = pystray.Menu(
        pystray.MenuItem("Buka Dashboard", _open_dashboard, default=True),
        pystray.MenuItem("Scan Ulang Sekarang", _rescan),
        pystray.MenuItem("Cek Pembaruan", lambda icon, item: _check_update(icon)),
        pystray.MenuItem("Keluar", _quit),
    )
    icon = pystray.Icon("NetGuardMonitor", image, "NetGuard Monitor", menu)
    webbrowser.open(DASHBOARD_URL)
    icon.run()


def run_fallback() -> None:
    """Fallback tanpa pystray: server langsung + buka browser."""
    if not _port_in_use(8080):
        _start_server()
    webbrowser.open(DASHBOARD_URL)
    # Tahan proses utama tetap hidup selama server anak berjalan
    try:
        while True:
            time.sleep(5)
    except KeyboardInterrupt:
        pass


def main() -> None:
    try:
        import pystray  # noqa: F401
        run_tray()
    except Exception:
        run_fallback()


if __name__ == "__main__":
    main()
