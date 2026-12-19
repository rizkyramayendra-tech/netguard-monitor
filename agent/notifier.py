"""Layanan notifikasi terpusat NetGuard Monitor.

Membungkus `TelegramBot` menjadi antarmuka yang aman untuk backend:
    - Konfigurasi token/chat_id secara runtime (dari dashboard)
    - Restart bot secara mulus saat pengaturan berubah
    - Uji kirim pesan ke Telegram
    - Seluruh alert tetap dalam Bahasa Indonesia

Jika token/chat_id kosong atau Telegram nonaktif, semua method
berjalan no-op dengan aman (tidak pernah crash aplikasi).
"""

import logging
import threading
from typing import Callable, Optional

from . import telegram_bot as tg

logger = logging.getLogger("netguard.notifier")


class Notifier:
    """Pengelola notifikasi (saat ini: Telegram Bot)."""

    def __init__(
        self,
        on_status: Optional[Callable[[], str]] = None,
        on_devices: Optional[Callable[[], str]] = None,
        on_speedtest: Optional[Callable[[], str]] = None,
        on_scan: Optional[Callable[[], str]] = None,
        on_unknown: Optional[Callable[[], str]] = None,
        on_intruder: Optional[Callable[[str], str]] = None,
        on_ping: Optional[Callable[[str], str]] = None,
        on_history: Optional[Callable[[], str]] = None,
        on_report: Optional[Callable[[], str]] = None,
        on_monitor: Optional[Callable[[str], str]] = None,
        on_shutdown: Optional[Callable[[], str]] = None,
        on_block: Optional[Callable[[str], str]] = None,
        on_unblock: Optional[Callable[[str], str]] = None,
    ):
        self._on_status = on_status
        self._on_devices = on_devices
        self._on_speedtest = on_speedtest
        self._on_scan = on_scan
        self._on_unknown = on_unknown
        self._on_intruder = on_intruder
        self._on_ping = on_ping
        self._on_history = on_history
        self._on_report = on_report
        self._on_monitor = on_monitor
        self._on_shutdown = on_shutdown
        self._on_block = on_block
        self._on_unblock = on_unblock

        self._bot: Optional[tg.TelegramBot] = None
        self._lock = threading.Lock()

        # Kredensial aktif
        self._token = ""
        self._chat_id = ""
        self._enabled = False

    # -----------------------------------------------------------------
    # Properti
    # -----------------------------------------------------------------
    @property
    def bot(self) -> Optional[tg.TelegramBot]:
        return self._bot

    @property
    def enabled(self) -> bool:
        """True jika bot aktif DAN Telegram diaktifkan pengguna."""
        return self._enabled and self._bot is not None and self._bot.enabled

    # -----------------------------------------------------------------
    # Konfigurasi & lifecycle
    # -----------------------------------------------------------------
    def apply_settings(
        self, token: str = "", chat_id: str = "", enabled: bool = False
    ) -> None:
        """Terapkan pengaturan Telegram baru (dari dashboard/.env).

        Me-restart bot jika kredensial berubah. Aman dipanggil kapan pun.
        """
        token = (token or "").strip()
        chat_id = (chat_id or "").strip()

        with self._lock:
            changed = (
                token != self._token
                or chat_id != self._chat_id
                or enabled != self._enabled
            )
            self._token = token
            self._chat_id = chat_id
            self._enabled = bool(enabled)

            if not changed:
                return

            # Hentikan bot lama dengan aman
            if self._bot is not None:
                try:
                    self._bot.stop()
                except Exception:
                    pass
                self._bot = None

            # Buat & jalankan bot baru jika valid
            if self._enabled and token and chat_id:
                self._bot = tg.TelegramBot(
                    token=token,
                    chat_id=chat_id,
                    on_status=self._on_status,
                    on_devices=self._on_devices,
                    on_speedtest=self._on_speedtest,
                    on_scan=self._on_scan,
                    on_unknown=self._on_unknown,
                    on_intruder=self._on_intruder,
                    on_ping=self._on_ping,
                    on_history=self._on_history,
                    on_report=self._on_report,
                    on_monitor=self._on_monitor,
                    on_shutdown=self._on_shutdown,
                    on_block=self._on_block,
                    on_unblock=self._on_unblock,
                )
                try:
                    self._bot.start()
                    logger.info("Bot Telegram dikonfigurasi ulang & berjalan.")
                except Exception as exc:
                    logger.error("Gagal menjalankan bot Telegram: %s", exc)
                    self._bot = None
            else:
                logger.info("Notifikasi Telegram nonaktif.")

    def start(self) -> None:
        """Mulai bot jika sudah dikonfigurasi (dipanggil saat startup)."""
        if self._bot is not None:
            try:
                self._bot.start()
            except Exception as exc:
                logger.error("Gagal start bot Telegram: %s", exc)

    def stop(self) -> None:
        """Hentikan bot dengan aman."""
        if self._bot is not None:
            try:
                self._bot.stop()
            except Exception:
                pass

    # -----------------------------------------------------------------
    # Uji kirim
    # -----------------------------------------------------------------
    def test_message(self) -> tuple:
        """Kirim pesan uji ke Telegram.

        Mengembalikan (sukses: bool, pesan: str) dalam Bahasa Indonesia.
        """
        if not self._enabled:
            return False, "Notifikasi Telegram sedang nonaktif. Aktifkan dulu di pengaturan."
        if not self._token or not self._chat_id:
            return False, "Token Bot atau Chat ID belum diisi."

        # Jika bot belum berjalan, coba kirim langsung via Bot API
        if self._bot is None or not self._bot.enabled:
            try:
                import requests

                resp = requests.post(
                    f"https://api.telegram.org/bot{self._token}/sendMessage",
                    json={
                        "chat_id": self._chat_id,
                        "text": (
                            "✅ <b>NetGuard Monitor</b>\n\n"
                            "Pesan uji berhasil terkirim! "
                            "Notifikasi keamanan kini aktif."
                        ),
                        "parse_mode": "HTML",
                    },
                    timeout=15,
                )
                data = resp.json()
                if data.get("ok"):
                    return True, "Pesan uji berhasil dikirim ke Telegram Anda."
                return False, f"Telegram menolak pesan: {data.get('description', data)}"
            except Exception as exc:
                return False, f"Gagal terhubung ke Telegram: {exc}"

        ok = self._bot.send_message(
            "✅ <b>NetGuard Monitor</b>\n\n"
            "Pesan uji berhasil terkirim! "
            "Notifikasi keamanan kini aktif."
        )
        if ok:
            return True, "Pesan uji berhasil dikirim ke Telegram Anda."
        return False, "Gagal mengirim pesan. Periksa token & chat ID."

    # -----------------------------------------------------------------
    # Proxy alert (dipakai backend)
    # -----------------------------------------------------------------
    def alert_unknown_device(self, ip: str, mac: str, vendor: str) -> bool:
        if self.enabled and self._bot:
            return self._bot.alert_unknown_device(ip, mac, vendor)
        return False

    def alert_internet_down(self, root_cause: str, detail: str) -> bool:
        if self.enabled and self._bot:
            return self._bot.alert_internet_down(root_cause, detail)
        return False

    def alert_internet_restored(self) -> bool:
        if self.enabled and self._bot:
            return self._bot.alert_internet_restored()
        return False

    def alert_security(self, title: str, description: str, severity: str = "high") -> bool:
        if self.enabled and self._bot:
            return self._bot.alert_security(title, description, severity)
        return False

    def send_text(self, text: str) -> bool:
        """Kirim pesan teks bebas ke Telegram (mis. laporan harian)."""
        if self.enabled and self._bot:
            return self._bot.send_message(text)
        logger.info("[Telegram nonaktif] Pesan tidak terkirim: %s", text[:120])
        return False
