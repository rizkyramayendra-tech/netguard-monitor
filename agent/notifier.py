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
from typing import Callable, Dict, Optional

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
        on_top: Optional[Callable[[], str]] = None,
        on_audit: Optional[Callable[[str], str]] = None,
        on_trust: Optional[Callable[[str], str]] = None,
        on_alias: Optional[Callable[[str], str]] = None,
        on_wake: Optional[Callable[[str], str]] = None,
        on_cleanup: Optional[Callable[[], str]] = None,
        on_doctor: Optional[Callable[[], str]] = None,
        on_ai: Optional[Callable[[str], str]] = None,
        on_remote: Optional[Callable[[str], str]] = None,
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
        self._on_top = on_top
        self._on_audit = on_audit
        self._on_trust = on_trust
        self._on_alias = on_alias
        self._on_wake = on_wake
        self._on_cleanup = on_cleanup
        self._on_doctor = on_doctor
        self._on_ai = on_ai
        self._on_remote = on_remote

        self._bot: Optional[tg.TelegramBot] = None
        self._lock = threading.Lock()

        # Snapshot settings (referensi dict backend) untuk AI Analyst
        self.ai_settings: dict = {}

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
                    on_top=self._on_top,
                    on_audit=self._on_audit,
                    on_trust=self._on_trust,
                    on_alias=self._on_alias,
                    on_wake=self._on_wake,
                    on_cleanup=self._on_cleanup,
                    on_doctor=self._on_doctor,
                    on_ai=self._on_ai,
                    on_remote=self._on_remote,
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
                            "<b>NetGuard Monitor</b>\n\n"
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
            "<b>NetGuard Monitor</b>\n\n"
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
            insight = self._ai_note(
                "Analisis singkat: perangkat asing baru terdeteksi, langkah "
                "verifikasi & mitigasi yang tepat?",
                context=(
                    f"Perangkat asing: IP {ip}, MAC {mac}, "
                    f"vendor {vendor or '-'}."
                ),
                kind="alert",
            )
            suffix = (
                f"\n\n<b>Insight AI:</b>\n{insight}" if insight else ""
            )
            return self._bot.send_message(
                "<b>PERINGATAN: Perangkat Asing Terdeteksi!</b>\n\n"
                f"• IP: <code>{ip}</code>\n"
                f"• MAC: <code>{mac}</code>\n"
                f"• Vendor: {vendor or 'Tidak diketahui'}\n\n"
                "Perangkat ini belum pernah tercatat di jaringan Anda. "
                "Periksa apakah ini perangkat yang Anda kenal."
                + suffix
            )
        return False

    def alert_internet_down(self, root_cause: str, detail: str) -> bool:
        if self.enabled and self._bot:
            insight = self._ai_note(
                "Internet terputus — penyebab & langkah pemulihan cepat?",
                context=f"Root cause: {root_cause}. Detail: {detail}",
                kind="alert",
            )
            suffix = (
                f"\n\n<b>Insight AI:</b>\n{insight}" if insight else ""
            )
            return self._bot.send_message(
                "<b>INTERNET TERPUTUS!</b>\n\n"
                f"• Diagnosis: <b>{root_cause}</b>\n"
                f"• Detail: {detail}\n\n"
                "NetGuard Monitor terus memantau pemulihan koneksi."
                + suffix
            )
        return False

    def alert_internet_restored(self) -> bool:
        if self.enabled and self._bot:
            return self._bot.alert_internet_restored()
        return False

    def alert_security(self, title: str, description: str, severity: str = "high") -> bool:
        if self.enabled and self._bot:
            insight = self._ai_note(
                "Ada peringatan keamanan jaringan — jelaskan risikonya "
                "dan mitigasi singkat?",
                context=f"{title}. {description}",
                kind="alert",
            )
            suffix = (
                f"\n\n<b>Insight AI:</b>\n{insight}" if insight else ""
            )
            emoji = "" if severity == "critical" else ""
            return self._bot.send_message(
                f"{emoji} <b>PERINGATAN KEAMANAN [{severity.upper()}]</b>\n\n"
                f"• {title}\n"
                f"• {description}\n\n"
                "Segera periksa perangkat di dashboard NetGuard Monitor."
                + suffix
            )
        return False

    def send_text(self, text: str) -> bool:
        """Kirim pesan teks bebas ke Telegram (mis. laporan harian)."""
        if self.enabled and self._bot:
            return self._bot.send_message(text)
        logger.info("[Telegram nonaktif] Pesan tidak terkirim: %s", text[:120])
        return False

    # -----------------------------------------------------------------
    # AI Analyst (multi-provider, dual-key failover, fallback instan)
    # -----------------------------------------------------------------
    def _ai_note(self, prompt: str, context: str = "", kind: str = "general") -> str:
        """Ambil insight AI singkat; fallback bawaan bila provider gagal."""
        try:
            from . import ai_analyst

            result = ai_analyst.analyze(
                self.ai_settings or {}, prompt, context=context,
                kind=kind, use_cache=True,
            )
            text = (result.get("text") or "").strip()
            if not text:
                return ""
            # Batasi panjang insight agar alert tetap ringkas
            if len(text) > 600:
                text = text[:597].rsplit(" ", 1)[0] + "..."
            return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        except Exception as exc:
            logger.debug("AI insight gagal: %s", exc)
            try:
                from . import ai_analyst

                return ai_analyst.fallback_insight(prompt, context, self.ai_settings or {})
            except Exception:
                return ""

    def ai_insight(self, prompt: str, context: str = "", kind: str = "general") -> str:
        """Insight AI terformat lengkap (dengan Tingkat Keyakinan)."""
        try:
            from . import ai_analyst

            settings = self.ai_settings or {}
            result = ai_analyst.analyze(
                settings, prompt, context=context,
                kind=kind, use_cache=True,
            )
            self._maybe_alert_quota(result, settings)
            return ai_analyst.format_ai_response(result)
        except Exception as exc:
            logger.debug("ai_insight gagal: %s", exc)
            return f"Analisis AI tidak tersedia: {exc}"

    def _maybe_alert_quota(self, result: Dict, settings: Dict) -> None:
        """Alert Telegram saat kuota AI habis (cooldown 6 jam)."""
        try:
            if not result.get("quota_exhausted"):
                return
            import time as _t
            now = _t.time()
            last = float(settings.get("ai_quota_alerted_at") or 0)
            if now - last < 6 * 3600:
                return
            settings["ai_quota_alerted_at"] = now
            self.send_text(
                "<b>Peringatan: Kuota AI Habis</b>\n\n"
                "Semua provider AI sedang kehabisan kuota atau tidak "
                "terjangkau. NetGuard Monitor tetap melindungi penuh via "
                "Local Expert Engine (analisis rule-based <5ms). Insight AI "
                "pulih otomatis saat kuota tersedia kembali."
            )
        except Exception as exc:
            logger.debug("Alert kuota AI (notifier) gagal: %s", exc)
