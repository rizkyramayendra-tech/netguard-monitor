"""Bot Telegram untuk notifikasi & kontrol jarak jauh.

Fitur:
    - Mengirim alert real-time (perangkat asing, internet putus, serangan)
      dalam Bahasa Indonesia.
    - Perintah interaktif:
        /status              -> ringkasan kesehatan jaringan
        /devices             -> daftar perangkat yang terhubung
        /unknown             -> daftar perangkat asing/belum dipercaya
        /intruder [on|off]   -> atur Mode Waspada Penyusup
        /scan                -> picu pemindaian ulang jaringan
        /ping <ip>           -> ping IP tertentu
        /speedtest           -> jalankan pengukuran kecepatan internet
        /history             -> riwayat keluar/masuk perangkat
        /report              -> laporan ringkas jaringan saat ini
        /monitor [on|off]    -> pause/lanjutkan pemindaian (hemat daya)
        /block <ip>          -> blokir perangkat (1-klik)
        /unblock <ip>        -> buka blokir perangkat
        /shutdown            -> matikan server NetGuard

Bot ini diimplementasikan dengan Bot API Telegram murni (HTTP long
polling via `requests`) sehingga tidak memerlukan dependensi tambahan
seperti python-telegram-bot.

Jika TELEGRAM_BOT_TOKEN atau TELEGRAM_CHAT_ID kosong, bot berjalan
dalam mode nonaktif dan tidak akan crash — pesan hanya dicatat ke log.
"""

import json
import logging
import threading
import time
from typing import Callable, Dict, Optional

import requests

from . import config

logger = logging.getLogger("netguard.telegram")

API_BASE = "https://api.telegram.org/bot{token}/{method}"


class TelegramBot:
    """Klien Bot Telegram minimalis dengan long polling."""

    def __init__(
        self,
        token: Optional[str] = None,
        chat_id: Optional[str] = None,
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
        self.token = (token if token is not None else config.TELEGRAM_BOT_TOKEN).strip()
        self.chat_id = (chat_id if chat_id is not None else config.TELEGRAM_CHAT_ID).strip()

        # Callback untuk perintah bot (diisi oleh backend)
        self.on_status = on_status or (lambda: "Status tidak tersedia.")
        self.on_devices = on_devices or (lambda: "Daftar perangkat tidak tersedia.")
        self.on_speedtest = on_speedtest or (lambda: "Speedtest tidak tersedia.")
        self.on_scan = on_scan or (lambda: "Scan tidak tersedia.")
        self.on_unknown = on_unknown or (lambda: "Data perangkat tidak tersedia.")
        self.on_intruder = on_intruder or (lambda arg="": "Pengaturan tidak tersedia.")
        self.on_ping = on_ping or (lambda ip: "Ping tidak tersedia.")
        self.on_history = on_history or (lambda: "Riwayat tidak tersedia.")
        self.on_report = on_report or (lambda: "Laporan tidak tersedia.")
        self.on_monitor = on_monitor or (lambda arg="": "Pengaturan monitor tidak tersedia.")
        self.on_shutdown = on_shutdown or (lambda: "Shutdown tidak tersedia.")
        self.on_block = on_block or (lambda ip: "Blokir tidak tersedia.")
        self.on_unblock = on_unblock or (lambda ip: "Buka blokir tidak tersedia.")
        self.on_top = on_top or (lambda: "Peta topologi tidak tersedia.")
        self.on_audit = on_audit or (lambda ip: "Audit tidak tersedia.")
        self.on_trust = on_trust or (lambda arg: "Penandaan tidak tersedia.")
        self.on_alias = on_alias or (lambda arg: "Alias tidak tersedia.")
        self.on_wake = on_wake or (lambda ip: "Wake-on-LAN tidak tersedia.")
        self.on_cleanup = on_cleanup or (lambda: "Cleanup tidak tersedia.")
        self.on_doctor = on_doctor or (lambda: "AI System Doctor tidak tersedia.")
        self.on_ai = on_ai or (lambda arg: "AI Commander tidak tersedia.")
        self.on_remote = on_remote or (lambda arg="": "Akses jarak jauh tidak tersedia.")

        self._running = False
        self._thread: Optional[threading.Thread] = None
        self._offset = 0
        self._session = requests.Session()

    # -----------------------------------------------------------------
    # Properti status
    # -----------------------------------------------------------------
    @property
    def enabled(self) -> bool:
        """True jika token & chat_id terkonfigurasi dengan benar."""
        return bool(self.token) and bool(self.chat_id)

    # -----------------------------------------------------------------
    # API helpers
    # -----------------------------------------------------------------
    def _api_url(self, method: str) -> str:
        return API_BASE.format(token=self.token, method=method)

    def send_message(self, text: str, parse_mode: str = "HTML",
                     reply_markup: Optional[Dict] = None) -> bool:
        """Kirim pesan ke chat yang dikonfigurasi.

        Jika bot nonaktif, pesan dicatat ke log dan return False.
        """
        if not self.enabled:
            logger.info("[Telegram nonaktif] Pesan tidak terkirim: %s", text[:120])
            return False

        payload = {
            "chat_id": self.chat_id,
            "text": text,
            "parse_mode": parse_mode,
            "disable_web_page_preview": True,
        }
        if reply_markup:
            payload["reply_markup"] = reply_markup
        try:
            resp = self._session.post(
                self._api_url("sendMessage"),
                json=payload,
                timeout=15,
            )
            data = resp.json()
            if not data.get("ok"):
                logger.warning("Telegram API error: %s", data)
                return False
            return True
        except requests.RequestException as exc:
            logger.error("Gagal mengirim pesan Telegram: %s", exc)
            return False

    # -----------------------------------------------------------------
    # Alert helpers (pesan siap pakai dalam Bahasa Indonesia)
    # -----------------------------------------------------------------
    def alert_unknown_device(self, ip: str, mac: str, vendor: str) -> bool:
        """Alert ketika perangkat asing baru terdeteksi."""
        return self.send_message(
            "<b>PERINGATAN: Perangkat Asing Terdeteksi!</b>\n\n"
            f"• IP: <code>{ip}</code>\n"
            f"• MAC: <code>{mac}</code>\n"
            f"• Vendor: {vendor or 'Tidak diketahui'}\n\n"
            "Perangkat ini belum pernah tercatat di jaringan Anda. "
            "Periksa apakah ini perangkat yang Anda kenal."
        )

    def alert_internet_down(self, root_cause: str, detail: str) -> bool:
        """Alert ketika koneksi internet terputus."""
        return self.send_message(
            "<b>INTERNET TERPUTUS!</b>\n\n"
            f"• Diagnosis: <b>{root_cause}</b>\n"
            f"• Detail: {detail}\n\n"
            "NetGuard Monitor terus memantau pemulihan koneksi."
        )

    def alert_internet_restored(self) -> bool:
        """Alert ketika koneksi internet pulih."""
        return self.send_message(
            "<b>Koneksi Internet Pulih!</b>\n\n"
            "Jaringan kembali normal. Semua target monitoring terjangkau."
        )

    def alert_security(self, title: str, description: str, severity: str = "high") -> bool:
        """Alert generik untuk temuan keamanan (IDS)."""
        emoji = "" if severity == "critical" else ""
        return self.send_message(
            f"{emoji} <b>PERINGATAN KEAMANAN [{severity.upper()}]</b>\n\n"
            f"• {title}\n"
            f"• {description}\n\n"
            "Segera periksa perangkat di dashboard NetGuard Monitor."
        )

    # -----------------------------------------------------------------
    # Long polling loop
    # -----------------------------------------------------------------
    def start(self) -> bool:
        """Mulai thread polling getUpdates jika bot aktif."""
        if not self.enabled:
            logger.info(
                "Telegram Bot nonaktif (token/chat_id kosong). "
                "Isi TELEGRAM_BOT_TOKEN & TELEGRAM_CHAT_ID di .env untuk mengaktifkan."
            )
            return False

        if self._running:
            return True

        self._running = True
        self._thread = threading.Thread(
            target=self._poll_loop,
            name="netguard-telegram",
            daemon=True,
        )
        self._thread.start()
        logger.info("Telegram Bot polling dimulai.")
        return True

    def stop(self) -> None:
        self._running = False

    def is_running(self) -> bool:
        """True bila thread polling sedang aktif."""
        return bool(self._running and self._thread and self._thread.is_alive())

    def _poll_loop(self) -> None:
        """Loop long polling getUpdates."""
        while self._running:
            try:
                resp = self._session.get(
                    self._api_url("getUpdates"),
                    params={
                        "offset": self._offset,
                        "timeout": 25,
                        "allowed_updates": json.dumps(["message", "callback_query"]),
                    },
                    timeout=35,
                )
                data = resp.json()
                if not data.get("ok"):
                    # Token salah -> hindari spam log, retry lebih lambat
                    if data.get("error_code") == 401:
                        logger.warning("Token Telegram tidak valid (401). Retry dalam 60 detik.")
                        time.sleep(60)
                    else:
                        logger.warning("getUpdates gagal: %s", data)
                        time.sleep(5)
                    continue

                for update in data.get("result", []):
                    self._offset = update["update_id"] + 1
                    self._handle_update(update)

            except requests.RequestException as exc:
                logger.warning("Koneksi Telegram terputus, retry dalam 10s: %s", exc)
                time.sleep(10)
            except Exception as exc:
                logger.error("Error pada polling Telegram: %s", exc)
                time.sleep(5)

    # -----------------------------------------------------------------
    # Inline Keyboard /menu
    # -----------------------------------------------------------------
    _MENU_CATEGORIES = {
        "mon": ("Pemantauan", [
            ("Status", "c:/status"), ("Perangkat", "c:/devices"),
            ("Topologi", "c:/top"), ("Riwayat", "c:/history"),
            ("Laporan", "c:/report"),
        ]),
        "sec": ("Keamanan", [
            ("Perangkat Asing", "c:/unknown"), ("Mode Intruder", "c:/intruder"),
            ("Audit Port", "c:/audit"), ("Tandai Dikenal", "c:/trust"),
        ]),
        "diag": ("Diagnostik", [
            ("Ping IP", "c:/ping"), ("Scan Ulang", "c:/scan"),
            ("Speedtest", "c:/speedtest"), ("Bangunkan", "c:/wake"),
        ]),
        "ctl": ("Kontrol Server", [
            ("Blokir IP", "c:/block"), ("Buka Blokir", "c:/unblock"),
            ("Cleanup DB", "c:/cleanup"), ("Monitor", "c:/monitor"),
            ("Shutdown", "c:/shutdown"),
        ]),
        "ai": ("AI System Doctor", [
            ("AI System Doctor", "c:/doctor"), ("AI Commander", "c:/ai"),
        ]),
    }

    def _main_menu_markup(self) -> Dict:
        return {"inline_keyboard": [
            [{"text": "Pemantauan", "callback_data": "m:mon"},
             {"text": "Keamanan", "callback_data": "m:sec"}],
            [{"text": "Diagnostik", "callback_data": "m:diag"},
             {"text": "Kontrol Server", "callback_data": "m:ctl"}],
            [{"text": "AI System Doctor", "callback_data": "m:ai"}],
            [{"text": "Bantuan (/help)", "callback_data": "c:/help"}],
        ]}

    def _submenu_markup(self, cat: str) -> Dict:
        _, buttons = self._MENU_CATEGORIES[cat]
        rows = [
            [{"text": text, "callback_data": cb} for text, cb in buttons[i:i + 2]]
            for i in range(0, len(buttons), 2)
        ]
        rows.append([{"text": "Menu Utama", "callback_data": "home"}])
        return {"inline_keyboard": rows}

    def _send_main_menu(self, chat_id: str) -> bool:
        return self._reply_markup(
            chat_id,
            "<b>NetGuard Monitor — Panel Kontrol</b>\n\n"
            "Pilih kategori perintah di bawah, atau ketik /help untuk daftar lengkap.",
            self._main_menu_markup(),
        )

    def _handle_callback(self, cb: Dict) -> None:
        """Proses callback_query dari inline keyboard."""
        cb_id = cb.get("id")
        data = (cb.get("data") or "").strip()
        msg = cb.get("message") or {}
        chat_id = str((msg.get("chat") or {}).get("id", ""))
        from_user = cb.get("from") or {}
        if self.chat_id and chat_id != self.chat_id:
            return

        # Hapus indikator loading pada tombol
        try:
            self._session.post(
                self._api_url("answerCallbackQuery"),
                json={"callback_query_id": cb_id},
                timeout=10,
            )
        except Exception:
            pass

        if data == "home":
            self._send_main_menu(chat_id)
        elif data.startswith("m:") and data[2:] in self._MENU_CATEGORIES:
            title, _ = self._MENU_CATEGORIES[data[2:]]
            self._reply_markup(
                chat_id,
                f"{title}\n\nPilih aksi:",
                self._submenu_markup(data[2:]),
            )
        elif data.startswith("c:"):
            self._dispatch_command(chat_id, data[2:])

    def _handle_update(self, update: Dict) -> None:
        """Proses satu update pesan masuk."""
        # --- Inline keyboard callback ---
        cb = update.get("callback_query")
        if cb:
            self._handle_callback(cb)
            return

        message = update.get("message") or update.get("edited_message")
        if not message:
            return

        chat = message.get("chat", {})
        text = (message.get("text") or "").strip()
        chat_id = str(chat.get("id", ""))

        # Hanya layani chat yang dikonfigurasi
        if self.chat_id and chat_id != self.chat_id:
            return

        self._dispatch_command(chat_id, text)

    def _dispatch_command(self, chat_id: str, text: str) -> None:
        """Eksekusi satu perintah teks (dipakai message & inline keyboard)."""
        command = text.split()[0].split("@")[0].lower() if text else ""
        args = text.split()[1:]

        if command in ("/start", "/menu"):
            self._send_main_menu(chat_id)
        elif command == "/help":
            self._reply(
                chat_id,
                "<b>NetGuard Monitor Bot</b>\n\n"
                "Ketik /menu untuk panel tombol interaktif.\n\n"
                "Perintah yang tersedia:\n"
                "• /menu - Panel kontrol inline keyboard\n"
                "• /status - Status kesehatan jaringan\n"
                "• /devices - Daftar semua perangkat terhubung\n"
                "• /unknown - Daftar perangkat asing/belum dipercaya\n"
                "• /history - Riwayat keluar/masuk perangkat\n"
                "• /report - Laporan ringkas jaringan saat ini\n"
                "• /top - Peta topologi jaringan ringkas\n"
                "• /intruder [on|off] - Atur Mode Waspada Penyusup\n"
                "• /block <ip> - Blokir perangkat (1-klik)\n"
                "• /unblock <ip> - Buka blokir perangkat\n"
                "• /audit <ip> - Audit port keamanan perangkat\n"
                "• /trust <ip|mac> - Tandai perangkat dikenal\n"
                "• /alias <ip> <nama> - Beri nama perangkat\n"
                "• /wake <ip> - Bangunkan perangkat (Wake-on-LAN)\n"
                "• /ping <ip> - Ping IP tertentu\n"
                "• /scan - Picu pemindaian ulang jaringan\n"
                "• /speedtest - Uji kecepatan internet\n"
                "• /remote [start|stop|status] - Akses jarak jauh (Cloudflare Tunnel / Tailscale)\n"
                "• /cleanup - Bersihkan database & cache\n"
                "• /monitor [on|off] - Pause/lanjutkan pemindaian\n"
                "• /doctor - AI System Doctor (audit subsistem & saran upgrade)\n"
                "• /ai <perintah> - AI Commander (scan_network, trust_device, "
                "block_device, audit_device, run_speedtest, dll)\n"
                "• /shutdown - Matikan server NetGuard\n"
                "• /help - Tampilkan bantuan ini",
            )
        elif command == "/status":
            self._reply(chat_id, self.on_status())
        elif command == "/devices":
            self._reply(chat_id, self.on_devices())
        elif command == "/unknown":
            self._reply(chat_id, self.on_unknown())
        elif command == "/intruder":
            arg = args[0].lower() if args else ""
            self._reply(chat_id, self.on_intruder(arg))
        elif command == "/scan":
            self._reply(chat_id, " Memindai ulang jaringan, harap tunggu...")
            threading.Thread(
                target=lambda: self._reply(chat_id, self.on_scan()),
                daemon=True,
            ).start()
        elif command == "/ping":
            ip = args[0] if args else ""
            if not ip:
                self._reply(chat_id, "Format: /ping <alamat-ip>\nContoh: /ping 192.168.18.1")
            else:
                self._reply(chat_id, f" Mem-ping <code>{ip}</code>, harap tunggu...")
                threading.Thread(
                    target=lambda ip=ip: self._reply(chat_id, self.on_ping(ip)),
                    daemon=True,
                ).start()
        elif command == "/history":
            self._reply(chat_id, self.on_history())
        elif command == "/report":
            self._reply(chat_id, " Menyusun laporan ringkas, harap tunggu...")
            threading.Thread(
                target=lambda: self._reply(chat_id, self.on_report()),
                daemon=True,
            ).start()
        elif command == "/monitor":
            arg = args[0].lower() if args else ""
            self._reply(chat_id, self.on_monitor(arg))
        elif command == "/shutdown":
            self._reply(chat_id, self.on_shutdown())
        elif command == "/block":
            ip = args[0] if args else ""
            if not ip:
                self._reply(chat_id, "Format: /block <alamat-ip>\nContoh: /block 192.168.18.50")
            else:
                self._reply(chat_id, f" Memproses blokir <code>{ip}</code>...")
                threading.Thread(
                    target=lambda ip=ip: self._reply(chat_id, self.on_block(ip)),
                    daemon=True,
                ).start()
        elif command == "/unblock":
            ip = args[0] if args else ""
            if not ip:
                self._reply(chat_id, "Format: /unblock <alamat-ip>\nContoh: /unblock 192.168.18.50")
            else:
                self._reply(chat_id, f" Memproses buka blokir <code>{ip}</code>...")
                threading.Thread(
                    target=lambda ip=ip: self._reply(chat_id, self.on_unblock(ip)),
                    daemon=True,
                ).start()
        elif command == "/top":
            self._reply(chat_id, self.on_top())
        elif command == "/audit":
            ip = args[0] if args else ""
            if not ip:
                self._reply(chat_id, "Format: /audit <alamat-ip>\nContoh: /audit 192.168.18.50")
            else:
                threading.Thread(
                    target=lambda ip=ip: self._reply(chat_id, self.on_audit(ip)),
                    daemon=True,
                ).start()
        elif command == "/trust":
            arg = " ".join(args)
            if not arg:
                self._reply(chat_id, "Format: /trust <ip atau mac>\nContoh: /trust 192.168.18.50")
            else:
                self._reply(chat_id, self.on_trust(arg))
        elif command == "/alias":
            self._reply(chat_id, self.on_alias("".join(args)))
        elif command == "/wake":
            ip = args[0] if args else ""
            if not ip:
                self._reply(chat_id, "Format: /wake <alamat-ip>\nContoh: /wake 192.168.18.50")
            else:
                threading.Thread(
                    target=lambda ip=ip: self._reply(chat_id, self.on_wake(ip)),
                    daemon=True,
                ).start()
        elif command == "/cleanup":
            self._reply(chat_id, " Membersihkan database, harap tunggu...")
            threading.Thread(
                target=lambda: self._reply(chat_id, self.on_cleanup()),
                daemon=True,
            ).start()
        elif command == "/speedtest":
            self._reply(chat_id, " Menjalankan speedtest, harap tunggu...")
            # Jalankan di thread terpisah agar polling tidak terblokir
            threading.Thread(
                target=lambda: self._reply(chat_id, self.on_speedtest()),
                daemon=True,
            ).start()
        elif command == "/remote":
            arg = " ".join(args).strip().lower() or "status"
            self._reply(chat_id, " Memproses akses jarak jauh, harap tunggu...")
            threading.Thread(
                target=lambda a=arg: self._reply(chat_id, self.on_remote(a)),
                daemon=True,
            ).start()
        elif command == "/doctor":
            self._reply(chat_id, " Menjalankan AI System Doctor, harap tunggu...")
            threading.Thread(
                target=lambda: self._reply(chat_id, self.on_doctor()),
                daemon=True,
            ).start()
        elif command == "/ai":
            instruction = " ".join(args).strip()
            if not instruction:
                self._reply(
                    chat_id,
                    "Format: /ai <perintah>\n"
                    "Contoh:\n"
                    "• /ai scan_network\n"
                    "• /ai audit_device 192.168.18.50\n"
                    "• /ai trust_device 192.168.18.50\n"
                    "• /ai system_doctor\n\n"
                    "Perintah tersedia: scan_network, trust_device, "
                    "rename_device, block_device, unblock_device, "
                    "audit_device, cleanup_cache, run_speedtest, "
                    "wake_device, system_doctor.",
                )
            else:
                self._reply(chat_id, " AI Commander memproses perintah...")
                threading.Thread(
                    target=lambda i=instruction: self._reply(chat_id, self.on_ai(i)),
                    daemon=True,
                ).start()
        else:
            self._reply(
                chat_id,
                "Perintah tidak dikenal. Ketik /help untuk melihat daftar perintah.",
            )

    def _reply(self, chat_id: str, text: str,
               reply_markup: Optional[Dict] = None) -> bool:
        """Kirim balasan ke chat tertentu (untuk perintah interaktif)."""
        if not self.enabled or not chat_id:
            logger.info("[Telegram nonaktif] Balasan: %s", text[:120])
            return False
        payload = {
            "chat_id": chat_id,
            "text": text,
            "parse_mode": "HTML",
            "disable_web_page_preview": True,
        }
        if reply_markup:
            payload["reply_markup"] = reply_markup
        try:
            resp = self._session.post(
                self._api_url("sendMessage"),
                json=payload,
                timeout=15,
            )
            return resp.json().get("ok", False)
        except requests.RequestException as exc:
            logger.error("Gagal membalas Telegram: %s", exc)
            return False

    def _reply_markup(self, chat_id: str, text: str, markup: Dict) -> bool:
        """Kirim pesan dengan inline keyboard."""
        return self._reply(chat_id, text, reply_markup=markup)
