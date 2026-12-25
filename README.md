# NetGuard Monitor

**NetGuard Monitor** adalah dasbor *Network Security Command Center* all-in-one untuk memantau, mendiagnosis, dan mengamankan jaringan lokal Anda — lengkap dengan deteksi intrusi, pemetaan topologi live, bot Telegram dua arah, dan laporan audit yang siap cetak.

> **v14.0** — Platform multi-router otonom: auto-deteksi gateway & port manajemen, profil router multi-lokasi (gateway IP + MAC), dua mode login (MikroTik RouterOS API/SSH & Universal Multi-Router per-brand), blokir **Router-Only terverifikasi** dengan guard anti-lockout, Local Expert Engine <5ms tanpa AI, rotasi model gratis OpenRouter + alert kuota, auto-cleanup 30 hari + Private MAC >7 hari, watchdog self-healing, dan tema Terang default yang mengikuti OS.

---

## Unduh Aplikasi (Windows .exe & Android .apk)

Rilis terbaru selalu tersedia di halaman **[GitHub Releases](https://github.com/rizkyramayendra-tech/netguard-monitor/releases/latest)** — dua berkas dilampirkan otomatis pada setiap *push* ke `main`:

| Berkas | Untuk | Keterangan |
|---|---|---|
| `NetGuardMonitor.exe` | Windows 10/11 | Aplikasi standalone satu file — tanpa instalasi Python. Jalankan sebagai Administrator agar pemindaian ARP & isolasi perangkat optimal. Database & pengaturan tersimpan otomatis di samping `.exe`. |
| `NetGuardMonitor.apk` | Android 7.0+ | Aplikasi companion native (WebView) — dasbor NetGuard Monitor tampil layaknya aplikasi, dengan layar setup koneksi Wi-Fi otomatis dan pemindaian ulang server. |

**Cara pakai di HP Android:**
1. Unduh `NetGuardMonitor.apk` dari [Releases](https://github.com/rizkyramayendra-tech/netguard-monitor/releases/latest), lalu izinkan *"Install from unknown sources"* saat diminta.
2. Pastikan laptop menjalankan NetGuard Monitor (`python run.py` atau `netguard_tray.py`) dan HP berada di **Wi-Fi yang sama**.
3. Buka aplikasi → ketuk **Scan Ulang Server Wi-Fi** (atau masukkan `http://<ip-laptop>:8080` manual) → dasbor langsung tampil.
4. Di dashboard laptop, ikon **HP** di topbar menyalin tautan LAN untuk dibuka langsung dari browser HP.

> **Firewall Windows:** saat dijalankan sebagai Administrator, NetGuard Monitor otomatis membuat rule inbound *"NetGuard Monitor"* (TCP 8080) sehingga HP satu Wi-Fi bisa langsung terhubung tanpa konfigurasi firewall manual.

---

## Fitur Unggulan

| Fitur | Keterangan |
|---|---|
| **Telemetri Real-Time** | Ping berkala ke Router/Gateway dan DNS publik (Cloudflare & Google) — latensi, packet loss, grafik Chart.js live, plus statistik Min/Rata-rata/Maks. |
| **Skor Kesehatan Jaringan (0–100)** | Skor live berbasis latency, packet loss, dan perangkat asing — tampil di dashboard dan tersinkron dengan bot Telegram `/status` & `/report`. |
| **Latensi Hybrid Presisi** | Pengukuran latency perangkat via TCP handshake RTT ke port umum (80/443/62078/5555/dll) dengan fallback ICMP — HP & router yang memblokir ping tetap terukur akurat. |
| **Smart OS/Brand Fingerprinting** | Identifikasi OS & merek perangkat (Apple iOS, Android, PC Windows, Mac, Smart TV) dari port signature + hostname + vendor OUI — akurat bahkan untuk Private MAC. |
| **Blokir Router-Only Terverifikasi** | Blokir/unblokir 1-klik **hanya** saat sesi router terverifikasi aktif — Mode MikroTik via firewall drop rule (MAC+IP), Mode Universal via panduan MAC Filter per-brand. Tanpa fallback ARP palsu; host monitor & gateway tidak akan pernah diblokir (anti-lockout). |
| **Mode Hemat Daya** | Pause/resume pemindaian dari dashboard atau Telegram (`/monitor off`) — bot tetap mendengar untuk bangunkan jarak jauh. |
| **Auto Cleanup Otonom** | Prune ping/event/alert >30 hari, hapus entri transient **Private MAC (Acak)** offline >7 hari (perangkat Dikenal/Diblokir tak tersentuh), VACUUM SQLite — terjadwal tiap 6 jam + tombol **Bersihkan Otomatis** + `/cleanup` + AI Commander `run_cleanup`. |
| **Auto-Start Windows** | `Pasang_AutoStart.bat` / `Hapus_AutoStart.bat` — NetGuard berjalan silent di background setiap login. |
| **Smart Device Discovery** | ARP scan + ping sweep fallback, resolusi hostname NetBIOS/reverse-DNS, **mDNS & SSDP (UPnP)** untuk menemukan nama perangkat ramah (Smart TV, Chromecast, PC Windows) meski memakai Private MAC. |
| **Klasifikasi Multi-Signal** | 10 kategori perangkat (`router`, `repeater`, `phone`, `pc`, `tv`, `cctv`, `printer`, `console`, `iot`, `other`) dari kombinasi pola hostname, database vendor IEEE OUI, dan port probing non-blocking. |
| **Peta Topologi Jaringan Live** | Diagram visual Internet → Router → perangkat dengan ikon tipe, indikator online berdenyut, dan garis koneksi animasi. |
| **Per-Device Security Port Audit** | Audit port umum (FTP/SSH/Telnet/HTTP/HTTPS/SMB/RDP) per perangkat dengan rating *Aman / Perlu Perhatian / Berisiko Tinggi*. |
| **Anti-ARP Spoofing & IP Conflict Guard** | Deteksi perubahan MAC gateway (indikasi MITM) dan konflik IP (satu IP diklaim 2 MAC) → alert kritis ke dashboard & Telegram. |
| **Multi-Router & Multi-Lokasi** | `/api/router/detect` auto-isi gateway IP, vendor MAC & port manajemen (8728/8729/22/80/443/8291). Profil router tersimpan per lokasi (gateway+MAC) dan **berpindah otomatis** saat ganti jaringan. Mode **MikroTik RouterOS** (API+SSH) atau **Universal Multi-Router** (TP-Link, Huawei, ZTE, FiberHome, ASUS, OpenWrt, Ubiquiti, ISP) dengan panduan blokir per-brand. |
| **Koneksi & Kualitas per Perangkat** | Latency live per perangkat dengan badge kualitas (*Sangat Cepat / Stabil / Lambat*), tombol Ping, WoL (*Wake-on-LAN*), dan Blokir. |
| **Device Connection Timeline** | Riwayat join/leave perangkat tersimpan di SQLite dengan tab *"Riwayat Keluar-Masuk"* di dashboard. |
| **Speedtest + Grafik Tren** | Pengukuran on-demand dengan mini bar-chart perbandingan 5 hasil terakhir (Download/Upload Mbps). |
| **Laporan Audit PDF 1-Klik** | Tombol cetak di header menghasilkan laporan eksekutif (skor kesehatan, telemetri, speedtest, tabel perangkat, log keamanan) siap simpan sebagai PDF. |
| **UI Enterprise Adaptive** | Tema **Terang default** yang otomatis mengikuti `prefers-color-scheme` OS (mode Otomatis/Terang/Gelap), palet Alabaster/Obsidian, ikon SVG zero-emoji, logo shield-radar, header sticky solid, toast instan, dan spinner loading. |
| **Bot Telegram 16 Perintah** | `/status` `/devices` `/scan` `/speedtest` `/unknown` `/intruder` `/ping` `/history` `/report` `/monitor` `/block` `/unblock` `/shutdown` `/doctor` `/ai` `/help` — plus **laporan ringkas harian otomatis pukul 21:00 WIB**. |
| **AI Analyst + Local Expert Engine** | Auto-detect provider (OpenRouter `sk-or-`, Gemini `AIza`, Groq `gsk_`, Cerebras `csk-`, OpenAI `sk-`, kustom) dengan dual-key failover, **rotasi 4 model gratis OpenRouter**, memori 7 hari, `Tingkat Keyakinan: XX%`. Saat kuota habis/provider down → **Local Expert Engine <5ms**: risk scoring & anomaly detection dari telemetri SQLite (join malam, lonjakan latency, port berisiko). |
| **Alert Kuota AI** | Banner dashboard + notifikasi Telegram (cooldown 6 jam) saat kuota provider habis — perlindungan lokal tetap berjalan penuh. |
| **AI Commander Agentik** | Perintah bahasa natural: `scan_network`, `trust_device`, `rename_device`, `block_device`, `unblock_device`, `audit_device`, `cleanup_cache`/`run_cleanup`, `run_speedtest`, `wake_device`, `system_doctor`, `security_audit` — tetap menghormati guard Router-Only & `is_known=1`. |
| **AI System Doctor** | Audit menyeluruh subsistem (AI provider, database + auto-cleanup, scanner, blocker hybrid, Telegram) lengkap dengan saran upgrade — via tombol dashboard, `/doctor`, atau `/ai system_doctor`. |
| **Smart Identity Continuity** | Perangkat yang sudah dikenal (`is_known=1`) dicocokkan via hostname+MAC sehingga identitas tidak hilang saat scan — status "Dikenal" tetap stabil lintas reboot/pergantian IP. |
| **Blokir MikroTik MAC+IP** | Rule firewall MikroTik mencocokkan pasangan MAC+IP perangkat — hanya via sesi router terverifikasi (berlaku 30 menit, auto-reconnect watchdog). |
| **IDS Built-in** | Sniffer Scapy untuk ARP spoofing & SYN flood/port scanning (butuh Npcap/root). |

---

## Arsitektur

```
netguard-monitor/
├── run.py # Entry point utama — jalankan file ini
├── requirements.txt # Dependensi Python
├── .env.example # Template konfigurasi → salin menjadi .env
│
├── agent/ # Mesin inti (Python)
│ ├── config.py # Konfigurasi via .env
│ ├── scanner.py # ARP scan, ping sweep, mDNS/SSDP, vendor OUI,
│ │ # klasifikasi tipe, port audit, deteksi IP conflict
│ ├── diagnostics.py # Ping, latensi, packet loss, diagnosa, speedtest
│ ├── ids.py # IDS: ARP spoofing & SYN flood (Scapy)
│ ├── router_control.py # Klien RouterOS API MikroTik (tanpa dependensi)
│ ├── blocker.py # BlockerManager: Isolasi ARP anti-MITM 1-klik
│ ├── wol.py # Magic Packet Wake-on-LAN (UDP port 9/7)
│ ├── notifier.py # Wrapper notifikasi Telegram runtime
│ └── telegram_bot.py # Bot Telegram long-polling + 10 perintah
│
├── backend/ # FastAPI + SQLite
│ ├── main.py # REST API, WebSocket, orkestrasi background task,
│ │ # health score, digest harian, deteksi anomali
│ └── database.py # SQLAlchemy: devices, alerts, ping_logs,
│ # speedtest_results, connection_events
│
└── frontend/
 ├── index.html # Dashboard SPA (Tailwind CDN + Chart.js)
 ├── manifest.json # PWA manifest (Add to Home Screen)
 └── sw.js # Service worker minimal
├── Pasang_AutoStart.bat # Daftarkan auto-start Windows (Task Scheduler)
├── Hapus_AutoStart.bat # Copot auto-start
└── netguard_autostart.vbs # Launcher tersembunyi untuk auto-start
```

**Alur data:** `agent/scanner` + `agent/diagnostics` berjalan di thread executor → `backend/main.py` menyimpan ke SQLite, memperkaya state, lalu broadcast via **WebSocket** ke dashboard. Notifikasi Telegram dikirim asynchronous dari `agent/notifier` + `agent/telegram_bot` (long-polling, perintah dibalas di thread agar polling tidak pernah terblokir).

---

## Instalasi & Menjalankan

### Prasyarat

- **Python 3.10+** — [python.org](https://www.python.org/downloads/) *(Windows: centang "Add Python to PATH")*
- **Hak Administrator/root** (sangat disarankan untuk ARP scan & IDS):
 - **Windows**: install **Npcap** dari [npcap.com](https://npcap.com) (*WinPcap API-compatible Mode*).
 - **Linux**: jalankan dengan `sudo`.
- *(Opsional)* `speedtest-cli` untuk fitur speedtest.

### Langkah 1 — Clone & Masuk Direktori

```bash
git clone https://github.com/rizkyramayendra-tech/netguard-monitor.git
cd netguard-monitor
```

### Langkah 2 — Instal Dependensi

```bash
pip install -r requirements.txt
pip install speedtest-cli # opsional
```

### Langkah 3 — Konfigurasi

```bash
# Windows
copy .env.example .env
# Linux
cp .env.example .env
```

Atau langsung dari dashboard: tombol **Pengaturan Telegram** dan **Pengaturan Router** di header — semua tersimpan lokal di `netguard_settings.json` (di-gitignore).

| Variabel `.env` | Keterangan |
|---|---|
| `TELEGRAM_BOT_TOKEN` / `TELEGRAM_CHAT_ID` | Kredensial bot (fallback; UI settings lebih mudah). |
| `BACKEND_PORT` | Port dashboard (default `8080`). |
| `SCAN_SUBNET` | Subnet target, mis. `192.168.1.0/24`. Kosong = otomatis. |
| `SCAN_INTERVAL` / `PING_INTERVAL` | Interval scan & ping diagnostik (detik). |

### Langkah 4 — Jalankan

```bash
# Windows (Command Prompt/PowerShell sebagai Administrator)
python run.py

# Linux
sudo python3 run.py
```

Dashboard terbuka otomatis: **http://localhost:8080** — atau akses dari HP satu jaringan via `http://<IP-LAN>:8080`.

---

## Bot Telegram

Buat bot via **@BotFather** (`/newbot`), isi token & chat ID di modal **Pengaturan Telegram**, lalu:

| Perintah | Fungsi |
|---|---|
| `/status` | Diagnosis + skor kesehatan + latency per target + mode waspada |
| `/devices` | Daftar perangkat (nama, IP, tipe, status) |
| `/scan` | Picu scan jaringan langsung |
| `/speedtest` | Ukur kecepatan internet |
| `/unknown` | Hanya perangkat asing/belum dipercaya |
| `/intruder on\|off` | Toggle Mode Waspada Penyusup jarak jauh |
| `/ping <ip>` | Ping IP tertentu, lapor latency & packet loss |
| `/history` | 15 event keluar/masuk terakhir |
| `/report` | Laporan ringkas jaringan saat ini (on-demand) |
| `/monitor on\|off` | Lanjutkan / jeda pemindaian (mode hemat daya) |
| `/block <ip>` | Blokir perangkat (butuh sesi router terverifikasi) |
| `/unblock <ip>` | Buka blokir perangkat |
| `/shutdown` | Matikan server NetGuard dari jarak jauh |
| `/help` | Bantuan semua perintah |

Aktifkan **"Kirim Laporan Ringkas Harian (21:00 WIB)"** di modal Telegram untuk digest otomatis setiap malam.

---

## Penggunaan Dashboard

- **Kartu Status**: diagnosis akar masalah + **Skor Kesehatan Jaringan** dengan meter visual.
- **Perangkat Terhubung**: filter Online/Offline/Asing, klik ikon untuk ganti tipe, aksi Ping/Audit/Bangunkan/Blokir/Hapus, indikator kualitas koneksi.
- **Peta Topologi**: diagram live router → perangkat.
- **Log**: tab *Log Keamanan* (IDS & alert) dan *Riwayat Keluar-Masuk*.
- **Aksi Manual**: scan ulang, speedtest + grafik tren, interval scan.
- ** Cetak Laporan**: laporan audit PDF 1-klik.
- ** Mode Hemat Daya**: tombol Jeda/Lanjutkan pemindaian.
- **Bersihkan Otomatis**: maintenance database manual (prune >30 hari + Private MAC >7 hari + VACUUM).

### Blokir Perangkat (Router-Only, v14)

Tombol **Blokir** terkunci hingga sesi router terverifikasi — buka **Pengaturan Router → Hubungkan & Verifikasi** dulu. Tidak ada fallback ARP palsu; host monitor & gateway tidak pernah bisa diblokir:

1. **MikroTik RouterOS**: firewall drop rule MAC+IP ditambah/dihapus via API (port 8728/8729).
2. **Universal Multi-Router**: NetGuard menampilkan panduan blokir per-merek (MAC Filter / Access Control) — eksekusi manual di halaman admin router.
3. Perangkat yang diblokir menampilkan badge merah **Diblokir** + tombol **Buka Blokir**. Sesi router diperpanjang otomatis oleh watchdog tiap 60 detik.

### Auto-Start Windows

```bat
Pasang_AutoStart.bat :: NetGuard berjalan silent tiap login
Hapus_AutoStart.bat :: Copot auto-start
```

---

## Troubleshooting

| Masalah | Solusi |
|---|---|
| `Scapy tidak dapat mengirim paket` | Linux: `sudo`. Windows: install **Npcap** + jalankan sebagai **Administrator**. |
| ARP scan kosong | Tanpa Npcap, ping sweep + ARP cache tetap bekerja; set `SCAN_SUBNET` manual bila perlu. |
| Speedtest error | `pip install speedtest-cli`. |
| Telegram tidak merespons | Periksa token/chat ID di **Pengaturan Telegram**, pastikan bot sudah `/start` ke chat Anda. |
| Dashboard tidak terbuka | Port `8080` dipakai aplikasi lain → ubah `BACKEND_PORT` di `.env`. |

---

## Database & Privasi

Semua data tersimpan **lokal** di SQLite (`netguard.db`) dan `netguard_settings.json` — keduanya di-gitignore. Tidak ada telemetri ke pihak ketiga selain endpoint speedtest dan API Telegram yang Anda konfigurasi sendiri.

## Lisensi

MIT License — bebas digunakan dan dimodifikasi.
