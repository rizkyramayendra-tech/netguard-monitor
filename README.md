# 🛡️ NetGuard Monitor

**NetGuard Monitor** adalah dasbor *Network Security Command Center* all-in-one untuk memantau, mendiagnosis, dan mengamankan jaringan lokal Anda — lengkap dengan deteksi intrusi, pemetaan topologi live, bot Telegram dua arah, dan laporan audit yang siap cetak.

> **v11.0** — Network Health Score real-time, Laporan PDF 1-klik, riwayat speedtest, dan Anti-ARP Spoofing / IP Conflict Guard.

---

## ✨ Fitur Unggulan

| Fitur | Keterangan |
|---|---|
| 📡 **Telemetri Real-Time** | Ping berkala ke Router/Gateway dan DNS publik (Cloudflare & Google) — latensi, packet loss, grafik Chart.js live, plus statistik Min/Rata-rata/Maks. |
| ❤️ **Skor Kesehatan Jaringan (0–100)** | Skor live berbasis latency, packet loss, dan perangkat asing — tampil di dashboard dan tersinkron dengan bot Telegram `/status` & `/report`. |
| 🔍 **Smart Device Discovery** | ARP scan + ping sweep fallback, resolusi hostname NetBIOS/reverse-DNS, **mDNS & SSDP (UPnP)** untuk menemukan nama perangkat ramah (Smart TV, Chromecast, PC Windows) meski memakai Private MAC. |
| 🧠 **Klasifikasi Multi-Signal** | 10 kategori perangkat (`router`, `repeater`, `phone`, `pc`, `tv`, `cctv`, `printer`, `console`, `iot`, `other`) dari kombinasi pola hostname, database vendor IEEE OUI, dan port probing non-blocking. |
| 🗺️ **Peta Topologi Jaringan Live** | Diagram visual Internet → Router → perangkat dengan ikon tipe, indikator online berdenyut, dan garis koneksi animasi. |
| 🔐 **Per-Device Security Port Audit** | Audit port umum (FTP/SSH/Telnet/HTTP/HTTPS/SMB/RDP) per perangkat dengan rating *Aman / Perlu Perhatian / Berisiko Tinggi*. |
| 🚨 **Anti-ARP Spoofing & IP Conflict Guard** | Deteksi perubahan MAC gateway (indikasi MITM) dan konflik IP (satu IP diklaim 2 MAC) → alert kritis ke dashboard & Telegram. |
| 🛣️ **Universal Router & MikroTik Integration** | Mode Router Standar (buka halaman admin) atau MikroTik RouterOS API otomatis — blokir perangkat 1-klik via firewall drop rule, plus panduan MAC-blocking untuk router web biasa. |
| 📶 **Koneksi & Kualitas per Perangkat** | Latency live per perangkat dengan badge kualitas (*Sangat Cepat / Stabil / Lambat*), tombol Ping, WoL (*Wake-on-LAN*), dan Blokir. |
| 📋 **Device Connection Timeline** | Riwayat join/leave perangkat tersimpan di SQLite dengan tab *"Riwayat Keluar-Masuk"* di dashboard. |
| 🧪 **Speedtest + Grafik Tren** | Pengukuran on-demand dengan mini bar-chart perbandingan 5 hasil terakhir (Download/Upload Mbps). |
| 📄 **Laporan Audit PDF 1-Klik** | Tombol cetak di header menghasilkan laporan eksekutif (skor kesehatan, telemetri, speedtest, tabel perangkat, log keamanan) siap simpan sebagai PDF. |
| 🎨 **UI Enterprise Light/Dark** | Tema terang/gelap dengan sinkronisasi `prefers-color-scheme`, mode waspada penyusup, dan popover pemilih tipe perangkat. |
| 🤖 **Bot Telegram 10 Perintah** | `/start` `/help` `/status` `/devices` `/scan` `/speedtest` `/unknown` `/intruder` `/ping` `/history` `/report` — plus **laporan ringkas harian otomatis pukul 21:00 WIB**. |
| 🛡️ **IDS Built-in** | Sniffer Scapy untuk ARP spoofing & SYN flood/port scanning (butuh Npcap/root). |

---

## 🏗️ Arsitektur

```
netguard-monitor/
├── run.py                  # Entry point utama — jalankan file ini
├── requirements.txt        # Dependensi Python
├── .env.example            # Template konfigurasi → salin menjadi .env
│
├── agent/                  # Mesin inti (Python)
│   ├── config.py           # Konfigurasi via .env
│   ├── scanner.py          # ARP scan, ping sweep, mDNS/SSDP, vendor OUI,
│   │                      #   klasifikasi tipe, port audit, deteksi IP conflict
│   ├── diagnostics.py      # Ping, latensi, packet loss, diagnosa, speedtest
│   ├── ids.py              # IDS: ARP spoofing & SYN flood (Scapy)
│   ├── router_control.py   # Klien RouterOS API MikroTik (tanpa dependensi)
│   ├── wol.py              # Magic Packet Wake-on-LAN (UDP port 9/7)
│   ├── notifier.py         # Wrapper notifikasi Telegram runtime
│   └── telegram_bot.py     # Bot Telegram long-polling + 10 perintah
│
├── backend/                # FastAPI + SQLite
│   ├── main.py             # REST API, WebSocket, orkestrasi background task,
│   │                      #   health score, digest harian, deteksi anomali
│   └── database.py         # SQLAlchemy: devices, alerts, ping_logs,
│                          #   speedtest_results, connection_events
│
└── frontend/
    ├── index.html          # Dashboard SPA (Tailwind CDN + Chart.js)
    ├── manifest.json       # PWA manifest (Add to Home Screen)
    └── sw.js               # Service worker minimal
```

**Alur data:** `agent/scanner` + `agent/diagnostics` berjalan di thread executor → `backend/main.py` menyimpan ke SQLite, memperkaya state, lalu broadcast via **WebSocket** ke dashboard. Notifikasi Telegram dikirim asynchronous dari `agent/notifier` + `agent/telegram_bot` (long-polling, perintah dibalas di thread agar polling tidak pernah terblokir).

---

## 🚀 Instalasi & Menjalankan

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
pip install speedtest-cli   # opsional
```

### Langkah 3 — Konfigurasi

```bash
# Windows
copy .env.example .env
# Linux
cp .env.example .env
```

Atau langsung dari dashboard: tombol **⚙️ Pengaturan Telegram** dan **🛣️ Pengaturan Router** di header — semua tersimpan lokal di `netguard_settings.json` (di-gitignore).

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

## 📱 Bot Telegram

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
| `/help` | Bantuan semua perintah |

Aktifkan **"Kirim Laporan Ringkas Harian (21:00 WIB)"** di modal Telegram untuk digest otomatis setiap malam.

---

## 🖥️ Penggunaan Dashboard

- **Kartu Status**: diagnosis akar masalah + **Skor Kesehatan Jaringan** dengan meter visual.
- **Perangkat Terhubung**: filter Online/Offline/Asing, klik ikon untuk ganti tipe, aksi Ping/Audit/Bangunkan/Blokir/Hapus, indikator kualitas koneksi.
- **Peta Topologi**: diagram live router → perangkat.
- **Log**: tab *Log Keamanan* (IDS & alert) dan *Riwayat Keluar-Masuk*.
- **Aksi Manual**: scan ulang, speedtest + grafik tren, interval scan.
- **🖨️ Cetak Laporan**: laporan audit PDF 1-klik.

---

## ⚠️ Troubleshooting

| Masalah | Solusi |
|---|---|
| `Scapy tidak dapat mengirim paket` | Linux: `sudo`. Windows: install **Npcap** + jalankan sebagai **Administrator**. |
| ARP scan kosong | Tanpa Npcap, ping sweep + ARP cache tetap bekerja; set `SCAN_SUBNET` manual bila perlu. |
| Speedtest error | `pip install speedtest-cli`. |
| Telegram tidak merespons | Periksa token/chat ID di **Pengaturan Telegram**, pastikan bot sudah `/start` ke chat Anda. |
| Dashboard tidak terbuka | Port `8080` dipakai aplikasi lain → ubah `BACKEND_PORT` di `.env`. |

---

## 🗄️ Database & Privasi

Semua data tersimpan **lokal** di SQLite (`netguard.db`) dan `netguard_settings.json` — keduanya di-gitignore. Tidak ada telemetri ke pihak ketiga selain endpoint speedtest dan API Telegram yang Anda konfigurasi sendiri.

## 📄 Lisensi

MIT License — bebas digunakan dan dimodifikasi.
