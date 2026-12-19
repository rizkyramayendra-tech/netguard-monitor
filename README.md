# 🛡️ NetGuard Monitor

**NetGuard Monitor** adalah aplikasi all-in-one untuk memantau keamanan dan kesehatan jaringan lokal Anda. Aplikasi ini menggabungkan *device discovery*, *diagnostik router & ISP*, *sistem deteksi intrusi (IDS)*, notifikasi **Telegram**, dan **dasbor web real-time** dalam satu paket yang mudah dijalankan.

> **v2.0** — Pemindai jaringan andal tanpa Npcap (ping sweep + ARP cache), speedtest dengan fallback Cloudflare, alias & manajemen perangkat, dukungan PWA (Add to Home Screen), dan URL LAN untuk akses dari HP.

---

## ✨ Fitur Utama

| Fitur | Keterangan |
|---|---|
| 🔍 **Deteksi Perangkat (ARP Scan)** | Memindai subnet lokal, menampilkan IP, MAC Address, dan vendor perangkat. Perangkat baru yang belum pernah terlihat ditandai **"Perangkat Asing"**. |
| 📶 **Diagnostik Router & ISP** | Ping berkala ke Gateway dan DNS publik (1.1.1.1 & 8.8.8.8) untuk mengukur latensi & packet loss, lalu mendiagnosis otomatis: `Router/WiFi Bermasalah`, `ISP/Internet Terputus`, atau `Jaringan Normal`. |
| ⚡ **Speedtest** | Pengukuran kecepatan download/upload on-demand melalui `speedtest-cli` (manual via dashboard atau perintah Telegram `/speedtest`). |
| 🚨 **Intrusion Detection (IDS)** | Sniffer Scapy yang mendeteksi **ARP Spoofing / Man-in-the-Middle** dan **SYN Flood / Port Scanning**. |
| 🤖 **Bot Telegram** | Notifikasi real-time dalam Bahasa Indonesia + perintah interaktif `/status`, `/devices`, `/speedtest`. |
| 📊 **Dashboard Web** | Antarmuka modern (Tailwind CSS + Chart.js) dengan kartu status, grafik latensi real-time, tabel perangkat, dan log keamanan live via WebSocket. |

---

## 📁 Struktur Proyek

```
netguard-monitor/
├── run.py                  # Entry point utama (jalankan file ini)
├── requirements.txt        # Daftar dependensi Python
├── .env.example            # Contoh konfigurasi -> salin menjadi .env
├── .gitignore              # File yang diabaikan Git
│
├── agent/                  # Mesin inti (Python)
│   ├── config.py           # Pembacaan konfigurasi .env
│   ├── scanner.py          # ARP Scan + deteksi subnet + lookup vendor MAC
│   ├── diagnostics.py      # Ping, latensi, packet loss, diagnosa, speedtest
│   ├── ids.py              # IDS: deteksi ARP spoofing & SYN flood (Scapy)
│   └── telegram_bot.py     # Bot Telegram (notifikasi + perintah)
│
├── backend/                # Server FastAPI + Database
│   ├── main.py             # REST API, WebSocket, orkestrasi background task
│   └── database.py         # Model SQLAlchemy (devices, alerts, ping_logs, speedtest)
│
└── frontend/
    └── index.html          # Dashboard web (Tailwind CDN + Chart.js)
```

---

## 🚀 Instalasi & Menjalankan

### Prasyarat

- **Python 3.10+** ([unduh di python.org](https://www.python.org/downloads/))
  - ⚠️ **Windows**: centang *"Add Python to PATH"* saat instalasi.
- **Keistimewaan Administrator/root** (sangat disarankan):
  - ARP scan & sniffing paket (IDS) memerlukan hak istimewa.
  - **Windows**: install **Npcap** dari [npcap.com](https://npcap.com) (pilih *"WinPcap API-compatible Mode"* saat instalasi).
  - **Linux**: jalankan dengan `sudo`.
- *(Opsional)* `speedtest-cli` untuk pengukuran kecepatan internet.

### Langkah 1 — Clone & Masuk ke Direktori

```bash
git clone https://github.com/<username-anda>/netguard-monitor.git
cd netguard-monitor
```

### Langkah 2 — Instal Dependensi

```bash
# Windows & Linux sama:
pip install -r requirements.txt

# Opsional: untuk fitur speedtest
pip install speedtest-cli
```

> Di beberapa sistem Linux, gunakan `pip3` atau `python3 -m pip`.

### Langkah 3 — Konfigurasi (.env)

```bash
# Windows
copy .env.example .env

# Linux
cp .env.example .env
```

Buka `.env` dengan editor teks dan sesuaikan isinya:

| Variabel | Keterangan |
|---|---|
| `TELEGRAM_BOT_TOKEN` | Token dari [@BotFather](https://t.me/BotFather). **Kosongkan jika tidak dipakai.** |
| `TELEGRAM_CHAT_ID` | Chat ID Anda (dapat diperoleh via @userinfobot). |
| `BACKEND_PORT` | Port dashboard (default `8080`). |
| `SCAN_SUBNET` | Subnet target, mis. `192.168.1.0/24`. Kosong = otomatis. |
| `SCAN_INTERVAL` | Interval ARP scan dalam detik (default `60`). |
| `PING_INTERVAL` | Interval ping diagnostik (default `5`). |
| `SYN_THRESHOLD` / `SYN_WINDOW` | Ambang deteksi SYN flood. |

### Langkah 4 — Jalankan Aplikasi

**Linux:**
```bash
sudo python3 run.py
```

**Windows (PowerShell/CMD sebagai Administrator):**
```powershell
python run.py
```

Dashboard akan terbuka otomatis di browser: **http://localhost:8080**

---

## 📱 Setup Bot Telegram (Opsional)

1. Buka Telegram → cari **@BotFather** → kirim `/newbot` → ikuti instruksi → salin **Token**.
2. Isi `TELEGRAM_BOT_TOKEN` di `.env`.
3. Cari **@userinfobot** → kirim `/start` → salin **Chat ID** Anda → isi `TELEGRAM_CHAT_ID`.
4. Restart aplikasi. Bot akan mengirim notifikasi saat:
   - Perangkat asing baru terdeteksi
   - Internet terputus / pulih
   - Serangan terdeteksi (ARP spoofing, SYN flood)

**Perintah bot:**
- `/status` — Ringkasan kesehatan jaringan
- `/devices` — Daftar perangkat terhubung
- `/speedtest` — Uji kecepatan internet
- `/help` — Bantuan

---

## 🖥️ Penggunaan Dashboard

- **Kartu Status**: indikator hijau/kuning/merah untuk Router, ISP, dan status keseluruhan beserta diagnosis akar masalah.
- **Grafik Latensi**: riwayat latency real-time untuk Router, Cloudflare DNS, dan Google DNS.
- **Tabel Perangkat**: IP, MAC, vendor, dan status (*Perangkat Asing* = perangkat baru).
- **Log Keamanan**: peringatan IDS secara live.
- **Tombol Aksi**: `Scan Ulang Jaringan` dan `Jalankan Speedtest`.

---

## ⚠️ Troubleshooting

| Masalah | Solusi |
|---|---|
| `Scapy tidak dapat mengirim paket` / permission error | Linux: jalankan `sudo`. Windows: install **Npcap** + jalankan sebagai **Administrator**. |
| ARP scan tidak menemukan perangkat | Pastikan Npcap terinstal dan firewall mengizinkan Scapy. Coba set `SCAN_SUBNET` manual di `.env`. |
| Speedtest error "belum terinstal" | Jalankan `pip install speedtest-cli`. |
| Telegram tidak mengirim pesan | Periksa `TELEGRAM_BOT_TOKEN` & `TELEGRAM_CHAT_ID` di `.env`, lalu restart. |
| Dashboard tidak terbuka | Pastikan port `8080` tidak dipakai aplikasi lain; ubah `BACKEND_PORT` di `.env`. |

---

## 🗄️ Database

Data disimpan lokal dalam file SQLite (`netguard.db`): riwayat perangkat, alert keamanan, log ping, dan hasil speedtest. File ini **tidak** di-commit ke Git.

## 📄 Lisensi

MIT License — bebas digunakan dan dimodifikasi.
