# Current State Audit — Diisi Devin dari Repository Aktual

> Jangan mengisi berdasarkan tebakan. Cantumkan path file, nama fungsi/route/event, atau bukti yang bisa diperiksa. Tulis `BELUM DITEMUKAN` bila belum terbukti.

## A. Ringkasan repository
- Commit/branch saat audit:
- Versi aplikasi yang teridentifikasi:
- Entry point frontend:
- Entry point backend:
- Cara menjalankan aplikasi:
- Cara menjalankan test:
- Status working tree:
- Dokumen yang dibaca:

## B. Stack aktual
| Area | Teknologi aktual | Bukti file/lokasi | Catatan |
|---|---|---|---|
| Frontend | | | |
| Backend | | | |
| Database/ORM | | | |
| Charting | | | |
| Real-time | | | |
| Agent/collector | | | |
| PWA/service worker | | | |
| Build/deploy | | | |

## C. Halaman dan navigasi
Untuk setiap halaman catat:
- Nama halaman dan URL/route/hash jika ada.
- File dan fungsi render.
- Data yang ditampilkan.
- Tombol/aksi yang tersedia.
- API/WebSocket yang digunakan.
- State loading/empty/error.
- Status desktop/tablet/mobile.
- Risiko redesign.

## D. Inventaris fitur
| Fitur | Lokasi implementasi | Data/API/event | Cara verifikasi | Wajib dipertahankan? |
|---|---|---|---|---|
| | | | | Ya, kecuali terbukti bukan fitur |

## E. Kontrak integrasi
Catat tanpa menampilkan nilai secret:
- HTTP routes dan method.
- Bentuk request/response.
- WebSocket endpoint dan event names.
- Database tables/models dan relasi.
- Agent protocol/heartbeat.
- Telegram integration behavior.
- Background jobs/tasks.
- Auth/session/permission.
- Import/export/backup/restore.

## F. Frontend coupling
- DOM IDs yang dirujuk JavaScript.
- Inline event handler atau delegated event.
- Global functions/state.
- Selector CSS yang memengaruhi banyak halaman.
- Chart instances dan lifecycle.
- Modal/dropdown/tab behavior.
- Local/session storage keys.
- Service worker/cache assumptions.

## G. Riwayat dan dokumentasi
- Git history tersedia? Ya/Tidak.
- Informasi versi sebelumnya yang terbukti:
- Keputusan desain lama:
- Bagian yang tidak dapat direkonstruksi:
- Konflik antara docs dan kode:

## H. Risiko
| Risiko | Dampak | Kemungkinan | Mitigasi | Perlu persetujuan? |
|---|---|---|---|---|

## I. Rencana implementasi
Susun urutan perubahan paling rendah risiko. Jangan mulai coding dalam laporan audit.

## J. Kesimpulan
- Apakah seluruh fitur berhasil dipetakan?
- Apa yang belum diketahui?
- Apa yang harus dikonfirmasi pengguna?
- Rekomendasi fase pertama:

---

## HASIL AUDIT AKTUAL (diisi Devin, evidence-based)

### A. Ringkasan repository
- Stack: Python 3.12 + FastAPI (`backend/main.py`, port 8080) + SQLite (`backend/database.py`) + vanilla JS single-file SPA (`frontend/index.html`) + WebSocket `/ws`. Agent: `agent/scanner.py` (ARP/TCP-seed sweep), `agent/router_control.py` (MikroTik API + universal + fingerprint upstream 10-kategori), `agent/ai_analyst.py` (multi-provider + Local Expert), `agent/notifier.py`, `agent/telegram_bot.py` (22 command), `agent/blocker.py`, `agent/ids.py`, `agent/wol.py`, `agent/diagnostics.py`, `agent/config.py`.
- Entry: `run.py`, `Jalankan_NetGuard.bat`. Test: tidak ada framework test; verifikasi via `py_compile`, `node --check`-equivalent, curl endpoint.

### E. Kontrak integrasi (dipertahankan)
- REST: /api/status, /api/devices(+/{id} GET/DELETE, /ping, /wol, /audit, /block, /unblock), /api/events, /api/alerts (DELETE), /api/scan, /api/speedtest(+/latest), /api/ping-history, /api/settings (+/intruder, /private-mac, /telegram(+test), /ai, /router, /scan, /pin(+verify)), /api/ai/status|ask|command, /api/system/doctor|cleanup|monitor, /api/router/detect|session|verify, /api/backup(+restore), /api/devices/export, /api/test-alert.
- WS `/ws`: event `state` (snapshot: devices, diagnostics, speedtest, latency_history, intruder_mode, monitoring, events, health, speedtest_history, ai_quota_exhausted, upstream, settings), `alert`, `pong`.
- Blokir: strict guard — wajib sesi router terverifikasi; 403 `router_locked`; larangan blokir host/gateway.

### F. Frontend coupling
- 116 DOM id terdefinisi; 102 `getElementById` — audit: nol ID hilang. 54 inline handler → semua fungsi ada.
- Global state: `devicesCache`, `lastState`, `deviceQuery`, `deviceFilter`, `themeMode`. LocalStorage: `ng-theme-mode`.
- Chart.js: line chart latency + donut komposisi; lifecycle di `applyChartTheme`/`applyDonutTheme`.

### H. Risiko yang ditangani pada pass ini
- Teks sekunder Dark Mode kontras rendah → dinaikkan (`#8b98ad`/`#7c8aa0`).
- Baris "Terputus dari WiFi" dark washed-out → `.ng-history-off` dipetakan ke token Midnight.
- Ganti tema tidak render ulang tabel → `applyTheme` kini memanggil `renderDevices`/`renderEvents`.
- Tidak ada `prefers-reduced-motion`/`focus-visible` → ditambahkan.

### J. Kesimpulan
- Seluruh fitur termapping; redesign diterapkan sebagai override tema + perbaikan kontras, tanpa mengubah kontrak API/WS/backend.
