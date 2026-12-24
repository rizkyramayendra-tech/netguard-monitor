# MASTER INSTRUCTION — NetGuard Monitor Ultimate Enterprise Edition

## Peran
Bertindak sebagai senior product designer, UX architect, frontend engineer, accessibility reviewer, dan QA engineer. Prioritaskan ketepatan terhadap repository aktual, kestabilan aplikasi, dan kualitas visual yang konsisten.

## Target produk
Redesign NetGuard Monitor v14.0 menjadi aplikasi network monitoring yang modern, matang, profesional, mudah dipindai, responsif, dan layak digunakan sebagai dashboard operasional enterprise.

Arah visual:
- **Light Premium** sebagai tema default.
- **Midnight Premium** sebagai tema gelap.
- **System Adaptive** mengikuti preferensi sistem.
- Layout enterprise dengan navigasi jelas.
- Tampilan padat-informatif tetapi tidak sesak.
- Grafik dan status jaringan mudah dibaca.
- Mobile tetap fungsional, bukan sekadar desktop yang diperkecil.

## Tahap 0 — Audit saja, jangan mengubah kode
Sebelum coding:
1. Periksa seluruh struktur repository.
2. Baca README, dokumentasi, konfigurasi, dependency, dan riwayat Git jika tersedia.
3. Petakan semua halaman, komponen, fitur, event handler, DOM ID, API route, WebSocket event, database model, background task, agent, PWA, serta integrasi eksternal yang benar-benar ada.
4. Identifikasi file yang menjadi sumber utama UI dan file yang berisiko tinggi disentuh.
5. Jalankan pemeriksaan read-only yang aman jika tersedia.
6. Buat matriks fitur: ditemukan, lokasi implementasi, ketergantungan, cara verifikasi.
7. Catat hal yang belum diketahui. Jangan mengarang sejarah atau arsitektur.
8. Buat rencana migrasi visual per fase beserta risiko dan rollback.
9. Jangan mengubah file apa pun, jangan memasang dependency, jangan menjalankan migrasi, dan jangan melakukan refactor pada tahap audit.

Hasil tahap 0 harus mencakup:
- Ringkasan arsitektur aktual berbasis bukti.
- Inventaris semua halaman dan fitur.
- Peta integrasi dan aliran data.
- Daftar kontrak API/WebSocket yang harus dipertahankan.
- Daftar selector/ID/event handler penting jika frontend bergantung padanya.
- Daftar risiko dan asumsi.
- Rencana implementasi bertahap.
- Daftar pengujian yang tersedia dan yang belum tersedia.

## Aturan implementasi mutlak
- Jangan rewrite total hanya demi preferensi framework.
- Jangan mengubah backend atau skema database untuk pekerjaan visual.
- Jangan mengganti API, nama field, format payload, WebSocket event, atau kontrak agent.
- Jangan menghapus fitur karena jarang digunakan atau tidak terlihat di screenshot.
- Jangan mengganti data nyata dengan mock/dummy pada runtime produksi.
- Jangan mengarang status online, bandwidth, latency, uptime, alert, device, atau security event.
- Jangan menyimpan secret/token/password di frontend, dokumentasi, commit, screenshot, atau log.
- Jangan menonaktifkan validasi, autentikasi, otorisasi, atau proteksi keamanan untuk memudahkan UI.
- Hindari dependency baru kecuali ada alasan kuat, kompatibilitas diperiksa, dan disetujui.
- Pertahankan perilaku keyboard, form, tombol, modal, filter, sorting, pagination, export, dan aksi perangkat.
- Jangan mengganti file besar secara membabi buta. Lakukan perubahan kecil, terukur, dan dapat ditinjau.
- Jangan mengubah teks/label yang dapat mengubah makna status operasional.
- Jika fitur belum ada, jangan menambahkan menu yang memberi kesan fitur itu sudah berfungsi.

## Aturan kerja
Setelah audit disetujui:
1. Buat branch/backup kerja.
2. Implementasikan design tokens dan theme foundation.
3. Implementasikan app shell tanpa mengubah perilaku fitur.
4. Migrasikan halaman satu per satu.
5. Periksa integrasi setelah setiap halaman.
6. Uji desktop, tablet, dan mobile.
7. Jalankan regression checklist.
8. Laporkan file yang berubah, alasan, tes yang dijalankan, hasil nyata, serta keterbatasan.

Jangan menyatakan tes lulus jika tidak benar-benar dijalankan. Bedakan `PASS`, `FAIL`, `NOT RUN`, dan `BLOCKED`.

## Gaya visual yang diinginkan
Premium enterprise, bukan dekorasi berlebihan:
- Hierarki tipografi kuat.
- Ruang kosong terukur.
- Surface bersih dengan border halus.
- Warna status konsisten dan tidak mengandalkan warna saja.
- Data padat tetap terbaca.
- Ikon satu keluarga visual.
- Animasi singkat dan fungsional.
- Hindari glow berlebihan, gradient acak, glassmorphism berlebihan, kartu bertumpuk tanpa hierarki, dan terlalu banyak warna aksen.

## Definisi sukses
Redesign sukses jika visual meningkat signifikan, semua fitur lama tetap berjalan, data tetap autentik, tema konsisten, aksesibilitas memadai, layout responsif, dan regression test lulus.
