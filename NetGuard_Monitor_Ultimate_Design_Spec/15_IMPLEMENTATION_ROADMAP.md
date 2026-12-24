# Implementation Roadmap

## Gate 0 — Audit
Output: audit aktual lengkap, feature inventory, integration map, risk register, plan.
Exit criteria: tidak ada asumsi kritis yang belum ditandai; pengguna menyetujui rencana.

## Gate 1 — Safe baseline
- Buat branch/backup.
- Catat baseline screenshot.
- Jalankan test/build yang tersedia.
- Simpan hasil baseline.
Exit: cara menjalankan dan kondisi awal tercatat.

## Gate 2 — Design foundation
- Implementasi design tokens.
- Theme switching.
- Typography, spacing, surface, border, focus.
- Validasi semua komponen inti.
Exit: tema konsisten tanpa mengubah fungsi.

## Gate 3 — App shell
- Sidebar/topbar/content frame.
- Active navigation.
- Responsive shell.
Exit: seluruh route lama masih dapat dibuka.

## Gate 4 — Page migration
Migrasikan satu halaman setiap kali. Urutan ditentukan berdasarkan dependensi dan risiko audit, bukan asumsi.
Setiap halaman: screenshot sebelum/sesudah, test interaksi, cek API/console/network.

## Gate 5 — Data visualization & topology
Perbaiki tampilan chart/topology tanpa mengubah sumber data, algoritma, atau kontrak.

## Gate 6 — Responsive & accessibility
Uji seluruh breakpoint, keyboard, focus, reduced motion, dan kontras.

## Gate 7 — Regression & polish
Jalankan seluruh test yang tersedia dan checklist manual. Perbaiki bug tanpa memperluas scope secara diam-diam.

## Gate 8 — Delivery
Sampaikan:
- Ringkasan perubahan.
- File yang diubah.
- Fitur yang diverifikasi.
- Tes yang dijalankan dan hasilnya.
- Tes yang tidak dapat dijalankan.
- Risiko tersisa.
- Cara rollback.
- Screenshot hasil.
