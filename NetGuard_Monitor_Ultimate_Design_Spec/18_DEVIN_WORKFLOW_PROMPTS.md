# Devin Workflow Prompts

Gunakan satu prompt per fase. Jangan kirim semuanya sekaligus sebagai satu instruksi coding.

## Prompt 1 — Audit only
Baca `00_START_HERE.md` dan seluruh dokumen spesifikasi. Lalu ikuti `01_MASTER_INSTRUCTION.md` pada Tahap 0. Audit repository NetGuard Monitor yang sedang terbuka. Jangan mengubah kode, konfigurasi, dependency, database, atau file proyek. Isi `02_CURRENT_STATE_AUDIT.md` berdasarkan bukti nyata. Petakan seluruh halaman, fitur, API, WebSocket, database, agent, Telegram, PWA, event handler, dan dependensi UI. Jika tidak ditemukan, tulis BELUM DITEMUKAN. Akhiri dengan risiko, pertanyaan, dan rencana implementasi bertahap. Tunggu persetujuan saya.

## Prompt 2 — Design mapping
Berdasarkan audit yang telah disetujui, buat pemetaan halaman dan komponen aktual terhadap design system. Jangan coding dahulu. Tunjukkan token yang perlu dibuat, komponen yang dapat dipakai ulang, file yang disentuh, risiko, dan screenshot baseline yang perlu diambil. Jangan tambahkan halaman/fitur baru.

## Prompt 3 — Foundation
Implementasikan hanya design tokens, typography, surface, spacing, border, focus, dan theme foundation yang disetujui. Light Premium default untuk pengguna baru; pertahankan preferensi pengguna yang sudah tersimpan bila mekanisme itu ada. Midnight dan System harus konsisten. Jangan ubah API, backend, database, event handler, atau logika fitur. Jalankan tes dan laporkan file serta hasilnya.

## Prompt 4 — App shell
Implementasikan app shell berdasarkan audit dan desain yang disetujui. Pertahankan route, ID, selector, dan event binding yang digunakan fitur lama. Jangan menambah menu untuk fitur yang tidak ada. Uji semua navigasi dan viewport. Laporkan hasil.

## Prompt 5 — Satu halaman
Redesign hanya halaman [NAMA HALAMAN]. Pertahankan seluruh data, event, filter, aksi, API, dan state yang sudah ada. Jangan mengubah halaman lain kecuali token/shared component yang telah disetujui. Bandingkan screenshot sebelum/sesudah dan jalankan regression test halaman tersebut.

## Prompt 6 — Responsive pass
Periksa seluruh halaman pada 360, 390, 430, 768, 1024, 1280, 1440, dan 1920 px. Perbaiki overflow, clipping, overlap, target sentuh, tabel, chart, drawer, modal, dan topology. Jangan menyembunyikan fungsi penting tanpa alternatif. Jangan mengubah logika data.

## Prompt 7 — Final regression
Jalankan seluruh checklist `16_QA_AND_REGRESSION.md` dan `17_ACCEPTANCE_CRITERIA.md`. Jangan mengklaim PASS jika tidak diuji. Laporkan PASS/FAIL/NOT RUN/BLOCKED, error console, API/WebSocket regression, fitur yang belum diverifikasi, known issues, dan cara rollback. Jangan menambahkan fitur baru pada fase ini.
