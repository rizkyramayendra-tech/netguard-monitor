# NetGuard Monitor v14.0 — Ultimate Enterprise Design Specification

**Tujuan:** menjadi sumber arahan desain, UX, implementasi frontend, responsivitas, aksesibilitas, dan quality assurance untuk redesign NetGuard Monitor.

## Cara menggunakan
1. Letakkan folder hasil ekstraksi ini di root repository NetGuard Monitor, berdampingan dengan `README.md` (jangan menimpa file proyek).
2. Minta Devin membaca seluruh dokumen sebelum mengubah kode.
3. Jalankan `01_MASTER_INSTRUCTION.md` dalam mode audit terlebih dahulu.
4. Tinjau `02_CURRENT_STATE_AUDIT.md` yang diisi Devin berdasarkan bukti dari repository.
5. Setujui rencana implementasi bertahap sebelum perubahan kode.
6. Kerjakan satu fase per satu fase dan jalankan pengujian regresi setelah setiap fase.

## Prinsip utama
- Source code dan perilaku aplikasi yang sudah berjalan adalah sumber kebenaran.
- Dokumen ini adalah spesifikasi target, bukan izin untuk mengarang fitur.
- Jangan menghapus, mengganti, atau menyamarkan fitur yang sudah ada.
- Jangan membuat data monitoring palsu seolah-olah data live.
- Jangan mengubah backend, database, API, WebSocket, agent, autentikasi, atau integrasi hanya demi tampilan.
- Jika ada konflik antara dokumen dan implementasi aktual, berhenti pada bagian yang konflik, jelaskan, lalu minta persetujuan.

## Dokumen
- `01_MASTER_INSTRUCTION.md` — instruksi utama untuk Devin.
- `02_CURRENT_STATE_AUDIT.md` — template inventaris dan audit aktual.
- `03_PRODUCT_UX_PRINCIPLES.md` — prinsip produk dan pengalaman pengguna.
- `04_VISUAL_DESIGN_SYSTEM.md` — warna, tipografi, spacing, elevation, radius.
- `05_THEME_SPECIFICATION.md` — Light Premium, Midnight Premium, System Adaptive.
- `06_APP_SHELL_AND_NAVIGATION.md` — struktur layout dan navigasi.
- `07_PAGE_SPECIFICATIONS.md` — standar halaman dashboard.
- `08_DATA_VISUALIZATION.md` — grafik, metrik, tabel, status data.
- `09_NETWORK_TOPOLOGY.md` — spesifikasi visual topologi jaringan.
- `10_COMPONENT_LIBRARY.md` — komponen dan state.
- `11_INTERACTION_MOTION.md` — interaksi, feedback, motion.
- `12_RESPONSIVE_SPECIFICATION.md` — mobile, tablet, desktop.
- `13_ACCESSIBILITY.md` — aksesibilitas.
- `14_SECURITY_PRIVACY_AND_DATA_INTEGRITY.md` — batasan keamanan dan integritas.
- `15_IMPLEMENTATION_ROADMAP.md` — fase pengerjaan.
- `16_QA_AND_REGRESSION.md` — pengujian menyeluruh.
- `17_ACCEPTANCE_CRITERIA.md` — definisi selesai.
- `18_DEVIN_WORKFLOW_PROMPTS.md` — prompt per tahap.
- `19_CHANGELOG_AND_DECISIONS.md` — catatan keputusan.
