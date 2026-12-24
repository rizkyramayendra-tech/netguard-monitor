# Acceptance Criteria — Definition of Done

Redesign hanya dianggap selesai bila seluruh kriteria berikut dipenuhi atau pengecualiannya disetujui secara eksplisit.

## Visual quality
- Tampilan konsisten dan profesional di seluruh halaman.
- Light Premium menjadi default untuk pengguna baru.
- Midnight Premium dan System Adaptive berfungsi.
- Tidak ada komponen yang tertinggal dengan warna tema lama.
- Tipografi, spacing, radius, border, iconography, dan status konsisten.

## UX
- Informasi penting dapat dipindai dengan cepat.
- Label dan satuan jelas.
- Semua aksi memiliki feedback.
- Error/empty/loading/offline/stale state ditangani.
- Navigasi mudah dipahami.

## Functionality
- Semua fitur aktual dari audit tetap berjalan.
- Tidak ada route/handler/API/WebSocket contract yang rusak.
- Semua interaksi utama diverifikasi.
- Tidak ada regresi yang diketahui tanpa dokumentasi.

## Responsive
- Tidak ada clipping/overlap pada ukuran uji.
- Fungsi penting tetap dapat diakses di mobile.
- Tabel, chart, dialog, dan topology tetap usable.

## Quality & security
- Tes yang tersedia dijalankan.
- Hasil tes dilaporkan dengan jujur.
- Tidak ada secret terekspos.
- Tidak ada data palsu yang disamarkan sebagai data live.
- Perubahan dapat di-review dan di-rollback.

## Delivery
- Ringkasan perubahan.
- Daftar file yang berubah.
- Bukti screenshot.
- Hasil tes.
- Known issues dan batasan.
- Instruksi menjalankan aplikasi.
- Cara rollback.
