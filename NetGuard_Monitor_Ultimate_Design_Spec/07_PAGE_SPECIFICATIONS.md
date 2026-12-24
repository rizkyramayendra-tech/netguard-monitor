# Page Specifications

> Halaman di bawah adalah kategori audit/standar. Devin wajib mencocokkan dengan halaman yang benar-benar ada. Jangan menciptakan halaman baru hanya karena tercantum di sini.

## Overview / Dashboard
- Tampilkan status sistem yang autentik dan timestamp pembaruan.
- Ringkasan metrik memiliki label, satuan, dan periode.
- Sorot alert penting tanpa membuat semua kartu tampak kritis.
- Tampilkan tren yang relevan dan perangkat bermasalah bila datanya tersedia.
- Sediakan loading, empty, stale, offline, dan error states.

## Devices
- Identitas perangkat jelas: nama, alamat, jenis, status, dan detail yang memang tersedia.
- Tabel mudah dipindai.
- Search, filter, sorting, pagination, dan aksi harus mempertahankan perilaku lama.
- Status online/offline harus berasal dari data aktual.
- Mobile: ubah tabel menjadi list/card atau horizontal scroll terbatas dengan indikator yang jelas.

## Charts / Analytics / Speedtest
- Setiap grafik memiliki judul, rentang waktu, satuan, legenda, dan tooltip.
- Bedakan data aktual, agregasi, dan hasil pengujian.
- Hindari grafik 3D dan efek dekoratif.
- Jangan mengubah algoritma pengumpulan atau interpretasi metrik.

## Topology
- Node, edge, label, status, dan interaksi harus terbaca.
- Berikan zoom/pan yang wajar jika sudah didukung.
- Sediakan legenda dan informasi node terpilih.
- Jangan mengarang koneksi atau posisi yang mengubah makna topologi.

## Logs / History
- Timestamp konsisten dan dapat dibaca.
- Severity memiliki label dan indikator visual.
- Filter dan pencarian tetap berfungsi.
- Data panjang tidak boleh membuat layout rusak.
- Pertimbangkan detail log dalam panel terpisah jika sesuai.

## Settings
- Kelompokkan pengaturan menurut fungsi.
- Jelaskan konsekuensi perubahan.
- Validasi input.
- Aksi sensitif memerlukan konfirmasi.
- Jangan mengubah default atau nilai konfigurasi diam-diam.

## Halaman lain
Dokumentasikan halaman aktual dari audit dan terapkan pola konsisten. Setiap halaman harus mempunyai title, konteks, konten utama, states, dan perilaku responsive.
