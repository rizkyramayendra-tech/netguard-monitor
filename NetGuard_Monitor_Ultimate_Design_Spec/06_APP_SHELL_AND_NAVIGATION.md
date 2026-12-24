# App Shell & Navigation

## Tujuan
Membuat kerangka aplikasi konsisten tanpa mengubah route atau perilaku fitur yang ada.

## Desktop
- Sidebar dengan lebar stabil dan opsi collapse bila sesuai.
- Brand/product identity ringkas.
- Navigasi dikelompokkan secara logis.
- Item aktif terlihat jelas.
- Header/topbar berisi judul/konteks halaman, status koneksi yang nyata, dan kontrol global yang memang tersedia.
- Area konten memiliki lebar dan spacing terukur.
- Jangan menambah item navigasi untuk fitur yang belum ada.

## Tablet
- Sidebar dapat menjadi compact atau drawer.
- Konten utama tetap memiliki ruang cukup.
- Tabel dan grafik memakai pola adaptif.

## Mobile
- Navigasi menjadi drawer atau bottom navigation hanya jika cocok dengan jumlah halaman dan pola penggunaan aktual.
- Header ringkas.
- Kontrol penting mudah dijangkau.
- Tidak boleh ada horizontal overflow seluruh halaman.
- Jangan menyembunyikan aksi penting tanpa alternatif.

## Navigasi
- Label ringkas, mudah dimengerti.
- Ikon konsisten.
- Active state jelas.
- Fokus keyboard terlihat.
- Jika route tidak ditemukan, gunakan mekanisme fallback yang sudah ada.

## Jangan lakukan
Jangan menambahkan menu seperti AI Assistant, Reports, Security Center, atau Diagnostics jika tidak ada fitur aktualnya. Menu baru hanya boleh dibuat setelah fitur benar-benar diimplementasikan dan disetujui.
