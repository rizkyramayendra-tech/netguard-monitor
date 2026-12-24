# Responsive Specification

## Breakpoint untuk pengujian
Gunakan sebagai ukuran uji, bukan aturan wajib framework:
- 360 px — ponsel kecil.
- 390 px — ponsel umum.
- 430 px — ponsel lebar.
- 768 px — tablet portrait.
- 1024 px — tablet landscape/small laptop.
- 1280 px — laptop.
- 1440 px — desktop.
- 1920 px — layar lebar.

## Mobile
- Tidak ada horizontal overflow pada body.
- Konten utama tidak terpotong.
- Sidebar menjadi drawer/compact.
- Metrik disusun sesuai prioritas.
- Tabel menggunakan pola yang sengaja dirancang untuk mobile.
- Grafik memiliki tinggi dan tooltip yang tetap berguna.
- Dialog, dropdown, dan menu tetap berada dalam viewport.
- Tombol penting mudah disentuh.

## Tablet
- Gunakan ruang secara efisien.
- Hindari sidebar dan konten saling menekan.
- Grid menyesuaikan jumlah kolom.
- Topology/chart tetap dapat dioperasikan.

## Desktop
- Maksimalkan keterbacaan, bukan sekadar memperlebar kartu.
- Batasi lebar teks panjang.
- Gunakan grid yang stabil.
- Sidebar tidak boleh mengambil ruang berlebihan.

## Pengujian
Lakukan resize saat halaman aktif, buka menu/modal, scroll tabel, pilih filter, dan ubah tema pada setiap ukuran.
