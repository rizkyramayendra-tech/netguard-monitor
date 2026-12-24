# Network Topology Visualization

## Prinsip
Topologi harus memprioritaskan ketepatan hubungan jaringan, keterbacaan, dan navigasi. Estetika tidak boleh mengubah makna topologi.

## Elemen
- Node perangkat dengan nama/identitas yang tersedia.
- Jenis perangkat hanya jika diketahui.
- Edge/link sesuai koneksi aktual.
- Status koneksi dengan label dan warna konsisten.
- Panel detail node terpilih jika pola ini cocok dengan fitur yang ada.
- Legend untuk status dan tipe elemen.

## Interaksi
Pertahankan interaksi yang sudah ada seperti select, zoom, pan, fit-to-view, drag, atau detail popup. Jangan mengasumsikan semua interaksi tersedia.

## Layout
- Hindari node bertumpuk.
- Label tidak saling menimpa bila dapat dicegah.
- Sediakan zoom controls yang mudah ditemukan.
- Pada layar kecil, utamakan fokus node dan panel detail yang dapat dibuka/tutup.
- Jangan memaksakan seluruh topologi tampil pada ukuran mini yang tidak terbaca.

## Integritas
- Jangan membuat link antarperangkat yang tidak tercatat.
- Jangan mengubah status link berdasarkan warna visual.
- Jangan menampilkan node contoh di lingkungan produksi.
- Jika data topologi belum tersedia, tampilkan empty state yang jelas.

## Pengujian
Uji jaringan kecil dan besar, node tanpa detail, link terputus, label panjang, zoom maksimum/minimum, serta resize layar.
