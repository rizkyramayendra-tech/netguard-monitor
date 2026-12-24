# Component Library

Setiap komponen harus memiliki konsistensi visual, perilaku, aksesibilitas, dan state.

## Buttons
- Primary: satu aksi utama per konteks.
- Secondary: aksi pendamping.
- Tertiary/ghost: aksi ringan.
- Danger: aksi berisiko.
- Disabled state harus jelas dan memiliki alasan bila tidak intuitif.
- Loading state mencegah submit berulang.

## Cards / Panels
- Gunakan untuk mengelompokkan informasi terkait.
- Hindari kartu untuk setiap elemen kecil.
- Header, body, footer konsisten.
- Jangan membuat seluruh kartu clickable jika ada kontrol di dalamnya tanpa pola yang jelas.

## Inputs
- Label selalu tersedia.
- Placeholder bukan pengganti label.
- Error terhubung dengan input terkait.
- Validasi dan format nilai mempertahankan aturan backend.

## Tables
- Header jelas, alignment angka konsisten.
- Row hover tidak menghilangkan kontras.
- Sort direction terlihat.
- Empty state dan loading state disediakan.
- Aksi per baris tidak terlalu padat.
- Mobile memakai pola adaptif yang menjaga informasi penting.

## Badges / Status
- Selalu sertakan teks, bukan warna saja.
- Makna status konsisten.
- Jangan menggunakan badge berwarna untuk metadata biasa.

## Dialogs / Drawers
- Judul dan tujuan jelas.
- Fokus keyboard dikelola.
- Escape/close behavior sesuai pola.
- Aksi destruktif diberi konfirmasi.
- Dialog tidak keluar viewport pada mobile.

## Toast / Notifications
- Singkat dan spesifik.
- Tidak menutupi kontrol penting.
- Error kritis tidak hanya muncul sebagai toast sementara.

## Loading / Empty / Error / Offline / Stale
- Loading: skeleton/spinner yang proporsional.
- Empty: jelaskan mengapa kosong dan apa langkah berikutnya jika relevan.
- Error: jelaskan kegagalan tanpa membocorkan detail sensitif.
- Offline: bedakan perangkat offline dari dashboard kehilangan koneksi.
- Stale: tampilkan kapan data terakhir berhasil diperbarui.

## Komponen lain
Audit komponen aktual dan buat inventory. Jangan membangun ulang komponen yang sudah stabil tanpa kebutuhan.
