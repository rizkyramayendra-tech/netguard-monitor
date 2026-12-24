# Theme Specification

## Tema yang wajib didukung
1. `light` — default untuk pengguna baru.
2. `dark` — Midnight Premium.
3. `system` — mengikuti preferensi OS.

## Perilaku
- Simpan preferensi tema menggunakan mekanisme penyimpanan yang sudah dipakai aplikasi jika aman dan sesuai.
- Cegah flash tema yang salah saat halaman pertama dimuat.
- Perubahan tema harus langsung diterapkan ke seluruh komponen, chart, tooltip, modal, dropdown, tabel, dan overlay.
- Jika system mode aktif, perubahan preferensi OS harus ditangani dengan benar.
- Jangan mengubah pilihan tema pengguna setelah ia memilih tema manual.

## Pemetaan komponen
Periksa seluruh:
- Background dan surface.
- Text dan muted text.
- Border/divider.
- Button dan input.
- Table header/row/hover.
- Chart grid, axis, tooltip, legend.
- Badge/status.
- Modal, toast, dropdown, popover.
- Scrollbar dan focus ring.
- Topology canvas/node/edge.
- Loading skeleton dan empty state.

## Larangan
- Jangan sekadar membalik warna dengan filter.
- Jangan menggunakan warna teks abu-abu berkontras rendah.
- Jangan mempertahankan chart putih menyilaukan pada tema gelap.
- Jangan memakai warna status yang berbeda makna antar tema.
- Jangan menambah theme mode keempat tanpa alasan.

## Verifikasi
Ambil screenshot semua halaman pada Light, Midnight, dan System. Periksa komponen yang muncul setelah interaksi, bukan hanya tampilan awal.
