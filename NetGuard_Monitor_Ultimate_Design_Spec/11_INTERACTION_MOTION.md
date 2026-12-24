# Interaction & Motion

## Prinsip
Motion harus membantu memahami perubahan state, bukan menjadi tontonan.

## Durasi awal
- Hover/focus: 100–160 ms.
- Popover/menu: 120–180 ms.
- Dialog/drawer: 160–220 ms.
- Perubahan layout: sesingkat mungkin dan tidak mengganggu.

Sesuaikan dengan performa dan framework aktual.

## Feedback
Setiap aksi pengguna harus memberi feedback yang sesuai:
- Berhasil.
- Gagal.
- Sedang diproses.
- Tidak dapat dilakukan dan alasannya.
- Data sedang diperbarui.

Jangan memberi notifikasi sukses sebelum server mengonfirmasi keberhasilan.

## Interaksi
- Hover bukan satu-satunya cara mengakses fungsi.
- Focus-visible harus jelas.
- Tombol punya target sentuh yang memadai.
- Aksi yang sedang diproses tidak boleh terkirim berulang.
- Hindari layout shift.
- Jangan membuat elemen penting berkedip.

## Reduced motion
Hormati preferensi `prefers-reduced-motion`. Sediakan transisi minimal atau tanpa motion jika diminta sistem.

## Keyboard
Pastikan Tab, Shift+Tab, Enter, Space, Escape, dan navigasi komponen yang sesuai dapat digunakan.
