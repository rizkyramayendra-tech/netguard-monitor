# Security, Privacy & Data Integrity

## Batas pekerjaan
Redesign UI tidak boleh menjadi alasan untuk mengubah kontrol keamanan atau aliran data.

## Wajib dipertahankan
- Authentication dan authorization.
- Session/token handling.
- CSRF/CORS/security headers bila ada.
- Validasi input di backend.
- Proteksi route dan aksi sensitif.
- Batas akses data perangkat.
- Mekanisme logging dan audit yang sudah ada.

## Secret
- Jangan menyalin token, password, API key, webhook URL rahasia, atau credential ke dokumentasi.
- Jangan memasukkan secret ke source frontend.
- Jangan menampilkan secret penuh di UI/log.
- Gunakan placeholder aman saat mendokumentasikan konfigurasi.

## Data integrity
- Data live harus berasal dari sumber aktual.
- Jangan gunakan mock fallback secara diam-diam.
- Jika memakai data contoh untuk screenshot/dev, beri penanda jelas dan pastikan tidak aktif pada production.
- Jangan mengubah timestamp, satuan, status, atau identitas perangkat.
- Jangan menghapus riwayat atau data database.

## Aksi sensitif
Restart service, remove device, change configuration, backup/restore, atau aksi lain yang berdampak harus mempertahankan otorisasi, konfirmasi, dan feedback aktual.
