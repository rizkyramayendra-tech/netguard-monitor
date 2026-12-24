# Product & UX Principles

## 1. Tujuan pengguna
NetGuard Monitor adalah alat untuk memahami kondisi jaringan dengan cepat. Antarmuka harus membantu operator menjawab:
1. Apakah jaringan sehat saat ini?
2. Perangkat mana yang bermasalah?
3. Apa yang berubah dan kapan?
4. Seberapa besar dampaknya?
5. Informasi apa yang perlu ditindaklanjuti?

## 2. Prinsip desain
- **Clarity first:** informasi penting lebih menonjol daripada dekorasi.
- **Operational confidence:** status dan angka harus memiliki sumber, waktu, dan konteks.
- **Progressive disclosure:** detail lanjutan tersedia tanpa membebani tampilan awal.
- **Consistency:** pola interaksi sama untuk fungsi yang sejenis.
- **Predictability:** aksi destruktif atau berdampak besar harus jelas dan dikonfirmasi.
- **Resilience:** error, offline, stale data, dan loading ditampilkan dengan jujur.
- **Responsive by intent:** pada layar kecil, prioritas informasi diatur ulang, bukan sekadar dipadatkan.

## 3. Prioritas informasi
Urutan umum:
1. Status keseluruhan dan kondisi kritis.
2. Ringkasan metrik utama.
3. Perubahan/alert terbaru.
4. Tren performa.
5. Perangkat dan detail operasional.
6. Log dan informasi historis.

Urutan final harus disesuaikan dengan fungsi aktual yang ditemukan saat audit.

## 4. Dashboard bukan halaman promosi
Hindari:
- Hero besar yang menghabiskan ruang.
- Statistik dekoratif yang tidak membantu keputusan.
- Animasi berulang tanpa tujuan.
- Gradient dan glow yang mendominasi.
- Label pemasaran seperti "AI-powered" jika tidak ada fitur nyata.

## 5. Bahasa antarmuka
- Gunakan label singkat dan konsisten.
- Pertahankan istilah teknis yang memang lazim: latency, packet loss, throughput, uptime, interface, ping.
- Format satuan secara konsisten.
- Jelaskan singkatan yang tidak umum melalui tooltip atau helper text.
- Jangan mengubah istilah status backend tanpa pemetaan yang tervalidasi.

## 6. Kepadatan
Sediakan ruang yang cukup untuk membaca, tetapi jangan membuat dashboard terlalu renggang. Gunakan ukuran kartu sesuai kepentingan metrik. Tabel boleh padat, tetapi tinggi baris, kontras, dan target sentuh tetap memadai.
