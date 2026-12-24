# Data Visualization Standards

## Tujuan
Grafik harus membantu memahami kondisi jaringan, bukan hanya mempercantik dashboard.

## Aturan grafik
- Judul dan deskripsi menjelaskan metrik.
- Sumbu memiliki unit dan rentang yang masuk akal.
- Tooltip menampilkan timestamp dan nilai lengkap.
- Warna seri konsisten di seluruh halaman.
- Gridline halus tetapi tetap terbaca.
- Legend dapat dipahami dan tidak menutupi plot.
- Data kosong, tidak tersedia, atau stale harus ditandai dengan jujur.
- Hindari animasi chart yang terus berjalan tanpa kebutuhan.

## Metrik jaringan
Untuk setiap metrik, audit definisi aktualnya:
- Bandwidth/throughput: unit dan arah RX/TX.
- Latency: unit ms dan metode pengukuran.
- Packet loss: persentase dan periode pengukuran.
- Uptime: definisi periode.
- CPU/memory: sumber dan timestamp jika tersedia.
- Speedtest: bedakan hasil pengujian dengan throughput real-time.

Jangan mengubah rumus, sampling, interval, agregasi, atau sumber data sebagai bagian dari redesign visual.

## Format
- Gunakan format angka konsisten.
- Jangan membulatkan sampai menghilangkan informasi penting.
- Tampilkan `—` atau state yang sesuai untuk nilai yang tidak tersedia; jangan menampilkan nol palsu.
- Tampilkan timestamp/timezone dengan konsisten.

## Kinerja
- Hindari render ulang chart yang tidak perlu.
- Hancurkan instance chart saat komponen dilepas jika library memerlukannya.
- Jangan menambah beban polling atau frekuensi request hanya demi animasi.
- Uji dengan jumlah data yang realistis.
