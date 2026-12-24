# Visual Design System

> Nilai berikut adalah titik awal desain. Devin harus memeriksa kontras, tampilan aktual, dan kompatibilitas sebelum menetapkannya sebagai token final.

## 1. Arah visual
- Light Premium: putih bersih, cool gray, ink/navy, aksen biru.
- Midnight Premium: deep navy/charcoal, surface berlapis halus, aksen biru/teal.
- Gunakan satu aksen utama. Warna status hanya untuk status.

## 2. Color tokens — starting point
### Light
| Token | Nilai awal | Penggunaan |
|---|---|---|
| `--bg` | `#F5F7FB` | Latar aplikasi |
| `--surface` | `#FFFFFF` | Panel/kartu |
| `--surface-subtle` | `#F8FAFD` | Area sekunder |
| `--text` | `#172033` | Teks utama |
| `--text-muted` | `#64748B` | Teks sekunder |
| `--border` | `#E5EAF2` | Garis pembatas |
| `--primary` | `#315EFB` | Aksi utama |
| `--primary-hover` | `#244BDD` | Hover |
| `--info` | `#2563EB` | Informasi |
| `--success` | `#16845B` | Normal/berhasil |
| `--warning` | `#B7791F` | Peringatan |
| `--danger` | `#D14343` | Kritis/error |
### Midnight
| Token | Nilai awal | Penggunaan |
|---|---|---|
| `--bg` | `#0B1020` | Latar aplikasi |
| `--surface` | `#111A2D` | Panel/kartu |
| `--surface-subtle` | `#172238` | Area sekunder |
| `--text` | `#E8EEF8` | Teks utama |
| `--text-muted` | `#9AA9BF` | Teks sekunder |
| `--border` | `#26344B` | Garis pembatas |
| `--primary` | `#7694FF` | Aksi utama |
| `--primary-hover` | `#91A8FF` | Hover |
| `--info` | `#6EA8FE` | Informasi |
| `--success` | `#43C59E` | Normal/berhasil |
| `--warning` | `#F0B95B` | Peringatan |
| `--danger` | `#FF7777` | Kritis/error |

## 3. Typography
- UI font: gunakan font sistem berkualitas atau Inter jika sudah tersedia/diizinkan.
- Monospace: gunakan JetBrains Mono atau monospace sistem untuk IP, MAC, port, command, dan nilai teknis.
- Hierarki: page title, section title, card title, body, caption, data label.
- Hindari terlalu banyak ukuran dan bobot.
- Angka metrik harus mudah dipindai dan tidak berubah lebar secara mengganggu; gunakan tabular numerals bila didukung.

## 4. Spacing scale
Gunakan skala konsisten berbasis 4/8 px: 4, 8, 12, 16, 20, 24, 32, 40, 48.
Jangan membuat margin/padding acak per komponen.

## 5. Radius dan border
- Kontrol kecil: 8–10 px.
- Kartu/panel: 12–16 px.
- Dialog besar: 16–20 px.
- Border tipis dan konsisten; jangan menambahkan shadow tebal pada semua elemen.

## 6. Elevation
Gunakan hierarchy surface dan border terlebih dahulu. Shadow hanya untuk elemen yang benar-benar mengambang seperti menu, popover, dan dialog.

## 7. Iconography
- Satu keluarga ikon dan ketebalan stroke konsisten.
- Ikon harus memiliki label/tooltip bila maknanya tidak jelas.
- Hindari emoji sebagai ikon operasional.

## 8. Data density
Metrik penting besar secukupnya. Label, timestamp, dan satuan selalu jelas. Jangan membuat angka besar tanpa konteks periode atau sumber.
