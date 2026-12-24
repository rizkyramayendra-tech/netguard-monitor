---
version: 15.0
name: NetGuard Monitor
description: "Enterprise network-monitoring dashboard. Light Premium default, Midnight Premium dark theme, System Adaptive auto-sync. Single cobalt accent; status colors reserved for status only."
themes:
  - light
  - dark
  - system
default_theme: light
source_spec: NetGuard_Monitor_Ultimate_Design_Spec (00–19)
---

# NetGuard Monitor — Design System

Dashboard operasional network security: padat-informatif, hierarki tipografi
kuat, satu aksen utama, warna status hanya untuk status. Semua label UI,
toast, error, insight AI, dan alert Telegram dalam Bahasa Indonesia;
tanpa emoji (ikon = SVG stroke 1.5px).

## 1. Tema

| Mode | Perilaku |
|---|---|
| `light` | Default untuk pengguna baru. Permukaan putih, teks ink. |
| `dark` | Midnight Premium: deep navy, surface berlapis, border slate-blue. |
| `auto` (System) | Mengikuti `prefers-color-scheme` OS; default saat pertama buka. |

- Preferensi disimpan di `localStorage` key `ng-theme-mode` (`auto|light|dark`).
- Siklus toggle header: Otomatis → Terang → Gelap → Otomatis.
- Perubahan tema langsung menerapkan ulang CSS, Chart.js axis/grid/tooltip,
  donut chart, dan render ulang tabel perangkat & riwayat (tanpa baris kosong).
- `prefers-reduced-motion` menghormati transisi/animasi.

## 2. Token warna (diimplementasikan via override CSS `html.light` / `html:not(.light)`)

### Light Premium
| Token | Nilai | Penggunaan |
|---|---|---|
| `--bg` | `#f1f5f9` | Latar aplikasi |
| `--surface` | `#ffffff` | Panel/kartu (`bg-slate-900`→putih) |
| `--surface-subtle` | `#f8fafc` | Area sekunder (`bg-slate-800`→`#f8fafc`) |
| `--text` | `#0f172a` | Teks utama |
| `--text-muted` | `#475569`–`#64748b` | Teks sekunder |
| `--border` | `#e2e8f0` / `#cbd5e1` | Garis pembatas |
| `--primary` | `#2563eb` (hover `#1d4ed8`) | Aksi utama |

### Midnight Premium
| Token | Nilai | Penggunaan |
|---|---|---|
| `--bg` | `#0b1020` | Latar aplikasi |
| `--surface` | `#111a2d` | Panel/kartu |
| `--surface-subtle` | `#172238` | Area sekunder |
| `--text` | `#e2e8f0`–`#f1f5f9` | Teks utama |
| `--text-muted` | `#8b98ad` / `#7c8aa0` | Teks sekunder (kontras ≥4.5:1) |
| `--border` | `#26344b` / `#33445f` | Garis pembatas |
| `--primary` | `#2563eb` / `#3b82f6` | Aksi utama |

### Warna status (konsisten di kedua tema)
- Online/sehat: emerald (`#34d399`/`#10b981`)
- Info/router/ISP: sky/cyan (`#38bdf8`/`#22d3ee`)
- Peringatan: amber (`#f59e0b`)
- Kritis/blokir/asing: red (`#ef4444`/`#f87171`)
- AI/vendor aksen: violet/indigo/teal seperlunya
- Badge tint light-mode dipetakan ke pastel (`#d1fae5`, `#e0f2fe`,
  `#fef3c7`, `#fee2e2`, `#ede9fe`, `#e0e7ff`) dengan teks gelap kontras.

## 3. Tipografi
- UI: `Inter` (fallback system-ui). Monospace: `JetBrains Mono` untuk
  IP, MAC, port, nilai teknis.
- Hierarki: page title → section title (`text-sm font-semibold uppercase
  tracking-wide`) → body → caption (`text-[10px]`/`text-[11px]`).
- Angka metrik: `tabular-nums` via font-mono untuk IP/MAC/latency.

## 4. Spacing, radius, elevation
- Skala 4/8px (`px-3 py-2`, `p-4`, `p-5`, `gap-2/3`).
- Radius: kontrol `rounded-lg`, kartu `rounded-xl`, modal `rounded-2xl`.
- Elevasi: border + surface hierarchy dulu; shadow hanya untuk elemen
  mengambang (popover, modal, toast, sticky header).

## 4b. App Shell (Spec 06)
- **Desktop (≥1024px):** sidebar kiri 240px (`.ng-sidebar`, sticky,
  `#0e1526`/`#fff`), brand + 4 item nav (`.ng-nav-item`, `data-tabbtn`
  → `switchTab`), footer versi. Konten `.ng-shell` + `.ng-content`
  (max-width 1440px).
- **Topbar (`.ng-topbar`, sticky):** hamburger (mobile), `#page-title`
  kontekstual per tab, `ws-status`/`monitor-badge`/`clock`, dan semua
  kontrol global (cetak, router, PIN, Telegram, AI, tentang, tema).
- **Mobile (<1024px):** sidebar menjadi drawer off-canvas
  (`translateX(-105%)` → `.open`), backdrop `#sidebar-backdrop`,
  tombol hamburger `.ng-icon-btn`, Escape/backdrop-click menutup.
- **Dialog:** Escape menutup modal (`ai/telegram/router/block/audit/
  about/pin`); klik backdrop menutup; PIN lock tidak tertutup Escape.
- **Peta Topologi:** legenda status/tipe (`#topo-legend`), node
  clickable → panel detail (`#topo-detail`), zoom +/−/reset
  (`topoZoom`/`topoReset` pada viewBox), label sumber upstream di node
  router.

## 5. Komponen kunci
- **Kartu Ringkasan** (`rounded-xl border border-slate-800 bg-slate-900`):
  Kesehatan, Router/Gateway (latency, loss, IP, sumber upstream, topologi),
  Internet/ISP, dst.
- **Panel info modal** (`.ng-panel`): `#172238/#2e3d58` dark,
  `#f1f5f9/#cbd5e1` light — menggantikan `bg-slate-800/40` yang washed-out.
- **Baris riwayat offline** (`.ng-history-off`): `#131c30/#26344b` dark,
  `#f8fafc/#e2e8f0` light; teks `#a9b8cf/#dbe4f0/#8b98ad` dark dan
  `#475569/#334155/#64748b` light.
- **Banner kuota AI** (`#ai-quota-banner`): light `#fef3c7/#f59e0b/#78350f`
  (icon `#b45309`); dark `rgba(120,53,15,.25)` border `rgba(245,158,11,.45)`
  teks `#fef3c7`.
- **Tabel perangkat**: header sticky, baris `fade-in`, badge status
  selalu berlabel teks (tidak warna saja), tombol aksi per baris.
- **Toast** (`.ng-toast`): notifikasi instan Bahasa Indonesia, auto-hilang.
- **Ikon**: SVG inline stroke 1.5px, satu keluarga; emoji dilarang.

## 6. Identitas fingerprint upstream
Kartu Router/Gateway + baris gateway + kartu deteksi modal menampilkan
`source_label`, `brand_model`, `connection_medium`, `confidence`, dan
`topology_path` dari mesin fingerprint 10-kategori (router_control.py).

## 7. Aksesibilitas
- `:focus-visible` outline `#315efb` 2px.
- Kontras teks sekunder dark dinaikkan (`#8b98ad`/`#7c8aa0`).
- Tombol punya `title`/tooltip; `:active { transform: scale(.98) }`.
- Loading state: `.spinner` + `btn.disabled` mencegah double-submit.
- Input pencarian perangkat: `type="search"`, `autocomplete="off"`,
  `readonly onfocus` agar kebal autofill password browser.

## 8. Print & offline
- `@media print`: laporan audit printable (`printReport`), versi v14.x.
- Tidak ada mock data; semua metrik dari `/api/*` dan WebSocket `/ws`.
