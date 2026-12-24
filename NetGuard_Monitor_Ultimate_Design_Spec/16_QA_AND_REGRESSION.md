# QA & Regression Checklist

## Build/runtime
- [ ] Aplikasi dapat dijalankan dengan prosedur repository.
- [ ] Build/lint/typecheck/test dijalankan bila tersedia.
- [ ] Tidak ada error console baru.
- [ ] Tidak ada request API gagal yang disebabkan redesign.
- [ ] Tidak ada asset/font yang gagal dimuat.

## Feature regression
Audit dan uji semua fitur yang ditemukan:
- [ ] Navigasi/route.
- [ ] Dashboard metrics.
- [ ] Device list/detail/actions.
- [ ] Search/filter/sort/pagination.
- [ ] Charts/time range/tooltips.
- [ ] Speedtest jika tersedia.
- [ ] Topology select/zoom/pan.
- [ ] Logs/history/filter.
- [ ] Settings/theme persistence.
- [ ] WebSocket/live updates.
- [ ] Agent status/heartbeat.
- [ ] Telegram notifications/configuration.
- [ ] PWA/install/offline behavior.
- [ ] Backup/restore/import/export.
- [ ] Authentication/session/permissions.
- [ ] Semua fitur lain yang ditemukan saat audit.

Jangan menandai fitur yang tidak ada sebagai PASS. Gunakan `N/A — tidak ditemukan pada audit`.

## Visual
- [ ] Light theme seluruh halaman.
- [ ] Midnight theme seluruh halaman.
- [ ] System theme.
- [ ] Status color konsisten.
- [ ] Typography dan spacing konsisten.
- [ ] Tidak ada clipping/overlap.
- [ ] Loading/empty/error/offline/stale state benar.

## Responsive
- [ ] 360 px.
- [ ] 390 px.
- [ ] 430 px.
- [ ] 768 px.
- [ ] 1024 px.
- [ ] 1280 px.
- [ ] 1440 px.
- [ ] 1920 px.

## Accessibility
- [ ] Keyboard-only.
- [ ] Focus visible.
- [ ] Kontras.
- [ ] Form labels/errors.
- [ ] Reduced motion.
- [ ] Dialog focus management.

## Data integrity
- [ ] Tidak ada data palsu pada runtime.
- [ ] Timestamp/satuan akurat.
- [ ] Status berasal dari data aktual.
- [ ] Tidak ada secret di frontend/log/repo.
