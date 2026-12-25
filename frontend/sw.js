/* NetGuard Monitor - Service Worker (PWA offline shell)
 * Cache statis berversi; /api/* dan /ws selalu langsung ke jaringan. */
const CACHE_NAME = 'netguard-v4';
const SHELL = [
  '/',
  '/manifest.json',
  '/sw.js',
  '/icons/logo-icon-dark.svg',
  '/icons/logo-icon-light.svg',
  '/icons/logo-primary-dark.svg',
  '/icons/logo-primary-light.svg',
  '/icons/icon-192.png',
  '/icons/icon-256.png',
  '/icons/icon-512.png',
];

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME)
      .then((cache) => cache.addAll(SHELL))
      .then(() => self.skipWaiting())
      .catch(() => self.skipWaiting())
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.filter((k) => k !== CACHE_NAME).map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', (event) => {
  const url = new URL(event.request.url);

  // Lalu lintas API & WebSocket: jangan disentuh service worker.
  if (url.pathname.startsWith('/api/') || url.pathname === '/ws') {
    return;
  }

  // Stale-while-revalidate untuk aset statis & dokumen.
  event.respondWith(
    caches.match(event.request).then((cached) => {
      const network = fetch(event.request)
        .then((resp) => {
          if (resp && resp.status === 200 && resp.type === 'basic') {
            const clone = resp.clone();
            caches.open(CACHE_NAME).then((c) => c.put(event.request, clone));
          }
          return resp;
        })
        .catch(() => cached);
      return cached || network;
    })
  );
});
