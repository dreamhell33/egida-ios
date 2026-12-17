/* Service worker de Égida.
 * Estrategia: stale-while-revalidate para el "shell" de la app (mismo origen):
 *   sirve del caché al instante (rápido/offline) y, en segundo plano, baja la versión nueva
 *   y actualiza el caché → al REABRIR la app el profesor ya tiene la última versión, sin pasos manuales.
 * Lo de otro origen (paquetes en raw.githubusercontent) va directo a la red (no se cachea aquí).
 */
const CACHE = 'egida-v10';
const CORE = [
  './', './index.html', './bridge.js', './app.js', './styles.css', './manifest.webmanifest', './dba.json'
];

self.addEventListener('install', (e) => {
  e.waitUntil(caches.open(CACHE).then((c) => c.addAll(CORE).catch(() => {})));
  self.skipWaiting();
});

self.addEventListener('activate', (e) => {
  e.waitUntil(
    caches.keys().then((ks) => Promise.all(ks.filter((k) => k !== CACHE).map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', (e) => {
  const req = e.request;
  if (req.method !== 'GET') return;
  const sameOrigin = new URL(req.url).origin === location.origin;

  // Otro origen (p.ej. los .egz / index.json del repo de contenido): directo a la red.
  if (!sameOrigin) return;

  // Mismo origen → stale-while-revalidate.
  e.respondWith(
    caches.match(req).then((cached) => {
      const network = fetch(req).then((res) => {
        if (res && res.ok) {
          const copy = res.clone();
          caches.open(CACHE).then((c) => c.put(req, copy));
        }
        return res;
      }).catch(() => cached || caches.match('./index.html'));
      // Si hay copia en caché, la sirve YA y revalida en segundo plano; si no, espera a la red.
      return cached || network;
    })
  );
});
