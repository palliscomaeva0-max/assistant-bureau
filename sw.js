/* Assistant Bureau : fonctionnement sans internet. Changer VERSION à chaque mise en ligne du programme. */
const VERSION = 'be-2026-12-25-2';
const POLICES = 'be-polices';
const DONNEES = 'be-donnees';
const FICHIERS = ['./', 'index.html', 'app.css', 'app.js', 'manifest.webmanifest',
  'icones/apple-touch-icon.png', 'icones/icone-192.png', 'icones/icone-512.png'];

/* cache: 'reload' : toujours les fichiers neufs du serveur (GitHub Pages garde une copie 10 minutes ; leçon de Petite Fortune, 22/12/2026) */
self.addEventListener('install', e => {
  e.waitUntil(caches.open(VERSION).then(c => c.addAll(FICHIERS.map(u => new Request(u, { cache: 'reload' })))).then(() => self.skipWaiting()));
});

self.addEventListener('activate', e => {
  e.waitUntil(caches.keys()
    .then(cles => Promise.all(cles.filter(k => k.startsWith('be-') && k !== VERSION && k !== POLICES && k !== DONNEES).map(k => caches.delete(k))))
    .then(() => self.clients.claim()));
});

self.addEventListener('fetch', e => {
  const req = e.request;
  if (req.method !== 'GET') return;
  const url = new URL(req.url);
  if (url.hostname === 'fonts.googleapis.com' || url.hostname === 'fonts.gstatic.com') {
    e.respondWith(caches.open(POLICES).then(async c => {
      const vu = await c.match(req);
      if (vu) return vu;
      const r = await fetch(req);
      if (r && (r.ok || r.type === 'opaque')) c.put(req, r.clone());
      return r;
    }));
    return;
  }
  if (url.origin !== self.location.origin) return;
  if (url.pathname.endsWith('/donnees.enc')) {
    /* Réseau d'abord : les règles à jour dès qu'elles sont en ligne */
    e.respondWith(caches.open(DONNEES).then(async c => {
      try {
        const r = await fetch(new Request(url.origin + url.pathname, { cache: 'no-store' }));
        if (r.ok) { c.put('donnees.enc', r.clone()); return r; }
        throw new Error('serveur');
      } catch (err) {
        const vu = await c.match('donnees.enc');
        if (vu) return vu;
        throw err;
      }
    }));
    return;
  }
  if (req.mode === 'navigate') {
    e.respondWith(caches.match('index.html').then(r => r || fetch(req)));
    return;
  }
  e.respondWith(caches.match(req, { ignoreSearch: true }).then(r => r || fetch(req)));
});

