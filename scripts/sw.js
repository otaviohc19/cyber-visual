/* Cyber Visual — sw.js (service worker, gerado a partir de scripts/sw.js por scripts/build.mjs)
   Faz o site funcionar sem internet depois da primeira visita:
   - na instalação, guarda todos os arquivos do site (lista em PRECACHE, gerada no build);
   - a página (navegação) tenta a rede primeiro e, sem conexão, usa a cópia guardada;
   - os demais arquivos têm hash no nome, então a cópia guardada vale até o próximo deploy.
   Uma versão nova só assume quando todas as abas antigas fecham (sem skipWaiting), para uma
   aba aberta nunca pedir um arquivo de outra versão. */
const VERSION = '__VERSION__';
const PRECACHE = __PRECACHE__;
const CACHE = 'cv-' + VERSION;

self.addEventListener('install', e => {
  e.waitUntil(caches.open(CACHE).then(c => c.addAll(PRECACHE)));
});
self.addEventListener('activate', e => {
  e.waitUntil(caches.keys().then(ks => Promise.all(ks.filter(k => k.startsWith('cv-') && k !== CACHE).map(k => caches.delete(k)))));
});
self.addEventListener('fetch', e => {
  const r = e.request, u = new URL(r.url);
  if (r.method !== 'GET' || u.origin !== location.origin) return;
  if (r.mode === 'navigate') {
    e.respondWith(fetch(r).catch(() => caches.match('/', { cacheName: CACHE })));
    return;
  }
  e.respondWith(caches.match(r, { cacheName: CACHE }).then(hit => hit || fetch(r)));
});
