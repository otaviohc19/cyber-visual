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

/* Logo depois de um deploy, a borda do Cloudflare pode responder a página (HTML) no lugar de um
   arquivo novo que ainda não chegou nela. Guardar isso quebraria o site offline, então cada arquivo
   é conferido: se um .js/.css/.json vier como HTML, a instalação falha e é tentada de novo depois. */
const TYPES = { js: 'javascript', css: 'css', json: 'json', webmanifest: 'manifest+json', png: 'image/png', svg: 'image/svg' };
self.addEventListener('install', e => {
  e.waitUntil(caches.open(CACHE).then(c => Promise.all(PRECACHE.map(u => fetch(u, { cache: 'no-cache' }).then(r => {
    const ext = (u.match(/\.([a-z]+)$/) || [])[1], want = TYPES[ext], ct = r.headers.get('content-type') || '';
    if (!r.ok || (want && !ct.includes(want))) throw new Error('resposta inesperada para ' + u);
    return c.put(u, r);
  })))));
});
self.addEventListener('activate', e => {
  e.waitUntil(caches.keys().then(ks => Promise.all(ks.filter(k => k.startsWith('cv-') && k !== CACHE).map(k => caches.delete(k)))));
});
self.addEventListener('fetch', e => {
  const r = e.request, u = new URL(r.url);
  if (r.method !== 'GET' || u.origin !== location.origin || u.pathname.startsWith('/api/')) return;
  if (r.mode === 'navigate') {
    e.respondWith(fetch(r).catch(() => caches.match('/', { cacheName: CACHE })));
    return;
  }
  e.respondWith(caches.match(r, { cacheName: CACHE }).then(hit => hit || fetch(r)));
});
