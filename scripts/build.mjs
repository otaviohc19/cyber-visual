/* Cyber Visual — scripts/build.mjs
   Monta a pasta dist/ que vai para o Cloudflare Pages (roda com `npm run build`):
   - copia só os arquivos públicos (index.html, favicon, css, js, data);
   - gera o _headers com cabeçalhos de segurança, incluindo uma CSP que libera
     apenas o script inline do tema (pelo hash) e as fontes do Google. */
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';

const ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..');
const OUT = path.join(ROOT, 'dist');
const PUBLIC = ['index.html', 'favicon.svg', 'og.png', 'robots.txt', 'sitemap.xml'];

fs.rmSync(OUT, { recursive: true, force: true });
fs.mkdirSync(OUT);
PUBLIC.forEach(p => fs.cpSync(path.join(ROOT, p), path.join(OUT, p), { recursive: true }));


/* Junta os scripts locais (na ordem do index.html) num só arquivo, com hash no nome:
   1 requisição em vez de ~70, e cache longo no navegador (o nome muda quando o conteúdo muda).
   O CSS também ganha hash. As pastas js/ e data/ deixam de ir para a dist. */
let html = fs.readFileSync(path.join(OUT, 'index.html'), 'utf8');
const hash = b => crypto.createHash('sha256').update(b).digest('hex').slice(0, 10);
const srcs = [...html.matchAll(/<script src="([^"]+)"><\/script>\n?/g)];
const bundle = srcs.map(m => `/* ${m[1]} */\n` + fs.readFileSync(path.join(ROOT, m[1]), 'utf8')).join('\n;\n');
const bname = `app.${hash(bundle)}.js`;
fs.writeFileSync(path.join(OUT, bname), bundle);
srcs.forEach((m, i) => { html = html.replace(m[0], i === srcs.length - 1 ? `<script src="${bname}" defer></script>\n` : ''); });
html = html.replace(/<!-- (dados|questões do simulado|aplicação) -->\n/g, '');
const css = fs.readFileSync(path.join(ROOT, 'css/app.css'));
const cname = `app.${hash(css)}.css`;
fs.writeFileSync(path.join(OUT, cname), css);
html = html.replace('href="css/app.css"', `href="${cname}"`);
fs.writeFileSync(path.join(OUT, 'index.html'), html);
['js', 'data', 'css'].forEach(d => fs.rmSync(path.join(OUT, d), { recursive: true, force: true }));

const inline = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)].map(m => `'sha256-${crypto.createHash('sha256').update(m[1]).digest('base64')}'`);
const csp = [
  "default-src 'self'",
  `script-src 'self' ${inline.join(' ')}`,
  "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
  "font-src https://fonts.gstatic.com",
  "img-src 'self' data:",
  "connect-src 'self'",
  "object-src 'none'",
  "base-uri 'self'",
  "form-action 'none'",
  "frame-ancestors 'none'"
].join('; ');

fs.writeFileSync(path.join(OUT, '_headers'), `/*
  Content-Security-Policy: ${csp}
  X-Content-Type-Options: nosniff
  X-Frame-Options: DENY
  Referrer-Policy: strict-origin-when-cross-origin
  Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=()
  Cross-Origin-Opener-Policy: same-origin

/app.*
  Cache-Control: public, max-age=31536000, immutable
`);

const count = d => fs.readdirSync(d, { withFileTypes: true }).reduce((n, e) => n + (e.isDirectory() ? count(path.join(d, e.name)) : 1), 0);
console.log(`✓ dist/ pronta: ${count(OUT)} arquivos.`);
