/* Cyber Visual — scripts/seo.mjs
   Gera, no build, uma página HTML de verdade para cada lição (/licao/<id>/) e cada lab (/lab/<id>/),
   com o texto completo, título e descrição próprios. O app é uma página só (endereços com #), que o
   Google não indexa por partes; estas páginas existem para a busca e levam para a versão interativa.
   Também gera o sitemap.xml com todas elas. Chamado por scripts/build.mjs. */
import fs from 'node:fs';
import path from 'node:path';

const SITE = 'https://cyber-visual.pages.dev';
const esc = s => String(s == null ? '' : s).replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
/* O texto das lições já é HTML nosso (b, i, code); só tiramos o que não é marcação de texto. */
const rich = s => String(s || '').replace(/<(?!\/?(b|i|em|strong|code|br)\b)[^>]*>/g, '');
const plain = s => String(s || '').replace(/<[^>]+>/g, '').replace(/&nbsp;/g, ' ').replace(/\s+/g, ' ').trim();

const CSS = `:root{--bg:#f6f8fb;--panel:#fff;--ink:#0f1b2d;--ink2:#2c3a50;--muted:#5d6c83;--line:#dbe2ec;--ok:#08754a;--okbg:#e1f5eb;--code:#eef2f7}
@media (prefers-color-scheme:dark){:root{--bg:#0b111b;--panel:#111a27;--ink:#e8eef7;--ink2:#c3cede;--muted:#8b9ab0;--line:#223047;--ok:#2fd189;--okbg:#0f2e22;--code:#1a2638}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.65 "Space Grotesk",system-ui,sans-serif}
a{color:var(--ok)}header{display:flex;align-items:center;gap:12px;padding:14px 20px;border-bottom:1px solid var(--line);background:var(--panel)}
header a.logo{display:flex;align-items:center;gap:8px;font-weight:700;color:var(--ink);text-decoration:none}header nav{margin-left:auto;display:flex;gap:14px;font-size:14px}
main{max-width:820px;margin:0 auto;padding:28px 20px 60px}small.k{font:600 12px "IBM Plex Mono",monospace;letter-spacing:.06em;text-transform:uppercase;color:var(--muted)}
h1{font-size:34px;line-height:1.2;margin:6px 0 10px}h2{font-size:21px;margin:34px 0 8px}h3{font-size:17px;margin:24px 0 6px}.lede{font-size:18px;color:var(--ink2)}
.chips{display:flex;flex-wrap:wrap;gap:6px;margin:14px 0}.chips span{font:500 12.5px "IBM Plex Mono",monospace;padding:3px 9px;border-radius:99px;border:1px solid var(--line);background:var(--panel)}
.cta{display:inline-block;margin:16px 0;padding:12px 20px;border-radius:12px;background:var(--ok);color:#fff;font-weight:700;text-decoration:none}
@media (prefers-color-scheme:dark){.cta{color:#04140c}}.tip{border-left:3px solid var(--ok);background:var(--okbg);padding:8px 12px;border-radius:8px;font-size:15px}
code{font:14px "IBM Plex Mono",monospace;background:var(--code);padding:1px 5px;border-radius:5px}ul.terms{display:flex;flex-wrap:wrap;gap:6px;list-style:none;padding:0}
ul.terms li{font:13px "IBM Plex Mono",monospace;padding:2px 8px;border-radius:6px;border:1px solid var(--line);background:var(--panel)}
.card{border:1px solid var(--line);background:var(--panel);border-radius:14px;padding:6px 20px 14px;margin:18px 0}
footer{border-top:1px solid var(--line);padding:24px 20px;font-size:14px;color:var(--muted)}footer .wrap{max-width:820px;margin:0 auto}
footer ul{columns:2;padding-left:18px}@media (max-width:600px){h1{font-size:27px}footer ul{columns:1}header nav{display:none}}`;

export function generate({ OUT, W, cssName, hash }) {
  const C = W.COURSE, LES = W.LESSONS, LABS = (W.LABS || []).filter(l => l.mod !== 'desafio');
  const cssFile = `seo.${hash(CSS)}.css`;
  fs.writeFileSync(path.join(OUT, cssFile), CSS);
  void cssName;
  const lessons = C.modules.flatMap(m => m.lessons.map(l => Object.assign({ m }, l))).filter(l => LES[l.id]);
  const TRACK = { linux: 'Linux para segurança', blue: 'Blue team', red: 'Red team', windows: 'Windows e PowerShell', siem: 'SIEM e KQL', net: 'Redes e captura de tráfego' };
  const page = ({ url, title, desc, body, type }) => `<!doctype html>
<html lang="pt-BR"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(title)}</title><meta name="description" content="${esc(desc)}">
<link rel="canonical" href="${SITE}${url}"><meta name="theme-color" content="#0b111b">
<meta property="og:type" content="${type || 'article'}"><meta property="og:title" content="${esc(title)}"><meta property="og:description" content="${esc(desc)}">
<meta property="og:url" content="${SITE}${url}"><meta property="og:image" content="${SITE}/og.png"><meta property="og:locale" content="pt_BR"><meta name="twitter:card" content="summary_large_image">
<link rel="icon" href="/favicon.svg" type="image/svg+xml"><link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@400;500;600&family=Space+Grotesk:wght@500;600;700&display=swap" rel="stylesheet">
<link rel="stylesheet" href="/${cssFile}"></head><body>
<header><a class="logo" href="/"><svg width="26" height="26" viewBox="0 0 32 32" aria-hidden="true"><path d="M16 2 4 6.5v8.6C4 22.4 9.1 28 16 30c6.9-2 12-7.6 12-14.9V6.5Z" fill="#17263c"/><path d="m16 9 6 3.4v6.8L16 22.6l-6-3.4v-6.8Z" fill="#2fd189"/></svg>Cyber Visual</a>
<nav><a href="/">Início</a><a href="/#certificacoes">Certificações</a><a href="/#simulado">Simulado</a><a href="/#labs">Labs</a></nav></header>
<main>${body}</main>
<footer><div class="wrap"><b>Todas as lições</b><ul>${lessons.map(l => `<li><a href="/licao/${l.id}/">${esc(l.t)}</a></li>`).join('')}</ul>
<b>Laboratórios</b><ul>${LABS.map(l => `<li><a href="/lab/${l.id}/">${esc(l.title)}</a></li>`).join('')}</ul>
<p>Cyber Visual: curso visual e gratuito de cibersegurança, do zero às certificações (Security+, ISC2 CC, SC-900, CySA+). Conteúdo educativo e independente; empresas e incidentes dos cenários são fictícios.</p></div></footer>
</body></html>
`;
  const urls = [{ loc: '/', p: '1.0' }];
  lessons.forEach((l, i) => {
    const L = LES[l.id], url = `/licao/${l.id}/`;
    const certs = [];
    const body = `<small class="k">Módulo ${esc(l.m.n)} · ${esc(l.m.t)}</small><h1>${esc(L.title)}</h1><p class="lede">${esc(L.lede)}</p>` +
      `<div class="chips"><span>⏱ ${L.min} min</span><span>${esc(L.lvl)}</span><span>${L.steps.length} passos</span>${(l.d || []).map(d => `<span>Security+ ${esc(d)}</span>`).join('')}${certs.join('')}</div>` +
      `<a class="cta" href="/#${l.id}-1">Abrir a lição interativa, com o diagrama animado →</a>` +
      (L.learn ? `<h2>O que você vai aprender</h2><ul>${L.learn.map(x => `<li>${esc(x.t)}</li>`).join('')}</ul>` : '') +
      L.steps.map((s, k) => `<h2>${k + 1}. ${esc(s.t)}</h2>${(s.body || []).map(p => `<p>${rich(p)}</p>`).join('')}${s.tip ? `<p class="tip">${rich(s.tip[1])}</p>` : ''}`).join('') +
      `<div class="card"><h2>Na prova</h2><ul>${(L.exam.items || []).map(x => `<li>${rich(x)}</li>`).join('')}</ul><h3>Termos-chave</h3><ul class="terms">${(L.exam.terms || []).map(t => `<li>${esc(t)}</li>`).join('')}</ul></div>` +
      `<p><a class="cta" href="/#${l.id}-1">Estudar com o diagrama e o console →</a></p>` +
      (lessons[i + 1] ? `<p>Próxima lição: <a href="/licao/${lessons[i + 1].id}/">${esc(lessons[i + 1].t)}</a></p>` : '');
    fs.mkdirSync(path.join(OUT, 'licao', l.id), { recursive: true });
    fs.writeFileSync(path.join(OUT, 'licao', l.id, 'index.html'), page({ url, title: `${L.title}: aula visual de cibersegurança · Cyber Visual`, desc: L.lede, body }));
    urls.push({ loc: url, p: '0.8' });
  });
  LABS.forEach(l => {
    const url = `/lab/${l.id}/`;
    const body = `<small class="k">Laboratório · ${esc(TRACK[l.mod] || l.mod)}</small><h1>${esc(l.title)}</h1><p class="lede">${esc(l.lede)}</p>` +
      `<div class="chips"><span>⏱ ${l.min} min</span><span>${esc(l.lvl)}</span><span>${l.tasks.length} missões</span>${(l.cmds || []).map(c => `<span>${esc(c)}</span>`).join('')}</div>` +
      `<a class="cta" href="/#lab-${l.id}">Abrir o lab no terminal simulado →</a>` +
      `<h2>Missões</h2>` + l.tasks.map((t, k) => `<h3>${k + 1}. ${esc(t.t)}</h3><p>${rich(t.d)}</p>`).join('') +
      (l.end ? `<div class="card"><h2>O que você praticou</h2><p>${rich(l.end)}</p></div>` : '') +
      `<p><a class="cta" href="/#lab-${l.id}">Fazer o lab no navegador, sem instalar nada →</a></p>`;
    fs.mkdirSync(path.join(OUT, 'lab', l.id), { recursive: true });
    fs.writeFileSync(path.join(OUT, 'lab', l.id, 'index.html'), page({ url, title: `Lab: ${l.title} · Cyber Visual`, desc: plain(l.lede).slice(0, 300), body }));
    urls.push({ loc: url, p: '0.6' });
  });
  const day = new Date().toISOString().slice(0, 10);
  fs.writeFileSync(path.join(OUT, 'sitemap.xml'), `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n` +
    urls.map(u => `  <url><loc>${SITE}${u.loc}</loc><lastmod>${day}</lastmod><priority>${u.p}</priority></url>`).join('\n') + `\n</urlset>\n`);
  return { lessons: lessons.length, labs: LABS.length };
}
