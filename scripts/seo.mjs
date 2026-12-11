/* Cyber Visual — scripts/seo.mjs
   Gera, no build, uma página HTML de verdade para cada lição (/licao/<id>/) e cada lab (/lab/<id>/),
   com o texto completo, título e descrição próprios. O app é uma página só (endereços com #), que o
   Google não indexa por partes; estas páginas existem para a busca e levam para a versão interativa.
   Também gera as páginas das formações (/formacoes/ e /formacao/<id>/), a apresentação para parceiros
   (/parceiros/, estática e imprimível; o PDF dela sai de scripts/pdf.mjs) e o sitemap.xml com todas elas.
   Chamado por scripts/build.mjs. */
import fs from 'node:fs';
import path from 'node:path';

const SITE = 'https://cyber-visual.pages.dev';
const esc = s => String(s == null ? '' : s).replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
/* O texto das lições já é HTML nosso (b, i, code); só tiramos o que não é marcação de texto. */
const rich = s => String(s || '').replace(/<(?!\/?(b|i|em|strong|code|br)\b)[^>]*>/g, '');
const plain = s => String(s || '').replace(/<[^>]+>/g, '').replace(/&nbsp;/g, ' ').replace(/\s+/g, ' ').trim();

const CSS = `:root{--bg:#f6f8fb;--panel:#fff;--ink:#0f1b2d;--ink2:#2c3a50;--muted:#56657b;--line:#dbe2ec;--ok:#08754a;--okbg:#e1f5eb;--code:#eef2f7}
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
footer ul{columns:2;padding-left:18px}footer li a,header nav a{display:inline-block;padding:3px 0;min-height:24px}a:focus-visible{outline:2px solid var(--ok);outline-offset:2px;border-radius:3px}@media (max-width:600px){h1{font-size:27px}footer ul{columns:1}header nav{display:none}}`;

export function generate({ OUT, W, cssName, hash }) {
  const C = W.COURSE, LES = W.LESSONS, LABS = (W.LABS || []).filter(l => l.mod !== 'desafio');
  const FORMS = W.FORMACOES || [];
  const cssFile = `seo.${hash(CSS)}.css`;
  fs.writeFileSync(path.join(OUT, cssFile), CSS);
  void cssName;
  const lessons = C.modules.flatMap(m => m.lessons.map(l => Object.assign({ m }, l))).filter(l => LES[l.id]);
  const TRACK = { linux: 'Linux para segurança', blue: 'Blue team', red: 'Red team', windows: 'Windows e PowerShell', siem: 'SIEM e KQL', net: 'Redes e captura de tráfego', web: 'Segurança web (OWASP Top 10)', forense: 'Análise de malware e forense', proj: 'Projetos finais', identidade: 'Identidade: Entra ID e Active Directory' };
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
<nav><a href="/">Início</a><a href="/formacoes/">Formações</a><a href="/#certificacoes">Certificações</a><a href="/#simulado">Simulado</a><a href="/#labs">Labs</a></nav></header>
<main>${body}</main>
<footer><div class="wrap"><b>Todas as lições</b><ul>${lessons.map(l => `<li><a href="/licao/${l.id}/">${esc(l.t)}</a></li>`).join('')}</ul>
<b>Laboratórios</b><ul>${LABS.map(l => `<li><a href="/lab/${l.id}/">${esc(l.title)}</a></li>`).join('')}</ul>
<b>Formações</b><ul>${FORMS.map(f => `<li><a href="/formacao/${f.id}/">${esc(f.t)}</a></li>`).join('')}</ul>
<p>Cyber Visual: curso visual e gratuito de cibersegurança, do zero às certificações (Security+, ISC2 CC, SC-900, CySA+). Conteúdo educativo e independente; empresas e incidentes dos cenários são fictícios.</p>
<p>Escolas, empresas e projetos sociais: <a href="/parceiros/">proposta para parceiros</a> · <a href="/assets/cyber-visual-parceiros.pdf">apresentação em PDF</a>.</p></div></footer>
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
  /* ---------- formações ---------- */
  const labById = id => (W.LABS || []).find(l => l.id === id);
  const hm = min => { const h = Math.floor(min / 60), m = Math.round(min % 60); return h ? `${h} h${m ? ' ' + m + ' min' : ''}` : `${m} min`; };
  const ementa = (f, full) => f.modulos.map((m, i) => `<h3>Módulo ${i + 1}: ${esc(m.t)}</h3><p>${esc(m.about)}</p><ul>` +
    m.lessons.filter(id => LES[id]).map(id => `<li>Lição: ${full ? `<a href="/licao/${id}/">${esc(LES[id].title)}</a>` : esc(LES[id].title)} (${LES[id].min} min)</li>`).join('') +
    m.labs.map(id => { const l = labById(id); return l ? `<li>Lab: ${full ? `<a href="/lab/${id}/">${esc(l.title)}</a>` : esc(l.title)} (${l.min} min)</li>` : ''; }).join('') +
    (m.lessons.length ? `<li>Revisão com flashcards dos termos-chave do módulo</li>` : '') + `</ul>`).join('') +
    `<h3>Encerramento</h3><ul><li>${esc(f.projeto.t)}${labById(f.projeto.lab) ? '' : ' (em preparação)'}</li><li>Avaliação final: ${f.aval.n} questões sorteadas, nota mínima ${f.aval.min}%</li></ul>`;
  const cargaTable = c => `<ul><li>${c.lessons} lições: ${hm(c.lessonMin)}</li><li>Exercícios de fixação (15 min por lição): ${hm(c.exMin)}</li><li>${c.labs} labs práticos: ${hm(c.labMin)}</li><li>Revisão de ${c.cards} flashcards (30 s por cartão): ${hm(c.revMin)}</li><li>Projeto final: ${hm(c.projMin)}</li><li>Avaliação final: ${hm(c.avalMin)}</li><li><b>Total: ${hm(c.total)}, arredondado para ${c.horas} horas</b></li></ul>`;
  FORMS.forEach(f => {
    const c = W.FORMACAO_CARGA(f, LES, W.LABS || []), url = `/formacao/${f.id}/`;
    const body = `<small class="k">Formação · ${esc(f.nivel)}</small><h1>${esc(f.t)}</h1><p class="lede">${esc(f.resumo)}</p>` +
      `<div class="chips"><span>⏱ ${c.horas} h estimadas</span><span>${esc(f.nivel)}</span><span>${f.modulos.length} módulos</span><span>${c.lessons} lições</span><span>${c.labs} labs</span><span>${esc(f.prepara)}</span></div>` +
      `<a class="cta" href="/#formacao-${f.id}">Começar a formação, grátis e no navegador →</a>` +
      `<h2>Objetivos de aprendizagem</h2><ul>${f.objetivos.map(o => `<li>${esc(o)}</li>`).join('')}</ul>` +
      `<h2>Para quem é</h2><p>${esc(f.publico)}</p><h2>Pré-requisitos</h2><p>${esc(f.pre)}</p>` +
      `<h2>Ementa</h2>${ementa(f, true)}` +
      `<div class="card"><h2>Carga horária estimada: ${c.horas} horas</h2><p>Calculada a partir do conteúdo real da formação:</p>${cargaTable(c)}</div>` +
      `<div class="card"><h2>Certificado de conclusão</h2><p>Ao concluir todos os itens, o projeto final e a avaliação final com ${f.aval.min}% ou mais, você emite um certificado de conclusão com nome, carga horária, ementa resumida e código de verificação. O certificado é autodeclarado: o progresso fica salvo no seu navegador e não passa por validação externa. Não substitui as certificações oficiais.</p></div>` +
      `<p><a class="cta" href="/#formacao-${f.id}">Abrir a formação interativa →</a></p><p><a href="/formacoes/">Ver todas as formações</a></p>`;
    fs.mkdirSync(path.join(OUT, 'formacao', f.id), { recursive: true });
    fs.writeFileSync(path.join(OUT, 'formacao', f.id, 'index.html'), page({ url, title: `Formação ${f.t} (${c.horas} h) · Cyber Visual`, desc: `${f.resumo} Carga horária estimada de ${c.horas} horas. Prepara para: ${f.prepara}.`, body, type: 'website' }));
    urls.push({ loc: url, p: '0.9' });
  });
  if (FORMS.length) {
    const body = `<small class="k">Formações</small><h1>Formações em cibersegurança, gratuitas e no navegador</h1><p class="lede">Cursos estruturados com ementa, objetivos, carga horária, labs práticos, projeto final, avaliação e certificado de conclusão.</p>` +
      FORMS.map(f => { const c = W.FORMACAO_CARGA(f, LES, W.LABS || []); return `<div class="card"><h2><a href="/formacao/${f.id}/">${esc(f.t)}</a></h2><div class="chips"><span>${esc(f.nivel)}</span><span>⏱ ${c.horas} h</span><span>${f.modulos.length} módulos</span><span>${esc(f.prepara)}</span></div><p>${esc(f.resumo)}</p></div>`; }).join('') +
      `<p><a class="cta" href="/#formacoes">Abrir as formações →</a></p><p>Escola, empresa ou projeto social? Veja a <a href="/parceiros/">proposta para parceiros</a>.</p>`;
    fs.mkdirSync(path.join(OUT, 'formacoes'), { recursive: true });
    fs.writeFileSync(path.join(OUT, 'formacoes', 'index.html'), page({ url: '/formacoes/', title: 'Formações em cibersegurança · Cyber Visual', desc: 'Quatro formações gratuitas em cibersegurança, com ementa, carga horária, labs no navegador, projeto final e certificado de conclusão.', body, type: 'website' }));
    urls.push({ loc: '/formacoes/', p: '0.9' });
    fs.mkdirSync(path.join(OUT, 'parceiros'), { recursive: true });
    fs.writeFileSync(path.join(OUT, 'parceiros', 'index.html'), partners({ W, FORMS }));
    urls.push({ loc: '/parceiros/', p: '0.7' });
  }
  const day = new Date().toISOString().slice(0, 10);
  fs.writeFileSync(path.join(OUT, 'sitemap.xml'), `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n` +
    urls.map(u => `  <url><loc>${SITE}${u.loc}</loc><lastmod>${day}</lastmod><priority>${u.p}</priority></url>`).join('\n') + `\n</urlset>\n`);
  return { lessons: lessons.length, labs: LABS.length, forms: FORMS.length };
}

/* Números do curso, calculados dos dados (página de parceiros). */
export function numbers(W) {
  const LES = W.LESSONS, labs = (W.LABS || []).filter(l => l.mod !== 'desafio');
  const ls = W.COURSE.modules.flatMap(m => m.lessons).filter(l => LES[l.id]);
  const mc = Object.keys(W.QUIZ || {}).filter(l => LES[l]).reduce((a, l) => a + W.QUIZ[l].length, 0);
  return {
    lessons: ls.length, steps: ls.reduce((a, l) => a + LES[l.id].steps.length, 0),
    hours: Math.round(ls.reduce((a, l) => a + LES[l.id].min, 0) / 60),
    labs: labs.length, missions: labs.reduce((a, l) => a + l.tasks.length, 0),
    challenges: (W.LABS || []).filter(l => l.mod === 'desafio').length,
    questions: mc + (W.PBQ || []).length, pbq: (W.PBQ || []).length,
    cards: Object.values(W.CARDS || {}).reduce((a, c) => a + Object.keys(c).length, 0),
    forms: (W.FORMACOES || []).length, certs: 1 + (W.COURSE.certs || []).length
  };
}

/* Apresentação para parceiros: página estática, sem scripts, com CSS próprio embutido (funciona aberta
   do disco, que é como scripts/pdf.mjs gera o PDF) e pensada para imprimir em A4. */
function partners({ W, FORMS }) {
  const C = W.COURSE, N = numbers(W), A = C.author || {};
  const css = `:root{--ink:#0f1b2d;--ink2:#2c3a50;--muted:#56657b;--line:#dbe2ec;--ok:#08754a;--ok2:#2fd189;--bg:#f6f8fb;--panel:#fff;--vio:#6446d8}
*{box-sizing:border-box}html{-webkit-print-color-adjust:exact;print-color-adjust:exact}body{margin:0;background:var(--bg);color:var(--ink);font:15.5px/1.6 "Space Grotesk",system-ui,-apple-system,"Segoe UI",sans-serif}
a{color:var(--ok)}.wrap{max-width:980px;margin:0 auto;padding:0 22px}
.top{background:#0b111b;color:#e6edf7;padding:46px 0 40px;position:relative;overflow:hidden}
.top:before{content:"";position:absolute;inset:-30% -10% auto auto;width:520px;height:520px;background:radial-gradient(closest-side,rgba(47,209,137,.28),transparent);pointer-events:none}
.logo{display:flex;align-items:center;gap:10px;font-weight:700;font-size:22px}.logo b{color:var(--ok2)}.logo svg{width:38px;height:38px}
.k{font:600 12px "IBM Plex Mono",monospace;letter-spacing:.12em;text-transform:uppercase;color:var(--ok2)}
h1{font-size:40px;line-height:1.1;letter-spacing:-.03em;margin:22px 0 12px;max-width:22ch}.top p{font-size:17.5px;color:#c3cfdf;max-width:62ch;margin:0}
.nums{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px;margin:28px 0 0}.nums div{border:1px solid #22324a;border-radius:14px;padding:12px 14px;background:rgba(17,26,40,.7)}
.nums b{display:block;font:700 26px "IBM Plex Mono",monospace;color:#fff}.nums span{font-size:13px;color:#8a9bb4}
section{padding:34px 0 6px}h2{font-size:26px;letter-spacing:-.02em;margin:6px 0 12px}h3{font-size:16px;margin:16px 0 4px}
.grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:14px}.card{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:18px 20px;break-inside:avoid}
.card h3{margin-top:0}.card p{margin:0;color:var(--ink2);font-size:14.5px}
.form{background:var(--panel);border:1px solid var(--line);border-top:5px solid var(--ok);border-radius:14px;padding:20px 22px;margin:14px 0}
ol.mods{margin:8px 0 0;padding-left:20px;font-size:13.5px;color:var(--ink2);display:grid;gap:5px}ol.mods li{break-inside:avoid}
.form header{display:flex;justify-content:space-between;align-items:flex-start;gap:14px;flex-wrap:wrap}.form h3{font-size:21px;margin:0}
.tag{font:600 12px "IBM Plex Mono",monospace;padding:3px 10px;border-radius:99px;background:#e1f5eb;color:var(--ok);white-space:nowrap}
.form .lede{color:var(--ink2);margin:8px 0 6px}.form .meta{font:13px "IBM Plex Mono",monospace;color:var(--muted)}
.obj{font-size:14px;color:var(--ink2);padding-left:18px;margin:6px 0}
ul.check{list-style:none;padding:0;margin:0;display:grid;gap:8px}ul.check li{padding-left:26px;position:relative}ul.check li:before{content:"✓";position:absolute;left:0;color:var(--ok);font-weight:700}
.cta{display:flex;align-items:center;justify-content:space-between;gap:18px;flex-wrap:wrap;margin:26px 0 30px;padding:24px 26px;border-radius:16px;background:linear-gradient(120deg,#e1f5eb,#ece8ff);border:1px solid var(--line);break-inside:avoid}
.cta h2{margin:0 0 4px}.cta p{margin:0;color:var(--ink2)}.btn{display:inline-block;padding:12px 18px;border-radius:12px;background:var(--ok);color:#fff;font-weight:700;text-decoration:none;margin:4px 0}.btn.alt{background:#fff;color:var(--ink);border:1px solid var(--line)}
footer{padding:18px 0 40px;color:var(--muted);font-size:13px}
@media (max-width:720px){h1{font-size:30px}.nums{grid-template-columns:repeat(2,minmax(0,1fr))}.grid{grid-template-columns:minmax(0,1fr)}}
@page{size:A4;margin:12mm 0}
@media print{body{background:#fff;font-size:12.5px}.top{padding:26px 0 24px}h1{font-size:30px}.wrap{max-width:none;padding:0 14mm}section{padding:18px 0 2px}.form{margin:10px 0}.noprint{display:none}h2{font-size:21px;break-after:avoid}.newpage{break-before:page}}`;
  const logo = `<svg viewBox="0 0 32 32" aria-hidden="true"><path d="M16 2 4 6.5v8.6C4 22.4 9.1 28 16 30c6.9-2 12-7.6 12-14.9V6.5Z" fill="#e6edf7"/><path d="m16 9 6 3.4v6.8L16 22.6l-6-3.4v-6.8Z" fill="#2fd189"/><path d="m16 9 6 3.4-6 3.4-6-3.4Z" fill="#8ff0c2"/><path d="M16 15.8v6.8l-6-3.4v-6.8Z" fill="#1f9d66"/></svg>`;
  const forms = FORMS.map(f => {
    const c = W.FORMACAO_CARGA(f, W.LESSONS, W.LABS || []);
    return `<article class="form"><header><div><h3>${esc(f.t)}</h3><div class="meta">${esc(f.nivel)} · ${c.horas} h estimadas · ${f.modulos.length} módulos · ${c.lessons} lições · ${c.labs} labs · ${esc(f.prepara)}</div></div><span class="tag">${c.horas} horas</span></header>` +
      `<p class="lede">${esc(f.resumo)}</p><p class="meta">Público: ${esc(f.publico)}</p><ul class="obj">${f.objetivos.slice(0, 4).map(o => `<li>${esc(o)}</li>`).join('')}</ul><ol class="mods">${f.modulos.map(m => `<li><b>${esc(m.t)}.</b> ${m.lessons.length ? 'Lições: ' + m.lessons.filter(id => W.LESSONS[id]).map(id => esc(W.LESSONS[id].title)).join('; ') + '.' : ''}${m.labs.length ? ' Labs: ' + m.labs.map(id => { const l = (W.LABS || []).find(x => x.id === id); return l ? esc(l.title) : ''; }).filter(Boolean).join('; ') + '.' : ''} Revisão com flashcards.</li>`).join('')}<li><b>Encerramento.</b> ${esc(f.projeto.t.replace(/^Projeto final: /, 'Projeto final: '))}; avaliação final com ${f.aval.n} questões (mínimo ${f.aval.min}%).</li></ol></article>`;
  }).join('');
  const url = SITE + '/parceiros/', title = 'Cyber Visual para parceiros: formações gratuitas em cibersegurança', desc = `Proposta de parceria do Cyber Visual: ${N.forms} formações em cibersegurança com ${N.lessons} lições visuais, ${N.labs} labs no navegador, ${N.questions} questões e certificado de conclusão.`;
  return `<!doctype html>
<html lang="pt-BR"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(title)}</title><meta name="description" content="${esc(desc)}"><link rel="canonical" href="${url}">
<meta property="og:type" content="website"><meta property="og:title" content="${esc(title)}"><meta property="og:description" content="${esc(desc)}"><meta property="og:url" content="${url}"><meta property="og:image" content="${SITE}/og.png"><meta property="og:locale" content="pt_BR"><meta name="twitter:card" content="summary_large_image">
<link rel="icon" href="/favicon.svg" type="image/svg+xml"><link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@400;500;600&family=Space+Grotesk:wght@500;600;700&display=swap" rel="stylesheet">
<style>${css}</style></head><body>
<header class="top"><div class="wrap"><div class="logo">${logo}Cyber<b>Visual</b></div>
<p class="k" style="margin-top:26px">Proposta para parceiros</p><h1>Formação em cibersegurança, visual, prática e gratuita</h1>
<p>O Cyber Visual é um curso em português que ensina segurança mostrando o ataque acontecer: cada lição é uma história curta, com diagrama animado, console simulado e foco nas certificações do mercado. Tudo roda no navegador, sem instalação e sem cadastro. Buscamos escolas, empresas, programas de capacitação e projetos sociais que queiram usar as formações com suas turmas.</p>
<div class="nums"><div><b>${N.lessons}</b><span>lições visuais (${N.steps} passos)</span></div><div><b>${N.labs}</b><span>labs no navegador</span></div><div><b>${N.missions}</b><span>missões práticas</span></div><div><b>${N.questions}</b><span>questões de simulado</span></div><div><b>${N.cards}</b><span>flashcards</span></div><div><b>${N.forms}</b><span>formações com certificado</span></div><div><b>${N.certs}</b><span>certificações mapeadas</span></div><div><b>${N.challenges}</b><span>desafios semanais</span></div></div></div></header>
<main class="wrap">
<section><p class="k" style="color:var(--ok)">A proposta</p><h2>O que um parceiro recebe</h2><div class="grid">
<div class="card"><h3>Formações prontas</h3><p>${N.forms} cursos estruturados, com ementa, objetivos de aprendizagem, carga horária calculada, projeto final, avaliação e certificado de conclusão. Podem entrar em uma grade de curso, em uma trilha de integração ou em um programa de requalificação.</p></div>
<div class="card"><h3>Zero infraestrutura</h3><p>Funciona em qualquer navegador moderno, inclusive no celular e sem internet depois da primeira visita. Não há servidor de laboratório para manter nem software para instalar nas máquinas da turma.</p></div>
<div class="card"><h3>Gratuito e em português</h3><p>Todo o conteúdo é aberto e escrito em português do Brasil, com cenários em empresas fictícias e exemplos ligados à realidade local, como a LGPD.</p></div>
<div class="card"><h3>Alinhado ao mercado</h3><p>As lições cobrem os domínios do CompTIA Security+, do ISC2 CC, do Microsoft SC-900 e do CySA+, e a formação de Pentest Ético serve de base para o PenTest+.</p></div>
</div></section>
<section><p class="k" style="color:var(--ok)">Metodologia</p><h2>Como se aprende no Cyber Visual</h2><ul class="check">
<li><b>Lições visuais:</b> cada passo monta uma cena animada com sistemas, pessoas e dados; o ataque aparece em vermelho e a defesa em verde, com explicação curta ao lado.</li>
<li><b>Labs no navegador:</b> terminais simulados de Linux, PowerShell, consultas KQL de SIEM e captura de tráfego, com missões que respondem como um sistema real e arquivos .pcap para abrir no Wireshark.</li>
<li><b>Simulados:</b> questões de múltipla escolha e questões práticas (ordenar, classificar, montar regras de firewall), com correção comentada e caderno de erros com revisão espaçada.</li>
<li><b>Flashcards:</b> um cartão para cada termo-chave, usados nas revisões de cada módulo.</li>
<li><b>Projetos finais:</b> cada formação termina com um lab integrador que aplica o que foi estudado num cenário completo.</li>
<li><b>Certificado de conclusão:</b> emitido quando a pessoa conclui a ementa, o projeto e a avaliação final (70% ou mais). É autodeclarado: o progresso fica no navegador de quem estudou, sem validação externa, e o próprio certificado deixa isso claro.</li>
</ul></section>
<section class="newpage"><p class="k" style="color:var(--ok)">Formações</p><h2>As ${N.forms} formações</h2><p>A carga horária é estimada a partir do conteúdo: tempo das lições, 15 minutos de exercícios por lição, tempo dos labs, 30 segundos por flashcard, o projeto final e 1 minuto e meio por questão da avaliação.</p>${forms}</section>
<div class="cta"><div><h2>Vamos conversar?</h2><p>Fale com ${esc(A.name || 'o autor')} pelo LinkedIn para combinar como usar as formações com a sua turma ou equipe.</p></div><div><a class="btn" href="${esc(A.linkedin || '#')}">Falar no LinkedIn</a> <a class="btn alt noprint" href="/#formacoes">Ver as formações</a> <a class="btn alt noprint" href="/assets/cyber-visual-parceiros.pdf">Baixar em PDF</a></div></div>
</main><footer><div class="wrap">Cyber Visual · ${esc(SITE.replace(/^https:\/\//, ''))} · criado por ${esc(A.name || '')} (<a href="${esc(A.linkedin || '#')}">LinkedIn</a>). Conteúdo educativo e independente, sem vínculo com CompTIA, ISC2 ou Microsoft. Números calculados a partir do conteúdo publicado em ${new Date().toLocaleDateString('pt-BR')}.</div></footer>
</body></html>
`;
}
