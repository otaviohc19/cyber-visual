/* Cyber Visual — scripts/build.mjs
   Monta a pasta dist/ que vai para o Cloudflare Pages (roda com `npm run build`):
   - copia só os arquivos públicos (index.html, favicon, css, js, data);
   - gera o _headers com cabeçalhos de segurança, incluindo uma CSP que libera
     apenas o script inline do tema (pelo hash) e as fontes do Google. */
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import vm from 'node:vm';
import { generate } from './seo.mjs';
import { makePcaps } from './pcap.mjs';

const ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..');
const OUT = path.join(ROOT, 'dist');
const PUBLIC = ['index.html', 'favicon.svg', 'og.png', 'robots.txt', 'sitemap.xml', 'manifest.webmanifest', 'icon-192.png', 'icon-512.png', 'apple-touch-icon.png'];

fs.rmSync(OUT, { recursive: true, force: true });
fs.mkdirSync(OUT);
PUBLIC.forEach(p => fs.cpSync(path.join(ROOT, p), path.join(OUT, p), { recursive: true }));
/* assets/: arquivos publicados como estão (ex.: o PDF da apresentação para parceiros, gerado por scripts/pdf.mjs) */
if (fs.existsSync(path.join(ROOT, 'assets'))) fs.cpSync(path.join(ROOT, 'assets'), path.join(OUT, 'assets'), { recursive: true });


/* Monta o JavaScript do site publicado:
   - pacote principal (app.<hash>.js): js/*.js, data/course.js, a lição da página inicial e um
     resumo de cada lição (título, passos, termos), que é o que a trilha, a busca e o simulado
     precisam para começar;
   - arquivos sob demanda em c/ (js/load.js baixa quando a pessoa precisa): cada lição completa,
     o banco de questões, o texto dos passos para a busca e os flashcards.
   Todos levam hash no nome: cache longo no navegador, e o nome muda quando o conteúdo muda. */
let html = fs.readFileSync(path.join(OUT, 'index.html'), 'utf8');
const hash = b => crypto.createHash('sha256').update(b).digest('hex').slice(0, 10);
const read = f => fs.readFileSync(path.join(ROOT, f), 'utf8');
const srcs = [...html.matchAll(/<script src="([^"]+)"><\/script>\n?/g)];
const files = srcs.map(m => m[1]);

/* Executa os dados num contexto isolado para gerar os resumos e as contagens. */
const ctx = { window: {} }; ctx.window.window = ctx.window; vm.createContext(ctx);
files.filter(f => f.startsWith('data/')).forEach(f => vm.runInContext(read(f), ctx, { filename: f }));
const W = ctx.window, LES = W.LESSONS, QUIZ = W.QUIZ || {}, PBQ = W.PBQ || [];
const HERO = (/HERO_LESSON = '([a-z0-9]+)'/.exec(read('js/app.js')) || [])[1];

fs.mkdirSync(path.join(OUT, 'c'));
const chunk = (name, body) => { const f = `c/${name}.${hash(body)}.js`; fs.writeFileSync(path.join(OUT, f), body); return f; };
const isLes = f => f.startsWith('data/lessons/'), isQuiz = f => f.startsWith('data/quiz/'), isCard = f => f.startsWith('data/cards/');
/* labs: os terminais simulados e os dados dos labs vão num arquivo só, baixado ao abrir a aba Labs */
const LAB_ENGINES = ['js/shell.js', 'js/netcap.js', 'js/forense.js', 'js/pktview.js', 'js/pwsh.js', 'js/kql.js'];
const isLab = f => f.startsWith('data/labs/') || LAB_ENGINES.includes(f);
const chunks = { les: {} };
files.filter(isLes).forEach(f => { const id = path.basename(f, '.js'); if (id !== HERO) chunks.les[id] = chunk('l-' + id, read(f)); });
chunks.quiz = chunk('q', files.filter(isQuiz).map(read).join('\n;\n'));
const stext = {};
Object.values(LES).forEach(L => { stext[L.id] = L.steps.map(s => [s.body, s.tip, s.cap]); });
chunks.search = chunk('s', 'window.CV_STEXT = ' + JSON.stringify(stext) + ';');
if (files.some(isCard)) chunks.cards = chunk('k', files.filter(isCard).map(read).join('\n;\n'));
if (files.some(isLab)) chunks.labs = chunk('b', 'window.LABS = [];\n;\n' + files.filter(isLab).map(read).join('\n;\n'));
/* resumo dos labs para a lista, a busca e a gamificação (sem a máquina simulada nem as soluções) */
const labStubs = (W.LABS || []).map(l => ({ __stub: true, id: l.id, mod: l.mod, file: l.file, n: l.n, ic: l.ic, shell: l.shell, title: l.title, lede: l.lede, min: l.min, lvl: l.lvl, cmds: l.cmds, tasks: l.tasks.map(t => ({ t: t.t, flag: t.flag, ans: t.ans })) }));

const stubs = {};
Object.values(LES).forEach(L => {
  stubs[L.id] = { __stub: true, id: L.id, title: L.title, lede: L.lede, min: L.min, lvl: L.lvl,
    exam: { terms: (L.exam && L.exam.terms) || [] }, steps: L.steps.map(s => ({ t: s.t, short: s.short })) };
});
const qc = { les: {}, pbq: {}, total: 0, pbqTotal: 0 };
Object.keys(QUIZ).forEach(l => { if (LES[l]) { qc.les[l] = QUIZ[l].length; qc.total += QUIZ[l].length; } });
PBQ.forEach(q => { if (LES[q.l]) { qc.pbq[q.l] = (qc.pbq[q.l] || 0) + 1; qc.pbqTotal++; } });

const parts = [];
files.forEach(f => {
  if (isQuiz(f) || isCard(f) || isLab(f) || (isLes(f) && path.basename(f, '.js') !== HERO)) return;
  if (f === 'js/load.js') parts.push('/* gerado por scripts/build.mjs */\nwindow.CV_CHUNKS = ' + JSON.stringify(chunks) + ';\nwindow.CV_QCOUNT = ' + JSON.stringify(qc) + ';');
  parts.push(`/* ${f} */\n` + read(f));
  if (f === 'data/course.js') parts.push('/* resumos das lições (gerado) */\nObject.assign(window.LESSONS, ' + JSON.stringify(stubs) + ');\n/* resumos dos labs (gerado) */\nwindow.LABS = ' + JSON.stringify(labStubs) + ';');
});
const bundle = parts.join('\n;\n');
const bname = `app.${hash(bundle)}.js`;
fs.writeFileSync(path.join(OUT, bname), bundle);
srcs.forEach((m, i) => { html = html.replace(m[0], i === srcs.length - 1 ? `<script src="${bname}" defer></script>\n` : ''); });
html = html.replace(/<!-- (dados|questões do simulado|flashcards|laboratórios|aplicação) -->\n/g, '');
/* Pré-carregamento: um script mínimo no <head> olha o endereço e já pede o arquivo da lição
   (ou o banco de questões) junto com o pacote principal, em vez de esperar ele terminar. */
const preMap = { les: chunks.les, quiz: chunks.quiz, labs: chunks.labs };
const preJs = `(function(){var C=${JSON.stringify(preMap)},h=location.hash.slice(1),m=/^([a-z0-9]+)(?:-\\d+)?$/.exec(h),u=h==='simulado'?C.quiz:/^(labs?|pacotes)(-|$)/.test(h)?C.labs:m&&C.les[m[1]];if(u){var l=document.createElement('link');l.rel='preload';l.as='script';l.href=u;document.head.appendChild(l);}})();`;
html = html.replace('</head>', `<script>${preJs}</script>\n</head>`);
/* Cloudflare Web Analytics: contagem anônima de visitas, sem cookies. Entra só no site publicado
   (no desenvolvimento local não conta visita). O token é público: aparece no HTML de qualquer site que usa. */
const CF_BEACON = '8ccedb16eb834d6faa06fb408de66415';
html = html.replace('</body>', `<script type="module" src="https://static.cloudflareinsights.com/beacon.min.js" data-cf-beacon='{"token": "${CF_BEACON}"}'></script>\n</body>`);
const css = fs.readFileSync(path.join(ROOT, 'css/app.css'));
const cname = `app.${hash(css)}.css`;
fs.writeFileSync(path.join(OUT, cname), css);
html = html.replace('href="css/app.css"', `href="${cname}"`);
fs.writeFileSync(path.join(OUT, 'index.html'), html);
['js', 'data', 'css'].forEach(d => fs.rmSync(path.join(OUT, d), { recursive: true, force: true }));

const inline = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)].map(m => `'sha256-${crypto.createHash('sha256').update(m[1]).digest('base64')}'`);
const csp = [
  "default-src 'self'",
  /* Cloudflare Web Analytics (ativado no painel do Pages): o beacon vem de static.cloudflareinsights.com
     e envia para cloudflareinsights.com. Sem cookies e sem dados pessoais. */
  `script-src 'self' ${inline.join(' ')} https://static.cloudflareinsights.com`,
  "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
  "font-src https://fonts.gstatic.com",
  "img-src 'self' data:",
  "connect-src 'self' https://cloudflareinsights.com",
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

/c/*
  Cache-Control: public, max-age=31536000, immutable

/sw.js
  Cache-Control: no-cache

/pcap/*
  Content-Type: application/vnd.tcpdump.pcap
  Content-Disposition: attachment
`);

/* Arquivos .pcap dos labs de captura de tráfego (dist/pcap/), gerados dos mesmos dados do terminal simulado. */
const pcaps = makePcaps(path.join(OUT, 'pcap'));

/* Páginas para buscadores: uma por lição e por lab, e o sitemap com todas (scripts/seo.mjs). */
const seo = generate({ OUT, W, hash });

/* Service worker (site offline): guarda tudo menos a imagem de compartilhamento e os PDFs (grandes, só para baixar). */
const list = d => fs.readdirSync(path.join(OUT, d), { withFileTypes: true }).flatMap(e => e.isDirectory() ? list(path.join(d, e.name)) : [path.join(d, e.name)]);
const pre = ['/'].concat(list('').filter(f => !/^(_headers|og\.png|robots\.txt|sitemap\.xml|seo\..*\.css)$/.test(f) && !/\.pdf$/.test(f) && !/(^|\/)index\.html$/.test(f)).map(f => '/' + f.split(path.sep).join('/'))).sort();
const sw = read('scripts/sw.js').replace('__VERSION__', hash(pre.join() + html)).replace('__PRECACHE__', JSON.stringify(pre));
fs.writeFileSync(path.join(OUT, 'sw.js'), sw);

const count = d => fs.readdirSync(d, { withFileTypes: true }).reduce((n, e) => n + (e.isDirectory() ? count(path.join(d, e.name)) : 1), 0);
console.log(`✓ dist/ pronta: ${count(OUT)} arquivos (${seo.lessons} páginas de lição, ${seo.labs} de lab e ${seo.forms} de formação para buscadores, mais /formacoes/ e /parceiros/; ${pcaps.length} capturas .pcap).`);
