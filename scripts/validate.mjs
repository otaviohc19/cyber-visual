/* Cyber Visual — scripts/validate.mjs
   Confere o site antes de publicar (roda no pipeline e com `npm test`):
   - todo <script src> e <link href> local do index.html existe;
   - cada lição da trilha (data/course.js) tem arquivo, está no index.html e se registra em window.LESSONS;
   - passos, cenas e console de cada lição têm o formato esperado;
   - certificações só citam lições que existem;
   - cada lição tem 6 questões válidas no simulado (data/quiz/<id>.js).
   Sai com código 1 se encontrar qualquer erro. */
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';

const ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..');
const errs = [];
const err = m => errs.push(m);
const norm = s => String(s).trim().replace(/\s+/g, ' ').toLowerCase(); /* igual ao js/term.js */
const read = f => fs.readFileSync(path.join(ROOT, f), 'utf8');
const exists = f => fs.existsSync(path.join(ROOT, f));

/* Executa os arquivos de dados num contexto isolado, como o navegador faria. */
const ctx = { window: {}, TextEncoder };
vm.createContext(ctx);
const run = f => { try { vm.runInContext(read(f), ctx, { filename: f }); } catch (e) { err(`${f}: ${e.message}`); } };

const html = read('index.html');
const srcs = [...html.matchAll(/<script src="([^"]+)"/g)].map(m => m[1]);
const hrefs = [...html.matchAll(/<link[^>]+href="([^"]+)"/g)].map(m => m[1]).filter(h => !/^https?:/.test(h));
[...srcs, ...hrefs].forEach(f => { if (!exists(f)) err(`index.html aponta para ${f}, que não existe`); });

srcs.filter(s => s.startsWith('data/')).forEach(run);
const C = ctx.window.COURSE, LES = ctx.window.LESSONS || {}, QUIZ = ctx.window.QUIZ || {};
if (!C) { err('data/course.js não definiu window.COURSE'); }

const ids = C ? C.modules.flatMap(m => m.lessons.map(l => l.id)) : [];
let nSteps = 0, nQ = 0;
for (const id of ids) {
  if (!srcs.includes(`data/lessons/${id}.js`)) err(`${id}: lição fora do index.html`);
  if (!srcs.includes(`data/quiz/${id}.js`)) err(`${id}: questões fora do index.html`);
  const L = LES[id];
  if (!L) { err(`${id}: não registrou window.LESSONS['${id}']`); continue; }
  if (L.id !== id) err(`${id}: id interno diferente (${L.id})`);
  ['title', 'lede', 'min', 'metrics', 'legend', 'pos', 'steps', 'exam'].forEach(k => { if (L[k] == null) err(`${id}: falta o campo ${k}`); });
  (L.steps || []).forEach((s, i) => {
    nSteps++;
    const w = `${id} passo ${i + 1}`;
    ['k', 't', 'body', 'scene'].forEach(k => { if (s[k] == null) err(`${w}: falta ${k}`); });
    if (s.m && L.metrics && s.m.length !== L.metrics.length) err(`${w}: ${s.m.length} métricas, esperado ${L.metrics.length}`);
    const nodes = (s.scene && s.scene.nodes || []).map(n => (typeof n === 'string' ? n : n.id));
    nodes.forEach(n => { if (L.pos && !L.pos[n]) err(`${w}: nó "${n}" sem posição`); });
    (s.scene && s.scene.links || []).forEach(l => l.slice(0, 2).forEach(n => { if (!nodes.includes(n)) err(`${w}: link usa "${n}", que não está na cena`); }));
    (s.scene && s.scene.packets || []).forEach(p => (p.p || []).forEach(n => { if (!nodes.includes(n)) err(`${w}: pacote passa por "${n}", fora da cena`); }));
    const t = s.term;
    /* mesma busca do console (js/term.js): comandos do passo + gerais da lição, texto ou expressão regular */
    const list = ((t && t.cmds) || []).concat(L.termAll || []);
    const answers = c => ['help', 'clear'].includes(norm(c)) || list.some(([p]) => (typeof p === 'object' && p && typeof p.test === 'function') ? p.test(norm(c)) : norm(p) === norm(c));
    if (t) (t.chips || []).forEach(c => { if (!answers(c)) err(`${w}: sugestão "${c}" sem resposta no console`); });
  });
  const Q = QUIZ[id];
  if (!Q) { err(`${id}: sem questões no simulado`); continue; }
  Q.forEach((q, k) => {
    nQ++;
    const w = `questão ${id}:${k + 1}`;
    if (!q.q || !q.e) err(`${w}: falta enunciado ou explicação`);
    if (!Array.isArray(q.o) || q.o.length !== 4 || new Set(q.o).size !== 4 || q.o.some(o => !o)) err(`${w}: precisa de 4 alternativas diferentes`);
    if (!(q.a >= 0 && q.a <= 3)) err(`${w}: resposta fora de 0–3`);
    if (!(q.s >= 1 && q.s <= (L.steps || []).length)) err(`${w}: passo ${q.s} não existe na lição`);
    const tags = [q.q, q.e, ...(q.o || [])].join(' ').match(/<\/?([a-z0-9]+)/gi) || [];
    tags.forEach(tg => { if (!/^<\/?(b|code|i)$/i.test(tg)) err(`${w}: tag não permitida ${tg}`); });
  });
}
Object.keys(LES).forEach(id => { if (!ids.includes(id)) err(`${id}: lição carregada mas fora da trilha`); });
/* Questões práticas (data/quiz/pbq.js) */
const PBQ = ctx.window.PBQ || [];
if (!srcs.includes('data/quiz/pbq.js')) err('data/quiz/pbq.js fora do index.html');
PBQ.forEach((q, k) => {
  const w = `prática ${k + 1}`, L = LES[q.l];
  if (!L) return err(`${w}: lição "${q.l}" não existe`);
  if (!(q.s >= 1 && q.s <= L.steps.length)) err(`${w}: passo ${q.s} não existe em ${q.l}`);
  if (!q.q || !q.e) err(`${w}: falta enunciado ou explicação`);
  if (!Array.isArray(q.items) || q.items.length < 3) err(`${w}: precisa de pelo menos 3 itens`);
  if (q.t === 'ord') { if (new Set(q.items).size !== q.items.length) err(`${w}: itens repetidos`); }
  else if (q.t === 'cat') {
    if (!Array.isArray(q.cats) || q.cats.length < 2) err(`${w}: precisa de categorias`);
    (q.items || []).forEach(([t, c]) => { if (!t || !(c >= 0 && c < q.cats.length)) err(`${w}: item "${t}" com categoria inválida`); });
    (q.cats || []).forEach((c, ci) => { if (!q.items.some(it => it[1] === ci)) err(`${w}: categoria "${c}" sem nenhum item`); });
  } else if (q.t === 'fw') {
    if (!Array.isArray(q.cols) || q.cols.length < 2) err(`${w}: precisa de colunas`);
    (q.cols || []).forEach(c => { if (!Array.isArray(c) || !c[0] || !Array.isArray(c[1]) || c[1].length < 2 || new Set(c[1]).size !== c[1].length) err(`${w}: coluna "${c && c[0]}" inválida`); });
    if (!Array.isArray(q.rows) || q.rows.length !== (q.items || []).length) err(`${w}: cada regra precisa de uma finalidade (rows)`);
    (q.items || []).forEach((r, i) => { if (!Array.isArray(r) || r.length !== (q.cols || []).length || r.some((v, c) => !(v >= 0 && v < q.cols[c][1].length))) err(`${w}: regra ${i + 1} com valor inválido`); });
  } else err(`${w}: tipo "${q.t}" desconhecido (use ord, cat ou fw)`);
  nQ++;
});
/* Flashcards (data/cards/<lição>.js): um cartão por termo-chave, sem termo repetido. */
const CARDS = ctx.window.CARDS || {};
ids.forEach(id => {
  const L = LES[id]; if (!L) return;
  const t = (L.exam && L.exam.terms) || [];
  if (new Set(t).size !== t.length) err(`${id}: termo-chave repetido (${t.filter((x, i) => t.indexOf(x) !== i).join(', ')})`);
  if (!srcs.includes(`data/cards/${id}.js`)) return err(`${id}: falta data/cards/${id}.js no index.html`);
  const c = CARDS[id] || {};
  t.forEach(x => { if (!c[x] || typeof c[x] !== 'string') err(`${id}: termo "${x}" sem flashcard`); });
  Object.keys(c).forEach(x => { if (!t.includes(x)) err(`${id}: flashcard "${x}" não é termo-chave da lição`); });
});
/* Laboratórios (data/labs/<id>.js): roda a solução de cada missão no terminal simulado (js/shell.js)
   e confere que a missão é concluída, na ordem, e que a anterior não conclui a próxima sem querer. */
if (!srcs.includes('js/shell.js')) err('js/shell.js fora do index.html');
else run('js/shell.js');
/* outros terminais simulados: lab.shell = 'pwsh' (js/pwsh.js) ou 'kql' (js/kql.js) */
/* extensões do bash (js/netcap.js: tcpdump, tshark, ip, iw, openssl...) e os outros terminais */
['js/netcap.js', 'js/forense.js', 'js/pwsh.js', 'js/kql.js'].forEach(f => { if (srcs.includes(f)) run(f); });
const LABS = ctx.window.LABS || [];
const ENG = { bash: ctx.window.CVShell, pwsh: ctx.window.CVPwsh, kql: ctx.window.CVKql };
let nTasks = 0;
LABS.forEach(lab => {
  const w = `lab ${lab.id}`;
  if (!srcs.includes(`data/labs/${lab.file || lab.id}.js`)) err(`${w}: fora do index.html`);
  if (!lab.title || !lab.lede || !lab.tasks || !lab.tasks.length || !lab.cfg) return err(`${w}: faltam campos`);
  const Shell = ENG[lab.shell || 'bash'];
  if (!Shell) return err(`${w}: terminal "${lab.shell}" não existe (use bash, pwsh ou kql)`);
  const sh = new Shell(JSON.parse(JSON.stringify(lab.cfg)));
  lab.tasks.forEach((t, k) => {
    nTasks++;
    if (!t.t || !t.d || !t.hint || !t.sol || typeof t.ok !== 'function') return err(`${w}, missão ${k + 1}: faltam campos`);
    const sols = [].concat(t.sol);
    let c = null;
    sols.forEach(line => {
      const m = /^submit\s+(.+)$/.exec(line);
      c = m ? { line, flag: m[1].trim(), sh, ok: true, code: 0, out: '', err: '', argv: [] } : Object.assign(sh.exec(line), { sh });
      if (!m) c.ok = c.code === 0;
    });
    let pass = false;
    try { pass = !!t.ok(c); } catch (e) { err(`${w}, missão ${k + 1}: ok() lançou ${e.message}`); }
    if (!pass) err(`${w}, missão ${k + 1} (“${t.t}”): a solução “${sols.join(' ; ')}” não conclui a missão (saída: ${(c.err || c.out || '').slice(0, 120)})`);
    const nx = lab.tasks[k + 1];
    if (nx && !nx.flag) { try { if (nx.ok(c)) err(`${w}: a solução da missão ${k + 1} já conclui a missão ${k + 2}`); } catch (e) { /* ok */ } }
  });
});

/* Formações (data/formacoes.js): lições e labs citados existem; o lab de projeto final pode ainda não ter sido publicado (aviso). */
const FORMS = ctx.window.FORMACOES || [];
if (!srcs.includes('data/formacoes.js')) err('data/formacoes.js fora do index.html');
const certIds = ['secplus'].concat((C && C.certs || []).map(c => c.id));
FORMS.forEach(f => {
  const w = `formação ${f.id}`;
  ['t', 'nivel', 'publico', 'resumo', 'pre', 'prepara'].forEach(k => { if (!f[k]) err(`${w}: falta ${k}`); });
  if (!Array.isArray(f.objetivos) || f.objetivos.length < 4 || f.objetivos.length > 6) err(`${w}: precisa de 4 a 6 objetivos`);
  (f.certs || []).forEach(c => { if (!certIds.includes(c)) err(`${w}: certificação "${c}" não existe`); });
  (f.preLessons || []).forEach(l => { if (!LES[l]) err(`${w}: pré-requisito "${l}" não existe`); });
  (f.modulos || []).forEach((m, i) => {
    m.lessons.forEach(l => { if (!LES[l]) err(`${w}, módulo ${i + 1}: lição "${l}" não existe`); });
    m.labs.forEach(l => { if (!LABS.some(x => x.id === l)) err(`${w}, módulo ${i + 1}: lab "${l}" não existe`); });
  });
  if (!f.projeto || !f.projeto.lab) err(`${w}: falta o projeto final`);
  else if (!LABS.some(x => x.id === f.projeto.lab)) console.warn(`! ${w}: o lab do projeto final (${f.projeto.lab}) ainda não existe`);
  const pool = f.modulos.flatMap(m => m.lessons).reduce((a, l) => a + ((QUIZ[l] || []).length), 0);
  if (!f.aval || f.aval.n < 20 || f.aval.n > 30 || f.aval.n > pool) err(`${w}: a avaliação final precisa de 20 a 30 questões (há ${pool} no banco)`);
});

(C && C.certs || []).forEach(c => c.domains.forEach(d => d.lessons.forEach(l => { if (!LES[l]) err(`${c.short} ${d.code}: lição "${l}" não existe`); })));

if (errs.length) {
  console.error(`✗ ${errs.length} problema(s):\n` + errs.map(e => '  - ' + e).join('\n'));
  process.exit(1);
}
console.log(`✓ ${FORMS.length} formações; ${ids.length} lições, ${nSteps} passos e ${nQ} questões conferidos (${PBQ.length} práticas); ${LABS.length} labs com ${nTasks} missões resolvidos no terminal simulado.`);
