/* Cyber Visual — js/quiz.js
   Aba Simulado: monta provas de múltipla escolha com as questões de data/quiz/<lição>.js.
   Fontes: uma certificação (sorteio proporcional ao peso de cada domínio), um módulo, uma lição ou a
   avaliação final de uma formação (form:<id>, sorteio pelas lições da formação; o resultado vai para js/formacoes.js).
   Modos: Treino (corrige a cada questão) e Prova (cronômetro, correção no fim).
   O simulado em andamento e o histórico ficam no localStorage (cv-quizRun, cv-quizHist, cv-quizSeen).
   Caderno de erros (cv-review): toda questão errada volta para revisão depois de 1, 3 e 7 dias;
   acertando as três revisões, ela sai do caderno. Errar de novo recomeça a contagem.
   js/app.js chama CVQuiz.init(api) antes de tratar o endereço. */
(function () {
  'use strict';
  const $ = s => document.querySelector(s);
  const esc = s => String(s).replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
  const store = {
    get(k, d) { try { const v = localStorage.getItem('cv-' + k); return v == null ? d : JSON.parse(v); } catch (e) { return d; } },
    set(k, v) { try { if (v == null) localStorage.removeItem('cv-' + k); else localStorage.setItem('cv-' + k, JSON.stringify(v)); } catch (e) { /* sem storage */ } }
  };
  const shuffle = a => { for (let i = a.length - 1; i > 0; i--) { const j = Math.random() * (i + 1) | 0; [a[i], a[j]] = [a[j], a[i]]; } return a; };
  const LET = 'ABCD';
  const SIZES = [10, 20, 40];
  const SEC_PER_Q = 60; /* ritmo da prova real do Security+: 90 questões em 90 minutos */

  let API = null, root = null;
  let cfg = store.get('quizCfg', { src: 'cert:secplus', n: 20, mode: 'treino' });
  let run = store.get('quizRun', null);
  let tick = null;

  /* ---------- banco ---------- */
  const Q = {};          /* id ("lição:n") → questão */
  const byLesson = {};   /* lição → [ids] */
  function loadBank() {
    const B = window.QUIZ || {};
    Object.keys(B).forEach(l => {
      if (!API.LES[l]) return;
      byLesson[l] = B[l].map((q, k) => { const id = l + ':' + k; Q[id] = Object.assign({ id, l }, q); return id; });
    });
    /* Questões práticas (PBQ): ficam fora de byLesson e entram em separado no sorteio. */
    (window.PBQ || []).forEach((q, k) => { if (!API.LES[q.l]) return; const id = 'pbq:' + k; Q[id] = Object.assign({ id, pbq: true }, q); PB.push(id); });
  }
  const PB = [];
  /* No site publicado o banco vem num arquivo à parte (js/load.js): só é baixado ao abrir o Simulado. */
  let loaded = false;
  const bank = () => loaded ? Promise.resolve() : CVLoad.quiz().then(() => { if (!loaded) { loadBank(); loaded = true; } });
  /* Contagens antes de o banco chegar: o build grava em window.CV_QCOUNT. */
  const QC = () => window.CV_QCOUNT || { les: {}, pbq: {}, total: 0, pbqTotal: 0 };
  const pbqOf = ls => PB.filter(id => ls.includes(Q[id].l));
  const lessonInfo = id => API.all.find(l => l.id === id);
  const certById = id => API.CERTS.find(c => c.id === id);

  /* Fontes possíveis: certificações, módulos e lições, cada uma com seus grupos (para o resultado por área). */
  function source(src) {
    const [kind, id] = src.split(':');
    if (kind === 'cert') {
      const c = certById(id);
      if (!c) return null;
      /* As questões das lições Microsoft perguntam por produto: só entram no simulado do SC-900. */
      const ms = l => { const i = lessonInfo(l); return !!i && /Microsoft/.test(i.m.t); };
      const groups = c.domains.map(d => ({ key: d.code, t: d.t, w: d.w, ids: d.lessons.filter(l => c.id === 'sc900' || !ms(l)).flatMap(l => byLesson[l] || []) }));
      const lsOk = c.domains.flatMap(d => d.lessons).filter(l => c.id === 'sc900' || !ms(l));
      return { kind, id, t: c.short, long: 'Simulado ' + c.short, sub: c.code, groups, weighted: true, pbq: pbqOf(lsOk),
        gkey: l => (c.domains.find(d => d.lessons.includes(l)) || c.domains[0]).code };
    }
    if (kind === 'mod') {
      const m = API.C.modules[+id];
      if (!m) return null;
      const groups = m.lessons.filter(l => byLesson[l.id]).map(l => ({ key: l.id, t: l.t, w: 1, ids: byLesson[l.id] }));
      return { kind, id, t: m.t, long: 'Módulo ' + m.n + ': ' + m.t, sub: 'Módulo ' + m.n, groups, weighted: false, pbq: pbqOf(m.lessons.map(l => l.id)), gkey: l => l };
    }
    if (kind === 'les' && byLesson[id]) {
      const L = API.LES[id];
      return { kind, id, t: L.title, long: 'Lição: ' + L.title, sub: 'Lição', groups: [{ key: id, t: L.title, w: 1, ids: byLesson[id] }], weighted: false, pbq: pbqOf([id]), gkey: () => id };
    }
    if (kind === 'form') {
      const f = window.CVForm && CVForm.get(id);
      if (!f) return null;
      const groups = f.modulos.map((m, mi) => ({ key: 'M' + (mi + 1), t: m.t, w: m.lessons.filter(l => byLesson[l]).length, ids: m.lessons.flatMap(l => byLesson[l] || []) })).filter(g => g.ids.length);
      const ls = f.modulos.flatMap(m => m.lessons);
      return { kind, id, t: f.short, long: 'Avaliação final: ' + f.t, sub: 'Formação', groups, weighted: true, pbq: pbqOf(ls), form: f,
        gkey: l => 'M' + (f.modulos.findIndex(m => m.lessons.includes(l)) + 1) };
    }
    if (kind === 'rev') {
      const ids = Object.keys(revAll()), ls = [...new Set(ids.map(x => Q[x].l))];
      return { kind, id, t: 'Caderno de erros', long: 'Revisão do caderno de erros', sub: 'Revisão', groups: ls.length ? ls.map(l => ({ key: l, t: API.LES[l].title, w: 1, ids: ids.filter(x => Q[x].l === l) })) : [{ key: '-', t: 'Revisão', w: 1, ids: [] }], weighted: false, pbq: [], gkey: l => l };
    }
    if (kind === 'pbq') {
      const ls = [...new Set(PB.map(x => Q[x].l))];
      return { kind, id, t: 'Questões práticas', long: 'Questões práticas (PBQ)', sub: 'PBQ', groups: ls.map(l => ({ key: l, t: API.LES[l].title, w: 1, ids: [] })), weighted: false, pbq: PB.slice(), onlyPbq: true, gkey: l => l };
    }
    return null;
  }
  const poolOf = s => s.onlyPbq ? s.pbq.slice() : [...new Set(s.groups.flatMap(g => g.ids))];

  /* Sorteio: cota por grupo proporcional ao peso; dentro do grupo, as questões menos vistas primeiro. */
  function draw(s, n) {
    const seen = store.get('quizSeen', {});
    const pool = poolOf(s);
    n = Math.min(n, pool.length);
    const order = ids => shuffle(ids.slice()).sort((a, b) => (seen[a] || 0) - (seen[b] || 0));
    const used = new Set(), out = [], grp = {};
    const tw = s.groups.reduce((a, g) => a + g.w, 0);
    let quotas = s.groups.map(g => ({ g, f: n * g.w / tw }));
    quotas.forEach(x => { x.q = Math.floor(x.f); });
    let left = n - quotas.reduce((a, x) => a + x.q, 0);
    quotas.slice().sort((a, b) => (b.f - b.q) - (a.f - a.q)).forEach(x => { if (left > 0) { x.q++; left--; } });
    /* domínios com menos questões escolhem primeiro, para não ficarem sem as suas */
    quotas.slice().sort((a, b) => a.g.ids.length - b.g.ids.length).forEach(x => { for (const id of order(x.g.ids)) { if (x.q <= 0) break; if (!used.has(id)) { used.add(id); out.push(id); grp[id] = x.g.key; x.q--; } } });
    for (const id of order(pool)) { if (out.length >= n) break; if (!used.has(id)) { used.add(id); out.push(id); } }
    const ids = shuffle(out);
    return { ids, grp: ids.map(id => grp[id] || groupOf(s, id)) };
  }
  const groupOf = (s, id) => (s.groups.find(g => g.ids.includes(id)) || s.groups[0]).key;

  /* ---------- caderno de erros (revisão espaçada) ---------- */
  const DAY = 864e5, STEPS = [1, 3, 7];
  const today0 = () => { const d = new Date(); d.setHours(0, 0, 0, 0); return d.getTime(); };
  const revAll = () => { const r = store.get('review', {}); Object.keys(r).forEach(id => { if ((loaded && !Q[id]) || !r[id] || typeof r[id].due !== 'number') delete r[id]; }); return r; };
  const revDue = () => { const r = revAll(), now = Date.now(); return Object.keys(r).filter(id => r[id].due <= now); };
  /* Atualiza o caderno com o resultado de um simulado; devolve quantas entraram e quantas saíram. */
  function revUpdate() {
    const rv = revAll(), now = Date.now(), t0 = today0();
    let add = 0, out = 0;
    run.ids.forEach((id, k) => {
      const e = rv[id];
      if (!right(k)) { if (!e) add++; rv[id] = { lvl: 0, due: t0 + STEPS[0] * DAY, miss: ((e && e.miss) || 0) + 1 }; }
      else if (e && e.due <= now) {
        /* só conta como revisão quando a questão já estava na data: acertar no mesmo dia não vale */
        if (e.lvl >= STEPS.length - 1) { delete rv[id]; out++; if (window.CVGame) { CVGame.award('rev:' + id + ':' + CVGame.today(), 15, 'Questão dominada'); CVGame.bump('revOut'); } }
        else { e.lvl++; e.due = t0 + STEPS[e.lvl] * DAY; }
      }
    });
    store.set('review', rv);
    badge();
    return { add, out };
  }
  /* Número de revisões do dia na aba Simulado. */
  function badge() {
    const b = document.querySelector('#tabs button[data-v="quiz"]');
    if (!b) return;
    const n = revDue().length;
    let i = b.querySelector('.tbadge');
    if (!n) { if (i) i.remove(); b.setAttribute('aria-label', 'Simulado'); return; }
    if (!i) { i = document.createElement('i'); i.className = 'tbadge'; i.setAttribute('aria-hidden', 'true'); b.appendChild(i); }
    i.textContent = n > 99 ? '99+' : n;
    b.setAttribute('aria-label', `Simulado: ${n} ${n === 1 ? 'questão' : 'questões'} para revisar hoje`);
  }
  function revCard() {
    const r = revAll(), all = Object.keys(r), due = all.filter(id => r[id].due <= Date.now());
    const how = `Toda questão que você errar entra aqui e volta depois de 1, 3 e 7 dias. Acertou as três revisões, ela sai do caderno.`;
    if (!all.length) return `<div class="qz-cad empty"><div class="qz-cad-ic" aria-hidden="true">📒</div><div class="qz-cad-tx"><b>Caderno de erros</b><p>Vazio por enquanto.</p><small>${how}</small></div></div>`;
    const next = Math.min(...all.filter(id => r[id].due > Date.now()).map(id => r[id].due));
    const nx = isFinite(next) ? new Date(next).toLocaleDateString('pt-BR', { day: '2-digit', month: '2-digit' }) : '';
    return `<div class="qz-cad${due.length ? ' due' : ''}"><div class="qz-cad-ic" aria-hidden="true">📒</div><div class="qz-cad-tx"><b>Caderno de erros</b>` +
      `<p>${due.length ? `<strong>${due.length} ${due.length === 1 ? 'questão' : 'questões'} para revisar hoje</strong>` : `Nada para revisar hoje${nx ? `. Próxima revisão em ${nx}` : ''}`} · ${all.length} no caderno</p><small>${how}</small></div>` +
      (due.length ? `<button type="button" class="hb pri sm" data-act="rev">Revisar agora →</button>` : '') + `</div>`;
  }

  /* ---------- reportar problema numa questão (abre uma issue no GitHub, já preenchida) ---------- */
  const plain = h => String(h).replace(/<[^>]+>/g, '').replace(/&nbsp;/g, ' ').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&amp;/g, '&').replace(/\s+/g, ' ').trim();
  function repLink(q) {
    if (!API.C.repo) return '';
    const L = API.LES[q.l], st = q.s || 1, txt = plain(q.q);
    const body = [
      `**Questão:** \`${q.id}\` (${q.pbq ? 'questão prática' : 'múltipla escolha'})`,
      `**Lição:** ${L.title}, passo ${st}: ${(API.C.site || '') + '/#' + q.l + '-' + st}`,
      `**Enunciado:** ${txt}`,
      q.pbq ? '' : `**Resposta do gabarito:** ${plain(q.o[q.a])}`,
      '', '### O que está errado?', '', '<!-- Descreva o problema. Se puder, cite uma fonte (documentação oficial, objetivos da prova). -->', ''
    ].join('\n');
    const t = `Questão ${q.id}: ${txt.length > 70 ? txt.slice(0, 68) + '…' : txt}`;
    const u = `${API.C.repo}/issues/new?labels=${encodeURIComponent('questão')}&title=${encodeURIComponent(t)}&body=${encodeURIComponent(body)}`;
    return `<a class="qz-rep" href="${esc(u)}" target="_blank" rel="noopener">⚑ Reportar problema nesta questão</a>`;
  }

  /* ---------- simulado em andamento ---------- */
  /* pick: questões já escolhidas ({ ids, grp }), usado em "refazer só os erros". */
  function start(src, n, mode, pick) {
    const s = source(src);
    if (!s) return;
    let picked = pick;
    if (!picked && s.kind === 'rev') {
      /* revisão do caderno: todas as questões do dia, práticas primeiro */
      const d = shuffle(revDue());
      if (!d.length) { run = null; save(); API.view('quiz'); render(); CVDlg.alert('Nenhuma questão do caderno de erros está marcada para hoje. Volte na data da próxima revisão.', { title: 'Tudo revisado' }); return; }
      const ids = d.filter(id => Q[id].pbq).concat(d.filter(id => !Q[id].pbq));
      picked = { ids, grp: ids.map(id => Q[id].l) };
    }
    if (!picked) {
      /* Como nas provas reais, as questões práticas vêm primeiro: 1 a cada ~13 questões (todas, numa lição). */
      const nP = s.onlyPbq ? Math.min(n, s.pbq.length) : s.kind === 'les' ? s.pbq.length : Math.min(s.pbq.length, Math.floor(n / 13));
      const pb = shuffle(s.pbq.slice()).slice(0, nP);
      const mc = s.onlyPbq ? { ids: [], grp: [] } : draw(s, s.kind === 'les' ? n : n - pb.length);
      picked = { ids: pb.concat(mc.ids), grp: pb.map(id => s.gkey(Q[id].l)).concat(mc.grp) };
    }
    const { ids, grp } = picked;
    run = {
      src, mode, ids, grp, i: 0, at: Date.now(), end: null,
      ord: ids.map(id => !Q[id].pbq ? shuffle([0, 1, 2, 3]) : Q[id].t === 'fw' ? [...Q[id].items.keys()] : scramble(Q[id].items.length)),
      sel: ids.map(id => !Q[id].pbq ? null : Q[id].t === 'cat' ? Q[id].items.map(() => null) : Q[id].t === 'fw' ? Q[id].items.map(r => r.map(() => null)) : null),
      ans: ids.map(() => null),
      limit: mode === 'prova' ? ids.length * SEC_PER_Q : 0,
      done: false
    };
    save();
    API.view('quiz');
    window.scrollTo(0, 0);
  }
  const save = () => store.set('quizRun', run);
  const elapsed = () => Math.round(((run.end || Date.now()) - run.at) / 1000);
  const fmt = sec => { sec = Math.max(0, sec); const m = sec / 60 | 0, s = sec % 60; return m + ':' + String(s).padStart(2, '0'); };
  /* Permutação que nunca começa já na ordem certa. */
  const scramble = n => { let p; do { p = shuffle([...Array(n).keys()]); } while (n > 1 && p.every((x, i) => x === i)); return p; };
  /* Acerto: múltipla escolha compara a alternativa; PBQ exige tudo certo (pbqHits mostra quantos itens acertou). */
  /* Regra de firewall ('fw'): cada linha tem um campo por coluna; conta campo a campo. */
  const pbqN = q => q.t === 'fw' ? q.items.length * q.cols.length : q.items.length;
  const pbqHits = k => {
    const q = Q[run.ids[k]], a = run.ans[k];
    if (a == null) return 0;
    if (q.t === 'fw') return q.items.reduce((n, r, i) => n + r.filter((v, c) => a[i][c] === v).length, 0);
    return q.t === 'ord' ? a.filter((x, i) => x === i).length : q.items.filter((it, i) => a[i] === it[1]).length;
  };
  const fwTxt = (q, r) => q.cols.map((c, ci) => r[ci] == null ? '—' : c[1][r[ci]]);
  const right = k => {
    const q = Q[run.ids[k]], a = run.ans[k];
    if (a == null) return false;
    return q.pbq ? pbqHits(k) === pbqN(q) : run.ord[k][a] === q.a;
  };

  function finish() {
    if (!run || run.done) return;
    run.done = true; run.end = Date.now();
    const s = source(run.src);
    const ok = run.ids.filter((_, k) => right(k)).length;
    const seen = store.get('quizSeen', {});
    run.ids.forEach(id => { seen[id] = (seen[id] || 0) + 1; });
    store.set('quizSeen', seen);
    const hist = store.get('quizHist', []);
    hist.unshift({ t: s ? s.long : run.src, src: run.src, ok, n: run.ids.length, mode: run.mode, sec: elapsed(), at: Date.now() });
    store.set('quizHist', hist.slice(0, 12));
    run.rv = revUpdate();
    /* avaliação final de formação: só conta a prova completa (refazer os erros é treino) */
    if (s && s.kind === 'form' && run.mode === 'prova' && window.CVForm) { run.fx = true; CVForm.onExam(s.id, ok, run.ids.length); }
    if (window.CVGame && ok) CVGame.award('quiz:' + run.at, ok * 2 + (run.ids.length >= 10 && ok / run.ids.length >= 0.8 ? 20 : 0), `Simulado: ${ok} de ${run.ids.length}`);
    save();
    render();
    window.scrollTo(0, 0);
  }

  /* ---------- telas ---------- */
  function render() {
    clearInterval(tick); tick = null;
    if (!root) return;
    if (run && !source(run.src)) run = null;
    if (!run) return setup();
    if (run.done) return result();
    exam();
  }

  function setup() {
    const certs = API.CERTS.map(c => ({ src: 'cert:' + c.id, c, n: poolOf(source('cert:' + c.id)).length }));
    const mods = API.C.modules.map((m, k) => ({ src: 'mod:' + k, m, n: (source('mod:' + k) || { groups: [] }).groups.reduce((a, g) => a + g.ids.length, 0) })).filter(x => x.n);
    if (!source(cfg.src)) cfg.src = certs[0].src;
    const cur = source(cfg.src), avail = poolOf(cur).length;
    const hist = store.get('quizHist', []);
    const total = Object.keys(Q).length - PB.length;
    let h = `<div class="sph-head"><small>Simulado</small><h1>Teste o que você aprendeu</h1>` +
      `<p>${total} questões de múltipla escolha escritas a partir das lições, no estilo das provas, e ${PB.length} questões práticas (ordenar, classificar, montar regras de firewall e analisar logs), como as das provas reais. Escolha uma certificação para um sorteio proporcional ao peso de cada domínio, ou um módulo para revisar um assunto.</p></div>`;
    h += revCard();
    h += `<div class="qz-set">`;
    h += `<div class="qz-blk"><h2><i>1</i>O que cair</h2><div class="qz-lbl">Certificação</div><div class="cpick qz-pick">` +
      certs.map(x => `<button type="button" class="cpk${x.src === cfg.src ? ' on' : ''}" data-src="${x.src}" aria-pressed="${x.src === cfg.src}"><small>${esc(x.c.org)}</small><b>${esc(x.c.short)}</b><span>${x.n} questões</span></button>`).join('') +
      `</div><div class="qz-lbl">Ou um módulo</div><div class="qz-mods">` +
      mods.map(x => `<button type="button" class="qz-mod${x.src === cfg.src ? ' on' : ''}" data-src="${x.src}" aria-pressed="${x.src === cfg.src}"><b>${x.m.n}</b>${esc(x.m.t)}<small>${x.n}</small></button>`).join('') +
      (PB.length ? `<button type="button" class="qz-mod pbq${cfg.src === 'pbq:all' ? ' on' : ''}" data-src="pbq:all" aria-pressed="${cfg.src === 'pbq:all'}"><b>⇅</b>Questões práticas<small>${PB.length}</small></button>` : '') +
      (cfg.src.startsWith('les:') ? `<button type="button" class="qz-mod on" data-src="${cfg.src}" aria-pressed="true"><b>★</b>${esc(cur.t)}<small>${avail}</small></button>` : '') +
      `</div></div>`;
    h += `<div class="qz-blk"><h2><i>2</i>Quantas questões</h2><div class="qz-seg">` +
      /* tamanhos possíveis; se a fonte tem menos questões, o maior vira “todas” */
      [...new Set(SIZES.map(n => Math.min(n, avail)))].map(n => `<button type="button" data-n="${n}" class="${Math.min(cfg.n, avail) === n ? 'on' : ''}">${n}</button>`).join('') +
      `</div><p class="qz-hint">${avail} disponíveis para ${esc(cur.t)}${cur.onlyPbq ? '' : cur.pbq.length ? ` · inclui ${cur.kind === 'les' ? cur.pbq.length : '1 prática a cada 13'} questão(ões) prática(s) no início` : ''}.</p></div>`;
    h += `<div class="qz-blk"><h2><i>3</i>Como corrigir</h2><div class="qz-modes">` +
      `<button type="button" data-mode="treino" class="${cfg.mode === 'treino' ? 'on' : ''}"><b>Treino</b><span>Mostra a resposta certa e a explicação logo depois de cada questão. Sem cronômetro.</span></button>` +
      `<button type="button" data-mode="prova" class="${cfg.mode === 'prova' ? 'on' : ''}"><b>Prova</b><span>Cronômetro de 1 minuto por questão, como no Security+. Você só vê a correção no fim.</span></button>` +
      `</div></div>`;
    const n = Math.min(cfg.n, avail);
    h += `<div class="qz-go"><button type="button" class="hb pri" data-act="start">Começar: ${n} questões · ${cfg.mode === 'prova' ? fmt(n * SEC_PER_Q).replace(/:00$/, ' min') : 'treino'} →</button></div></div>`;
    if (window.CVCards) {
      const lsOf = m => m.lessons.map(l => l.id).filter(l => API.LES[l]);
      const allLs = API.C.modules.flatMap(lsOf);
      h += `<div class="qz-blk qz-fc"><h2><i>▣</i>Flashcards dos termos</h2><p>Revise os termos-chave das lições: o termo na frente, a definição no verso. Os que você não souber voltam para o fim do baralho.</p><div class="qz-mods">` +
        API.C.modules.map((m, k) => { const n = CVCards.count(lsOf(m)); return n ? `<button type="button" class="qz-mod" data-deck="${k}"><b>${m.n}</b>${esc(m.t)}<small>${n}</small></button>` : ''; }).join('') +
        `<button type="button" class="qz-mod pbq" data-deck="all"><b>★</b>Todos os termos<small>${CVCards.count(allLs)}</small></button></div></div>`;
    }
    if (hist.length) {
      h += `<div class="qz-hist"><h2>Suas últimas tentativas</h2><ul>` + hist.slice(0, 6).map(x => {
        const p = Math.round(x.ok / x.n * 100);
        return `<li><span class="qz-pct ${p >= 80 ? 'ok' : p >= 60 ? 'warn' : 'bad'}">${p}%</span><span><b>${esc(x.t)}</b><small>${x.ok}/${x.n} · ${x.mode === 'prova' ? 'prova' : 'treino'} · ${fmt(x.sec)} · ${new Date(x.at).toLocaleDateString('pt-BR')}</small></span></li>`;
      }).join('') + `</ul></div>`;
    }
    h += `<p class="note">As provas reais dão a nota numa escala própria e têm questões práticas mais elaboradas (simulações); aqui contamos o percentual de acertos. Uma boa meta é passar de 80% com folga antes de marcar a prova. As questões são do Cyber Visual, não da CompTIA, ISC2 ou Microsoft.</p>`;
    root.innerHTML = h;
  }

  function exam() {
    const k = run.i, id = run.ids[k], q = Q[id], s = source(run.src), N = run.ids.length;
    const L = API.LES[q.l], li = lessonInfo(q.l);
    const a = run.ans[k], showFb = run.mode === 'treino' && a != null;
    const nAns = run.ans.filter(x => x != null).length;
    let h = `<div class="qz-top"><div><small>${esc(s.long)}</small><b>Questão ${k + 1} de ${N}</b></div>` +
      (run.mode === 'prova' ? `<span class="qz-time" id="qzT" title="Tempo restante">⏱ <b>${fmt(run.limit - elapsed())}</b></span>` : `<span class="qz-score">✓ ${run.ids.filter((_, j) => right(j)).length} de ${nAns}</span>`) +
      `<button type="button" class="hb sm ghost" data-act="quit">Sair</button></div>` +
      `<div class="pbar qz-bar"><i style="width:${(run.mode === 'prova' ? nAns : k + (a != null ? 1 : 0)) / N * 100}%"></i></div>`;
    if (q.pbq) h += pbqBody(k, q, li, L, showFb);
    else h += `<article class="card qz-q"><div class="qz-tag">${esc(li.m.t)} · ${esc(L.title)}</div><h2>${q.q}</h2><div class="qz-opts" role="radiogroup" aria-label="Alternativas">` +
      run.ord[k].map((o, j) => {
        let c = '';
        if (showFb) c = o === q.a ? ' ok' : j === a ? ' bad' : ' dim';
        else if (j === a) c = ' sel';
        return `<button type="button" role="radio" aria-checked="${j === a}" class="qz-o${c}" data-o="${j}"${showFb ? ' disabled' : ''}><i>${LET[j]}</i><span>${q.o[o]}</span></button>`;
      }).join('') + `</div>`;
    if (showFb && !q.pbq) {
      const ok = right(k);
      h += `<div class="qz-fb ${ok ? 'ok' : 'bad'}" aria-live="polite"><b>${ok ? 'Correto!' : 'Não foi dessa vez.'}</b> ${q.e}` +
        `<a href="#${q.l}-${q.s || 1}" class="qz-rev">Rever na lição: ${esc(L.steps[(q.s || 1) - 1].t)} →</a>${repLink(q)}</div>`;
    }
    h += `</article><div class="qz-nav"><button type="button" class="hb sm" data-act="prev"${k ? '' : ' disabled'}>← Anterior</button>`;
    if (run.mode === 'prova') h += `<button type="button" class="hb sm ghost" data-act="end">Entregar</button>`;
    h += k < N - 1
      ? `<button type="button" class="hb sm pri" data-act="next"${run.mode === 'treino' && a == null ? ' disabled' : ''}>Próxima →</button>`
      : `<button type="button" class="hb sm pri" data-act="end"${run.mode === 'treino' && a == null ? ' disabled' : ''}>Ver resultado →</button>`;
    h += `</div>`;
    if (run.mode === 'prova') h += `<div class="qz-map" aria-label="Ir para a questão">` + run.ids.map((_, j) => `<button type="button" data-go="${j}" class="${j === k ? 'cur' : ''}${run.ans[j] != null ? ' ans' : ''}">${j + 1}</button>`).join('') + `</div>`;
    h += q.pbq ? '' : `<p class="qz-keys"><kbd>A</kbd>–<kbd>D</kbd> ou <kbd>1</kbd>–<kbd>4</kbd> responder · <kbd>←</kbd> <kbd>→</kbd> navegar</p>`;
    root.innerHTML = h;
    if (run.mode === 'prova') {
      tick = setInterval(() => {
        const left = run.limit - elapsed(), t = $('#qzT');
        if (left <= 0) { finish(); return; }
        if (t) { t.querySelector('b').textContent = fmt(left); t.classList.toggle('low', left <= 60); }
      }, 1000);
    }
  }

  /* Corpo de uma questão prática: ordenar (setas ↑ ↓) ou classificar (lista de opções por item). */
  function pbqBody(k, q, li, L, showFb) {
    const a = run.ans[k], lock = showFb;
    let h = `<article class="card qz-q qz-pbq"><div class="qz-tag"><span class="qz-pt">Questão prática</span> ${esc(li.m.t)} · ${esc(L.title)}</div><h2>${q.q}</h2>`;
    if (q.t === 'ord') {
      const cur = run.ord[k];
      h += `<p class="qz-hint">Use as setas para mover cada item. O de cima é o primeiro.</p><ol class="pb-ord">` + cur.map((it, j) => {
        const st = lock ? (it === j ? ' ok' : ' bad') : '';
        return `<li class="pb-it${st}"><span class="pb-n">${j + 1}</span><span class="pb-tx">${esc(q.items[it])}</span>` +
          (lock ? (it === j ? '<b class="pb-mk">✓</b>' : `<b class="pb-mk">certo: ${it + 1}º</b>`) :
            `<span class="pb-mv"><button type="button" data-mv="${j}:-1" aria-label="Subir ${esc(q.items[it])}"${j ? '' : ' disabled'}>↑</button><button type="button" data-mv="${j}:1" aria-label="Descer ${esc(q.items[it])}"${j < cur.length - 1 ? '' : ' disabled'}>↓</button></span>`) + `</li>`;
      }).join('') + `</ol>`;
    } else if (q.t === 'fw') {
      const sel = run.sel[k];
      h += `<p class="qz-hint">Preencha cada regra. O firewall lê de cima para baixo e aplica a primeira que casar.</p><div class="pb-fw" style="--fwc:${q.cols.length}"><div class="fw-h" aria-hidden="true"><span>#</span><span>Finalidade</span>${q.cols.map(c => `<span>${esc(c[0])}</span>`).join('')}</div>` +
        q.items.map((r, i) => {
          const rowOk = lock && r.every((v, c) => sel[i][c] === v);
          return `<div class="fw-r${lock ? (rowOk ? ' ok' : ' bad') : ''}"><span class="pb-n">${i + 1}</span><span class="fw-f"><b class="fw-i">${i + 1}.</b> ${esc(q.rows[i])}</span>` +
            q.cols.map((c, ci) => {
              const v = sel[i][ci];
              if (lock) { const good = v === r[ci]; return `<span class="fw-c ${good ? 'ok' : 'bad'}"><em>${esc(c[0])}</em>${good ? '✓ ' + esc(c[1][r[ci]]) : '✗ ' + esc(v == null ? '—' : c[1][v]) + ' → ' + esc(c[1][r[ci]])}</span>`; }
              return `<label class="fw-c"><em>${esc(c[0])}</em><select data-fw="${i}:${ci}" aria-label="Regra ${i + 1}, ${esc(c[0])}"><option value="">Escolha…</option>${c[1].map((o, oi) => `<option value="${oi}"${v === oi ? ' selected' : ''}>${esc(o)}</option>`).join('')}</select></label>`;
            }).join('') + `</div>`;
        }).join('') + `</div>`;
    } else {
      const sel = run.sel[k];
      h += `<p class="qz-hint">Escolha a categoria de cada item.</p><div class="pb-cat">` + run.ord[k].map(i => {
        const it = q.items[i], v = sel[i];
        const st = lock ? (v === it[1] ? ' ok' : ' bad') : '';
        return `<div class="pb-row${st}"><span class="pb-tx${q.mono ? ' pb-log' : ''}">${esc(it[0])}</span>` +
          (lock ? `<b class="pb-mk">${v === it[1] ? '✓ ' + esc(q.cats[it[1]]) : '✗ ' + esc(v == null ? '—' : q.cats[v]) + ' → ' + esc(q.cats[it[1]])}</b>` :
            `<select data-cat="${i}" aria-label="Categoria de: ${esc(it[0])}"><option value="">Escolha…</option>${q.cats.map((c, ci) => `<option value="${ci}"${v === ci ? ' selected' : ''}>${esc(c)}</option>`).join('')}</select>`) + `</div>`;
      }).join('') + `</div>`;
    }
    if (!lock) {
      const ready = q.t === 'ord' || run.sel[k].every(v => Array.isArray(v) ? v.every(x => x != null) : v != null);
      h += `<div class="pb-conf"><button type="button" class="hb sm pri" data-act="pbq-ok"${ready ? '' : ' disabled'}>${a != null && run.mode === 'prova' ? 'Atualizar resposta' : 'Confirmar resposta'}</button>` +
        (a != null && run.mode === 'prova' ? '<span>✓ resposta registrada</span>' : '') + `</div>`;
    } else {
      const ok = right(k);
      h += `<div class="qz-fb ${ok ? 'ok' : 'bad'}" aria-live="polite"><b>${ok ? 'Correto!' : `Você acertou ${pbqHits(k)} de ${pbqN(q)}${q.t === 'fw' ? ' campos' : ''}.`}</b> ${q.e}` +
        `<a href="#${q.l}-${q.s || 1}" class="qz-rev">Rever na lição: ${esc(L.steps[(q.s || 1) - 1].t)} →</a>${repLink(q)}</div>`;
    }
    return h;
  }

  function result() {
    const s = source(run.src), N = run.ids.length;
    const ok = run.ids.filter((_, k) => right(k)).length, p = Math.round(ok / N * 100);
    const tone = p >= 80 ? 'ok' : p >= 60 ? 'warn' : 'bad';
    const msg = p >= 80 ? 'Muito bom. Você domina estes assuntos.' : p >= 60 ? 'Quase lá. Revise as áreas mais fracas e tente de novo.' : 'Ainda não. Vale rever as lições abaixo antes do próximo simulado.';
    /* acertos por grupo (domínio, ou lição no caso de módulo) */
    const G = s.groups.map(g => ({ g, n: 0, ok: 0, les: new Set() }));
    run.ids.forEach((id, k) => {
      const key = (run.grp && run.grp[k]) || groupOf(s, id), x = G.find(x => x.g.key === key) || G[0];
      x.n++; if (right(k)) x.ok++; else x.les.add(Q[id].l);
    });
    const wrongs = run.ids.map((id, k) => k).filter(k => !right(k));
    let h = `<div class="qz-res"><div class="qz-ring ${tone}" style="--p:${p}"><b>${p}%</b><span>${ok} de ${N}</span></div><div>` +
      `<small>${esc(s.long)} · ${run.mode === 'prova' ? 'prova' : 'treino'} · ${fmt(elapsed())}</small><h1>${msg}</h1>` +
      (run.rv && (run.rv.add || run.rv.out) ? `<p class="qz-rvn">📒 ${[run.rv.add ? `${run.rv.add} ${run.rv.add === 1 ? 'questão entrou' : 'questões entraram'} no caderno de erros (revisão amanhã)` : '', run.rv.out ? `${run.rv.out} ${run.rv.out === 1 ? 'questão dominada saiu' : 'questões dominadas saíram'} do caderno` : ''].filter(Boolean).join(' · ')}.</p>` : '') +
      `<div class="qz-acts">` + (wrongs.length ? `<button type="button" class="hb pri" data-act="redo-wrong">Refazer só os erros (${wrongs.length})</button>` : '') +
      `<button type="button" class="hb${wrongs.length ? '' : ' pri'}" data-act="again">Novo simulado igual</button><button type="button" class="hb ghost" data-act="new">Mudar opções</button></div></div></div>`;
    if (run.fx && window.CVForm) h += CVForm.banner(s.id, p);
    h += `<div class="qz-grp"><h2>${s.kind === 'cert' ? 'Por domínio' : s.kind === 'form' ? 'Por módulo' : 'Por lição'}</h2>` + G.filter(x => x.n).map(x => {
      const gp = Math.round(x.ok / x.n * 100);
      const rev = [...x.les].map(l => `<a href="#${l}-1">${esc(API.LES[l].title)}</a>`).join(' · ');
      return `<div class="qz-g"><div class="qz-gh">${s.kind === 'cert' || s.kind === 'form' ? `<span class="code">${esc(x.g.key)}</span>` : ''}<b>${esc(x.g.t)}</b><em class="${gp >= 80 ? 'ok' : gp >= 60 ? 'warn' : 'bad'}">${x.ok}/${x.n}</em></div>` +
        `<div class="pbar"><i style="width:${gp}%"></i></div>${rev ? `<p>Rever: ${rev}</p>` : ''}</div>`;
    }).join('') + `</div>`;
    h += `<div class="qz-revh"><h2>Correção</h2><label><input type="checkbox" id="qzOnlyWrong"${wrongs.length ? ' checked' : ''}> só os erros</label></div><ol class="qz-list${wrongs.length ? ' only-wrong' : ''}" id="qzList">` +
      run.ids.map((id, k) => {
        const q = Q[id], ok = right(k), a = run.ans[k], L = API.LES[q.l];
        let body;
        if (q.pbq) {
          const corr = q.t === 'ord' ? q.items.map((t, i) => (i + 1) + '. ' + esc(t)).join(' · ') : q.t === 'fw' ? q.items.map((r, i) => (i + 1) + '. ' + fwTxt(q, r).map(esc).join(' | ')).join('<br>') : q.items.map(it => esc(it[0]) + ' → <b>' + esc(q.cats[it[1]]) + '</b>').join(' · ');
          body = (a == null ? `<div class="qz-ans bad"><b>✗</b> <i>sem resposta</i></div>` : ok ? '' : `<div class="qz-ans bad"><b>✗</b> acertou ${pbqHits(k)} de ${pbqN(q)} ${q.t === 'fw' ? 'campos' : 'itens'}</div>`) +
            `<div class="qz-ans ok"><b>✓</b> ${corr}</div>`;
        } else {
          const mine = a == null ? '<i>sem resposta</i>' : q.o[run.ord[k][a]];
          body = ok ? `<div class="qz-ans ok"><b>✓</b> ${q.o[q.a]}</div>` : `<div class="qz-ans bad"><b>✗</b> ${mine}</div><div class="qz-ans ok"><b>✓</b> ${q.o[q.a]}</div>`;
        }
        return `<li class="${ok ? 'ok' : 'bad'}"><div class="qz-lq"><span class="qz-n">${k + 1}${q.pbq ? '<small>PBQ</small>' : ''}</span><div><p>${q.q}</p>` + body +
          `<p class="qz-e">${q.e} <a href="#${q.l}-${q.s || 1}">Rever: ${esc(L.title)}, passo ${q.s || 1} →</a> ${repLink(q)}</p></div></div></li>`;
      }).join('') + `</ol>`;
    root.innerHTML = h;
  }

  /* ---------- ações ---------- */
  function answer(j) {
    if (!run || run.done) return;
    const k = run.i;
    if (Q[run.ids[k]].pbq) return;
    if (run.mode === 'treino' && run.ans[k] != null) return;
    run.ans[k] = j;
    save();
    render();
    if (run.mode === 'treino') { const fb = root.querySelector('.qz-fb'); if (fb) fb.scrollIntoView({ block: 'nearest', behavior: 'smooth' }); }
  }
  function goQ(k) {
    if (!run || run.done || k < 0 || k >= run.ids.length) return;
    if (run.mode === 'treino' && k > run.i && run.ans[run.i] == null) return;
    run.i = k; save(); render();
    root.querySelector('.qz-top').scrollIntoView({ block: 'nearest' });
  }
  function onClick(e) {
    const b = e.target.closest('button, a');
    if (!b || b.disabled) return;
    const d = b.dataset;
    if (d.src) { cfg.src = d.src; store.set('quizCfg', cfg); return setup(); }
    if (d.n) { cfg.n = +d.n; store.set('quizCfg', cfg); return setup(); }
    if (d.mode) { cfg.mode = d.mode; store.set('quizCfg', cfg); return setup(); }
    if (d.o != null) return answer(+d.o);
    if (d.go != null) return goQ(+d.go);
    if (d.mv) {
      const [j, dir] = d.mv.split(':').map(Number), o = run.ord[run.i], t = j + dir;
      if (t < 0 || t >= o.length) return;
      [o[j], o[t]] = [o[t], o[j]]; save(); render();
      const nb = root.querySelector(`[data-mv="${t}:${dir}"]`) || root.querySelector(`[data-mv="${t}:${-dir}"]`); if (nb) nb.focus();
      return;
    }
    const act = d.act;
    if (act === 'rev') { start('rev:all', 0, 'treino'); return; }
    if (d.deck != null) {
      const ms = d.deck === 'all' ? API.C.modules : [API.C.modules[+d.deck]];
      CVCards.open(ms.flatMap(m => m.lessons.map(l => l.id)).filter(l => API.LES[l]), d.deck === 'all' ? 'Todos os termos' : 'Módulo ' + ms[0].n + ': ' + ms[0].t);
      return;
    }
    if (act === 'start') start(cfg.src, Math.min(cfg.n, poolOf(source(cfg.src)).length), cfg.mode);
    else if (act === 'pbq-ok') {
      const k = run.i, q = Q[run.ids[k]];
      run.ans[k] = q.t === 'ord' ? run.ord[k].slice() : run.sel[k].map(v => Array.isArray(v) ? v.slice() : v);
      save(); render();
      if (run.mode === 'treino') { const fb = root.querySelector('.qz-fb'); if (fb) fb.scrollIntoView({ block: 'nearest', behavior: 'smooth' }); }
    }
    else if (act === 'next') goQ(run.i + 1);
    else if (act === 'prev') goQ(run.i - 1);
    else if (act === 'end') {
      const miss = run.ans.filter(x => x == null).length;
      if (run.mode === 'prova' && miss) {
        CVDlg.confirm(`${miss === 1 ? 'Falta 1 questão' : `Faltam ${miss} questões`} sem resposta. Questão sem resposta conta como erro.`, { title: 'Entregar o simulado?', ok: 'Entregar mesmo assim', cancel: 'Voltar às questões' })
          .then(y => { if (y && run && !run.done) finish(); });
        return;
      }
      finish();
    } else if (act === 'quit') {
      const quit = () => { run = null; save(); render(); };
      if (run.ans.some(x => x != null)) CVDlg.confirm('As respostas desta tentativa serão descartadas e não entram no seu histórico.', { title: 'Sair do simulado?', ok: 'Sair e descartar', cancel: 'Continuar o simulado', danger: true }).then(y => { if (y) quit(); });
      else quit();
    } else if (act === 'again') start(run.src, run.ids.length, run.mode);
    else if (act === 'redo-wrong') { const ks = run.ids.map((_, k) => k).filter(k => !right(k)); start(run.src, 0, 'treino', { ids: ks.map(k => run.ids[k]), grp: ks.map(k => run.grp ? run.grp[k] : null) }); }
    else if (act === 'new') { run = null; save(); render(); window.scrollTo(0, 0); }
  }
  function onKey(e) {
    if (!run || run.done || !root || root.hidden || e.ctrlKey || e.metaKey || e.altKey) return;
    if (/^(INPUT|TEXTAREA|SELECT)$/.test(e.target.tagName) || document.body.classList.contains('touring')) return;
    const key = e.key.toUpperCase();
    const j = LET.indexOf(key) >= 0 ? LET.indexOf(key) : '1234'.indexOf(key);
    if (j >= 0 && key.length === 1) { answer(j); e.preventDefault(); }
    else if (e.key === 'ArrowRight') { const nb = root.querySelector('[data-act="next"]'); if (nb && !nb.disabled) goQ(run.i + 1); e.preventDefault(); }
    else if (e.key === 'ArrowLeft') { goQ(run.i - 1); e.preventDefault(); }
  }

  window.CVQuiz = {
    init(api) {
      API = api;
      root = $('#quiz');
      if (window.QUIZ) { loadBank(); loaded = true; }
      badge();
      root.addEventListener('click', onClick);
      root.addEventListener('change', e => {
        if (e.target.id === 'qzOnlyWrong') $('#qzList').classList.toggle('only-wrong', e.target.checked);
        const c = e.target.closest('[data-cat]');
        if (c && run && !run.done) {
          run.sel[run.i][+c.dataset.cat] = c.value === '' ? null : +c.value;
          save();
          const b = root.querySelector('[data-act="pbq-ok"]'); if (b) b.disabled = !run.sel[run.i].every(v => v != null);
        }
        const f = e.target.closest('[data-fw]');
        if (f && run && !run.done) {
          const [r, c] = f.dataset.fw.split(':').map(Number);
          run.sel[run.i][r][c] = f.value === '' ? null : +f.value;
          save();
          const b = root.querySelector('[data-act="pbq-ok"]'); if (b) b.disabled = !run.sel[run.i].every(row => row.every(x => x != null));
        }
      });
      document.addEventListener('keydown', onKey);
    },
    show() {
      if (loaded) return render();
      root.innerHTML = '<p class="qz-load" aria-live="polite">Carregando as questões…</p>';
      bank().then(() => { if (!root.hidden) render(); }, () => { root.innerHTML = '<p class="qz-load" role="alert">Não foi possível baixar as questões. Confira a conexão com a internet e recarregue a página.</p>'; });
    },
    hide() { clearInterval(tick); tick = null; },
    /* Atalhos usados pelas lições e pela busca. */
    has: l => loaded ? !!byLesson[l] : !!QC().les[l],
    countOf: l => loaded ? (byLesson[l] || []).length + pbqOf([l]).length : (QC().les[l] || 0) + (QC().pbq[l] || 0),
    count: () => loaded ? Object.keys(Q).length - PB.length : QC().total,
    countPbq: () => loaded ? PB.length : QC().pbqTotal,
    lesson(l) { bank().then(() => { if (byLesson[l]) { cfg.src = 'les:' + l; start(cfg.src, byLesson[l].length, 'treino'); } }); },
    /* Avaliação final de uma formação: modo prova, questões sorteadas das lições dela. */
    formacao(id) {
      const src = 'form:' + id;
      if (run && !run.done && run.src === src) { API.view('quiz'); return; }
      const go = () => bank().then(() => {
        const s = source(src);
        if (!s) return;
        start(src, Math.min(s.form.aval.n, poolOf(s).length + s.pbq.length), 'prova');
      });
      if (run && !run.done && run.ans.some(x => x != null)) CVDlg.confirm('Há um simulado em andamento. Começar a avaliação final descarta as respostas dele.', { title: 'Começar a avaliação final?', ok: 'Começar a avaliação', cancel: 'Voltar' }).then(y => { if (y) go(); });
      else go();
    },
    cert(id) { cfg.src = 'cert:' + id; store.set('quizCfg', cfg); if (run && !run.done) { API.view('quiz'); return; } run = null; save(); API.view('quiz'); }
  };
})();
