/* Cyber Visual — js/app.js
   Interface: trilha lateral, passo atual, navegação por teclado, progresso e página Security+.
   Endereço: sem hash ou #inicio (página inicial), #<lição>-<passo> (ex.: #ransomware-3), #security-plus,
   #formacoes, #formacao-<id> ou #certificado-<id> (formações, js/formacoes.js). */
(function () {
  'use strict';
  const $ = s => document.querySelector(s);
  const esc = s => String(s).replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
  const C = window.COURSE, LES = window.LESSONS;
  const store = {
    get(k, d) { try { const v = localStorage.getItem('cv-' + k); return v == null ? d : JSON.parse(v); } catch (e) { return d; } },
    set(k, v) { try { localStorage.setItem('cv-' + k, JSON.stringify(v)); } catch (e) { /* sem storage: segue sem salvar */ } }
  };

  const done = store.get('done', {});
  const S = { les: null, i: 0, view: null, open: new Set() };
  const scene = new ISO.Scene($('#sv'));
  const term = new CVTerm($('#term'));

  const all = [];
  C.modules.forEach((m, mi) => m.lessons.forEach((l, li) => all.push(Object.assign({}, l, { m, mi, li, ready: !!LES[l.id] }))));
  const ready = all.filter(l => l.ready);
  const info = id => all.find(l => l.id === id);

  /* Certificações: o Security+ vem do mapeamento d das lições; as outras trazem a lista de lições por domínio. */
  const CERTS = [Object.assign({}, C.secplus, {
    id: 'secplus', name: 'CompTIA Security+', short: 'Security+', org: 'CompTIA', level: 'Entrada', full: true,
    gaps: 'Os cinco domínios do ' + C.secplus.code + ' estão cobertos. As lições foram comparadas com os objetivos oficiais em 02/12/2026.',
    domains: C.secplus.domains.map(d => Object.assign({}, d, { lessons: all.filter(l => l.d.includes(d.code)).map(l => l.id) }))
  })].concat(C.certs || []);
  const certsOf = id => CERTS.filter(c => c.domains.some(d => d.lessons.includes(id)));

  const TAG = { ctx: 'CENÁRIO', con: 'CONCEITO', atk: 'ATAQUE', imp: 'IMPACTO', def: 'DEFESA', sum: 'RESUMO' };
  /* Valores de métrica que ganham cor, em qualquer lição. Os demais (contagens, técnicas) ficam neutros. */
  const STATUS = { 'baixo': 'ok', 'médio': 'warn', 'alto': 'bad', 'crítico': 'crit',
    'ok': 'ok', 'protegida': 'ok', 'garantido': 'ok', 'violada': 'crit', 'fora do ar': 'crit', 'em risco': 'warn',
    'ativa': 'bad', 'aberta': 'warn', 'explorada': 'crit', 'corrigida': 'ok',
    'lá fora': '', 'hesitando': 'warn', 'barrado': 'ok', 'entrou': 'crit', 'contido': 'ok',
    'sim': 'crit', 'não': 'ok', 'só o hash': 'warn',
    'corrigido': 'ok', 'nenhum': 'ok', 'bloqueado': 'ok',
    'baixa': 'bad', 'alta': 'ok', 'invadida': 'crit',
    'confia': 'ok', 'alerta': 'warn', 'confia (!)': 'crit', 'recusa o antigo': 'ok',
    'passou': 'crit', 'detectado': 'warn', 'invisível': 'crit',
    'em andamento': 'warn', 'erradicado': 'ok', 'recuperado': 'ok', 'encerrado': 'ok',
    'mitigado': 'ok', 'controlado': 'ok',
    'atendido': 'ok', 'exposto': 'crit', 'comunicado': 'warn', 'não conforme': 'bad', 'conforme': 'ok',
    'aprovada': 'ok', 'descartado': 'ok', 'confirmado': 'bad' };
  const CHG = { '+': 'add', '!': 'bad', '~': 'mod', '-': 'rem' };

  /* ---------- trilha lateral ---------- */
  function side() {
    const cur = S.les && S.les.id;
    let h = `<div class="shead"><b>Trilha</b><span>${all.length} lições</span></div>`;
    C.modules.forEach((m, mi) => {
      const open = S.open.has(mi);
      const n = m.lessons.filter(l => done[l.id]).length;
      h += `<div class="mod${open ? ' open' : ''}"><button class="mh" type="button" data-m="${mi}" aria-expanded="${open}">` +
        `<svg class="chev" aria-hidden="true" viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><path d="m9 6 6 6-6 6"/></svg>` +
        `<i class="sq q-${m.c}" aria-hidden="true"></i><span>${m.n}. ${esc(m.t)}</span><em>${n}/${m.lessons.length}</em></button><ul>` +
        m.lessons.map(l => {
          const r = !!LES[l.id];
          return `<li><button type="button" class="ls${l.id === cur ? ' cur' : ''}${done[l.id] ? ' done' : ''}${r ? '' : ' soon'}" ${r ? `data-l="${l.id}"` : 'disabled'}>` +
            `<span>${esc(l.t)}</span>${r ? '' : '<small>em breve</small>'}</button></li>`;
        }).join('') + '</ul></div>';
    });
    const nd = ready.filter(l => done[l.id]).length;
    h += `<div class="sprog"><div class="sph"><b>Progresso</b><span>${nd} / ${ready.length} prontas</span></div><div class="pbar"><i style="width:${ready.length ? nd / ready.length * 100 : 0}%"></i></div>` +
      `<p>${all.length > ready.length ? `${all.length - ready.length} lições em produção. ` : 'Trilha completa. '}A trilha segue a ordem dos domínios do Security+.</p>` +
      `<div class="sbk"><span>Seu progresso fica só neste navegador. Leve para outro:</span><div><button type="button" data-prog="out">⬇ Exportar</button><button type="button" data-prog="in">⬆ Importar</button></div></div></div>`;
    $('#side').innerHTML = h;
    $('#prog').textContent = `${nd}/${ready.length} concluídas`;
  }

  $('#side').addEventListener('click', e => {
    const pg = e.target.closest('[data-prog]');
    if (pg) { pg.dataset.prog === 'out' ? CVCert.exportProgress() : CVCert.importProgress(); return; }
    const m = e.target.closest('[data-m]');
    if (m) { const i = +m.dataset.m; S.open.has(i) ? S.open.delete(i) : S.open.add(i); side(); const f = $(`#side [data-m="${i}"]`); if (f) f.focus(); return; }
    const l = e.target.closest('[data-l]');
    if (l) { drawer(false); view('learn'); go(l.dataset.l, 0); }
  });

  /* ---------- cabeçalho da lição ---------- */
  function lessonHead() {
    const L = S.les, I = info(L.id);
    S.open.add(I.mi);
    $('#crumb').innerHTML = `<span>${I.m.n}. ${esc(I.m.t)}</span><i>/</i><b>Lição ${I.li + 1} de ${I.m.lessons.length}</b>`;
    $('#title').textContent = L.title;
    $('#lede').textContent = L.lede;
    $('#chips').innerHTML = `<span class="chip">⏱ ${L.min} min</span><span class="chip">● ${esc(L.lvl)}</span><span class="chip">☰ ${L.steps.length} passos</span>` +
      I.d.map(d => `<span class="chip sec">Security+ ${d}</span>`).join('') +
      certsOf(L.id).filter(c => c.id !== 'secplus').map(c => `<span class="chip cert" title="Também cobre parte da ${esc(c.name)}">${esc(c.short)}</span>`).join('');
    $('#leg').innerHTML = L.legend.map(([k, t]) => `<span><i class="lg-${k}"></i>${esc(t)}</span>`).join('');
    $('#exam').innerHTML = `<div class="exh"><h3>Na prova</h3><span class="badge">Security+ ${C.secplus.code}</span></div>` +
      `<ul>${L.exam.items.map(x => `<li>${x}</li>`).join('')}</ul>` +
      `<div class="terms"><small>Termos-chave${window.CVCards ? ' · clique para ver a definição' : ''}</small><div>${L.exam.terms.map(t => window.CVCards ? `<button type="button" data-term="${esc(t)}">${esc(t)}</button>` : `<span>${esc(t)}</span>`).join('')}</div></div>` +
      (window.CVQuiz && CVQuiz.has(L.id) ? `<button type="button" class="exq" id="exq">✎ Testar esta lição <small>${CVQuiz.countOf(L.id)} questões</small></button>` : '') +
      (window.CVCards ? `<button type="button" class="exq exf" id="exf">▣ Flashcards dos termos <small>${L.exam.terms.length} cartões</small></button>` : '') +
      (window.CVLabs ? CVLabs.forLesson(L.id).slice(0, 2).map(b => `<a class="exq exl" href="#lab-${b.id}">⌨ Pratique no lab <small>${esc(b.title)}</small></a>`).join('') : '') +
      (window.CVFeedback ? CVFeedback.html('licao', L.id, 'esta lição') : '');
  }

  $('#exam').addEventListener('click', e => {
    if (e.target.closest('#exq')) return CVQuiz.lesson(S.les.id);
    if (e.target.closest('#exf')) return CVCards.open([S.les.id], S.les.title);
    const t = e.target.closest('[data-term]');
    if (t) CVCards.open([S.les.id], S.les.title, t.dataset.term);
  });

  /* ---------- passo atual ---------- */
  function stepRender() {
    const L = S.les, i = S.i, s = L.steps[i], N = L.steps.length;
    scene.render(s.scene);

    $('#mets').innerHTML = L.metrics.map((lb, k) => {
      const v = s.m[k];
      const cls = STATUS[v.toLowerCase()] || '';
      return `<div class="met ${cls}"><small>${esc(lb)}</small><b>${esc(v)}</b></div>`;
    }).join('');
    $('#cap').innerHTML = `<small>Neste passo</small>${esc(s.cap)}`;

    let h = `<div class="shd"><span>PASSO ${i + 1} / ${N}</span><span class="tag tag-${s.k}">${TAG[s.k]}</span></div><h2>${esc(s.t)}</h2>` +
      s.body.map(p => `<p>${p}</p>`).join('');
    if (s.tip) h += `<div class="tip tip-${s.tip[0]}"><span class="tipi">${s.tip[0] === 'warn' ? '!' : '✦'}</span><div><small>${s.tip[0] === 'warn' ? 'Atenção' : 'Ideia-chave'}</small>${s.tip[1]}</div></div>`;
    if (s.chg) h += `<div class="chg"><small>O que mudou</small><ul>${s.chg.map(([k, t]) => `<li class="c-${CHG[k]}"><i>${k}</i>${esc(t)}</li>`).join('')}</ul></div>`;
    if (s.cmd) h += `<div class="cmd"><code><span>$</span> ${esc(s.cmd)}</code><button type="button" class="run" data-run="${esc(s.cmd)}" title="Rodar no console" aria-label="Rodar no console">▶</button><button type="button" class="cp" data-cp="${esc(s.cmd)}">Copiar</button></div>`;
    $('#step').innerHTML = h;

    $('#prev').disabled = i === 0;
    const nxt = L.steps[i + 1];
    const nextLes = ready[ready.findIndex(l => l.id === L.id) + 1];
    $('#nextL').textContent = nxt ? 'Próximo: ' + nxt.short : nextLes ? 'Próxima lição' : 'Ver certificações';

    $('#trkn').textContent = `Passo ${i + 1} de ${N}`;
    $('#dots').innerHTML = L.steps.map((x, k) =>
      `<button type="button" class="dt${k < i ? ' past' : ''}${k === i ? ' now' : ''} dk-${x.k}" data-s="${k}" title="Passo ${k + 1}: ${esc(x.t)}"><b>${k + 1}</b> <span>${esc(x.short)}</span></button>`).join('');
    $('#learn').innerHTML = L.learn.map(x => `<li class="${i >= x.at ? 'ok' : ''}"><i></i>${esc(x.t)}</li>`).join('');

    term.step(L, i, s);
    if (i === N - 1 && !done[L.id]) { done[L.id] = true; store.set('done', done); side(); if (window.CVGame) CVGame.award('les:' + L.id, 50, 'Lição concluída'); }
    document.title = `${s.t} · ${L.title} · Cyber Visual`;
    /* nome do diagrama para leitores de tela; a descrição completa vem de "Neste passo" (#cap) */
    $('#sv').setAttribute('aria-label', `Diagrama do passo ${i + 1} de ${N}: ${s.t}`);
  }

  $('#step').addEventListener('click', e => {
    const r = e.target.closest('[data-run]');
    if (r) { term.type(r.dataset.run); $('#term').scrollIntoView({ behavior: 'smooth', block: 'nearest' }); return; }
    const c = e.target.closest('[data-cp]');
    if (c) {
      const ok = () => { c.textContent = 'Copiado'; setTimeout(() => { c.textContent = 'Copiar'; }, 1400); };
      if (navigator.clipboard) navigator.clipboard.writeText(c.dataset.cp).then(ok, () => {}); else ok();
    }
  });
  $('#dots').addEventListener('click', e => { const b = e.target.closest('[data-s]'); if (b) go(S.les.id, +b.dataset.s); });

  let want = null; /* lição pedida que ainda está sendo baixada */
  function go(id, i) {
    const L = LES[id];
    if (!L) return;
    if (L.__stub) {
      want = { id, i };
      document.body.classList.add('loading-les');
      CVLoad.lesson(id).then(() => {
        if (!want || want.id !== id) return;
        want = null; document.body.classList.remove('loading-les');
        go(id, i);
        if (S.view === 'learn') view('learn');
      }, () => {
        if (!want || want.id !== id) return;
        want = null; document.body.classList.remove('loading-les');
        CVDlg.alert('Não foi possível baixar esta lição. Confira a conexão com a internet e tente de novo.', { title: 'Lição não carregou' });
      });
      return;
    }
    want = null;
    i = Math.max(0, Math.min(L.steps.length - 1, i | 0));
    const changed = !S.les || S.les.id !== id;
    S.les = L; S.i = i;
    if (changed) { scene.setLesson(L); lessonHead(); term.reset(L); side(); }
    stepRender();
    /* No celular o diagrama rola na horizontal: começa centralizado. */
    if (changed) { const w = $('#svw'); w.scrollLeft = (w.scrollWidth - w.clientWidth) / 2; }
    store.set('last', { id, i });
    const h = '#' + id + '-' + (i + 1);
    if (S.view === 'learn' && location.hash !== h) history.replaceState(null, '', h);
    /* deixa a próxima lição baixada, para a troca ser instantânea */
    if (changed && CVLoad.lazy) { const n = ready[ready.findIndex(l => l.id === id) + 1]; if (n) CVLoad.idle(() => CVLoad.lesson(n.id)); }
  }

  function next() {
    const L = S.les;
    if (S.i < L.steps.length - 1) return go(L.id, S.i + 1);
    const n = ready[ready.findIndex(l => l.id === L.id) + 1];
    if (n) go(n.id, 0); else view('secplus');
  }
  const prev = () => { if (S.i > 0) go(S.les.id, S.i - 1); };
  $('#next').onclick = next;
  $('#prev').onclick = prev;

  /* ---------- controles do diagrama ---------- */
  const setPause = v => {
    scene.setPaused(v);
    $('#pauseI').setAttribute('d', v ? 'M7 4l13 8-13 8z' : 'M9 5v14M15 5v14');
    $('#pauseB').setAttribute('aria-label', v ? 'Continuar animação (Espaço)' : 'Pausar animação (Espaço)');
  };
  $('#pauseB').onclick = () => setPause(!scene.paused);
  $('#replayB').onclick = () => scene.replay();
  $('#fullB').onclick = () => {
    const d = $('#dia');
    if (document.fullscreenElement) document.exitFullscreen();
    else if (d.requestFullscreen) d.requestFullscreen();
  };
  if (scene.paused) setPause(true);

  document.addEventListener('keydown', e => {
    if (S.view !== 'learn' || e.ctrlKey || e.metaKey || e.altKey || document.body.classList.contains('touring')) return;
    if (/^(INPUT|TEXTAREA|SELECT)$/.test(e.target.tagName)) return;
    /* com o foco no diagrama que rola para os lados (celular), as setas rolam o diagrama */
    if (e.target.id === 'svw' && e.target.scrollWidth > e.target.clientWidth + 2 && /^Arrow(Left|Right)$/.test(e.key)) return;
    if (e.key === 'ArrowRight') { next(); e.preventDefault(); }
    else if (e.key === 'ArrowLeft') { prev(); e.preventDefault(); }
    else if (e.key === 'r' || e.key === 'R') scene.replay();
    else if (e.key === ' ' && !/^(BUTTON|A)$/.test(e.target.tagName)) { setPause(!scene.paused); e.preventDefault(); }
  });

  /* ---------- página de certificações ---------- */
  let certSel = 'secplus';
  const wlab = d => d.wl || (d.w + '%');
  /* Preparação para a prova: lições feitas em cada domínio, ponderadas pelo peso do domínio,
     e a sugestão de por onde continuar (o domínio com mais peso ainda por fazer). */
  function prep(cur) {
    let tot = 0, got = 0, best = null;
    cur.domains.forEach(d => {
      const rd = d.lessons.map(info).filter(l => l && l.ready);
      if (!rd.length) return;
      const nd = rd.filter(l => done[l.id]).length, falta = d.w * (1 - nd / rd.length);
      tot += d.w; got += d.w * nd / rd.length;
      if (falta > 0 && (!best || falta > best.falta)) best = { d, falta, l: rd.find(l => !done[l.id]) };
    });
    const pct = tot ? Math.round(got / tot * 100) : 0;
    return `<div class="cprep"><div class="cprep-n"><b>${pct}%</b><small>da prova estudado</small></div>` +
      `<div class="cprep-t"><div class="pbar" role="progressbar" aria-label="Preparação para a ${esc(cur.short)}" aria-valuemin="0" aria-valuemax="100" aria-valuenow="${pct}"><i style="width:${pct}%"></i></div>` +
      `<p>${pct >= 100 ? 'Você fez todas as lições ligadas a esta prova. Agora treine no simulado e nos labs de cada domínio.' : best ? `Próximo passo: o domínio <b>${esc(best.d.code)} ${esc(best.d.t)}</b> (${wlab(best.d)} da prova) ainda tem lições por fazer. <a href="#${best.l.id}-1">Começar por ${esc(best.l.t)}</a>.` : ''}</p>` +
      `<small>Conta as lições concluídas em cada domínio, com o peso que ele tem na prova. É um guia de estudo, não uma previsão de nota.</small></div></div>`;
  }
  function certs() {
    const cur = CERTS.find(c => c.id === certSel) || CERTS[0];
    let h = `<div class="sph-head"><small>Certificações</small><h1>Para onde este curso leva</h1>` +
      `<p>Quatro certificações reconhecidas pelo mercado, da entrada ao nível de analista. Escolha uma para ver os domínios da prova, o peso de cada um e as lições que cobrem cada parte.</p></div>` +
      `<div class="cpick" role="tablist" aria-label="Certificações">` + CERTS.map(c => {
        const nl = new Set(c.domains.flatMap(d => d.lessons)).size;
        return `<button type="button" role="tab" class="cpk${c.id === cur.id ? ' on' : ''}" id="cpk-${c.id}" data-c="${c.id}" aria-selected="${c.id === cur.id}" aria-controls="cdet" tabindex="${c.id === cur.id ? 0 : -1}">` +
          `<small>${esc(c.org)} · ${esc(c.level)}</small><b>${esc(c.short)}</b><span>${esc(c.code)} · ${nl} lições</span></button>`;
      }).join('') + `</div>`;
    h += `<div class="cdet" id="cdet" role="tabpanel" aria-labelledby="cpk-${cur.id}"><div class="cd-head"><h2>${esc(cur.name)} <span>${esc(cur.code)}</span></h2><p>${esc(cur.intro)}</p></div>` +
      `<div class="facts">${cur.facts.map(([k, v]) => `<div><small>${esc(k)}</small><b>${esc(v)}</b></div>`).join('')}</div>` +
      `<div class="cgap${cur.full ? ' full' : ''}"><b>${cur.full ? 'Cobertura completa' : 'Cobertura parcial'}</b><span>${esc(cur.gaps)}</span></div>` + prep(cur) + (window.CVForm ? CVForm.forCert(cur.id) : '') + (window.CVCert ? CVCert.block(cur.id) : '') + `<div class="doms">`;
    const wmax = Math.max(...cur.domains.map(d => d.w));
    const labsDone = (() => { try { return JSON.parse(localStorage.getItem('cv-labs')) || {}; } catch (e) { return {}; } })();
    cur.domains.forEach(d => {
      const ls = d.lessons.map(info).filter(Boolean), rd = ls.filter(l => l.ready), nd = rd.filter(l => done[l.id]).length;
      /* labs para praticar o domínio: os que as lições dele indicam, sem repetir */
      const lb = window.CVLabs ? [...new Map(d.lessons.flatMap(id => CVLabs.forLesson(id)).map(b => [b.id, b])).values()].slice(0, 5) : [];
      h += `<article class="card dom"><div class="domh"><span class="code">${d.code}</span><h3>${esc(d.t)}</h3><b class="w">${wlab(d)}</b></div>` +
        `<div class="pbar"><i style="width:${d.w / wmax * 100}%"></i></div><p>${esc(d.about)}</p>` +
        (rd.length ? `<div class="dom-me"><span>Você fez <b>${nd} de ${rd.length}</b> ${rd.length === 1 ? 'lição' : 'lições'} deste domínio</span><div class="pbar me" role="progressbar" aria-label="Lições feitas em ${esc(d.t)}" aria-valuemin="0" aria-valuemax="${rd.length}" aria-valuenow="${nd}"><i style="width:${nd / rd.length * 100}%"></i></div></div>` : '') +
        `<ul>` +
        ls.map(l => `<li class="${l.ready ? 'rd' : ''}">${l.ready ? `<a href="#${l.id}-1">${esc(l.t)}</a>` : `<span>${esc(l.t)}</span><small>em breve</small>`}${done[l.id] ? '<small class="ok">✓ feita</small>' : ''}</li>`).join('') +
        '</ul>' +
        (lb.length ? `<div class="dom-labs"><small>Pratique nos labs</small><div>${lb.map(b => `<a href="#lab-${b.id}" class="${labsDone[b.id] && labsDone[b.id].done ? 'ok' : ''}">⌨ ${esc(b.title)}${labsDone[b.id] && labsDone[b.id].done ? ' <span class="sr-only">(concluído)</span><span aria-hidden="true">✓</span>' : ''}</a>`).join('')}</div></div>` : '') +
        '</article>';
    });
    h += `</div><p class="note">${esc(cur.note)}</p></div>`;
    $('#secplus').innerHTML = h;
  }
  $('#secplus').addEventListener('click', e => {
    const ce = e.target.closest('[data-cert]');
    if (ce) { CVCert.issue(ce.dataset.cert); return; }
    const cq = e.target.closest('[data-cq]');
    if (cq) { CVQuiz.cert(cq.dataset.cq); return; }
    const b = e.target.closest('[data-c]');
    if (!b) return;
    pickCert(b.dataset.c);
  });
  function pickCert(id, focus) {
    certSel = id;
    certs();
    history.replaceState(null, '', certSel === 'secplus' ? '#security-plus' : '#cert-' + certSel);
    if (focus) { const t = $('#cpk-' + id); if (t) t.focus(); }
  }
  /* abas das certificações: setas, Home e End trocam de aba (padrão ARIA de abas) */
  $('#secplus').addEventListener('keydown', e => {
    const t = e.target.closest('[role="tab"]');
    if (!t) return;
    const ids = CERTS.map(c => c.id), k = ids.indexOf(t.dataset.c);
    const to = { ArrowRight: k + 1, ArrowDown: k + 1, ArrowLeft: k - 1, ArrowUp: k - 1, Home: 0, End: ids.length - 1 }[e.key];
    if (to == null) return;
    e.preventDefault(); e.stopPropagation();
    pickCert(ids[(to + ids.length) % ids.length], true);
  });

  /* ---------- abas, tema e menu ---------- */
  function view(v) {
    const was = S.view;
    S.view = v;
    document.querySelectorAll('#tabs [data-v]').forEach(b => { b.classList.toggle('on', b.dataset.v === v); if (b.dataset.v === v) b.setAttribute('aria-current', 'page'); else b.removeAttribute('aria-current'); });
    document.body.classList.toggle('at-home', v === 'home');
    /* Fora da aula, a trilha sai do layout (que fica escondido) e vira uma gaveta aberta pelo ☰. */
    const sd = $('#side'), float = v !== 'learn';
    if (float && sd.parentNode !== document.body) document.body.appendChild(sd);
    if (!float && sd.parentNode !== $('#app')) $('#app').prepend(sd);
    document.body.classList.toggle('side-float', float);
    if (was !== v) drawer(false);
    $('#app').hidden = v !== 'learn';
    $('#secplus').hidden = v !== 'secplus';
    $('#home').hidden = v !== 'home';
    $('#quiz').hidden = v !== 'quiz';
    $('#labs').hidden = v !== 'labs';
    $('#formsv').hidden = v !== 'forms';
    if (v !== 'forms') document.body.classList.remove('fcert-on');
    if (v !== 'quiz' && window.CVQuiz) CVQuiz.hide();
    heroRun(v === 'home');
    if (v === 'home') { home(); history.replaceState(null, '', location.pathname + location.search); document.title = 'Cyber Visual · aprenda cibersegurança vendo'; }
    else if (v === 'quiz') { CVQuiz.show(); document.title = 'Simulado · Cyber Visual'; history.replaceState(null, '', '#simulado'); }
    else if (v === 'labs') { CVLabs.show(labSel); document.title = (labSel ? CVLabs.title(labSel) + ' · Labs' : 'Labs') + ' · Cyber Visual'; history.replaceState(null, '', CVLabs.hash(labSel)); }
    else if (v === 'forms') {
      CVForm.show(formSel); document.title = CVForm.title(formSel) + ' · Cyber Visual';
      const [k, id] = (formSel || '').split(':');
      history.replaceState(null, '', !formSel ? '#formacoes' : (k === 'c' ? '#certificado-' : '#formacao-') + id);
    }
    else if (v === 'secplus') { certs(); document.title = 'Certificações · Cyber Visual'; history.replaceState(null, '', certSel === 'secplus' ? '#security-plus' : '#cert-' + certSel); }
    else {
      if (!S.les && !want) resume();
      if (!S.les) { $('#app').hidden = true; return; } /* a lição ainda está baixando: go() chama view('learn') de novo */
      history.replaceState(null, '', '#' + S.les.id + '-' + (S.i + 1));
      document.title = `${S.les.steps[S.i].t} · ${S.les.title} · Cyber Visual`;
      /* Primeira visita ao curso: o tour abre sozinho uma vez. */
      if (!store.get('tourSeen', false)) setTimeout(() => { if (S.view === 'learn' && !document.body.classList.contains('touring')) tourStart(); }, 700);
    }
    if (was !== v) window.scrollTo(0, 0);
  }
  /* Volta para onde a pessoa parou (ou para a primeira lição). */
  function resume() {
    const l = store.get('last', null);
    if (l && LES[l.id]) go(l.id, l.i); else go(ready[0].id, 0);
  }
  let labSel = null, formSel = null;
  $('#tabs').addEventListener('click', e => { const b = e.target.closest('[data-v]'); if (!b || b.disabled) return; if (b.dataset.v === 'labs') labSel = null; if (b.dataset.v === 'forms') formSel = null; view(b.dataset.v); });

  const themeState = () => $('#themeB').setAttribute('aria-pressed', document.documentElement.getAttribute('data-theme') === 'dark');
  $('#themeB').onclick = () => {
    const t = document.documentElement.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
    document.documentElement.setAttribute('data-theme', t);
    try { localStorage.setItem('cv-theme', t); } catch (e) { /* ignora */ }
    themeState();
  };
  themeState();

  /* "Pular para o conteúdo": leva o foco para a área principal visível */
  $('#skipL').onclick = e => {
    e.preventDefault();
    const m = ['#app .main', '#home', '#secplus', '#quiz', '#labs', '#formsv'].map(s => $(s)).find(x => x && x.offsetParent !== null);
    if (m) m.focus();
  };

  function drawer(v) {
    const was = document.body.classList.contains('drawer');
    document.body.classList.toggle('drawer', v);
    $('#menuB').setAttribute('aria-expanded', v);
    /* gaveta aberta: o foco entra na trilha; fechada: volta ao botão ☰ */
    if (v && !was) { const f = $('#side button'); if (f) f.focus(); }
    else if (!v && was && $('#side').contains(document.activeElement)) $('#menuB').focus();
  }
  document.addEventListener('keydown', e => { if (e.key === 'Escape' && document.body.classList.contains('drawer')) { drawer(false); $('#menuB').focus(); } });
  /* Tela larga: o botão recolhe/mostra a trilha. Tela menor: abre a trilha como gaveta. */
  if (store.get('sidecol', false)) document.body.classList.add('sidecol');
  $('#menuB').onclick = () => {
    if (window.innerWidth >= 1500 && S.view === 'learn') { const c = document.body.classList.toggle('sidecol'); store.set('sidecol', c); return; }
    const open = !document.body.classList.contains('drawer');
    if (open && !$('#side').innerHTML) side();
    drawer(open);
  };
  $('#scrim').onclick = () => drawer(false);

  /* ---------- página inicial ---------- */
  const ICO = {
    dia: '<path d="m12 3 8 4.5v9L12 21l-8-4.5v-9Z"/><path d="m4 7.5 8 4.5 8-4.5M12 12v9"/>',
    txt: '<path d="M5 4h14v16H5z"/><path d="M8 8h8M8 12h8M8 16h5"/>',
    term: '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="m7 9 3 3-3 3M12 15h5"/>',
    exam: '<path d="M12 3 4 6v6c0 4.5 3.4 8.3 8 9 4.6-.7 8-4.5 8-9V6Z"/><path d="m9 12 2 2 4-4"/>',
    play: '<path d="M7 4l13 8-13 8z"/>',
    arrow: '<path d="M5 12h14M13 6l6 6-6 6"/>'
  };
  const ico = (k, cls) => `<svg class="${cls || 'hi'}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${ICO[k]}</svg>`;

  let homeBuilt = false;
  function home() {
    const nSteps = ready.reduce((a, l) => a + LES[l.id].steps.length, 0);
    const nMin = ready.reduce((a, l) => a + LES[l.id].min, 0);
    const nd = ready.filter(l => done[l.id]).length;
    const last = store.get('last', null);
    const lastL = last && LES[last.id] ? info(last.id) : null;
    const first = ready[0];
    const startBtn = lastL
      ? `<button type="button" class="hb pri" data-act="resume">Continuar: ${esc(lastL.t)} ${ico('arrow', 'hi sm')}</button>`
      : `<button type="button" class="hb pri" data-act="start">Começar pela primeira lição ${ico('arrow', 'hi sm')}</button>`;

    let h = `<section class="h-hero"><div class="h-copy">` +
      `<span class="h-eye"><i></i>Curso visual e gratuito · do zero às certificações</span>` +
      `<h1>Aprenda cibersegurança <em>vendo o ataque acontecer</em>.</h1>` +
      `<p class="h-lede">Cada lição é uma história curta numa empresa fictícia: o ataque aparece num diagrama animado, passo a passo, ao lado da defesa que o impede. Sem instalar nada, sem criar conta, no seu ritmo.</p>` +
      `<div class="h-cta">${startBtn}<button type="button" class="hb ghost" data-act="tour">${ico('play', 'hi sm')} Ver como funciona</button></div>` +
      `<ul class="h-stats"><li><b>${ready.length}</b><span>lições</span></li><li><b>${nSteps}</b><span>passos animados</span></li><li><b>${C.modules.length}</b><span>módulos</span></li><li><b>~${Math.round(nMin / 60)} h</b><span>de conteúdo</span></li></ul>` +
      (nd ? `<div class="h-mine"><span>Seu progresso</span><div class="pbar"><i style="width:${nd / ready.length * 100}%"></i></div><b>${nd}/${ready.length}</b></div>` : '') +
      `</div>` +
      `<figure class="h-vis"><div class="h-win"><span class="h-dots"><i></i><i></i><i></i></span><span class="h-wt" id="heroT">Lição: ${esc(LES[HERO_LESSON].title)}</span></div>` +
      `<div class="h-svw"><svg id="heroSv" role="img" aria-label="Exemplo de diagrama animado de uma lição" preserveAspectRatio="xMidYMid meet"></svg></div>` +
      `<figcaption id="heroC"></figcaption></figure></section>`;

    h += `<section class="h-sec"><header class="h-hd"><small>Como funciona</small><h2>Quatro peças em cada passo</h2><p>Você não lê sobre o ataque: assiste a ele acontecendo e vê exatamente onde cada defesa entra.</p></header><div class="h-feats">` +
      [['dia', 'Diagrama animado', 'Sistemas, pessoas e redes em 3D. Os dados viajam pela tela, o ataque fica vermelho e a defesa fica verde.'],
       ['txt', 'Explicação curta', 'Dois parágrafos por passo, uma ideia-chave e a lista do que mudou na rede. Nada de parede de texto.'],
       ['term', 'Console simulado', 'Rode comandos de verdade (dig, nmap, logs do SIEM) com respostas do cenário. Nada toca um sistema real.'],
       ['exam', 'Foco na prova', 'Cada lição liga o que você viu aos objetivos das provas. O simulado tem ' + (window.CVQuiz ? CVQuiz.count() : 0) + ' questões e ' + (window.CVQuiz ? CVQuiz.countPbq() : 0) + ' práticas, com correção comentada e certificado de conclusão.']]
        .map(([k, t, d], n) => `<article class="h-feat"><span class="h-fi f${n}">${ico(k)}</span><h3>${t}</h3><p>${d}</p></article>`).join('') +
      `</div><div class="h-tourcall"><span>Quer ver tudo isso na tela do curso?</span><button type="button" class="hb ghost sm" data-act="tour">${ico('play', 'hi sm')} Fazer o tour guiado · 1 min</button></div></section>`;

    const nLabs = (window.LABS || []).filter(l => l.mod !== 'desafio').length;
    if (nLabs) {
      h += `<section class="h-sec h-labs"><div class="h-lab"><div><small>Laboratórios</small><h2>Mão no terminal</h2><p>${nLabs} labs com terminal simulado: Linux, PowerShell, consultas de SIEM, resposta a incidentes (Blue team) e pentest ético (Red team), além de um desafio novo toda semana. Leia logs, cace um webshell e a persistência do invasor, confirme o malware pelo hash, faça a contenção e escreva o relatório de um teste de invasão. Cada missão vale XP, e o 🔥 conta seus dias seguidos de estudo.</p>` +
        `<a class="hb pri" href="#labs">Abrir os labs →</a></div><pre class="h-labt" aria-hidden="true"><span class="lt-p">ana@srv-web:~$</span> grep "Failed" /var/log/auth.log | wc -l\n22\n<span class="lt-p">ana@srv-web:~$</span> sudo ss -tunap | grep 4444\ntcp ESTAB 10.0.20.5:51514 198.51.100.23:4444 <span class="t-r">kworkerd</span>\n<span class="lt-p">ana@srv-web:~$</span> submit CV{...}\n<span class="t-g">✓ Lab concluído! +50 XP</span></pre></div></section>`;
    }
    if (window.CVForm) {
      h += `<section class="h-sec"><header class="h-hd"><small>Formações</small><h2>Cursos completos, com certificado de conclusão</h2><p>Quatro formações organizam as lições, os labs e os flashcards numa ementa com objetivos, carga horária, projeto final e avaliação. Escolha pelo seu objetivo de carreira.</p></header>` +
        `<div class="fm-grid">${CVForm.homeCards()}</div><div class="h-tourcall"><a class="hb ghost sm" href="#formacoes">Ver todas as formações ${ico('arrow', 'hi sm')}</a></div></section>`;
    }
    h += `<section class="h-sec"><header class="h-hd"><small>A trilha</small><h2>Do primeiro conceito à certificação</h2><p>Seis módulos na ordem dos domínios do Security+ e um dedicado à Microsoft (SC-900). Comece do início ou pule direto para o tema que você precisa.</p></header><div class="h-mods">` +
      C.modules.map((m, mi) => {
        const ls = all.filter(l => l.mi === mi);
        const md = ls.filter(l => done[l.id]).length;
        const min = ls.reduce((a, l) => a + (LES[l.id] ? LES[l.id].min : 0), 0);
        return `<article class="h-mod m-${m.c}"><div class="h-mt"><span class="h-mn">${m.n}</span><div><h3>${esc(m.t)}</h3><small>${ls.length} lições · ~${min} min${md ? ` · ${md} concluída${md > 1 ? 's' : ''}` : ''}</small></div></div>` +
          `<ol>${ls.map(l => `<li class="${done[l.id] ? 'ok' : ''}"><a href="#${l.id}-1">${esc(l.t)}</a></li>`).join('')}</ol>` +
          `<button type="button" class="h-mgo" data-act="mod" data-id="${ls[0].id}">Começar o módulo ${ico('arrow', 'hi sm')}</button></article>`;
      }).join('') + `</div></section>`;

    h += `<section class="h-sec h-two"><article class="h-who"><small>Para quem é</small><h3>Feito para quem está começando</h3><ul>` +
      ['Quem quer entrar na área de segurança e não sabe por onde começar.',
       'Profissionais de TI, suporte e desenvolvimento que querem entender ataques e defesas de verdade.',
       'Quem está estudando para Security+, ISC2 CC, SC-900 ou CySA+.',
       'Não precisa de conhecimento prévio, de instalar nada nem de criar conta.']
        .map(t => `<li>${t}</li>`).join('') + `</ul></article>` +
      `<article class="h-sp"><small>Certificações</small><h3>Uma base, quatro provas</h3><p>As mesmas lições preparam para quatro certificações. Veja o que cada prova cobra e quais lições servem para ela.</p><div class="h-certs">` +
      CERTS.map(c => {
        const nl = new Set(c.domains.flatMap(d => d.lessons)).size;
        return `<a class="h-cert" href="${c.id === 'secplus' ? '#security-plus' : '#cert-' + c.id}"><span class="o">${esc(c.org)}</span><b>${esc(c.short)}</b><span class="lv">${esc(c.level)}</span><small>${esc(c.code)} · ${c.domains.length} domínios · ${nl} lições</small></a>`;
      }).join('') +
      `</div><button type="button" class="hb ghost sm" data-act="secplus">Ver todas as certificações ${ico('arrow', 'hi sm')}</button></article></section>`;

    h += `<section class="h-end"><div><h2>Pronto para o primeiro passo?</h2><p>A primeira lição, <b>${esc(first.t)}</b>, leva cerca de ${LES[first.id].min} minutos.</p></div><div class="h-cta">${startBtn}<button type="button" class="hb ghost" data-act="tour">${ico('play', 'hi sm')} Ver como funciona</button></div></section>` +
      `<footer class="h-foot">` + (C.author ? `<a class="h-by" href="${esc(C.author.linkedin)}" target="_blank" rel="noopener noreferrer"><span class="h-by-ic">in</span><span><small>Criado por</small><b>${esc(C.author.name)}</b></span><em>Ver no LinkedIn ↗</em></a>` : '') + `<p>Conteúdo educativo e independente, sem vínculo com a CompTIA. Empresas, pessoas, endereços e incidentes dos cenários são fictícios. Seu progresso fica salvo só neste navegador. As visitas são contadas de forma anônima, sem cookies (Cloudflare Web Analytics). Achou um erro? Use “Reportar problema” nas questões ou abra uma issue no <a href="${esc(C.repo || '#')}" target="_blank" rel="noopener">GitHub</a>.</p>` +
      `<p class="h-partner">Escolas, empresas e projetos sociais: <a href="/parceiros/">conheça a proposta para parceiros</a> ou <a href="/assets/cyber-visual-parceiros.pdf" target="_blank" rel="noopener">baixe a apresentação em PDF</a>.</p></footer>`;

    /* O diagrama da capa é criado uma vez só; nas visitas seguintes o resto da página é refeito em volta dele. */
    const fig = homeBuilt ? $('#home .h-vis') : null;
    $('#home').innerHTML = h;
    if (fig) { $('#home .h-vis').replaceWith(fig); return; }
    hero.scene = new ISO.Scene($('#heroSv'));
    hero.scene.setLesson(LES[HERO_LESSON]);
    hero.i = -1;
    heroNext();
    homeBuilt = true;
  }

  /* Diagrama da capa: percorre alguns passos de uma lição sozinho. */
  const HERO_LESSON = 'malware', HERO_STEPS = [1, 2, 3, 4, 5, 6, 7];
  const hero = { scene: null, i: -1, t: null };
  function heroNext() {
    if (!hero.scene) return;
    const L = LES[HERO_LESSON];
    hero.i = (hero.i + 1) % HERO_STEPS.length;
    const k = HERO_STEPS[hero.i], s = L.steps[k];
    hero.scene.render(s.scene);
    $('#heroSv').setAttribute('aria-label', `Exemplo de diagrama animado: passo ${k + 1}, ${s.t}`);
    $('#heroC').innerHTML = `<span class="tag tag-${s.k}">${TAG[s.k]}</span><b>Passo ${k + 1} de ${L.steps.length}</b> · ${esc(s.t)}`;
  }
  function heroRun(on) {
    clearInterval(hero.t);
    if (hero.scene) hero.scene.setPaused(!on || scene.paused);
    if (on) hero.t = setInterval(() => { if (!document.hidden) heroNext(); }, 5200);
  }

  $('#home').addEventListener('click', e => {
    const b = e.target.closest('[data-act]');
    if (!b) return;
    const a = b.dataset.act;
    if (a === 'start') { go(ready[0].id, 0); view('learn'); }
    else if (a === 'resume') { resume(); view('learn'); }
    else if (a === 'mod') { go(b.dataset.id, 0); view('learn'); }
    else if (a === 'secplus') view('secplus');
    else if (a === 'tour') tourStart();
  });

  /* ---------- tour guiado ---------- */
  const wide = () => window.innerWidth >= 1500 && !document.body.classList.contains('sidecol');
  const TOUR = [
    { t: 'Bem-vindo ao Cyber Visual', d: 'Em um minuto você vê como cada lição funciona. Avance com os botões ou com as setas do teclado; saia quando quiser com <kbd>Esc</kbd>.' },
    { el: () => (wide() ? $('#side') : $('#menuB')), t: 'A trilha', d: () => (wide()
        ? 'São <b>' + ready.length + ' lições</b> em ' + C.modules.length + ' módulos, na ordem do Security+. Clique num módulo para abrir as lições; o verde marca o que você já concluiu.'
        : 'Aqui abre a <b>trilha</b>: ' + ready.length + ' lições em ' + C.modules.length + ' módulos, na ordem do Security+. O verde marca o que você já concluiu.') },
    { el: () => $('.stage .head'), t: 'A lição', d: 'Título, resumo da história, tempo estimado e os <b>domínios do Security+</b> que a lição cobre.' },
    { el: () => $('#svw'), t: 'O diagrama animado', d: 'Cada passo monta a cena: <b>blocos</b> são sistemas e pessoas, <b>zonas</b> são partes da rede e as <b>bolinhas</b> são dados viajando. Vermelho é ataque; verde é defesa.' },
    { el: () => $('#mets'), t: 'Os indicadores', d: 'Mostram como está a situação neste passo. A cor ajuda: <b style="color:var(--ok)">verde</b> sob controle, <b style="color:var(--warn)">âmbar</b> pede atenção, <b style="color:var(--bad)">vermelho</b> é grave.' },
    { el: () => $('.ctl'), t: 'Controles do diagrama', d: 'Repetir a animação (<kbd>R</kbd>), pausar (<kbd>Espaço</kbd>) e ver em tela cheia.' },
    { el: () => $('.dfoot'), t: 'Legenda e resumo', d: 'A legenda explica as cores das bolinhas, e <b>Neste passo</b> resume em uma frase o que o diagrama está mostrando.' },
    { el: () => $('.card.step'), t: 'A explicação', d: 'O texto do passo, uma <b>ideia-chave</b>, a lista do que <b>mudou</b> na rede e, quando houver, um comando com o botão ▶ para rodar no console.' },
    { el: () => $('.card.step .nav'), t: 'Avançar e voltar', d: 'Use os botões ou as setas <kbd>←</kbd> <kbd>→</kbd>. Ao chegar no último passo, a lição conta como concluída e o botão leva à próxima.' },
    { el: () => $('#term'), t: 'O console simulado', d: 'Clique numa sugestão ou digite um comando (comece por <code>help</code>). As respostas vêm do cenário da lição: nada aqui toca um sistema real.' },
    { el: () => $('.trk'), t: 'Todos os passos', d: 'A linha do tempo da lição. Clique em qualquer passo para pular direto para ele.' },
    { el: () => $('#exam'), t: 'Na prova', d: 'O que deste assunto cai no Security+, com os <b>termos-chave</b> para revisar.' },
    { el: () => $('#tabs [data-v="secplus"]'), t: 'Certificações', d: 'Security+, ISC2 CC, SC-900 e CySA+: os domínios de cada prova, o peso de cada um e as lições que servem para cada parte.' },
    { el: () => $('#tabs [data-v="forms"]'), t: 'Formações', d: () => 'Cursos completos montados com as lições, os labs e os flashcards: <b>' + (window.FORMACOES || []).map(f => f.short).join(', ') + '</b>. Cada formação tem ementa, carga horária, projeto final, avaliação e certificado de conclusão. Nada fica bloqueado.' },
    { el: () => (getComputedStyle($('#srch')).display === 'none' ? $('#srchB') : $('#srch')), t: 'Busca', d: 'Procure qualquer assunto: lições, passos, termos-chave e certificações. Atalho: <kbd>/</kbd> ou <kbd>Ctrl</kbd>+<kbd>K</kbd>.' },
    { el: () => $('#tabs [data-v="labs"]'), t: 'Labs', d: 'Missões práticas com <b>comandos de verdade num terminal simulado, direto no navegador, sem instalar nada</b> (Linux, PowerShell, KQL e captura de tráfego). Não há repositório para clonar: é só abrir o lab e digitar. Cada missão resolvida rende flags e XP.' },
    { el: () => $('#xpB'), t: 'XP, nível e sequência', d: 'Lições, simulados, labs, flashcards e revisões dão <b>XP</b>. O 🔥 conta os dias seguidos de estudo. Clique para ver seu nível e as conquistas.' },
    { el: () => $('#tabs [data-v="quiz"]'), t: 'Simulado', d: 'Quando quiser se testar: questões no estilo das provas, por certificação, módulo ou lição, em modo treino ou com cronômetro.' },
    { el: () => ($('#tourB').offsetWidth ? $('#tourB') : null), t: 'Rever o tour', d: 'Esqueceu algo? Este botão abre o tour de novo quando você quiser. Bons estudos!', last: 'Começar a estudar' }
  ];
  const tour = new CVTour({
    steps: TOUR.map(s => Object.assign({}, s, { d: '' })),
    onEnd: () => store.set('tourSeen', true)
  });
  function tourStart() {
    drawer(false);
    if (S.view !== 'learn') { store.set('tourSeen', true); view('learn'); }
    /* textos que dependem da largura da tela são montados na hora */
    tour.steps.forEach((s, k) => { s.d = typeof TOUR[k].d === 'function' ? TOUR[k].d() : TOUR[k].d; });
    tour.start(0);
  }
  $('#tourB').onclick = tourStart;

  /* ---------- rota ---------- */
  function route() {
    const h = location.hash.slice(1);
    if (!h || h === 'inicio') return view('home');
    if (h === 'simulado') return view('quiz');
    const tm = /^turma(?:-([a-z2-9]{4}-[a-z2-9]{4}))?$/i.exec(h);
    if (tm && window.CVTurma) { if (!S.view) view('home'); return CVTurma.open(null, tm[1]); }
    if (h === 'labs') { labSel = null; return view('labs'); }
    const lb = /^lab-([a-z0-9-]+)$/.exec(h);
    if (lb && CVLabs.has(lb[1])) { labSel = lb[1]; S.view = null; return view('labs'); }
    const pv = /^pacotes(?:-([a-z0-9-]+))?$/.exec(h); /* visualizador de pacotes (js/pktview.js), dentro da aba Labs */
    if (pv) { labSel = 'pk:' + (pv[1] || ''); S.view = null; return view('labs'); }
    if (h === 'formacoes') { formSel = null; S.view = null; return view('forms'); }
    const fm = /^(formacao|certificado)-([a-z0-9]+)$/.exec(h);
    if (fm && window.CVForm && CVForm.has(fm[2])) { formSel = (fm[1] === 'certificado' ? 'c:' : 'f:') + fm[2]; S.view = null; return view('forms'); }
    if (h === 'security-plus' || h === 'certificacoes') { certSel = 'secplus'; return view('secplus'); }
    const c = /^cert-([a-z0-9]+)$/.exec(h);
    if (c && CERTS.some(x => x.id === c[1])) { certSel = c[1]; return view('secplus'); }
    const m = /^([a-z0-9]+)-(\d+)$/.exec(h);
    if (m && LES[m[1]]) go(m[1], +m[2] - 1);
    else if (LES[h]) go(h, 0);
    view('learn');
  }
  window.addEventListener('hashchange', route);

  /* ---------- autor ---------- */
  const A = C.author || {};
  $('#authorB').href = A.linkedin || '#';
  $('#authorB').title = 'Criado por ' + (A.name || '') + ' · abrir o LinkedIn';
  $('#authorB').setAttribute('aria-label', 'Criado por ' + (A.name || '') + ' — abrir o perfil no LinkedIn (nova aba)');
  $('#authorN').textContent = A.name || '';

  /* Ponte para a busca (js/search.js). */
  window.CV = {
    all, CERTS, LES, C,
    lesson(id, i) { go(id, i); view('learn'); window.scrollTo(0, 0); },
    cert(id, dom) {
      certSel = id; view('secplus');
      const el = dom != null && document.querySelectorAll('#secplus .dom')[dom];
      if (el) { el.scrollIntoView({ block: 'start' }); el.classList.remove('flash'); void el.offsetWidth; el.classList.add('flash'); }
      else window.scrollTo(0, 0);
    },
    home() { view('home'); window.scrollTo(0, 0); },
    forms(id) { formSel = id ? 'f:' + id : null; S.view = null; view('forms'); },
    view,
    tour: tourStart
  };
  /* Site publicado: service worker para funcionar sem internet (registrado depois que a página carrega). */
  if (CVLoad.lazy && 'serviceWorker' in navigator) window.addEventListener('load', () => setTimeout(() => navigator.serviceWorker.register('/sw.js').catch(() => {}), 2500));
  if (window.CVQuiz) CVQuiz.init(window.CV);
  if (window.CVCards) CVCards.init(window.CV);
  if (window.CVLabs) CVLabs.init(window.CV);
  if (window.CVGame) CVGame.init(Object.assign({ done }, window.CV));
  if (window.CVCert) CVCert.init(Object.assign({ done }, window.CV));
  if (window.CVForm) CVForm.init(Object.assign({ done }, window.CV));
  route();
})();
