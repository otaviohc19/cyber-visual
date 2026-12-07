/* Cyber Visual — js/cards.js
   Flashcards dos termos-chave: na frente o termo, no verso a definição (data/cards/<lição>.js).
   CVCards.open(lições, título, termoInicial, aoTerminar) abre o baralho numa janela; aoTerminar()
   é chamada quando a pessoa termina a primeira rodada (usada pelas formações para marcar a revisão).
   "Sabia" tira o cartão da rodada; "Não sabia" manda para o fim, até a pessoa acertar todos.
   Teclado: Espaço ou Enter vira o cartão; 1 ou ← = não sabia; 2 ou → = sabia; Esc fecha. */
(function () {
  'use strict';
  const esc = s => String(s).replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
  const shuffle = a => { for (let i = a.length - 1; i > 0; i--) { const j = Math.random() * (i + 1) | 0; [a[i], a[j]] = [a[j], a[i]]; } return a; };
  let API = null, dlg = null, D = null;

  function el() {
    if (dlg) return dlg;
    dlg = document.createElement('dialog');
    dlg.className = 'fcdlg';
    dlg.setAttribute('aria-labelledby', 'fcT');
    document.body.appendChild(dlg);
    dlg.addEventListener('click', e => {
      if (e.target === dlg) return close();
      const b = e.target.closest('[data-fc]');
      if (!b) return;
      const a = b.dataset.fc;
      if (a === 'flip') flip();
      else if (a === 'yes') mark(true);
      else if (a === 'no') mark(false);
      else if (a === 'again') restart(D.miss);
      else if (a === 'all') restart(D.all);
      else if (a === 'close') close();
    });
    dlg.addEventListener('cancel', e => { e.preventDefault(); close(); });
    dlg.addEventListener('keydown', e => {
      if (!D || e.ctrlKey || e.metaKey || e.altKey) return;
      if (e.target.tagName === 'BUTTON' && (e.key === 'Enter' || e.key === ' ')) return; /* o próprio botão trata */
      if (e.key === ' ' || e.key === 'Enter') { if (D.q.length) { flip(); e.preventDefault(); } }
      else if ((e.key === '1' || e.key === 'ArrowLeft') && D.back) { mark(false); e.preventDefault(); }
      else if ((e.key === '2' || e.key === 'ArrowRight') && D.back) { mark(true); e.preventDefault(); }
    });
    return dlg;
  }
  let back = null; /* quem abriu os cartões: recebe o foco de volta ao fechar */
  function close() { if (dlg && dlg.open) dlg.close(); D = null; if (back && back.isConnected) back.focus(); back = null; }

  function deck(ids, first) {
    const C = window.CARDS || {}, out = [];
    ids.forEach(l => {
      const L = API.LES[l], c = C[l];
      if (!L || !c) return;
      L.exam.terms.forEach(t => { if (c[t]) out.push({ l, t, d: c[t], lt: L.title }); });
    });
    shuffle(out);
    const k = first ? out.findIndex(x => x.t === first) : -1;
    if (k > 0) out.unshift(out.splice(k, 1)[0]);
    return out;
  }
  function restart(list) {
    D.q = shuffle(list.slice()); D.n = list.length; D.ok = 0; D.miss = []; D.back = false; D.seen = 0; D.scored = false;
    draw(true);
  }
  function flip() { D.back = !D.back; draw(); }
  function mark(knew) {
    const c = D.q.shift();
    if (knew) D.ok++; else { if (!D.miss.includes(c)) D.miss.push(c); D.q.push(c); }
    D.seen++; D.back = false;
    draw(true);
  }

  function draw(focus) {
    const d = el();
    const head = `<div class="fc-h"><div><small>Flashcards</small><h2 id="fcT">${esc(D.title)}</h2></div><button type="button" class="fc-x" data-fc="close" aria-label="Fechar">✕</button></div>`;
    if (!D.q.length) {
      const first = D.miss.length === 0;
      if (!D.scored && window.CVGame) {
        D.scored = true;
        CVGame.award('fc:' + D.title + ':' + CVGame.today(), 15, 'Rodada de flashcards');
        if (first && D.n >= 10) CVGame.bump('fcPerfect');
      }
      if (D.onDone) { const f = D.onDone; D.onDone = null; try { f(); } catch (e) { /* ignora */ } }
      d.innerHTML = head + `<div class="fc-end"><b>${first ? 'Você sabia todos!' : 'Rodada concluída'}</b>` +
        `<p>${D.n} ${D.n === 1 ? 'termo' : 'termos'} revisados${D.miss.length ? `. ${D.miss.length} precisaram de mais de uma tentativa.` : '.'}</p>` +
        `<div class="fc-act">${D.miss.length ? `<button type="button" class="hb sm pri" data-fc="again">Repetir os ${D.miss.length} difíceis</button>` : ''}` +
        `<button type="button" class="hb sm${D.miss.length ? '' : ' pri'}" data-fc="all">Embaralhar e recomeçar</button><button type="button" class="hb sm ghost" data-fc="close">Fechar</button></div></div>`;
      if (focus) d.querySelector('.fc-act .hb').focus();
      return;
    }
    const c = D.q[0], left = D.q.length;
    d.innerHTML = head +
      `<div class="fc-bar" aria-hidden="true"><i style="width:${D.ok / D.n * 100}%"></i></div>` +
      `<p class="fc-st">${D.ok} de ${D.n} ${D.ok === 1 ? 'dominado' : 'dominados'} · faltam ${left}</p>` +
      `<button type="button" class="fc-card${D.back ? ' back' : ''}" data-fc="flip" aria-pressed="${D.back}">` +
      `<span class="fc-les">${esc(c.lt)}</span>` +
      (D.back ? `<span class="fc-term sm">${esc(c.t)}</span><span class="fc-def" aria-live="polite">${esc(c.d)}</span>`
              : `<span class="fc-term">${esc(c.t)}</span><span class="fc-hint">Pense na definição e clique para virar</span>`) +
      `</button>` +
      (D.back
        ? `<div class="fc-act two"><button type="button" class="hb sm" data-fc="no"><kbd>1</kbd> Não sabia</button><button type="button" class="hb sm pri" data-fc="yes"><kbd>2</kbd> Sabia</button></div>`
        : `<div class="fc-act"><button type="button" class="hb sm pri" data-fc="flip"><kbd>Espaço</kbd> Virar o cartão</button></div>`) +
      `<p class="fc-keys">Espaço vira · 1 não sabia · 2 sabia · Esc fecha</p>`;
    if (focus || D.back) { const b = d.querySelector(D.back ? '[data-fc="yes"]' : '.fc-act [data-fc="flip"]'); if (b) b.focus(); }
  }

  window.CVCards = {
    init(api) { API = api; },
    /* quantos termos têm cartão (antes de baixar os cartões, conta os termos das lições) */
    count: ids => ids.reduce((n, l) => n + ((API.LES[l] && API.LES[l].exam.terms.length) || 0), 0),
    open(ids, title, first, onDone) {
      const d = el();
      D = { title, q: [], all: [], miss: [], n: 0, ok: 0, back: false, onDone: onDone || null };
      d.innerHTML = `<p class="fc-load">Carregando os cartões…</p>`;
      if (!d.open) { back = document.activeElement; d.showModal(); }
      CVLoad.cards().then(() => {
        if (!D) return;
        D.all = deck(ids, first);
        if (!D.all.length) { d.innerHTML = `<p class="fc-load">Ainda não há cartões para esta seleção.</p>`; return; }
        D.q = D.all.slice(); D.n = D.all.length;
        draw(true);
      }, () => { d.innerHTML = `<p class="fc-load" role="alert">Não foi possível baixar os cartões. Confira a conexão com a internet.</p><div class="fc-act"><button type="button" class="hb sm" data-fc="close">Fechar</button></div>`; });
    }
  };
})();
