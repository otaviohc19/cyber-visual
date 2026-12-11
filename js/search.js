/* Cyber Visual — js/search.js
   Busca no topo: formações, certificações, domínios das provas, módulos, lições, passos e termos-chave.
   Tudo roda no navegador, sobre os dados já carregados (window.CV, montado em js/app.js).
   Atalhos: "/" ou Ctrl+K abre; ↑ ↓ escolhem; Enter abre; Esc fecha. */
(function () {
  'use strict';
  const CV = window.CV;
  if (!CV) return;
  const $ = s => document.querySelector(s);
  const esc = s => String(s).replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
  const strip = s => (Array.isArray(s) ? s.map(strip).join(' ') : String(s || '')).replace(/<[^>]+>/g, '').replace(/&nbsp;/g, ' ').replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/\s+/g, ' ').trim();
  /* Sem acento e em minúsculas, mantendo o mesmo tamanho do texto (para marcar o trecho encontrado). */
  const norm = s => { let o = ''; for (const ch of String(s)) { const n = ch.normalize('NFD').replace(/[̀-ͯ]/g, '').toLowerCase(); o += n.length === ch.length ? n : ch; } return o; };

  const KIND = {
    form: { g: 'Formações', l: 'Formação', w: 9 },
    cert: { g: 'Certificações', l: 'Certificação', w: 9 },
    quiz: { g: 'Simulado', l: 'Simulado', w: 8 },
    lab: { g: 'Laboratórios', l: 'Lab', w: 7 },
    dom: { g: 'Domínios das provas', l: 'Domínio', w: 5 },
    mod: { g: 'Módulos', l: 'Módulo', w: 6 },
    les: { g: 'Lições', l: 'Lição', w: 8 },
    term: { g: 'Termos-chave', l: 'Termo', w: 6 },
    step: { g: 'Passos das lições', l: 'Passo', w: 2 }
  };
  const ORDER = ['form', 'cert', 'quiz', 'les', 'lab', 'term', 'mod', 'dom', 'step'];
  const MAX = { form: 4, cert: 4, quiz: 4, les: 5, lab: 4, term: 4, mod: 3, dom: 4, step: 6 };

  /* ---------- índice ---------- */
  const IDX = [];
  let built = false;
  const add = (k, title, sub, text, run) => IDX.push({ k, title, sub, text: strip(text), run, nt: norm(title), nx: norm(strip(text)) });

  function build() {
    if (built) return;
    built = true;
    if (window.CVForm) CVForm.list().forEach(f => {
      add('form', f.t, 'Formação · ' + f.nivel + ' · ' + CVForm.carga(f).horas + ' h · ' + f.prepara, ['formação curso certificado ementa', f.short, f.resumo, f.objetivos, f.modulos.map(m => m.t)], () => { location.hash = '#formacao-' + f.id; });
    });
    CV.CERTS.forEach(c => {
      add('cert', c.name, c.code + ' · ' + c.org + ' · ' + c.level, [c.short, c.code, c.intro].join(' '), () => CV.cert(c.id));
      if (window.CVQuiz) add('quiz', 'Simulado ' + c.short, 'Questões no estilo da prova ' + c.code, 'simulado prova questões teste ' + c.short, () => CVQuiz.cert(c.id));
      c.domains.forEach((d, di) => add('dom', d.t, c.short + ' · domínio ' + d.code + ' · ' + (d.wl || d.w + '%'), d.about, () => CV.cert(c.id, di)));
    });
    CV.C.modules.forEach(m => {
      const ls = m.lessons.filter(l => CV.LES[l.id]);
      if (ls.length) add('mod', m.n + '. ' + m.t, ls.length + ' lições', ls.map(l => l.t).join(' · '), () => CV.lesson(ls[0].id, 0));
    });
    (window.LABS || []).filter(l => l.mod !== 'desafio').forEach(l => add('lab', l.title, 'Lab ' + l.n + ' · ' + ({ linux: 'Linux', blue: 'Blue team', red: 'Red team', windows: 'Windows', siem: 'SIEM', identidade: 'Identidade' }[l.mod] || 'Lab') + ' · ' + l.tasks.length + ' missões', [l.lede, 'linux terminal comandos laboratório', l.cmds.join(' '), l.tasks.map(t => t.t + ' ' + (t.d || ''))], () => { location.hash = '#lab-' + l.id; }));
    const seenTerm = new Set();
    CV.all.filter(l => l.ready).forEach(l => {
      const L = CV.LES[l.id];
      add('les', L.title, l.m.n + '. ' + l.m.t + ' · ' + L.steps.length + ' passos · ' + L.min + ' min', L.lede, () => CV.lesson(l.id, 0));
      /* no site publicado o texto dos passos vem de window.CV_STEXT (baixado ao abrir a busca) */
      const TX = (window.CV_STEXT || {})[l.id];
      L.steps.forEach((s, i) => add('step', s.t, L.title + ' · passo ' + (i + 1), TX ? TX[i] : [s.body, s.tip, s.cap], () => CV.lesson(l.id, i)));
      (L.exam.terms || []).forEach(t => {
        const key = norm(t) + '|' + l.id;
        if (seenTerm.has(key)) return;
        seenTerm.add(key);
        add('term', t, 'Termo-chave da lição ' + L.title, '', () => CV.lesson(l.id, 0));
      });
    });
  }
  /* Monta o índice na primeira vez que a busca abre (no site publicado, depois de baixar o texto). */
  const ready = () => built ? Promise.resolve() : CVLoad.search().then(build, build);

  /* ---------- busca ---------- */
  function score(e, toks, q) {
    let sc = 0;
    for (const t of toks) {
      const it = e.nt.indexOf(t);
      if (it >= 0) sc += it === 0 ? 40 : /\W/.test(e.nt[it - 1]) ? 28 : 16;
      else if (e.nx.indexOf(t) >= 0) sc += /\W/.test(e.nx[e.nx.indexOf(t) - 1] || ' ') ? 6 : 3;
      else return 0;
    }
    if (e.nt === q) sc += 60; else if (e.nt.startsWith(q)) sc += 25;
    return sc * KIND[e.k].w;
  }
  function find(raw) {
    const q = norm(raw.trim()).replace(/\s+/g, ' ');
    if (!q) return null;
    const toks = q.split(' ').filter(Boolean);
    const hits = [];
    IDX.forEach(e => { const s = score(e, toks, q); if (s) hits.push({ e, s }); });
    hits.sort((a, b) => b.s - a.s);
    const out = [];
    ORDER.forEach(k => { const g = hits.filter(h => h.e.k === k).slice(0, MAX[k]); if (g.length) out.push({ k, items: g.map(h => h.e), best: g[0].s }); });
    out.sort((a, b) => b.best - a.best);
    return { toks, groups: out };
  }

  /* Marca os termos buscados no texto original. */
  function mark(text, toks) {
    const n = norm(text), hit = new Array(text.length).fill(false);
    toks.forEach(t => { let i = n.indexOf(t); while (i >= 0 && t) { for (let j = i; j < i + t.length; j++) hit[j] = true; i = n.indexOf(t, i + t.length); } });
    let o = '', on = false;
    for (let i = 0; i < text.length; i++) {
      if (hit[i] !== on) { o += hit[i] ? '<mark>' : '</mark>'; on = hit[i]; }
      o += esc(text[i]);
    }
    return o + (on ? '</mark>' : '');
  }
  /* Trecho de ~110 caracteres em volta da primeira ocorrência no texto. */
  function snip(e, toks) {
    if (!e.text) return '';
    const t = toks.find(t => e.nt.indexOf(t) < 0 && e.nx.indexOf(t) >= 0) || toks.find(t => e.nx.indexOf(t) >= 0);
    if (!t) return '';
    const i = e.nx.indexOf(t), a = Math.max(0, i - 40), b = Math.min(e.text.length, i + 70);
    return (a > 0 ? '…' : '') + mark(e.text.slice(a, b), toks) + (b < e.text.length ? '…' : '');
  }

  const ICO = {
    form: '<path d="M2 9 12 4l10 5-10 5Z"/><path d="M6 11v5c0 1.7 2.7 3 6 3s6-1.3 6-3v-5M22 9v6"/>',
    cert: '<path d="M12 3 4 6v6c0 4.5 3.4 8.3 8 9 4.6-.7 8-4.5 8-9V6Z"/><path d="m9 12 2 2 4-4"/>',
    quiz: '<path d="M9 11l2 2 4-4"/><rect x="4" y="3" width="16" height="18" rx="2"/>',
    dom: '<path d="M4 6h16M4 12h10M4 18h7"/>',
    mod: '<rect x="3" y="4" width="18" height="6" rx="1.5"/><rect x="3" y="14" width="18" height="6" rx="1.5"/>',
    les: '<path d="M2 5h7a3 3 0 0 1 3 3v12a2 2 0 0 0-2-2H2ZM22 5h-7a3 3 0 0 0-3 3v12a2 2 0 0 1 2-2h8Z"/>',
    term: '<path d="M20.6 13.4 13.4 20.6a2 2 0 0 1-2.8 0L3 13V3h10l7.6 7.6a2 2 0 0 1 0 2.8Z"/><path d="M7.5 7.5h.01"/>',
    step: '<circle cx="12" cy="12" r="8"/><path d="M10 9l5 3-5 3Z"/>',
    lab: '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="m7 9 3 3-3 3M12 15h5"/>'
  };
  const ico = k => `<span class="sr-ic k-${k}" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">${ICO[k]}</svg></span>`;

  /* ---------- interface ---------- */
  const box = $('#srch'), q = $('#q'), res = $('#sres'), stat = $('#srchSt');
  let sayT = null;
  const say = t => { clearTimeout(sayT); sayT = setTimeout(() => { if (stat) stat.textContent = t; }, 350); };
  let list = [], cur = -1;

  function render() {
    if (!built) {
      res.innerHTML = '<div class="sr-none">Carregando a busca…</div>';
      ready().then(() => { if (!res.hidden) render(); });
      return;
    }
    const r = find(q.value);
    let h = '';
    list = [];
    const grp = (t, rows) => `<div role="group" aria-label="${esc(t)}"><div class="sr-g" aria-hidden="true">${esc(t)}</div>${rows}</div>`;
    const row = (e, toks) => {
      const k = list.push(e) - 1, sn = toks ? snip(e, toks) : '';
      return `<div class="sr" role="option" id="sr-${k}" data-k="${k}" aria-selected="false">${ico(e.k)}<span class="sr-tx"><b>${toks ? mark(e.title, toks) : esc(e.title)}</b><small>${esc(e.sub)}</small>${sn ? `<span class="sr-sn">${sn}</span>` : ''}</span><span class="sr-k">${KIND[e.k].l}</span></div>`;
    };
    if (!r) {
      /* Campo vazio: atalhos para as certificações e os módulos. */
      h = `<div role="listbox" id="sresL" aria-label="Atalhos da busca">` + (IDX.some(e => e.k === 'form') ? grp('Formações', IDX.filter(e => e.k === 'form').map(e => row(e)).join('')) : '') +
        grp('Certificações', IDX.filter(e => e.k === 'cert').map(e => row(e)).join('')) +
        grp('Módulos', IDX.filter(e => e.k === 'mod').map(e => row(e)).join('')) + `</div>` +
        `<div class="sr-tip">Experimente: <button type="button" data-q="phishing">phishing</button><button type="button" data-q="mfa">MFA</button><button type="button" data-q="lgpd">LGPD</button><button type="button" data-q="siem">SIEM</button><button type="button" data-q="zero trust">zero trust</button></div>`;
    } else if (!r.groups.length) {
      say('Nada encontrado.');
      h = `<div class="sr-none"><b>Nada encontrado para “${esc(q.value.trim())}”.</b><span>Tente outra palavra, por exemplo um ataque (phishing, ransomware), um controle (MFA, firewall) ou uma prova (Security+, CySA+).</span></div>`;
    } else {
      const n = r.groups.reduce((a, g) => a + g.items.length, 0);
      h = `<div role="listbox" id="sresL" aria-label="Resultados da busca">` + r.groups.map(g => grp(KIND[g.k].g, g.items.map(e => row(e, r.toks)).join(''))).join('') + `</div>` +
        `<div class="sr-foot" aria-hidden="true">${n} resultado${n > 1 ? 's' : ''} · <kbd>↑</kbd><kbd>↓</kbd> escolher · <kbd>Enter</kbd> abrir · <kbd>Esc</kbd> fechar</div>`;
      say(`${n} resultado${n > 1 ? 's' : ''}. Use as setas para escolher e Enter para abrir.`);
    }
    res.innerHTML = h;
    sel(r && r.groups.length ? 0 : -1);
  }
  function sel(k) {
    cur = k;
    res.querySelectorAll('.sr').forEach(a => { const on = +a.dataset.k === k; a.classList.toggle('on', on); a.setAttribute('aria-selected', on); });
    const a = k >= 0 && $('#sr-' + k);
    if (a) { q.setAttribute('aria-activedescendant', a.id); a.scrollIntoView({ block: 'nearest' }); } else q.removeAttribute('aria-activedescendant');
  }
  function open() {
    if (!res.hidden) return;
    render();
    res.hidden = false;
    place();
    q.setAttribute('aria-expanded', 'true');
    box.classList.add('open');
  }
  /* A lista é mais larga que o campo: se passar da borda direita da tela, encosta nela. */
  function place() {
    res.style.left = '';
    if (getComputedStyle(res).position === 'fixed') return;
    const r = res.getBoundingClientRect(), over = r.right - (document.documentElement.clientWidth - 8);
    if (over > 0) res.style.left = -over + 'px';
  }
  window.addEventListener('resize', () => { if (!res.hidden) place(); });
  function close(blur) {
    res.hidden = true;
    q.setAttribute('aria-expanded', 'false');
    box.classList.remove('open');
    document.body.classList.remove('srching');
    if (stat) stat.textContent = '';
    q.removeAttribute('aria-activedescendant');
    if (blur) q.blur();
  }
  function pick(k) {
    const e = list[k];
    if (!e) return;
    close(true);
    q.value = '';
    e.run();
  }
  function focus() {
    document.body.classList.add('srching');
    q.focus();
    q.select();
    open();
  }

  q.addEventListener('focus', open);
  q.addEventListener('input', () => { if (res.hidden) open(); else render(); });
  q.addEventListener('keydown', e => {
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      if (res.hidden) open();
      if (list.length) sel((cur + (e.key === 'ArrowDown' ? 1 : -1) + list.length) % list.length);
      e.preventDefault();
    } else if (e.key === 'Enter') { if (cur >= 0) pick(cur); e.preventDefault(); }
    else if (e.key === 'Escape') { if (q.value && !res.hidden) { q.value = ''; render(); } else close(true); e.preventDefault(); e.stopPropagation(); }
  });
  res.addEventListener('mousedown', e => { if (e.target.closest('.sr, [data-q]')) e.preventDefault(); });
  res.addEventListener('click', e => {
    const t = e.target.closest('[data-q]');
    if (t) { q.value = t.dataset.q; render(); q.focus(); return; }
    const a = e.target.closest('.sr');
    if (a) { e.preventDefault(); pick(+a.dataset.k); }
  });
  res.addEventListener('mousemove', e => { const a = e.target.closest('.sr'); if (a && +a.dataset.k !== cur) sel(+a.dataset.k); });
  document.addEventListener('pointerdown', e => { if (!box.contains(e.target) && !$('#srchB').contains(e.target)) close(false); });
  $('#srchB').onclick = focus;
  $('#srchX').onclick = () => close(true);

  /* "/" ou Ctrl+K em qualquer lugar (menos quando já está digitando ou no tour). */
  document.addEventListener('keydown', e => {
    if (document.body.classList.contains('touring')) return;
    const typing = /^(INPUT|TEXTAREA|SELECT)$/.test(e.target.tagName) || e.target.isContentEditable;
    if ((e.key === 'k' || e.key === 'K') && (e.ctrlKey || e.metaKey)) { focus(); e.preventDefault(); }
    else if (e.key === '/' && !typing && !e.ctrlKey && !e.metaKey && !e.altKey) { focus(); e.preventDefault(); }
  });
})();
