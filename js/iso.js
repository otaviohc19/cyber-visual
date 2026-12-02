/* Cyber Visual — js/iso.js
   Geometria isométrica e renderizador de cenas em SVG. Sem dependências.
   Uma cena descreve QUAIS elementos aparecem num passo; as posições ficam em lesson.pos,
   então a câmera é a mesma em todos os passos e só o estado muda. */
(function () {
  'use strict';
  const NS = 'http://www.w3.org/2000/svg';
  const U = 22, UX = U * 0.866, UY = U * 0.5;
  const P = (x, y, z) => [(x - y) * UX, (x + y) * UY - (z || 0)];
  const r1 = v => Math.round(v * 10) / 10;
  const pts = a => a.map(p => r1(p[0]) + ',' + r1(p[1])).join(' ');

  /* Ícones 24×24 (traço). Desenhados "deitados" na face de cima de cada bloco. */
  const ICONS = {
    hood:   'M12 3a6 6 0 0 0-6 6v3.5L4 20h16l-2-7.5V9a6 6 0 0 0-6-6zM9 11.5l2 .8M15 11.5l-2 .8',
    cloud:  'M7 19h10.5a4.5 4.5 0 0 0 .4-9 6.5 6.5 0 0 0-12.6 1.7A3.7 3.7 0 0 0 7 19z',
    wall:   'M3 5h18v14H3zM3 9.7h18M3 14.3h18M9 5v4.7M15 5v4.7M6 9.7v4.6M12 9.7v4.6M18 9.7v4.6M9 14.3V19M15 14.3V19',
    mail:   'M3 6h18v12H3zM3 6l9 7 9-7',
    pc:     'M3 4h18v12H3zM8 20h8M12 16v4',
    server: 'M4 3h16v7H4zM4 14h16v7H4zM8 6.5h.01M8 17.5h.01',
    key:    'M8 15.5a4 4 0 1 1 3.6-5.7H21v3h-2v2h-3v-2h-4.4A4 4 0 0 1 8 15.5zM7 11.5h.01',
    db:     'M4 6c0-1.7 3.6-3 8-3s8 1.3 8 3-3.6 3-8 3-8-1.3-8-3zM4 6v12c0 1.7 3.6 3 8 3s8-1.3 8-3V6M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3',
    eye:    'M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12zM12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6z',
    filter: 'M3 4h18l-7 8.5V19l-4 2v-8.5z',
    lock:   'M5 11h14v10H5zM8 11V7a4 4 0 0 1 8 0v4M12 15v2',
    shield: 'M12 3 4 6v6c0 4.5 3.4 8.3 8 9 4.6-.7 8-4.5 8-9V6z',
    wifi:   'M2 9a15 15 0 0 1 20 0M5 12.5a10 10 0 0 1 14 0M8.5 16a5 5 0 0 1 7 0M12 19.5h.01',
    split:  'M3 12h6l4-6h7M9 12l4 6h7M17 3l3 3-3 3M17 15l3 3-3 3',
    doc:    'M6 3h9l4 4v14H6zM14 3v5h5M9 13h7M9 17h7',
    user:   'M12 12a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM4 21a8 8 0 0 1 16 0',
    phone:  'M5 3h4l2 5-2.5 1.5a11 11 0 0 0 5 5L15 12l5 2v4a2 2 0 0 1-2 2A16 16 0 0 1 3 5a2 2 0 0 1 2-2z',
    bank:   'M3 10l9-6 9 6M5 10v8M9.5 10v8M14.5 10v8M19 10v8M3 20h18',
    switch: 'M3 8h18v8H3zM6.5 12h.01M9.5 12h.01M12.5 12h.01M15.5 12h.01M18 12h.01',
    router: 'M4 14h16v6H4zM8 17h.01M12 14V9M8.5 7a5 5 0 0 1 7 0M6 4.5a8.5 8.5 0 0 1 12 0',
    globe:  'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18',
    usb:    'M9 2.5h6v5H9zM7 7.5h10V16a5 5 0 0 1-10 0zM10.6 4.6v.8M13.4 4.6v.8M12 11v5M10 13.5l2-2.5 2 2.5',
    ai:     'M6 6h12v12H6zM9.5 2.5V6M14.5 2.5V6M9.5 18v3.5M14.5 18v3.5M2.5 9.5H6M2.5 14.5H6M18 9.5h3.5M18 14.5h3.5M12 8.6l1 2.4 2.4 1-2.4 1-1 2.4-1-2.4-2.4-1 2.4-1z'
  };

  function mk(tag, a, parent) {
    const e = document.createElementNS(NS, tag);
    if (a) for (const k in a) if (a[k] != null) e.setAttribute(k, a[k]);
    if (parent) parent.appendChild(e);
    return e;
  }

  /* Etiqueta em pílula. A largura é estimada pela fonte mono (0,6em por caractere). */
  function pill(parent, x, y, text, cls) {
    const fs = /\bbd\b/.test(cls) ? 10.5 : 12;
    const w = Math.round(text.length * fs * 0.62 + 16), h = fs + 9;
    const g = mk('g', { class: 'pl ' + cls, transform: `translate(${r1(x)} ${r1(y)})` }, parent);
    mk('rect', { x: -w / 2, y: -h / 2, width: w, height: h, rx: h / 2 }, g);
    const t = mk('text', { x: 0, y: 0.5, 'text-anchor': 'middle', 'dominant-baseline': 'middle' }, g);
    t.textContent = text;
    g._x = x; g._y = y; g._w = w; g._h = h;
    return g;
  }

  function prism(g, x, y, w, d, h, cls) {
    cls = cls || '';
    mk('polygon', { class: cls + 'fl', points: pts([P(x, y + d, h), P(x + w, y + d, h), P(x + w, y + d, 0), P(x, y + d, 0)]) }, g);
    mk('polygon', { class: cls + 'fr', points: pts([P(x + w, y, h), P(x + w, y + d, h), P(x + w, y + d, 0), P(x + w, y, 0)]) }, g);
    mk('polygon', { class: cls + 'ft', points: pts([P(x, y, h), P(x + w, y, h), P(x + w, y + d, h), P(x, y + d, h)]) }, g);
  }

  function zoneBox(z, pos) {
    let x0 = 1e9, y0 = 1e9, x1 = -1e9, y1 = -1e9;
    z.ids.forEach(id => {
      const p = pos[id];
      x0 = Math.min(x0, p.cx - p.w / 2); y0 = Math.min(y0, p.cy - p.d / 2);
      x1 = Math.max(x1, p.cx + p.w / 2); y1 = Math.max(y1, p.cy + p.d / 2);
    });
    /* A borda da frente ganha uma faixa extra para o nome da zona não ficar sob blocos e etiquetas. */
    const pad = z.pad || 1.1, strip = 2.7;
    return { x: x0 - pad, y: y0 - pad, w: x1 - x0 + 2 * pad, d: y1 - y0 + 2 * pad + strip };
  }

  const reduce = window.matchMedia && matchMedia('(prefers-reduced-motion: reduce)').matches;

  function Scene(svg) {
    this.svg = svg;
    this.L = {};
    ['z', 'l', 'p', 'n', 't'].forEach(k => { this.L[k] = mk('g', { class: 'ly-' + k }, svg); });
    this.pk = [];
    this.paused = reduce;
    this.pausedTotal = 0;
    this.prev = null;
    this._tick = this.tick.bind(this);
    requestAnimationFrame(this._tick);
  }

  Scene.prototype.setLesson = function (les) {
    this.pos = les.pos;
    this.zones = (les.zones || []).map(z => Object.assign({}, z, { b: zoneBox(z, les.pos) }));
    let mnx = 1e9, mny = 1e9, mxx = -1e9, mxy = -1e9;
    const add = (x, y, z) => { const p = P(x, y, z); mnx = Math.min(mnx, p[0]); mxx = Math.max(mxx, p[0]); mny = Math.min(mny, p[1]); mxy = Math.max(mxy, p[1]); };
    Object.values(les.pos).forEach(p => {
      const x = p.cx - p.w / 2, y = p.cy - p.d / 2;
      add(x, y, p.h + 48); add(x + p.w, y, 0); add(x, y + p.d, 0); add(x + p.w, y + p.d, -28);
    });
    this.zones.forEach(z => { const b = z.b; add(b.x, b.y, 0); add(b.x + b.w, b.y, 0); add(b.x, b.y + b.d, 0); add(b.x + b.w, b.y + b.d, 0); });
    const px = 50, py = 14;
    this.svg.setAttribute('viewBox', [r1(mnx - px), r1(mny - py), r1(mxx - mnx + 2 * px), r1(mxy - mny + 2 * py)].join(' '));
    this.prev = null;
  };

  Scene.prototype.drawZone = function (z) {
    const b = z.b, h = 5;
    const g = mk('g', { class: 'zn z-' + (z.c || 'blue') }, this.L.z);
    prism(g, b.x, b.y, b.w, b.d, h, 'z');
    const o = P(b.x + (z.lx || 1.05), b.y + b.d - 0.45, h);   /* lx: onde o nome começa na borda */
    const t = mk('text', { class: 'zlb', transform: `matrix(.866 .5 -.866 .5 ${r1(o[0])} ${r1(o[1])})` }, g);
    t.textContent = z.lb;
    this.zls.push({ t, z, b, h });
    return g;
  };

  Scene.prototype.drawLink = function (l) {
    const A = this.pos[l[0]], B = this.pos[l[1]];
    if (!A || !B) return;
    const a = P(A.cx, A.cy, 0), b = P(B.cx, B.cy, 0);
    mk('path', { class: 'lk lk-' + (l[2] || 'net'), d: `M${r1(a[0])} ${r1(a[1])}L${r1(b[0])} ${r1(b[1])}` }, this.L.l);
  };

  Scene.prototype.drawNode = function (n) {
    const p = this.pos[n.id];
    const st = n.st || '';
    const c = st === 'locked' ? 'locked' : st === 'infected' ? 'red' : st === 'isolated' ? 'slate' : (n.c || p.c);
    const x = p.cx - p.w / 2, y = p.cy - p.d / 2, w = p.w, d = p.d, h = p.h;
    const g = mk('g', { class: `nd c-${c}` + (st ? ' st-' + st : '') }, this.L.n);
    mk('polygon', { class: 'sh', points: pts([P(x + 0.3, y + 0.5), P(x + w + 0.6, y + 0.5), P(x + w + 0.6, y + d + 0.8), P(x + 0.3, y + d + 0.8)]) }, g);
    if (st === 'isolated' || st === 'infected' || st === 'restoring') {
      const e = 0.6;
      mk('polygon', { class: 'ring', points: pts([P(x - e, y - e), P(x + w + e, y - e), P(x + w + e, y + d + e), P(x - e, y + d + e)]) }, g);
    }
    prism(g, x, y, w, d, h, '');
    const ic = st === 'locked' ? 'lock' : (n.ic || p.ic);
    const s = 1.5 * U / 24, o = P(p.cx - 0.75, p.cy - 0.75, h);
    mk('path', { class: 'ico', d: ICONS[ic], transform: `matrix(${r1(0.866 * s * 100) / 100} ${r1(0.5 * s * 100) / 100} ${-r1(0.866 * s * 100) / 100} ${r1(0.5 * s * 100) / 100} ${r1(o[0])} ${r1(o[1])})` }, g);

    /* Etiquetas ficam numa camada por cima, para nenhum bloco cobrir o texto. */
    const gt = mk('g', { class: 'ndt' }, this.L.t);
    const bot = P(x + w, y + d, 0);
    const own = { id: n.id, box: this.boxRect(p) };
    this.pls.push(Object.assign(pill(gt, bot[0], bot[1] + 16, n.lb || p.lb, 'lb'), { _k: 'lb', _n: own }));
    if (n.bd) { const rc = P(x + w, y, h); this.pls.push(Object.assign(pill(gt, rc[0] + 4, rc[1] + 2, n.bd[0], 'bd tg-' + (n.bd[1] || 'green')), { _k: 'bd', _n: own })); }
    if (n.tag) {
      const tc = P(p.cx, p.cy, h);
      const stem = mk('path', { class: 'stem', d: `M${r1(tc[0])} ${r1(tc[1] - 4)}V${r1(tc[1] - 22)}` }, gt);
      this.pls.push(Object.assign(pill(gt, tc[0], tc[1] - 32, n.tag[0], 'tg tg-' + (n.tag[1] || 'red')), { _k: 'tg', _n: own, _stem: stem, _top: tc }));
    }
    own.g = g;
    this.obs.push(own);
    return [g, gt];
  };

  /* Retângulo de tela que um bloco ocupa (sem a sombra). */
  Scene.prototype.boxRect = function (p) {
    const x = p.cx - p.w / 2, y = p.cy - p.d / 2;
    const c = [P(x, y, 0), P(x + p.w, y, 0), P(x + p.w, y + p.d, 0), P(x, y + p.d, 0), P(x, y, p.h), P(x + p.w, y, p.h), P(x + p.w, y + p.d, p.h), P(x, y + p.d, p.h)];
    const xs = c.map(q => q[0]), ys = c.map(q => q[1]);
    return { l: Math.min(...xs), r: Math.max(...xs), t: Math.min(...ys), b: Math.max(...ys) };
  };

  /* Afasta etiquetas (tag) e selos (bd) que cairiam em cima de nomes, de outras etiquetas ou de outros blocos.
     Os nomes dos blocos ficam fixos; tags sobem esticando a haste, selos sobem ou descem um pouco. */
  Scene.prototype.declutter = function () {
    const R = g => ({ l: g._x - g._w / 2 - 2, r: g._x + g._w / 2 + 2, t: g._y - g._h / 2 - 2, b: g._y + g._h / 2 + 2 });
    const ov = (a, b) => Math.max(0, Math.min(a.r, b.r) - Math.max(a.l, b.l)) * Math.max(0, Math.min(a.b, b.b) - Math.max(a.t, b.t));
    const shrink = (b, f) => { const dx = (b.r - b.l) * f, dy = (b.b - b.t) * f; return { l: b.l + dx, r: b.r - dx, t: b.t + dy, b: b.b - dy }; };
    const placed = this.pls.filter(g => g._k === 'lb').map(R);
    const boxes = this.obs.map(o => ({ n: o, r: shrink(o.box, 0.12) }));
    const cost = (g, r, moved) => placed.reduce((s, q) => s + ov(r, q), 0) + boxes.reduce((s, o) => s + (o.n === g._n && !(moved && g._k === 'bd') ? 0 : ov(r, o.r)), 0);
    const mov = this.pls.filter(g => g._k !== 'lb').sort((a, b) => (a._k === 'tg') - (b._k === 'tg'));
    mov.forEach(g => {
      const x0 = g._x, y0 = g._y, st = g._h + 3;
      const sx = Math.round(g._w * 0.4);
      const cand = g._k === 'tg'
        ? [0, -1, -2, -3].flatMap(k => [[0, k * st], [-sx, k * st], [sx, k * st]])
        : [[0, 0], [0, -st], [0, st], [-g._w - 8, 0], [0, -2 * st], [0, 2 * st]];
      let best = null;
      for (const [dx, dy] of cand) {
        g._x = x0 + dx; g._y = y0 + dy;
        const c = cost(g, R(g), dx || dy);
        if (!best || c < best.c - 1) best = { c, dx, dy };
        if (c === 0) break;
      }
      g._x = x0 + best.dx; g._y = y0 + best.dy;
      g.setAttribute('transform', `translate(${r1(g._x)} ${r1(g._y)})`);
      if (g._stem) g._stem.setAttribute('d', `M${r1(g._top[0])} ${r1(g._top[1] - 4)}V${r1(g._y + g._h / 2)}`);
      placed.push(R(g));
    });

    /* Nome da zona: desliza pela borda da frente até o trecho com menos coisa por cima. */
    const inside = (q, r) => q[0] > r.l && q[0] < r.r && q[1] > r.t && q[1] < r.b;
    this.zls.forEach(({ t, z, b, h }) => {
      let len = 0;
      try { len = t.getComputedTextLength(); } catch (e) { return; }
      if (!len) return;
      const hits = lx => {
        const o = P(b.x + lx, b.y + b.d - 0.45, h);
        let c = 0;
        for (let s = 4; s < len; s += 8) {
          const q = [o[0] + 0.866 * s + 3.5, o[1] + 0.5 * s - 2];
          if (placed.some(r => inside(q, r)) || boxes.some(x => inside(q, x.r))) c++;
        }
        return c;
      };
      const lx0 = z.lx || 1.05, max = b.w - len / U - 0.3;
      let best = { lx: lx0, c: hits(lx0) };
      for (let lx = 0.6; best.c && lx <= max; lx += 0.4) { const c = hits(lx); if (c < best.c) best = { lx, c }; }
      if (best.lx !== lx0) { const o = P(b.x + best.lx, b.y + b.d - 0.45, h); t.setAttribute('transform', `matrix(.866 .5 -.866 .5 ${r1(o[0])} ${r1(o[1])})`); }
    });
  };

  Scene.prototype.render = function (sc) {
    this.sc = sc;
    const L = this.L;
    for (const k in L) L[k].textContent = '';
    const prev = this.prev;
    const nodes = sc.nodes.map(n => typeof n === 'string' ? { id: n } : n);
    const present = new Set(nodes.map(n => n.id));
    const next = { z: new Set(), n: {} };
    this.pls = []; this.obs = []; this.zls = [];
    let k = 0;
    const enter = (els, i) => els.forEach(e => { e.classList.add('enter'); e.style.animationDelay = (i * 45) + 'ms'; });

    /* sc.zones (opcional) lista as zonas visíveis neste passo; sem ela, aparece toda zona com algum bloco presente. */
    this.zones.forEach(z => {
      if (sc.zones ? !sc.zones.includes(z.id) : !z.ids.some(id => present.has(id))) return;
      const g = this.drawZone(z);
      next.z.add(z.id);
      if (!prev || !prev.z.has(z.id)) enter([g], 0);
    });
    (sc.links || []).forEach(l => this.drawLink(l));
    nodes.slice().sort((a, b) => (this.pos[a.id].cx + this.pos[a.id].cy) - (this.pos[b.id].cx + this.pos[b.id].cy)).forEach(n => {
      const els = this.drawNode(n);
      const key = JSON.stringify([n.st, n.c, n.tag, n.bd]);
      next.n[n.id] = key;
      if (!prev || !(n.id in prev.n)) enter(els, k++);
      else if (prev.n[n.id] !== key) els.forEach(e => e.classList.add('chg'));
    });
    this.declutter();
    this.prev = next;
    this.packets(sc.packets || []);
  };

  Scene.prototype.packets = function (list) {
    this.pk = list.map(q => {
      const pts = q.p.map(id => { const o = this.pos[id]; return P(o.cx, o.cy, 8); });
      const seg = [];
      let total = 0;
      for (let i = 1; i < pts.length; i++) { const l = Math.hypot(pts[i][0] - pts[i - 1][0], pts[i][1] - pts[i - 1][1]); seg.push(l); total += l; }
      const at = d => {
        for (let i = 0; i < seg.length; i++) {
          if (d <= seg[i] || i === seg.length - 1) { const f = seg[i] ? Math.min(1, d / seg[i]) : 0; return [pts[i][0] + (pts[i + 1][0] - pts[i][0]) * f, pts[i][1] + (pts[i + 1][1] - pts[i][1]) * f]; }
          d -= seg[i];
        }
        return pts[pts.length - 1];
      };
      if (q.blk) total = Math.max(0, total - 34);
      const c = mk('g', { class: 'pk pk-' + (q.k || 'ok'), style: 'opacity:0' }, this.L.p);
      mk('circle', { class: 'halo', r: 12 }, c);
      mk('circle', { r: 6 }, c);
      let x = null;
      if (q.blk) {
        const e = at(total);
        x = mk('g', { class: 'xm', style: 'opacity:0', transform: `translate(${r1(e[0])} ${r1(e[1])})` }, this.L.t);
        mk('circle', { r: 9.5 }, x);
        mk('path', { d: 'M-3.6-3.6L3.6 3.6M3.6-3.6L-3.6 3.6' }, x);
      }
      return { c, x, at, total, dur: (q.d || 2.4) * 1000, delay: (q.w || 0) * 1000, gap: (q.g || (q.blk ? 1.1 : 0.7)) * 1000 };
    });
    this.t0 = performance.now();
    this.pausedTotal = 0;
    if (this.paused) { this.pauseStart = this.t0; this.snap(); }
  };

  Scene.prototype.place = function (k, u) {
    if (u < k.dur) {
      const e = u / k.dur, s = e < 0.5 ? 2 * e * e : 1 - Math.pow(-2 * e + 2, 2) / 2;
      const p = k.at(s * k.total);
      k.c.setAttribute('transform', `translate(${r1(p[0])} ${r1(p[1])})`);
      k.c.style.opacity = 1;
      if (k.x) k.x.style.opacity = 0;
    } else {
      k.c.style.opacity = 0;
      if (k.x) k.x.style.opacity = 1;
    }
  };

  /* Com animação pausada (ou movimento reduzido), mostra cada pacote parado no meio do caminho. */
  Scene.prototype.snap = function () {
    this.pk.forEach(k => { this.place(k, k.dur * 0.55); if (k.x) k.x.style.opacity = 1; });
  };

  Scene.prototype.tick = function (now) {
    requestAnimationFrame(this._tick);
    if (this.paused || !this.pk.length) return;
    const t = now - this.t0 - this.pausedTotal;
    for (const k of this.pk) {
      let u = t - k.delay;
      if (u < 0) { k.c.style.opacity = 0; continue; }
      this.place(k, u % (k.dur + k.gap));
    }
  };

  Scene.prototype.setPaused = function (v) {
    if (v === this.paused) return;
    this.paused = v;
    this.svg.classList.toggle('paused', v);
    if (v) this.pauseStart = performance.now();
    else this.pausedTotal += performance.now() - this.pauseStart;
  };

  Scene.prototype.replay = function () {
    this.prev = null;
    this.render(this.sc);
  };

  window.ISO = { Scene, ICONS };
})();
