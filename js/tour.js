/* Cyber Visual — js/tour.js
   Tour guiado: escurece a tela, recorta um "buraco" em volta do elemento da vez e mostra um balão
   com título, texto e navegação. Sem dependências.

   const t = new CVTour({ steps, onEnd });   t.start();
   Cada passo: { el: () => Element | null, t: 'Título', d: 'texto (HTML)', before?: () => void }
   Sem el (ou el invisível), o balão aparece centralizado. Teclado: → / Enter avança, ← volta, Esc sai. */
(function () {
  'use strict';

  function CVTour(o) {
    this.steps = o.steps || [];
    this.onEnd = o.onEnd || function () {};
    this.i = -1;
    this.root = null;
    this._pos = this.position.bind(this);
    this._key = this.key.bind(this);
  }

  CVTour.prototype.build = function () {
    const r = document.createElement('div');
    r.className = 'tour';
    r.setAttribute('role', 'dialog');
    r.setAttribute('aria-modal', 'true');
    r.setAttribute('aria-labelledby', 'tourT');
    r.innerHTML =
      '<div class="tour-block"></div><div class="tour-hole"></div>' +
      '<div class="tour-pop" tabindex="-1"><i class="tour-arrow"></i>' +
      '<div class="tour-top"><span class="tour-n"></span><button type="button" class="tour-x" aria-label="Sair do tour">✕</button></div>' +
      '<h3 id="tourT"></h3><div class="tour-d"></div>' +
      '<div class="tour-bar"><i></i></div>' +
      '<div class="tour-nav"><button type="button" class="tour-skip">Pular tour</button><span></span>' +
      '<button type="button" class="tour-prev">Voltar</button><button type="button" class="tour-next">Próximo</button></div></div>';
    document.body.appendChild(r);
    this.root = r;
    this.hole = r.querySelector('.tour-hole');
    this.pop = r.querySelector('.tour-pop');
    this.arrow = r.querySelector('.tour-arrow');
    r.querySelector('.tour-x').onclick = () => this.end();
    r.querySelector('.tour-skip').onclick = () => this.end();
    r.querySelector('.tour-prev').onclick = () => this.show(this.i - 1);
    r.querySelector('.tour-next').onclick = () => (this.i < this.steps.length - 1 ? this.show(this.i + 1) : this.end());
  };

  CVTour.prototype.start = function (at) {
    if (!this.root) this.build();
    this.lastFocus = document.activeElement;
    this.root.hidden = false;
    document.body.classList.add('touring');
    window.addEventListener('resize', this._pos);
    window.addEventListener('scroll', this._pos, true);
    document.addEventListener('keydown', this._key, true);
    this.show(at || 0);
  };

  CVTour.prototype.end = function () {
    if (!this.root || this.root.hidden) return;
    this.root.hidden = true;
    document.body.classList.remove('touring');
    window.removeEventListener('resize', this._pos);
    window.removeEventListener('scroll', this._pos, true);
    document.removeEventListener('keydown', this._key, true);
    if (this.lastFocus && this.lastFocus.focus) this.lastFocus.focus();
    this.onEnd();
  };

  CVTour.prototype.key = function (e) {
    if (e.key === 'Escape') { this.end(); }
    else if (e.key === 'ArrowRight' || (e.key === 'Enter' && !/^(BUTTON|A)$/.test(e.target.tagName))) {
      this.i < this.steps.length - 1 ? this.show(this.i + 1) : this.end();
    }
    else if (e.key === 'ArrowLeft') { if (this.i > 0) this.show(this.i - 1); }
    else if (e.key === 'Tab') {
      /* janela modal: o Tab circula só entre os botões do balão */
      const f = [...this.pop.querySelectorAll('button')].filter(b => !b.hidden && b.offsetParent !== null);
      if (!f.length) return;
      const k = f.indexOf(document.activeElement);
      const to = e.shiftKey ? (k <= 0 ? f.length - 1 : k - 1) : (k < 0 || k === f.length - 1 ? 0 : k + 1);
      f[to].focus();
    }
    else return;
    e.preventDefault();
    e.stopPropagation();
  };

  CVTour.prototype.target = function () {
    const s = this.steps[this.i];
    const el = s && s.el ? s.el() : null;
    if (!el) return null;
    const r = el.getBoundingClientRect();
    return r.width && r.height ? el : null;
  };

  CVTour.prototype.show = function (i) {
    if (i < 0 || i >= this.steps.length) return;
    this.i = i;
    const s = this.steps[i], N = this.steps.length;
    if (s.before) s.before();
    this.root.querySelector('.tour-n').textContent = (i + 1) + ' de ' + N;
    this.root.querySelector('#tourT').textContent = s.t;
    this.root.querySelector('.tour-d').innerHTML = s.d;
    this.root.querySelector('.tour-bar i').style.width = ((i + 1) / N * 100) + '%';
    this.root.querySelector('.tour-prev').hidden = i === 0;
    this.root.querySelector('.tour-skip').hidden = i === N - 1;
    this.root.querySelector('.tour-next').textContent = i === N - 1 ? (s.last || 'Começar') : 'Próximo';
    /* Espera o layout do "before" assentar, rola até o alvo e só então posiciona. */
    requestAnimationFrame(() => {
      const el = this.target();
      if (el) {
        /* Alvo alto (diagrama no celular): encosta no topo, abaixo da barra, e o balão vai para baixo. */
        const r = el.getBoundingClientRect(), vh = window.innerHeight;
        if (r.height > vh * 0.5 && getComputedStyle(el).position !== 'fixed' && !el.closest('.bar')) window.scrollBy(0, r.top - 72);
        else el.scrollIntoView({ block: 'center', inline: 'nearest' });
      }
      requestAnimationFrame(() => { this.position(); this.pop.focus({ preventScroll: true }); });
    });
  };

  CVTour.prototype.position = function () {
    if (!this.root || this.root.hidden) return;
    const vw = window.innerWidth, vh = window.innerHeight, pad = 8, gap = 14;
    const el = this.target();
    const P = this.pop, A = this.arrow;
    P.style.maxWidth = Math.min(360, vw - 24) + 'px';
    const pw = P.offsetWidth, ph = P.offsetHeight;
    A.className = 'tour-arrow';

    if (!el) {
      Object.assign(this.hole.style, { transform: `translate(${vw / 2}px, ${vh / 2}px)`, width: '0px', height: '0px' });
      this.hole.classList.add('none');
      P.style.transform = `translate(${Math.round((vw - pw) / 2)}px, ${Math.round((vh - ph) / 2)}px)`;
      A.hidden = true;
      return;
    }
    this.hole.classList.remove('none');
    A.hidden = false;

    /* Recorte: só a parte do elemento que está na tela, com folga. */
    const r = el.getBoundingClientRect();
    const top = Math.max(r.top - pad, 4), bot = Math.min(r.bottom + pad, vh - 4);
    const left = Math.max(r.left - pad, 4), right = Math.min(r.right + pad, vw - 4);
    /* posição por transform: mover o recorte não conta como salto de layout (CLS) */
    Object.assign(this.hole.style, { transform: `translate(${left}px, ${top}px)`, width: (right - left) + 'px', height: Math.max(bot - top, 0) + 'px' });

    const cx = (left + right) / 2, cy = (top + bot) / 2;
    const fits = {
      bottom: vh - bot - gap >= ph + 8,
      top: top - gap >= ph + 8,
      right: vw - right - gap >= pw + 8,
      left: left - gap >= pw + 8
    };
    const side = fits.bottom ? 'bottom' : fits.top ? 'top' : fits.right ? 'right' : fits.left ? 'left' : 'inside';
    const clampX = x => Math.max(12, Math.min(vw - pw - 12, x));
    const clampY = y => Math.max(12, Math.min(vh - ph - 12, y));
    let x, y;
    if (side === 'bottom') { x = clampX(cx - pw / 2); y = bot + gap; }
    else if (side === 'top') { x = clampX(cx - pw / 2); y = top - gap - ph; }
    else if (side === 'right') { x = right + gap; y = clampY(cy - ph / 2); }
    else if (side === 'left') { x = left - gap - pw; y = clampY(cy - ph / 2); }
    else { x = clampX(cx - pw / 2); y = vh - ph - 12; }
    P.style.transform = `translate(${Math.round(x)}px, ${Math.round(y)}px)`;

    if (side === 'inside') { A.hidden = true; return; }
    A.classList.add('at-' + side);
    if (side === 'bottom' || side === 'top') A.style.left = Math.max(18, Math.min(pw - 18, cx - x)) + 'px', A.style.top = '';
    else A.style.top = Math.max(18, Math.min(ph - 18, cy - y)) + 'px', A.style.left = '';
  };

  window.CVTour = CVTour;
})();
