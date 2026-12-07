/* Cyber Visual — js/term.js
   Console simulado do analista. Não executa nada: cada passo da lição traz uma lista
   de comandos aceitos e a saída correspondente (step.term), mais alguns comandos gerais (lesson.termAll). */
(function () {
  'use strict';
  const esc = s => String(s).replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
  const fmt = s => esc(s).replace(/\[(r|g|y|c|v|d|b)\]([\s\S]*?)\[\/\]/g, '<span class="t-$1">$2</span>');
  const norm = s => s.trim().replace(/\s+/g, ' ').toLowerCase();
  const PROMPT = 'analista@soc:~$';

  function Term(root) {
    this.root = root;
    root.innerHTML =
      '<div class="th"><span class="dots3"><i></i><i></i><i></i></span><b>Console do analista</b><span class="sim">simulado</span><button type="button" class="tclr">limpar</button></div>' +
      '<div class="tnote">Exemplo para estudo: as respostas vêm do cenário da lição, não de um sistema real.</div>' +
      '<div class="tch"></div><div class="tout" role="log" aria-live="polite" aria-label="Saída do console" tabindex="0"></div>' +
      `<label class="tin"><span class="tp">${PROMPT}</span><input type="text" autocomplete="off" autocapitalize="off" spellcheck="false" aria-label="Digite um comando"></label>`;
    this.out = root.querySelector('.tout');
    this.ch = root.querySelector('.tch');
    this.inp = root.querySelector('input');
    this.hist = []; this.hi = 0;
    root.querySelector('.tclr').onclick = () => { this.out.innerHTML = ''; };
    this.inp.addEventListener('keydown', e => {
      if (e.key === 'Enter') { const v = this.inp.value; this.inp.value = ''; this.run(v); }
      else if (e.key === 'ArrowUp' && this.hist.length) { this.hi = Math.max(0, this.hi - 1); this.inp.value = this.hist[this.hi]; e.preventDefault(); }
      else if (e.key === 'ArrowDown' && this.hist.length) { this.hi = Math.min(this.hist.length, this.hi + 1); this.inp.value = this.hist[this.hi] || ''; e.preventDefault(); }
      e.stopPropagation();
    });
    this.ch.addEventListener('click', e => { const b = e.target.closest('button'); if (b) this.type(b.dataset.c); });
  }

  Term.prototype.print = function (s, cls) {
    const d = document.createElement('div');
    d.className = 'to' + (cls ? ' ' + cls : '');
    d.innerHTML = fmt(s);
    this.out.appendChild(d);
    this.out.scrollTop = this.out.scrollHeight;
  };

  Term.prototype.reset = function (les) {
    this.les = les;
    this.out.innerHTML = '';
    this.print('[d]Console de estudo. Digite[/] [c]help[/] [d]ou clique numa sugestão acima.[/]');
  };

  Term.prototype.step = function (les, i, s) {
    this.s = s;
    this.print(`[d]── passo ${i + 1}: ${s.t} ──[/]`, 'sep');
    const chips = (s.term && s.term.chips) || [];
    this.ch.innerHTML = chips.length ? '<span>Tente:</span>' + chips.map(c => `<button type="button" data-c="${esc(c)}">${esc(c)}</button>`).join('') : '';
  };

  Term.prototype.find = function (cmd) {
    const list = ((this.s && this.s.term && this.s.term.cmds) || []).concat((this.les && this.les.termAll) || []);
    for (const [p, o] of list) if (p instanceof RegExp ? p.test(cmd) : norm(p) === cmd) return o;
    return null;
  };

  Term.prototype.run = function (raw) {
    const cmd = norm(raw);
    if (!cmd) return;
    this.hist.push(raw.trim()); this.hi = this.hist.length;
    const echo = document.createElement('div');
    echo.className = 'tl';
    echo.innerHTML = `<span class="tp">${PROMPT}</span> ${esc(raw.trim())}`;
    this.out.appendChild(echo);
    if (cmd === 'clear') { this.out.innerHTML = ''; return; }
    if (cmd === 'help') {
      const chips = (this.s && this.s.term && this.s.term.chips) || [];
      this.print('Comandos que funcionam neste passo:\n' + chips.filter(c => c !== 'help').map(c => '  [c]' + c + '[/]').join('\n') + '\n  [c]whoami[/], [c]date[/], [c]clear[/]');
      return;
    }
    const o = this.find(cmd);
    this.print(o != null ? o : `[r]${cmd.split(' ')[0]}: não disponível neste passo.[/] [d]Digite help para ver o que dá para testar aqui.[/]`);
  };

  /* Digita o comando com um efeito curto e executa (usado pelos chips e pelo botão ▶ do passo). */
  Term.prototype.type = function (cmd) {
    if (this.typing) return;
    this.typing = true;
    let i = 0;
    this.inp.value = '';
    const t = setInterval(() => {
      this.inp.value = cmd.slice(0, ++i);
      if (i >= cmd.length) { clearInterval(t); setTimeout(() => { this.inp.value = ''; this.typing = false; this.run(cmd); }, 120); }
    }, 14);
  };

  window.CVTerm = Term;
})();
