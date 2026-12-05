/* Cyber Visual — js/dialog.js
   Avisos e confirmações no visual do site, no lugar do alert()/confirm() do navegador.
   CVDlg.alert(texto, {title}) e CVDlg.confirm(texto, {title, ok, cancel, danger}) devolvem uma Promise
   (confirm resolve true/false). Esc ou "Cancelar" fecham como "não".
   CVDlg.prompt(texto, {title, label, value, ok, min, max, err}) pede um texto e resolve com ele (ou null). */
(function () {
  'use strict';
  let dlg = null, pending = null;
  function el() {
    if (dlg) return dlg;
    dlg = document.createElement('dialog');
    dlg.className = 'certdlg cvdlg';
    dlg.setAttribute('aria-labelledby', 'cvdlgT');
    dlg.setAttribute('aria-describedby', 'cvdlgM');
    dlg.innerHTML = '<div class="cvdlg-h"><span class="cvdlg-ic" aria-hidden="true"></span><h2 id="cvdlgT"></h2></div><p id="cvdlgM"></p>' +
      '<label class="cvdlg-l" for="cvdlgIn" hidden></label><input id="cvdlgIn" class="cvdlg-in" type="text" autocomplete="name" hidden><p class="cd-err" role="alert"></p>' +
      '<div class="cd-act"><button type="button" class="hb sm" data-r="0"></button><button type="button" class="hb sm pri" data-r="1"></button></div>';
    dlg.addEventListener('click', e => {
      const b = e.target.closest('[data-r]');
      if (b) b.dataset.r === '1' ? submit() : close(false);
      else if (e.target === dlg) close(false); /* clique fora da janela */
    });
    dlg.addEventListener('cancel', e => { e.preventDefault(); close(false); });
    dlg.addEventListener('keydown', e => { if (e.key === 'Enter' && e.target.id === 'cvdlgIn') { e.preventDefault(); submit(); } });
    document.body.appendChild(dlg);
    return dlg;
  }
  let ask = null; /* regras do prompt em aberto */
  function submit() {
    if (!ask) return close(true);
    const v = dlg.querySelector('#cvdlgIn').value.replace(/\s+/g, ' ').trim();
    if (v.length < (ask.min || 1) || v.length > (ask.max || 200)) { dlg.querySelector('.cd-err').textContent = ask.err || 'Preencha o campo.'; dlg.querySelector('#cvdlgIn').focus(); return; }
    close(v);
  }
  function close(v) {
    if (!pending) return;
    const p = pending; pending = null;
    dlg.close();
    p(v);
  }
  function open(msg, o, isConfirm, isPrompt) {
    const d = el();
    if (pending) close(isPrompt ? null : false);
    ask = isPrompt ? o : null;
    const inp = d.querySelector('#cvdlgIn'), lb = d.querySelector('.cvdlg-l');
    inp.hidden = lb.hidden = !isPrompt;
    lb.textContent = o.label || '';
    inp.value = o.value || '';
    if (o.max) inp.maxLength = o.max;
    d.querySelector('.cd-err').textContent = '';
    d.classList.toggle('danger', !!o.danger);
    d.classList.toggle('info', !isConfirm);
    d.querySelector('.cvdlg-ic').textContent = isPrompt ? '✎' : isConfirm ? (o.danger ? '!' : '?') : 'i';
    d.querySelector('h2').textContent = o.title || (isConfirm ? 'Confirmar' : 'Aviso');
    d.querySelector('p').textContent = msg;
    const [no, yes] = d.querySelectorAll('[data-r]');
    no.hidden = !isConfirm;
    no.textContent = o.cancel || 'Cancelar';
    yes.textContent = o.ok || (isConfirm ? 'Confirmar' : 'Entendi');
    const back = document.activeElement;
    d.showModal();
    (isPrompt ? inp : isConfirm && o.danger ? no : yes).focus();
    return new Promise(res => { pending = v => { if (back && back.focus) back.focus(); res(v); }; });
  }
  window.CVDlg = {
    alert: (msg, o = {}) => open(msg, o, false).then(() => undefined),
    confirm: (msg, o = {}) => open(msg, o, true),
    prompt: (msg, o = {}) => open(msg, o, true, true).then(v => (typeof v === 'string' ? v : null))
  };
})();
