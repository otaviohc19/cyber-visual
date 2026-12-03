/* Cyber Visual — js/dialog.js
   Avisos e confirmações no visual do site, no lugar do alert()/confirm() do navegador.
   CVDlg.alert(texto, {title}) e CVDlg.confirm(texto, {title, ok, cancel, danger}) devolvem uma Promise
   (confirm resolve true/false). Esc ou "Cancelar" fecham como "não". */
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
      '<div class="cd-act"><button type="button" class="hb sm" data-r="0"></button><button type="button" class="hb sm pri" data-r="1"></button></div>';
    dlg.addEventListener('click', e => {
      const b = e.target.closest('[data-r]');
      if (b) close(b.dataset.r === '1');
      else if (e.target === dlg) close(false); /* clique fora da janela */
    });
    dlg.addEventListener('cancel', e => { e.preventDefault(); close(false); });
    document.body.appendChild(dlg);
    return dlg;
  }
  function close(v) {
    if (!pending) return;
    const p = pending; pending = null;
    dlg.close();
    p(v);
  }
  function open(msg, o, isConfirm) {
    const d = el();
    if (pending) close(false);
    d.classList.toggle('danger', !!o.danger);
    d.classList.toggle('info', !isConfirm);
    d.querySelector('.cvdlg-ic').textContent = isConfirm ? (o.danger ? '!' : '?') : 'i';
    d.querySelector('h2').textContent = o.title || (isConfirm ? 'Confirmar' : 'Aviso');
    d.querySelector('p').textContent = msg;
    const [no, yes] = d.querySelectorAll('[data-r]');
    no.hidden = !isConfirm;
    no.textContent = o.cancel || 'Cancelar';
    yes.textContent = o.ok || (isConfirm ? 'Confirmar' : 'Entendi');
    const back = document.activeElement;
    d.showModal();
    (isConfirm && o.danger ? no : yes).focus();
    return new Promise(res => { pending = v => { if (back && back.focus) back.focus(); res(v); }; });
  }
  window.CVDlg = {
    alert: (msg, o = {}) => open(msg, o, false).then(() => undefined),
    confirm: (msg, o = {}) => open(msg, o, true)
  };
})();
