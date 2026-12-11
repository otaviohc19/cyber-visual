/* Cyber Visual — js/feedback.js
   "Ficou claro?" no fim de cada lição e em cada lab: 👍/👎 e, se quiser, um comentário.
   Vai para /api/feedback (functions/api/[[path]].js), anônimo: sem nome, e-mail ou login.
   Lembra neste navegador o que já foi enviado, para não perguntar de novo.
   Uso: CVFeedback.html(tipo, id, rotulo) devolve o bloco; os cliques são tratados aqui mesmo. */
(function () {
  'use strict';
  const esc = s => String(s).replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
  const KEY = 'cv-fb';
  const sent = () => { try { return JSON.parse(localStorage.getItem(KEY)) || {}; } catch (e) { return {}; } };
  const mark = k => { try { const s = sent(); s[k] = Date.now(); localStorage.setItem(KEY, JSON.stringify(s)); } catch (e) { /* sem storage */ } };

  function html(tipo, id, rotulo) {
    const k = tipo + ':' + id;
    if (sent()[k]) return `<div class="fb fb-done" data-fb="${esc(k)}"><p role="status">Obrigado pelo retorno sobre ${esc(rotulo)}! 💙</p></div>`;
    return `<div class="fb" data-fb="${esc(k)}">` +
      `<p class="fb-q" id="fbq-${esc(id)}">${esc(rotulo.charAt(0).toUpperCase() + rotulo.slice(1))} ficou claro?</p>` +
      `<div class="fb-b" role="group" aria-labelledby="fbq-${esc(id)}">` +
      `<button type="button" class="hb sm" data-fbok="1" aria-pressed="false">👍 <span>Sim</span></button>` +
      `<button type="button" class="hb sm" data-fbok="0" aria-pressed="false">👎 <span>Não muito</span></button>` +
      `<button type="button" class="hb sm fb-c" data-fbok="">💬 <span>Comentar</span></button></div>` +
      `<form class="fb-f" hidden>` +
      `<label for="fbm-${esc(id)}">O que faltou, o que confundiu ou o que você gostou? <small>(opcional, anônimo)</small></label>` +
      `<textarea id="fbm-${esc(id)}" maxlength="1000" rows="3"></textarea>` +
      `<input type="text" name="site" tabindex="-1" autocomplete="off" class="fb-hp" aria-hidden="true">` +
      `<div class="fb-a"><button type="submit" class="hb sm pri">Enviar</button><small class="fb-s" role="status"></small></div>` +
      `<p class="fb-n">Não escreva dados pessoais. O comentário vai sem seu nome para o autor do curso.</p>` +
      `</form></div>`;
  }

  async function send(box, ok, msg, hp) {
    const [tipo, id] = box.dataset.fb.split(':');
    const st = box.querySelector('.fb-s');
    if (st) st.textContent = 'Enviando…';
    try {
      const r = await fetch('/api/feedback', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ tipo, id, ok, msg, site: hp || undefined }) });
      if (!r.ok) throw new Error((await r.json().catch(() => ({}))).erro || 'falhou');
      mark(box.dataset.fb);
      box.classList.add('fb-done');
      box.innerHTML = '<p role="status">Obrigado pelo retorno! Ele ajuda a melhorar o curso. 💙</p>';
    } catch (e) {
      if (st) st.textContent = 'Não deu para enviar agora' + (navigator.onLine === false ? ' (você está sem internet)' : '') + '. Tente de novo mais tarde.';
    }
  }

  document.addEventListener('click', e => {
    const b = e.target.closest('[data-fbok]');
    if (!b) return;
    const box = b.closest('.fb'), f = box.querySelector('.fb-f');
    box.querySelectorAll('[data-fbok]').forEach(x => x.setAttribute('aria-pressed', String(x === b && x.dataset.fbok !== '')));
    box.dataset.ok = b.dataset.fbok;
    f.hidden = false;
    const q = f.querySelector('label');
    if (b.dataset.fbok === '1') q.firstChild.textContent = 'Quer contar o que mais ajudou? ';
    else if (b.dataset.fbok === '0') q.firstChild.textContent = 'O que ficou confuso ou faltou? ';
    f.querySelector('textarea').focus();
  });
  document.addEventListener('submit', e => {
    const f = e.target.closest('.fb-f');
    if (!f) return;
    e.preventDefault();
    const box = f.closest('.fb'), msg = f.querySelector('textarea').value.trim();
    const ok = box.dataset.ok === '1' ? true : box.dataset.ok === '0' ? false : null;
    if (ok == null && !msg) { f.querySelector('.fb-s').textContent = 'Escreva um comentário ou escolha 👍 ou 👎.'; return; }
    send(box, ok, msg, f.querySelector('.fb-hp').value);
  });

  window.CVFeedback = { html };
})();
