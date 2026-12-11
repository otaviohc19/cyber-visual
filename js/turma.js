/* Cyber Visual — js/turma.js
   Ranking do time ("turma"): alguém cria a turma e compartilha o código (ABCD-EFGH); cada pessoa
   entra com um apelido e o site envia só XP, nível, lições e labs concluídos e a sequência de dias.
   O servidor (functions/api/[[path]].js, banco D1) devolve o ranking. Neste navegador fica cv-turma:
   { codigo, nome, apelido, id, token } — o token é a "senha" desta pessoa para atualizar ou sair.
   Rotas: #turma e #turma-ABCD-EFGH (abre já com o código preenchido, para o link de convite). */
(function () {
  'use strict';
  const esc = s => String(s == null ? '' : s).replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
  const KEY = 'cv-turma';
  const get = () => { try { return JSON.parse(localStorage.getItem(KEY)) || null; } catch (e) { return null; } };
  const put = v => { try { if (v) localStorage.setItem(KEY, JSON.stringify(v)); else localStorage.removeItem(KEY); } catch (e) { /* sem storage */ } };
  const site = () => location.origin + location.pathname;
  let dlg = null, last = null;

  async function api(method, url, body, token) {
    const h = {};
    if (body) h['content-type'] = 'application/json';
    if (token) h['x-cv-token'] = token;
    let r;
    try { r = await fetch(url, { method, headers: h, body: body ? JSON.stringify(body) : undefined }); }
    catch (e) { throw new Error(navigator.onLine === false ? 'Você está sem internet.' : 'Não foi possível falar com o servidor.'); }
    const j = await r.json().catch(() => ({}));
    if (!r.ok) { const er = new Error(j.erro || 'O ranking não está disponível agora.'); er.status = r.status; throw er; }
    return j;
  }
  function meus() {
    const G = window.CVGame;
    if (!G) return { xp: 0, nivel: 1, licoes: 0, labs: 0, seq: 0 };
    const s = G.stats ? G.stats() : {};
    return { xp: G.xp, nivel: G.level(G.xp).n, licoes: s.les || 0, labs: s.labs || 0, seq: G.streak().cur };
  }
  async function sync() {
    const me = get();
    if (!me) return null;
    try {
      await api('PUT', '/api/turma/' + me.codigo + '/eu', Object.assign({ apelido: me.apelido }, meus()), me.token);
      return true;
    } catch (e) {
      /* a turma ou o registro sumiram do servidor: esquece aqui também */
      if (e.status === 404) put(null);
      return false;
    }
  }
  let tmr = null;
  document.addEventListener('cv-xp', () => { if (!get()) return; clearTimeout(tmr); tmr = setTimeout(sync, 4000); });
  window.addEventListener('load', () => { if (get()) setTimeout(sync, 3000); });

  /* ---------- janela ---------- */
  function shell() {
    if (dlg) return dlg;
    dlg = document.createElement('dialog');
    dlg.className = 'fcdlg xpdlg tmdlg';
    dlg.setAttribute('aria-labelledby', 'tmT');
    document.body.appendChild(dlg);
    dlg.addEventListener('click', e => {
      if (e.target === dlg || e.target.closest('[data-tmx]')) return dlg.close();
      const a = e.target.closest('[data-tm]');
      if (a) act(a.dataset.tm, a);
    });
    dlg.addEventListener('submit', e => { e.preventDefault(); act(e.target.dataset.tm, e.target); });
    dlg.addEventListener('close', () => {
      if (location.hash.startsWith('#turma')) history.replaceState(null, '', location.pathname + location.search);
      if (dlg._back && dlg._back.isConnected) dlg._back.focus();
      dlg._back = null;
    });
    return dlg;
  }
  const head = (t, sub) => `<div class="fc-h"><div><small>${esc(sub)}</small><h2 id="tmT">${esc(t)}</h2></div><button type="button" class="fc-x" data-tmx aria-label="Fechar">✕</button></div>`;
  const nota = '<p class="xp-note">O ranking mostra só o apelido que você escolher e os números do seu progresso (XP, nível, lições, labs e dias seguidos). Nada de nome completo, e-mail ou login. Ao sair da turma, seu registro é apagado do servidor.</p>';

  function telaEntrar(codigo, msg) {
    const d = shell();
    d.innerHTML = head('Ranking do time', 'Turma') +
      `<p class="tm-intro">Estude junto com o seu time: crie uma turma, compartilhe o código e acompanhe quem está avançando. Cada pessoa escolhe um apelido.</p>` +
      (msg ? `<p class="tm-err" role="alert">${esc(msg)}</p>` : '') +
      `<div class="tm-cols">` +
      `<form class="tm-box" data-tm="entrar"><h3>Entrar numa turma</h3>` +
      `<label for="tmC">Código da turma</label><input id="tmC" name="codigo" required autocomplete="off" autocapitalize="characters" spellcheck="false" placeholder="ABCD-EFGH" pattern="[A-Za-z2-9]{4}-?[A-Za-z2-9]{4}" value="${esc(codigo || '')}">` +
      `<label for="tmA">Seu apelido</label><input id="tmA" name="apelido" required maxlength="24" autocomplete="nickname" placeholder="ex.: Ana do suporte">` +
      `<button type="submit" class="hb sm pri">Entrar</button></form>` +
      `<form class="tm-box" data-tm="criar"><h3>Criar uma turma</h3>` +
      `<label for="tmN">Nome da turma</label><input id="tmN" name="nome" required maxlength="40" placeholder="ex.: Time de suporte">` +
      `<label for="tmA2">Seu apelido</label><input id="tmA2" name="apelido" required maxlength="24" autocomplete="nickname">` +
      `<button type="submit" class="hb sm">Criar e entrar</button></form>` +
      `</div>` + nota;
    return d;
  }

  function linha(m, i, euId) {
    const eu = m.id === euId;
    const med = ['🥇', '🥈', '🥉'][i] || String(i + 1);
    return `<tr${eu ? ' class="tm-eu"' : ''}><td class="tm-pos">${med}</td><th scope="row">${esc(m.apelido)}${eu ? ' <small>(você)</small>' : ''}</th>` +
      `<td>${m.nivel}</td><td><b>${m.xp}</b></td><td>${m.licoes}</td><td>${m.labs}</td><td>${m.seq ? '🔥 ' + m.seq : '–'}</td></tr>`;
  }

  async function telaRanking(msg) {
    const me = get(), d = shell();
    d.innerHTML = head(me.nome || 'Turma', 'Ranking do time') + '<p class="tm-load" role="status">Carregando o ranking…</p>';
    let t;
    try {
      await sync();
      if (!get()) return telaEntrar('', 'Você não está mais nessa turma. Entre de novo com o código.');
      t = await api('GET', '/api/turma/' + me.codigo);
    } catch (e) {
      d.innerHTML = head(me.nome || 'Turma', 'Ranking do time') + `<p class="tm-err" role="alert">${esc(e.message)}</p>` +
        `<div class="lab-acts"><button type="button" class="hb sm" data-tm="ver">Tentar de novo</button></div>` + nota;
      return;
    }
    if (t.nome !== me.nome) put(Object.assign(me, { nome: t.nome }));
    last = t;
    const link = site() + '#turma-' + me.codigo;
    d.innerHTML = head(t.nome, 'Ranking do time') +
      (msg ? `<p class="tm-ok" role="status">${esc(msg)}</p>` : '') +
      `<div class="tm-code"><span>Código da turma <b>${esc(me.codigo)}</b></span>` +
      `<button type="button" class="hb sm" data-tm="copiar" data-v="${esc(link)}">🔗 Copiar convite</button></div>` +
      `<div class="tm-tw"><table class="tm-t"><caption class="sr-only">Ranking da turma ${esc(t.nome)}, ordenado por XP</caption>` +
      `<thead><tr><th scope="col"><span class="sr-only">Posição</span>#</th><th scope="col">Apelido</th><th scope="col">Nível</th><th scope="col">XP</th><th scope="col">Lições</th><th scope="col">Labs</th><th scope="col">Sequência</th></tr></thead>` +
      `<tbody>${t.membros.map((m, i) => linha(m, i, me.id)).join('') || '<tr><td colspan="7">Ninguém ainda.</td></tr>'}</tbody></table></div>` +
      `<p class="tm-sub">${t.membros.length} ${t.membros.length === 1 ? 'pessoa' : 'pessoas'} · o seu progresso é enviado sozinho quando você ganha XP. Os números vêm do navegador de cada um: é um ranking para motivar, não uma prova.</p>` +
      `<div class="lab-acts"><button type="button" class="hb sm" data-tm="ver">↻ Atualizar</button><button type="button" class="hb sm" data-tm="apelido">✎ Mudar apelido</button><button type="button" class="hb sm tm-sair" data-tm="sair">Sair da turma</button></div>` + nota;
  }

  async function act(a, el) {
    const me = get();
    const busy = on => { const b = el && (el.tagName === 'FORM' ? el.querySelector('button[type=submit]') : el); if (b) b.disabled = on; };
    try {
      if (a === 'entrar' || a === 'criar') {
        const f = new FormData(el), apelido = String(f.get('apelido') || '').trim();
        busy(true);
        let codigo, nome;
        if (a === 'criar') { const r = await api('POST', '/api/turma', { nome: String(f.get('nome') || '').trim() }); codigo = r.codigo; nome = r.nome; }
        else {
          codigo = String(f.get('codigo') || '').toUpperCase().replace(/[^A-Z2-9]/g, '');
          codigo = codigo.slice(0, 4) + '-' + codigo.slice(4, 8);
          nome = (await api('GET', '/api/turma/' + codigo)).nome;
        }
        const r = await api('PUT', '/api/turma/' + codigo + '/eu', Object.assign({ apelido }, meus()));
        put({ codigo, nome, apelido, id: r.id, token: r.token });
        return telaRanking(a === 'criar' ? 'Turma criada! Copie o convite e mande para o time.' : 'Você entrou na turma.');
      }
      if (a === 'ver') return telaRanking();
      if (a === 'copiar') {
        const v = el.dataset.v;
        try { await navigator.clipboard.writeText(v); el.textContent = '✓ Convite copiado'; }
        catch (e) { window.prompt('Copie o convite:', v); }
        return;
      }
      if (a === 'apelido') {
        const v = window.CVDlg ? await CVDlg.prompt('Como você quer aparecer no ranking?', { title: 'Mudar apelido', label: 'Apelido', value: me.apelido, min: 1, max: 24, ok: 'Salvar' }) : window.prompt('Novo apelido', me.apelido);
        if (!v || !v.trim()) return;
        put(Object.assign(me, { apelido: v.trim().slice(0, 24) }));
        return telaRanking('Apelido atualizado.');
      }
      if (a === 'sair') {
        const ok = window.CVDlg ? await CVDlg.confirm('Seu apelido e seus números são apagados do ranking. Para voltar, é só entrar de novo com o código.', { title: 'Sair da turma?', ok: 'Sair', danger: true }) : window.confirm('Sair da turma?');
        if (!ok) return;
        busy(true);
        try { await api('DELETE', '/api/turma/' + me.codigo + '/eu', null, me.token); } catch (e) { if (e.status !== 404) throw e; }
        put(null);
        return telaEntrar('', '');
      }
    } catch (e) {
      busy(false);
      if (a === 'entrar' || a === 'criar') {
        let p = el.querySelector('.tm-err');
        if (!p) { p = document.createElement('p'); p.className = 'tm-err'; p.setAttribute('role', 'alert'); el.appendChild(p); }
        p.textContent = e.message;
      } else telaRanking(e.message);
    }
  }

  function open(back, codigo) {
    const d = shell();
    if (!d.open) d._back = back || document.activeElement;
    if (get()) telaRanking(); else telaEntrar(codigo ? codigo.toUpperCase() : '');
    if (!d.open) d.showModal();
    const f = d.querySelector(codigo ? '#tmA' : '#tmC') || d.querySelector('[data-tmx]');
    if (f) f.focus();
  }

  window.CVTurma = { open, sync, nome: () => (get() || {}).nome || '' };
})();
