/* Cyber Visual — js/labs.js
   Aba Labs: lista de laboratórios e a tela de cada lab (missões à esquerda, terminal à direita).
   O terminal usa js/shell.js. O progresso fica em cv-labs: { id: { k, done, hist } }; ao reabrir,
   os comandos salvos são executados de novo para reconstruir o estado da máquina.
   Endereços: #labs (lista) e #lab-<id> (um lab). */
(function () {
  'use strict';
  const $ = s => document.querySelector(s);
  const esc = s => String(s).replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
  const store = {
    get() { try { return JSON.parse(localStorage.getItem('cv-labs')) || {}; } catch (e) { return {}; } },
    set(v) { try { localStorage.setItem('cv-labs', JSON.stringify(v)); } catch (e) { /* sem storage */ } }
  };
  const LABS = () => window.LABS || [];
  const MODS = {
    linux: { ic: '🐧', t: 'Linux para segurança', d: 'O terminal que todo analista usa: navegar, ler logs, entender permissões e investigar processos. Cada lab é uma missão num servidor simulado, com comandos de verdade.' },
    blue: { ic: '🛡️', t: 'Blue team: investigação e resposta', d: 'O srv-web foi invadido. Descubra por onde o atacante entrou, cace a persistência que ele deixou, monte a linha do tempo com IOCs e faça a contenção. Base para o CySA+. Recomendado depois dos labs de Linux.' }
  };
  let API = null, root = null, cur = null; /* cur: { lab, sh, st, hints } */

  /* ---------- lista ---------- */
  function list() {
    const P = store.get();
    let h = `<div class="sph-head"><small>Laboratórios</small><h1>Mão no terminal</h1><p>Missões práticas num servidor Linux simulado: você digita comandos de verdade, o terminal responde como um sistema real e cada missão ensina uma habilidade de segurança. Termine os labs para ganhar XP e flags. Funciona direto no navegador, sem instalar nada.</p></div>`;
    Object.entries(MODS).forEach(([m, M]) => {
      const ls = LABS().filter(l => l.mod === m).sort((a, b) => a.n - b.n);
      const nd = ls.filter(l => P[l.id] && P[l.id].done).length;
      h += `<section class="lb-mod"><div class="lb-mh"><div><h2>${M.ic} ${esc(M.t)}</h2><p>${esc(M.d)}</p></div><span class="lb-mc">${nd}/${ls.length} concluídos</span></div><div class="lb-grid">` +
        ls.map(l => {
          const p = P[l.id] || {}, k = p.done ? l.tasks.length : (p.k || 0);
          const st = p.done ? '<span class="lb-st ok">✓ Concluído</span>' : k ? `<span class="lb-st go">${k} de ${l.tasks.length} missões</span>` : '<span class="lb-st">Não iniciado</span>';
          return `<a class="lb-card${p.done ? ' done' : ''}" href="#lab-${l.id}"><div class="lb-top"><span class="lb-n">Lab ${l.n}</span>${st}</div><h3>${esc(l.title)}</h3><p>${esc(l.lede)}</p>` +
            `<div class="lb-cmds">${l.cmds.map(c => `<code>${esc(c)}</code>`).join('')}</div>` +
            `<div class="lb-meta"><span>⏱ ${l.min} min</span><span>● ${esc(l.lvl)}</span><span>${l.tasks.length} missões</span><span class="lb-xp">+${l.tasks.filter(t => !t.flag).length * 10 + 50} XP</span></div>` +
            `<div class="pbar"><i style="width:${k / l.tasks.length * 100}%"></i></div></a>`;
        }).join('') + `</div></section>`;
    });
    h += `<section class="lb-mod soon"><div class="lb-mh"><div><h2>🗡️ Red team</h2><p>Próxima trilha: reconhecimento, enumeração e escalada de privilégio do lado do ataque, sempre em ambiente simulado e com ética.</p></div><span class="lb-mc">em breve</span></div></section>`;
    root.innerHTML = h;
  }

  /* ---------- um lab ---------- */
  function open(id) {
    const lab = LABS().find(l => l.id === id);
    if (!lab) return list();
    const P = store.get(), p = P[id] || { k: 0, hist: [] };
    const sh = new CVShell(JSON.parse(JSON.stringify(lab.cfg)));
    (p.hist || []).forEach(line => { if (!/^(submit|flag)\b/.test(line)) sh.exec(line); });
    sh.hist = (p.hist || []).slice();
    cur = { lab, sh, st: { k: p.done ? lab.tasks.length : (p.k || 0), done: !!p.done, hist: (p.hist || []).slice() }, hints: {} };
    const ix = LABS().filter(l => l.mod === lab.mod).sort((a, b) => a.n - b.n);
    const nx = ix[ix.findIndex(l => l.id === id) + 1];
    root.innerHTML =
      `<div class="lab-head"><a href="#labs" class="lab-back">← Labs</a><div><small>Lab ${lab.n} · ${esc(MODS[lab.mod].t)}</small><h1>${esc(lab.title)}</h1><p>${esc(lab.lede)}</p></div></div>` +
      `<div class="lab-grid"><aside class="lab-side" id="labSide"></aside>` +
      `<section class="lab-term" aria-label="Terminal simulado"><div class="lt-h"><span class="dots3"><i></i><i></i><i></i></span><b>${esc(lab.cfg.user)}@${esc(lab.cfg.host)}</b><span class="sim">simulado</span>` +
      `<button type="button" class="lt-b" data-lab="reset" title="Recomeçar o lab do zero">↺ recomeçar</button><button type="button" class="lt-b" data-lab="clear">limpar</button></div>` +
      `<div class="lt-out" id="ltOut" role="log" aria-live="polite"></div>` +
      `<label class="lt-in"><span class="lt-p" id="ltP"></span><input id="ltIn" type="text" autocomplete="off" autocapitalize="off" autocorrect="off" spellcheck="false" enterkeyhint="send" aria-label="Digite um comando"></label></section></div>` +
      (nx ? `<p class="lab-next">Próximo: <a href="#lab-${nx.id}">Lab ${nx.n}: ${esc(nx.title)} →</a></p>` : '');
    const inp = $('#ltIn');
    inp.addEventListener('keydown', onKey);
    $('#ltOut').addEventListener('click', () => { if (!getSelection().toString()) inp.focus(); });
    print(`<span class="t-d">Terminal simulado de um servidor Linux. Digite <b>help</b> para ver os comandos. Os erros aparecem em inglês, como num sistema real.</span>`);
    if (cur.st.hist.length) print(`<span class="t-d">Progresso restaurado: ${cur.st.hist.length === 1 ? '1 comando anterior foi refeito' : cur.st.hist.length + ' comandos anteriores foram refeitos'} nesta máquina.</span>`);
    prompt(); side();
    if (matchMedia('(min-width: 900px)').matches) inp.focus();
  }

  function side() {
    const { lab, st } = cur;
    const k = st.k, t = lab.tasks[k];
    let h = `<div class="lab-prog"><div class="pbar"><i style="width:${k / lab.tasks.length * 100}%"></i></div><span>${k} de ${lab.tasks.length} missões</span></div>`;
    if (st.done) {
      h += `<div class="lab-mis done"><small>Lab concluído 🎉</small><h2>Missão cumprida</h2><p>${lab.end}</p><div class="lab-acts"><a class="hb sm pri" href="#labs">Ver os labs</a><button type="button" class="hb sm" data-lab="reset">Refazer do zero</button></div></div>`;
    } else {
      const hn = cur.hints[k] || 0;
      h += `<div class="lab-mis" aria-live="polite"><small>Missão ${k + 1}${t.flag ? ' · flag' : ''}</small><h2>${esc(t.t)}</h2><p>${t.d}</p>` +
        (hn ? `<p class="lab-hint">💡 ${esc(t.hint)}</p>` : '') +
        (hn > 1 ? `<p class="lab-sol">Solução: <code>${esc([].concat(t.sol).join(' ; '))}</code> <button type="button" class="lt-b" data-lab="type">digitar</button></p>` : '') +
        `<div class="lab-acts">${hn < 2 ? `<button type="button" class="hb sm" data-lab="hint">${hn ? 'Mostrar a solução' : 'Pedir uma dica'}</button>` : ''}</div></div>`;
    }
    h += `<ol class="lab-tasks">${lab.tasks.map((x, i) => `<li class="${i < k || st.done ? 'ok' : i === k ? 'cur' : ''}"><i>${i < k || st.done ? '✓' : i + 1}</i>${esc(x.t)}</li>`).join('')}</ol>` +
      `<div class="lab-ref"><small>Comandos deste lab</small><div>${lab.cmds.map(c => `<button type="button" data-ins="${esc(c)}">${esc(c)}</button>`).join('')}</div></div>`;
    $('#labSide').innerHTML = h;
  }

  /* ---------- terminal ---------- */
  function print(html, cls) {
    const o = $('#ltOut'), d = document.createElement('div');
    d.className = 'lt-l' + (cls ? ' ' + cls : '');
    d.innerHTML = html;
    o.appendChild(d);
    o.scrollTop = o.scrollHeight;
  }
  const fmt = s => esc(s).replace(/\u0001([\s\S]*?)\u0002/g, '<span class="t-dir">$1</span>');
  function prompt() { $('#ltP').textContent = cur.sh.prompt(); }
  let hi = null;
  function onKey(e) {
    const inp = e.target;
    if (e.key === 'Enter') { const v = inp.value; inp.value = ''; hi = null; run(v); e.preventDefault(); }
    else if (e.key === 'ArrowUp' || e.key === 'ArrowDown') {
      const H = cur.st.hist; if (!H.length) return;
      hi = hi == null ? H.length : hi;
      hi = Math.max(0, Math.min(H.length, hi + (e.key === 'ArrowUp' ? -1 : 1)));
      inp.value = H[hi] || ''; e.preventDefault();
    } else if (e.key === 'Tab') { complete(inp); e.preventDefault(); }
    else if (e.key === 'l' && e.ctrlKey) { $('#ltOut').innerHTML = ''; e.preventDefault(); }
    e.stopPropagation();
  }
  /* Tab: completa o nome do comando (1ª palavra) ou de arquivo/pasta. */
  function complete(inp) {
    const v = inp.value, m = /(\S*)$/.exec(v), w = m[1], first = !/\s/.test(v.trim()) && !v.endsWith(' ');
    let opts;
    if (first) opts = Object.keys(CVShell.HELP).concat(['submit']).filter(c => c.startsWith(w)).map(c => c + ' ');
    else {
      const sl = w.lastIndexOf('/'), dir = sl >= 0 ? w.slice(0, sl + 1) : '', pre = w.slice(sl + 1);
      const n = cur.sh.node(dir || '.');
      if (!n || n.t !== 'd') return;
      opts = Object.keys(n.ch).filter(x => x.startsWith(pre) && (pre.startsWith('.') || !x.startsWith('.'))).map(x => dir + x + (n.ch[x].t === 'd' ? '/' : ' '));
    }
    if (!opts.length) return;
    let c = opts[0];
    opts.forEach(o => { let i = 0; while (i < c.length && c[i] === o[i]) i++; c = c.slice(0, i); });
    if (opts.length === 1 || c.length > w.length) inp.value = v.slice(0, v.length - w.length) + (opts.length === 1 ? opts[0] : c);
    else print(opts.map(o => esc(o.trim())).join('   '), 't-d');
  }

  function run(raw) {
    const line = raw.trim();
    print(`<span class="lt-p">${esc(cur.sh.prompt())}</span> ${esc(line)}`, 'lt-cmd');
    if (!line) return;
    const { lab, st } = cur;
    st.hist.push(line); st.hist = st.hist.slice(-300);
    let c;
    const fm = /^(submit|flag)\b\s*(.*)$/.exec(line);
    if (fm) {
      cur.sh.hist.push(line);
      const f = fm[2].trim();
      if (!f) { print('submit: informe a flag, por exemplo: submit CV{exemplo}', 't-r'); save(); return; }
      const t = lab.tasks[st.k];
      if (st.done) { print('Este lab já foi concluído. Use ↺ recomeçar para fazer de novo.', 't-d'); save(); return; }
      if (!t || !t.flag) { print('Ainda não é hora da flag: termine as missões anteriores.', 't-y'); save(); return; }
      c = { line, flag: /^cv\{/i.test(f) ? 'CV' + f.slice(2) : f, sh: cur.sh, ok: true, code: 0, out: '', err: '', argv: [] };
      if (!t.ok(c)) { print('✗ Flag incorreta. Confira o formato CV{...} e tente de novo.', 't-r'); save(); return; }
    } else {
      const r = cur.sh.exec(line);
      if (r.clear) $('#ltOut').innerHTML = '';
      if (r.out) print(fmt(r.out));
      if (r.err) print(fmt(r.err), 't-r');
      c = Object.assign(r, { sh: cur.sh, ok: r.code === 0 });
      prompt();
    }
    /* uma missão por vez, na ordem */
    const t = lab.tasks[st.k];
    let okNow = false;
    if (t && !st.done) { try { okNow = !!t.ok(c); } catch (e) { okNow = false; } }
    if (okNow) {
      const k = st.k;
      st.k++;
      print(`✓ Missão ${k + 1} concluída: ${esc(t.t)}`, 't-g');
      if (window.CVGame) {
        if (t.flag) { CVGame.award(`lab:${lab.id}:flag`, 50, 'Flag do lab ' + lab.n); CVGame.bump('flags'); }
        else CVGame.award(`lab:${lab.id}:${k}`, 10, 'Missão concluída');
      }
      if (st.k >= lab.tasks.length) {
        st.done = true;
        print(`🎉 Lab concluído! ${esc(lab.title)}`, 't-g');
      }
      cur.hints[st.k] = 0;
      save(); side();
      if (st.done && window.CVGame) CVGame.bump('labs');
      const side1 = $('#labSide'); if (side1 && !matchMedia('(min-width: 900px)').matches) side1.scrollIntoView({ block: 'nearest' });
    } else save();
  }
  function save() {
    const P = store.get();
    P[cur.lab.id] = { k: cur.st.k, done: cur.st.done, hist: cur.st.hist, at: Date.now() };
    store.set(P);
  }

  function onClick(e) {
    const ins = e.target.closest('[data-ins]');
    if (ins && cur) { const inp = $('#ltIn'); inp.value = ins.dataset.ins.replace(/^\|$/, '| ') + (ins.dataset.ins === '|' ? '' : ' '); inp.focus(); return; }
    const b = e.target.closest('[data-lab]');
    if (!b || !cur) return;
    const a = b.dataset.lab;
    if (a === 'clear') { $('#ltOut').innerHTML = ''; $('#ltIn').focus(); }
    else if (a === 'hint') { cur.hints[cur.st.k] = (cur.hints[cur.st.k] || 0) + 1; side(); }
    else if (a === 'type') { const t = cur.lab.tasks[cur.st.k]; const inp = $('#ltIn'); inp.value = [].concat(t.sol)[0]; inp.focus(); }
    else if (a === 'reset') {
      CVDlg.confirm('A máquina volta ao estado inicial e as missões recomeçam. O XP que você já ganhou continua.', { title: 'Recomeçar este lab?', ok: 'Recomeçar', danger: true }).then(y => {
        if (!y) return;
        const P = store.get(); delete P[cur.lab.id]; store.set(P);
        open(cur.lab.id);
      });
    }
  }

  window.CVLabs = {
    init(api) { API = api; root = $('#labs'); root.addEventListener('click', onClick); },
    show(id) { if (id) open(id); else { cur = null; list(); } },
    title(id) { const l = LABS().find(x => x.id === id); return l ? l.title : null; },
    has: id => LABS().some(l => l.id === id),
    list: () => LABS()
  };
  void API;
})();
