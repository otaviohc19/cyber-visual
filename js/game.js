/* Cyber Visual — js/game.js
   Gamificação, salva só neste navegador (cv-game):
   - XP por atividade (lição, simulado, caderno de erros, flashcards, labs, certificado), cada uma
     com uma chave única para não contar duas vezes;
   - níveis com nomes de carreira; sequência de dias seguidos de estudo; conquistas.
   Os outros módulos chamam CVGame.award(chave, xp, motivo) e CVGame.bump(contador). */
(function () {
  'use strict';
  const esc = s => String(s).replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
  const load = () => { try { return JSON.parse(localStorage.getItem('cv-game')) || null; } catch (e) { return null; } };
  const save = () => { try { localStorage.setItem('cv-game', JSON.stringify(G)); } catch (e) { /* sem storage */ } };
  const today = () => { const d = new Date(); return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`; };
  const dayNum = s => Math.round(new Date(s + 'T12:00:00').getTime() / 864e5);

  let API = null;
  let G = load() || { xp: 0, keys: {}, days: [], badges: {}, c: {} };

  /* ---------- níveis ---------- */
  const LV = [
    [0, 'Curioso(a)'], [100, 'Aprendiz'], [250, 'Estagiário(a) de segurança'], [450, 'Analista júnior'], [700, 'Analista'],
    [1000, 'Analista pleno'], [1400, 'Analista sênior'], [1900, 'Caçador(a) de ameaças'], [2500, 'Especialista'],
    [3200, 'Arquiteto(a) de segurança'], [4000, 'Líder de SOC'], [5000, 'Lenda da segurança']
  ];
  function level(xp) {
    let i = 0;
    while (i + 1 < LV.length && xp >= LV[i + 1][0]) i++;
    const cur = LV[i][0], nx = LV[i + 1] ? LV[i + 1][0] : null;
    return { n: i + 1, name: LV[i][1], cur, next: nx, pct: nx ? Math.round((xp - cur) / (nx - cur) * 100) : 100 };
  }

  /* ---------- sequência de dias ---------- */
  function streak() {
    const ds = [...new Set(G.days)].map(dayNum).sort((a, b) => a - b);
    let best = 0, run = 0, prev = null;
    ds.forEach(d => { run = prev != null && d === prev + 1 ? run + 1 : 1; best = Math.max(best, run); prev = d; });
    const t = dayNum(today());
    const last = ds[ds.length - 1];
    const cur = last === t || last === t - 1 ? run : 0;
    return { cur, best, today: last === t };
  }

  /* ---------- conquistas ---------- */
  function stats() {
    const done = API ? API.done : {};
    const ready = API ? API.all.filter(l => l.ready) : [];
    const hist = (() => { try { return JSON.parse(localStorage.getItem('cv-quizHist')) || []; } catch (e) { return []; } })();
    const labs = (() => { try { return JSON.parse(localStorage.getItem('cv-labs')) || {}; } catch (e) { return {}; } })();
    const L = window.LABS || [];
    const st = streak();
    const forms = (() => { try { return (JSON.parse(localStorage.getItem('cv-forms')) || {}).done || {}; } catch (e) { return {}; } })();
    return {
      forms,
      les: ready.filter(l => done[l.id]).length, total: ready.length,
      mod: API ? API.C.modules.some(m => { const ls = m.lessons.filter(l => API.LES[l.id]); return ls.length && ls.every(l => done[l.id]); }) : false,
      quiz: hist.length + (G.c.quiz || 0) > 0,
      q90: hist.some(h => h.n >= 20 && h.ok / h.n >= 0.9),
      prova: hist.some(h => h.n >= 20 && h.mode === 'prova'),
      labs: L.filter(l => labs[l.id] && labs[l.id].done).length,
      linux: L.filter(l => l.mod === 'linux').length,
      linuxDone: L.filter(l => l.mod === 'linux' && labs[l.id] && labs[l.id].done).length,
      blue: L.filter(l => l.mod === 'blue').length,
      blueDone: L.filter(l => l.mod === 'blue' && labs[l.id] && labs[l.id].done).length,
      weekly: L.filter(l => l.mod === 'desafio' && labs[l.id] && labs[l.id].done).length,
      red: L.filter(l => l.mod === 'red').length,
      redDone: L.filter(l => l.mod === 'red' && labs[l.id] && labs[l.id].done).length,
      flags: G.c.flags || 0, streak: st.best, revOut: G.c.revOut || 0, fcPerfect: G.c.fcPerfect || 0, certs: G.c.certs || 0,
      lvl: level(G.xp).n
    };
  }
  const BADGES = [
    ['licao-1', '📘', 'Primeira lição', 'Conclua uma lição.', s => s.les >= 1],
    ['licao-5', '📚', 'Pegando o ritmo', 'Conclua 5 lições.', s => s.les >= 5],
    ['modulo', '🧩', 'Módulo completo', 'Conclua todas as lições de um módulo.', s => s.mod],
    ['trilha', '🏁', 'Trilha completa', 'Conclua todas as lições do curso.', s => s.total && s.les >= s.total],
    ['simulado', '✍️', 'Primeiro simulado', 'Termine um simulado.', s => s.quiz],
    ['na-mosca', '🎯', 'Na mosca', 'Tire 90% ou mais num simulado de 20+ questões.', s => s.q90],
    ['pressao', '⏱️', 'Sob pressão', 'Termine um simulado no modo Prova com 20+ questões.', s => s.prova],
    ['lab-1', '💻', 'Primeiro lab', 'Conclua um laboratório.', s => s.labs >= 1],
    ['pinguim', '🐧', 'Pinguim de respeito', 'Conclua todos os labs de Linux.', s => s.linux && s.linuxDone >= s.linux],
    ['defensor', '🛡️', 'Defensor(a) do SOC', 'Conclua todos os labs de Blue team.', s => s.blue && s.blueDone >= s.blue],
    ['pentester', '🎯', 'Pentester ético', 'Conclua todos os labs de Red team.', s => s.red && s.redDone >= s.red],
    ['semanal', '🏆', 'Desafio da semana', 'Conclua um desafio da semana.', s => s.weekly >= 1],
    ['flag', '🚩', 'Primeira flag', 'Envie sua primeira flag num lab.', s => s.flags >= 1],
    ['dias-3', '🔥', 'Três dias seguidos', 'Estude 3 dias seguidos.', s => s.streak >= 3],
    ['dias-7', '🔥', 'Semana completa', 'Estude 7 dias seguidos.', s => s.streak >= 7],
    ['dias-30', '🌋', 'Um mês de disciplina', 'Estude 30 dias seguidos.', s => s.streak >= 30],
    ['caderno', '📒', 'Erro corrigido', 'Tire uma questão do caderno de erros acertando as revisões.', s => s.revOut >= 1],
    ['memoria', '🧠', 'Memória afiada', 'Termine uma rodada de 10+ flashcards sem errar nenhum.', s => s.fcPerfect >= 1],
    ['certificado', '🎓', 'Certificado', 'Gere um certificado de conclusão.', s => s.certs >= 1],
    /* uma conquista por formação concluída (todos os itens, projeto final e avaliação; js/formacoes.js) */
    ['form-fundamentos', '🧱', 'Base sólida', 'Conclua a formação Fundamentos de Cibersegurança.', s => !!s.forms.fundamentos],
    ['form-soc', '🛰️', 'Analista de SOC', 'Conclua a formação Analista de SOC (Blue team).', s => !!s.forms.soc],
    ['form-arquitetura', '🏛️', 'Arquiteto(a) de segurança', 'Conclua a formação Arquitetura e Governança.', s => !!s.forms.arquitetura],
    ['form-pentest', '🗝️', 'Pentest ético', 'Conclua a formação Pentest Ético.', s => !!s.forms.pentest],
    ['nivel-5', '⭐', 'Analista de verdade', 'Chegue ao nível 5.', s => s.lvl >= 5]
  ];
  function checkBadges(silent) {
    const s = stats();
    BADGES.forEach(([id, ic, t, d, test]) => {
      if (G.badges[id] || !test(s)) return;
      G.badges[id] = Date.now();
      if (!silent) toast(`${ic} Conquista desbloqueada: <b>${esc(t)}</b>`, 'ach');
    });
  }

  /* ---------- avisos (toasts) ---------- */
  function toast(html, kind) {
    let box = document.getElementById('toasts');
    if (!box) { box = document.createElement('div'); box.id = 'toasts'; box.className = 'toasts'; box.setAttribute('aria-live', 'polite'); document.body.appendChild(box); }
    const t = document.createElement('div');
    t.className = 'toast ' + (kind || '');
    t.innerHTML = html;
    box.appendChild(t);
    while (box.children.length > 4) box.firstChild.remove();
    setTimeout(() => { t.classList.add('out'); setTimeout(() => t.remove(), 300); }, kind === 'ach' || kind === 'up' ? 4500 : 2600);
  }

  /* ---------- XP ---------- */
  function award(key, xp, why, silent) {
    if (!key || G.keys[key]) return false;
    const before = level(G.xp).n;
    G.keys[key] = 1;
    G.xp += xp;
    const d = today();
    if (!silent && !G.days.includes(d)) {
      G.days.push(d); G.days = G.days.slice(-400);
      if (!G.keys['dia:' + d]) { G.keys['dia:' + d] = 1; G.xp += 5; }
    }
    const after = level(G.xp);
    try { document.dispatchEvent(new CustomEvent('cv-xp', { detail: { xp: G.xp } })); } catch (e) { /* navegador antigo */ }
    if (!silent) {
      toast(`<b>+${xp} XP</b> ${esc(why || '')}`);
      if (after.n > before) toast(`⬆️ Nível ${after.n}: <b>${esc(after.name)}</b>`, 'up');
    }
    checkBadges(silent);
    save(); chip();
    return true;
  }
  function bump(k, n) { G.c[k] = (G.c[k] || 0) + (n || 1); checkBadges(false); save(); chip(); }

  /* ---------- chip no topo e painel ---------- */
  function chip() {
    const b = document.getElementById('xpB');
    if (!b) return;
    const lv = level(G.xp), st = streak();
    b.innerHTML = `<span class="xp-fire${st.today ? ' on' : ''}" aria-hidden="true">🔥</span><b>${st.cur}</b><span class="xp-lv">Nv ${lv.n}</span>`;
    b.setAttribute('aria-label', `Seu progresso: nível ${lv.n} (${lv.name}), ${G.xp} XP, sequência de ${st.cur} ${st.cur === 1 ? 'dia' : 'dias'}`);
    b.title = `Nível ${lv.n} · ${G.xp} XP · ${st.cur} ${st.cur === 1 ? 'dia seguido' : 'dias seguidos'}`;
  }
  let dlg = null;
  function panel() {
    if (!dlg) {
      dlg = document.createElement('dialog');
      dlg.className = 'fcdlg xpdlg';
      dlg.setAttribute('aria-labelledby', 'xpT');
      document.body.appendChild(dlg);
      dlg.addEventListener('click', e => {
        if (e.target === dlg || e.target.closest('[data-xpx]')) dlg.close();
        else if (e.target.closest('[data-turma]')) { const b = dlg._back; dlg._back = null; dlg.close(); CVTurma.open(b); }
      });
      /* devolve o foco a quem abriu o painel */
      dlg.addEventListener('close', () => { if (dlg._back && dlg._back.isConnected) dlg._back.focus(); dlg._back = null; });
    }
    if (!dlg.open) dlg._back = document.activeElement;
    const lv = level(G.xp), st = streak();
    const week = [...Array(14)].map((_, k) => { const d = new Date(); d.setDate(d.getDate() - 13 + k); const s = `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`; return [s, G.days.includes(s), d]; });
    const got = BADGES.filter(b => G.badges[b[0]]).length;
    dlg.innerHTML = `<div class="fc-h"><div><small>Seu progresso</small><h2 id="xpT">Nível ${lv.n}: ${esc(lv.name)}</h2></div><button type="button" class="fc-x" data-xpx aria-label="Fechar">✕</button></div>` +
      `<div class="xp-bar" aria-hidden="true"><i style="width:${lv.pct}%"></i></div>` +
      `<p class="xp-sub"><b>${G.xp} XP</b>${lv.next ? ` · faltam ${lv.next - G.xp} para o nível ${lv.n + 1}` : ' · nível máximo'}</p>` +
      `<div class="xp-st"><div><b>🔥 ${st.cur}</b><small>${st.cur === 1 ? 'dia seguido' : 'dias seguidos'}</small></div><div><b>${st.best}</b><small>melhor sequência</small></div><div><b>${got}/${BADGES.length}</b><small>conquistas</small></div></div>` +
      `<div class="xp-days" aria-label="Últimos 14 dias">${week.map(([s, on, d]) => `<i class="${on ? 'on' : ''}" title="${d.toLocaleDateString('pt-BR', { day: '2-digit', month: '2-digit' })}${on ? ': estudou' : ''}"></i>`).join('')}</div>` +
      `<p class="xp-hint">${st.today ? 'Você já estudou hoje. Volte amanhã para manter a sequência.' : 'Estude hoje para ' + (st.cur ? 'manter a sequência.' : 'começar uma sequência.')} A revisão do caderno de erros e os flashcards contam.</p>` +
      `<h3>Conquistas</h3><ul class="xp-bd">${BADGES.map(([id, ic, t, d]) => `<li class="${G.badges[id] ? 'on' : ''}"><span aria-hidden="true">${G.badges[id] ? ic : '🔒'}</span><b>${esc(t)}<span class="sr-only">${G.badges[id] ? ' (conquistada)' : ' (bloqueada)'}</span></b><small>${esc(d)}</small></li>`).join('')}</ul>` +
      `<h3>Como ganhar XP</h3><ul class="xp-how"><li>Concluir uma lição <b>+50</b></li><li>Questão certa no simulado <b>+2</b> (e <b>+20</b> com 80% ou mais)</li><li>Missão de laboratório <b>+10</b>, flag <b>+50</b></li><li>Questão que sai do caderno de erros <b>+15</b></li><li>Rodada de flashcards <b>+15</b> (uma por baralho por dia)</li><li>Primeira atividade do dia <b>+5</b> · certificado <b>+100</b></li><li>Avaliação final de formação aprovada <b>+50</b> · formação concluída <b>+200</b></li></ul>` +
      (window.CVTurma ? `<button type="button" class="hb sm xp-turma" data-turma>👥 Ranking do time${CVTurma.nome() ? ': ' + esc(CVTurma.nome()) : ''}</button>` : '') +
      `<p class="xp-note">Fica salvo só neste navegador. Para levar para outro aparelho, use Exportar progresso na trilha (☰).</p>`;
    if (!dlg.open) dlg.showModal();
    dlg.querySelector('[data-xpx]').focus();
  }

  window.CVGame = {
    init(api) {
      API = api;
      /* lições já concluídas antes da gamificação valem XP (sem aviso) */
      api.all.forEach(l => { if (api.done[l.id]) award('les:' + l.id, 50, '', true); });
      checkBadges(true); save(); chip();
      const b = document.getElementById('xpB');
      if (b) b.addEventListener('click', panel);
    },
    award, bump, level, streak, panel, toast, stats,
    today,
    get xp() { return G.xp; }
  };
})();
