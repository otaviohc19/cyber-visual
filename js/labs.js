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
  /* Trilhas: cor (classe), ícone e textos. A ordem aqui é a ordem na página. */
  const MODS = {
    linux: { cls: 't-linux', ic: 'term', t: 'Linux para segurança', s: 'Fundamentos', d: 'O terminal que todo analista usa: navegar, ler logs, entender permissões e investigar processos.' },
    blue: { cls: 't-blue', ic: 'shield', t: 'Blue team', s: 'Investigação e resposta', d: 'O srv-web foi invadido: descubra por onde o atacante entrou, cace a persistência, monte a linha do tempo com IOCs e faça a contenção. Base para o CySA+.' },
    desafio: { cls: 't-gold', ic: 'flag', t: 'Desafio da semana', s: 'Muda toda segunda-feira', d: '', hidden: true },
    windows: { cls: 't-win', ic: 'win', t: 'Windows e PowerShell', s: 'Investigação no Windows', d: 'O mesmo raciocínio dos labs de Linux, agora no sistema que domina as empresas: contas, eventos de logon, tarefas agendadas, serviços e chaves de registro, tudo pelo PowerShell.' },
    siem: { cls: 't-siem', ic: 'query', t: 'SIEM e KQL', s: 'Caça a ameaças no Sentinel', d: 'Consultas KQL, a linguagem do Microsoft Sentinel e do Defender: filtre logs de login, ache força bruta e password spraying e correlacione tabelas até montar o incidente. Base para a SC-900 e o CySA+.' },
    identidade: { cls: 't-id', ic: 'idcard', t: 'Identidade: Entra ID e Active Directory', s: 'Contas, MFA e acesso condicional', d: 'Identidade é o novo perímetro: investigue logins suspeitos e fadiga de MFA no Entra ID, audite o acesso condicional e a autenticação legada, revise contas e administradores no Active Directory e conduza a resposta a uma conta comprometida no Microsoft 365. Só o lado de quem defende. Base para a SC-900.' },
    red: { cls: 't-red', ic: 'target', t: 'Red team', s: 'Pentest ético', d: 'O lado de quem ataca, com autorização: escopo e regras, reconhecimento, más configurações e o relatório. Você reconhece, registra e recomenda a correção, sem explorar. Base para o PenTest+.' },
    /* trilha Segurança web (OWASP Top 10) */
    web: { cls: 't-web', ic: 'globe', t: 'Segurança web (OWASP Top 10)', s: 'Revisão defensiva', d: 'Do lado de quem defende uma aplicação web: leia o access.log e o log do WAF para reconhecer SQL injection, XSS, path traversal, força bruta e IDOR, revise cabeçalhos HTTP e cookies, aponte a correção no código e registre cada achado com a categoria do OWASP Top 10 2021 e a severidade. Sem exploração: os ataques aparecem só como evidência nos logs.' },
    net: { cls: 't-net', ic: 'wave', t: 'Redes e captura de tráfego', s: 'tcpdump, tshark e Wireshark', d: 'Leia pacotes como um analista: o que o HTTP entrega e o HTTPS esconde, as camadas de um pacote, os handshakes TCP e TLS, certificados, filtros BPF e de exibição, modo promíscuo e monitor, switches e permissões de captura. Cada lab traz o .pcap para abrir no Wireshark de verdade. Só em rede própria ou autorizada.' },
    forense: { cls: 't-forense', ic: 'scan', t: 'Análise de malware e forense', s: 'Triagem, YARA e linha do tempo', d: 'O trabalho depois do alerta, sem executar nada: identifique uma amostra pelo tipo real, pelos hashes e pelas strings, escreva regras YARA que pegam a família inteira (e não só uma cópia), monte a linha do tempo de uma invasão com as datas do sistema de arquivos e desmonte a persistência escondida em Base64 até achar o servidor do atacante. As amostras são fictícias e inofensivas.' },
    proj: { cls: 't-gold', ic: 'trophy', t: 'Projetos finais', s: 'Formações', d: 'Um caso único e mais longo para fechar cada formação, do começo ao fim, na Aurora Tech: a triagem de um incidente simples, um incidente completo no SOC, a revisão de arquitetura e governança e um pentest autorizado com relatório. Cada projeto reúne o que a formação ensinou, e o que você demonstra nele vira as competências do certificado.' }
  };
  /* Ícones (traço, 24×24) de cada lab e de cada trilha. */
  const SVG = {
    term: '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="m7 9 3 3-3 3M12 15h5"/>',
    search: '<path d="M14 3H6a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h5"/><path d="M14 3v5h5M8 9h3M8 13h4"/><circle cx="16.5" cy="16.5" r="3"/><path d="m21 21-2.4-2.4"/>',
    lock: '<rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/><path d="M12 15v2"/>',
    cpu: '<rect x="6" y="6" width="12" height="12" rx="2"/><path d="M10 10h4v4h-4zM9 2v4M15 2v4M9 18v4M15 18v4M2 9h4M2 15h4M18 9h4M18 15h4"/>',
    bug: '<path d="M8 8a4 4 0 0 1 8 0v1H8z"/><rect x="7" y="9" width="10" height="11" rx="5"/><path d="M12 13v7M3 13h4M17 13h4M4 7l3 2M20 7l-3 2M4 20l3-2M20 20l-3-2"/>',
    anchor: '<circle cx="12" cy="5" r="2"/><path d="M12 7v14M8 11h8M5 14a7 7 0 0 0 14 0"/>',
    finger: '<path d="M12 11v3a6 6 0 0 1-2 4.5M8.5 7.5A5 5 0 0 1 17 11v2a10 10 0 0 1-1 4.5M5 10a7 7 0 0 1 1.5-4.3M6 14v-3M15 20.5c.4-.9.7-1.9.9-3M12 2a9 9 0 0 1 9 9v1.5"/>',
    shield: '<path d="M12 3 4 6v6c0 4.5 3.4 8.3 8 9 4.6-.7 8-4.5 8-9V6Z"/><path d="m9 12 2 2 4-4"/>',
    doc: '<path d="M14 3H6a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9z"/><path d="M14 3v6h6M8 13h8M8 17h5"/>',
    radar: '<circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="5"/><path d="M12 12 18 6"/><circle cx="12" cy="12" r="1"/>',
    key: '<circle cx="8" cy="15" r="4"/><path d="m11 12 9-9M17 6l3 3M15 8l2 2"/>',
    report: '<path d="M9 3h6v3H9z"/><path d="M7 5H5v16h14V5h-2"/><path d="M8 17v-3M12 17v-6M16 17v-4"/>',
    target: '<circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="5"/><circle cx="12" cy="12" r="1.5"/><path d="M12 1v4M12 19v4M1 12h4M19 12h4"/>',
    flag: '<path d="M5 21V4M5 4h11l-2 4 2 4H5"/>',
    play: '<path d="M8 5v14l11-7z"/>',
    check: '<path d="m5 12 5 5 9-10"/>',
    chev: '<path d="m6 9 6 6 6-6"/>',
    win: '<rect x="3" y="3" width="8" height="8" rx="1"/><rect x="13" y="3" width="8" height="8" rx="1"/><rect x="3" y="13" width="8" height="8" rx="1"/><rect x="13" y="13" width="8" height="8" rx="1"/>',
    users: '<circle cx="9" cy="8" r="3.5"/><path d="M2.5 20a6.5 6.5 0 0 1 13 0"/><circle cx="17" cy="9" r="2.5"/><path d="M16 14.2a5 5 0 0 1 5.5 5.8"/>',
    clock: '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
    query: '<ellipse cx="11" cy="5.5" rx="7" ry="2.5"/><path d="M4 5.5v6c0 1.4 3.1 2.5 7 2.5M18 5.5V10"/><path d="M4 11.5v6c0 1.4 3.1 2.5 7 2.5"/><circle cx="17" cy="16" r="3"/><path d="m21.5 20.5-2.3-2.3"/>',
    chart: '<path d="M4 20V4M4 20h16"/><rect x="7" y="12" width="3" height="5"/><rect x="12" y="8" width="3" height="9"/><rect x="17" y="5" width="3" height="12"/>',
    alert: '<path d="M12 3 2 20h20Z"/><path d="M12 10v4M12 17h.01"/>',
    wave: '<path d="M2 12h3l2-6 4 12 3-9 2 3h6"/>',
    hands: '<path d="M3 8h13l-3-3M21 16H8l3 3"/>',
    filter: '<path d="M3 5h18l-7 8v6l-4 2v-8Z"/>',
    wifi: '<path d="M2 9a15 15 0 0 1 20 0M5 12.5a10 10 0 0 1 14 0M8.5 16a5 5 0 0 1 7 0"/><circle cx="12" cy="19.5" r="1"/>',
    globe: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"/>',
    idcard: '<rect x="3" y="5" width="18" height="14" rx="2"/><circle cx="9" cy="11" r="2.2"/><path d="M5.8 16.2a3.4 3.4 0 0 1 6.4 0M14 10h4M14 13.5h3"/>',
    trophy: '<path d="M8 21h8M12 17v4"/><path d="M7 4h10v6a5 5 0 0 1-10 0z"/><path d="M7 6H4v1a3 3 0 0 0 3 3M17 6h3v1a3 3 0 0 1-3 3"/>'
  };
  /* ícones da trilha de análise de malware e forense */
  Object.assign(SVG, {
    scan: '<path d="M3 7V5a2 2 0 0 1 2-2h2M17 3h2a2 2 0 0 1 2 2v2M21 17v2a2 2 0 0 1-2 2h-2M7 21H5a2 2 0 0 1-2-2v-2"/><path d="M9.5 9a2.5 2.5 0 0 1 5 0v1h-5z"/><rect x="8.5" y="10" width="7" height="7" rx="3.5"/><path d="M12 13v4M7 12h1.5M15.5 12H17M7 16l1.6-.8M17 16l-1.6-.8"/>',
    flask: '<path d="M9 3h6M10 3v6L4.5 18.5A1.7 1.7 0 0 0 6 21h12a1.7 1.7 0 0 0 1.5-2.5L14 9V3"/><path d="M7 15h10"/>',
    braces: '<path d="M8 3H7a2 2 0 0 0-2 2v4a2 2 0 0 1-2 2v2a2 2 0 0 1 2 2v4a2 2 0 0 0 2 2h1M16 3h1a2 2 0 0 1 2 2v4a2 2 0 0 0 2 2v2a2 2 0 0 0-2 2v4a2 2 0 0 1-2 2h-1"/><path d="M9.5 12h5"/>',
    unlock: '<rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 7.5-2"/><path d="M12 15v2"/>'
  });
  const IC_BY_ID = { terminal: 'term', logs: 'search', permissoes: 'lock', processos: 'cpu', webshell: 'bug', persistencia: 'anchor', iocs: 'finger', contencao: 'shield' };
  const ico = (k, cls) => `<svg class="${cls || 'lic'}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${SVG[k] || SVG.term}</svg>`;
  const labIc = l => l.ic || IC_BY_ID[l.id] || 'term';
  const xpOf = l => l.tasks.filter(t => !t.flag || t.ans).length * 10 + (l.tasks.some(t => t.flag && !t.ans) ? 50 : 0);
  const ui = {
    get() { try { return Object.assign({ f: 'all', s: 'all', closed: {} }, JSON.parse(localStorage.getItem('cv-labsUi')) || {}); } catch (e) { return { f: 'all', s: 'all', closed: {} }; } },
    set(v) { try { localStorage.setItem('cv-labsUi', JSON.stringify(v)); } catch (e) { /* ignora */ } }
  };
  let API = null, root = null, cur = null; /* cur: { lab, sh, st, hints } */
  /* Terminal de cada lab: bash (js/shell.js), PowerShell (js/pwsh.js) ou KQL (js/kql.js).
     Todos têm a mesma interface: new X(cfg), exec(linha) → { line, out, err, code }, prompt(), hist,
     X.HELP (nomes para o Tab) e, opcionalmente, complete(palavra, antes) → lista de opções. */
  /* Lições que cada lab pratica (lição → labs). Usado no quadro "Na prova" e no fim de cada lab. */
  const LES_LABS = {
    redes: ['terminal', 'net-sniffing', 'net-interfaces'], rede: ['net-sniffing', 'net-filtros'], pki: ['net-handshakes'], controles: ['permissoes', 'proj-fundamentos'], cripto: ['iocs', 'net-handshakes'], senhas: ['logs', 'kql-cacada'], mfa: ['kql-cacada', 'id-mfa-ca', 'id-entra-logins'],
    acesso: ['permissoes', 'win-contas', 'configuracao', 'web-idor', 'id-ad'], malware: ['processos', 'win-persistencia'], ransomware: ['processos'],
    web: ['web-logs', 'web-cabecalhos', 'web-idor', 'web-waf', 'webshell', 'net-sniffing'], firewall: ['contencao', 'net-filtros'], segmentacao: ['recon', 'net-interfaces'], dados: ['configuracao'],
    siem: ['logs', 'kql-basico', 'kql-incidente'], analise: ['logs', 'email-cabecalhos', 'iocs', 'win-contas'], email: ['email-cabecalhos'], engsocial: ['email-cabecalhos'], ir: ['iocs', 'contencao', 'kql-incidente', 'proj-soc', 'id-incidente'],
    vuln: ['recon', 'relatorio', 'proj-pentest'], intel: ['iocs'], grc: ['escopo', 'relatorio', 'proj-arquitetura'], lgpd: ['escopo'], entra: ['kql-cacada', 'id-entra-logins', 'id-mfa-ca', 'id-ad'], msseg: ['kql-basico', 'kql-incidente', 'id-incidente'], zerotrust: ['id-mfa-ca']
  };
  /* trilha de análise de malware e forense: [lição, lab, posição] (só as duas primeiras aparecem em "Pratique no lab") */
  [['malware', 'forense-triagem', 0], ['malware', 'forense-yara', 1], ['analise', 'forense-triagem', 1], ['analise', 'forense-linha-tempo'], ['ir', 'forense-linha-tempo', 1], ['ir', 'forense-ofuscacao'],
    ['ransomware', 'forense-triagem'], ['intel', 'forense-yara'], ['cripto', 'forense-triagem']]
    .forEach(([lid, id, at]) => { const L = LES_LABS[lid] || (LES_LABS[lid] = []); if (!L.includes(id)) L.splice(at == null ? L.length : at, 0, id); });
  const labsFor = lid => (LES_LABS[lid] || []).map(id => LABS().find(l => l.id === id)).filter(Boolean);
  const lessonsFor = id => Object.keys(LES_LABS).filter(lid => LES_LABS[lid].includes(id) && API && API.LES[lid]);
  const engine = l => ({ bash: window.CVShell, pwsh: window.CVPwsh, kql: window.CVKql })[l.shell || 'bash'] || window.CVShell;

  /* ---------- lista ---------- */
  function list() {
    const P = store.get(), U = ui.get(), all = LABS().filter(l => !MODS[l.mod] || !MODS[l.mod].hidden);
    const stOf = l => { const p = P[l.id] || {}; return p.done ? 'done' : p.k ? 'go' : 'todo'; };
    const done = all.filter(l => stOf(l) === 'done').length;
    const missions = all.reduce((n, l) => n + (P[l.id] ? (P[l.id].done ? l.tasks.length : P[l.id].k || 0) : 0), 0);
    const flags = all.filter(l => P[l.id] && P[l.id].done && l.tasks.some(t => t.flag && !t.ans)).length;
    let h = `<div class="lbx-head"><div><small>Laboratórios</small><h1>Mão no terminal</h1><p>Comandos de verdade num terminal simulado, <b>direto no navegador, sem instalar nada</b> e sem repositório para clonar: Linux, PowerShell, consultas de SIEM e captura de tráfego. O sistema responde como o real, cada missão ensina uma habilidade de segurança e vale XP.</p></div>` +
      `<div class="lbx-stats"><div>${ico('check', 'lic s')}<b>${done}<small>/${all.length}</small></b><span>labs concluídos</span></div><div>${ico('term', 'lic s')}<b>${missions}</b><span>missões feitas</span></div><div>${ico('flag', 'lic s')}<b>${flags}</b><span>flags</span></div></div></div>`;
    /* continuar de onde parou: o lab em andamento mexido por último */
    const goNow = all.filter(l => stOf(l) === 'go').sort((a, b) => (P[b.id].at || 0) - (P[a.id].at || 0))[0];
    const next = goNow || all.slice().sort((a, b) => Object.keys(MODS).indexOf(a.mod) - Object.keys(MODS).indexOf(b.mod) || a.n - b.n).find(l => stOf(l) === 'todo');
    if (next) {
      const M = MODS[next.mod], p = P[next.id] || {};
      h += `<a class="lbx-cont ${M.cls}" href="#lab-${next.id}"><span class="lbx-ci">${ico(labIc(next))}</span><span class="lbx-ct"><small>${goNow ? 'Continue de onde parou' : 'Próximo lab sugerido'} · ${esc(M.t)}</small><b>${esc(next.title)}</b>` +
        (goNow ? `<span class="lbx-cp"><span class="pbar"><i style="width:${(p.k || 0) / next.tasks.length * 100}%"></i></span>${p.k || 0} de ${next.tasks.length} missões</span>` : `<span class="lbx-cp">${next.tasks.length} missões · ${next.min} min · +${xpOf(next)} XP</span>`) +
        `</span><span class="hb sm pri">${ico('play', 'lic s')} ${goNow ? 'Continuar' : 'Começar'}</span></a>`;
    }
    /* desafio da semana: rodízio pelos desafios, virando na segunda-feira (horário local) */
    const ds = LABS().filter(l => l.mod === 'desafio').sort((a, b) => a.n - b.n);
    if (ds.length) {
      const now = new Date(), mon = new Date(2026, 0, 5), wk = Math.floor((new Date(now.getFullYear(), now.getMonth(), now.getDate()) - mon) / (7 * 864e5));
      const d = ds[((wk % ds.length) + ds.length) % ds.length], left = 7 - ((now.getDay() + 6) % 7), pd = P[d.id] || {};
      h += `<a class="lbx-week t-gold${pd.done ? ' done' : ''}" href="#lab-${d.id}"><span class="lbx-ci">${ico(labIc(d))}</span><span class="lbx-ct"><small>🏆 Desafio da semana · ${left === 1 ? 'renova amanhã' : `renova em ${left} dias`}</small><b>${esc(d.title)}</b><span class="lbx-wl">${esc(d.lede)}</span></span>` +
        `<span class="lbx-wx">${pd.done ? `${ico('check', 'lic s')} Feito` : `+${xpOf(d)} XP`}</span></a>`;
    }
    const chip = (k, v, label, n, icon) => `<button type="button" class="lbx-chip${U[k] === v ? ' on' : ''}" data-lf="${k}:${v}" aria-pressed="${U[k] === v}">${icon ? ico(icon, 'lic s') : ''}${esc(label)}${n != null ? `<small>${n}</small>` : ''}</button>`;
    h += `<div class="lbx-bar" role="toolbar" aria-label="Filtrar labs"><div class="lbx-chips">${chip('f', 'all', 'Todas', all.length)}` +
      Object.entries(MODS).filter(([m, M]) => !M.hidden && all.some(l => l.mod === m)).map(([m, M]) => chip('f', m, M.t, all.filter(l => l.mod === m).length, M.ic)).join('') + `</div>` +
      `<div class="lbx-chips">${chip('s', 'all', 'Todos')}${chip('s', 'todo', 'Não iniciados')}${chip('s', 'go', 'Em andamento')}${chip('s', 'done', 'Concluídos')}</div></div>`;
    let shown = 0;
    Object.entries(MODS).forEach(([m, M]) => {
      if (M.hidden || (U.f !== 'all' && U.f !== m)) return;
      const ls = all.filter(l => l.mod === m).sort((a, b) => a.n - b.n);
      if (!ls.length) return;
      const vis = ls.filter(l => U.s === 'all' || stOf(l) === U.s);
      const nd = ls.filter(l => stOf(l) === 'done').length, closed = U.f === 'all' && U.closed[m];
      shown += vis.length;
      h += `<section class="lbx-trk ${M.cls}${closed ? ' closed' : ''}"><button type="button" class="lbx-th" data-tog="${m}" aria-expanded="${!closed}">` +
        `<span class="lbx-ti">${ico(M.ic)}</span><span class="lbx-tt"><b>${esc(M.t)}</b><small>${esc(M.s)} · ${ls.length} labs</small></span>` +
        `<span class="lbx-tp"><span class="pbar"><i style="width:${nd / ls.length * 100}%"></i></span>${nd}/${ls.length}</span>${ico('chev', 'lic lbx-cv')}</button>` +
        `<div class="lbx-tb"><p class="lbx-td">${esc(M.d)}</p>` +
        (m === 'net' ? `<p class="lbx-pv"><a href="#pacotes">${ico('filter', 'lic s')}Abrir o visualizador de pacotes</a> <span>as capturas dos labs em três painéis, como no Wireshark</span></p>` : '') +
        (vis.length ? `<div class="lbx-grid">` + vis.map(l => {
          const p = P[l.id] || {}, st = stOf(l), k = st === 'done' ? l.tasks.length : p.k || 0;
          const pill = st === 'done' ? `<span class="lbx-pill ok">${ico('check', 'lic s')}Concluído</span>` : st === 'go' ? `<span class="lbx-pill go">${k}/${l.tasks.length} missões</span>` : `<span class="lbx-pill">Novo</span>`;
          return `<a class="lbc ${st}" href="#lab-${l.id}"><span class="lbc-ic">${ico(labIc(l))}</span><span class="lbc-b"><small>Lab ${l.n} · ${esc(l.lvl)} · ${l.min} min</small><b>${esc(l.title)}</b><span class="lbc-p">${esc(l.lede)}</span>` +
            `<span class="lbc-ft">${pill}<span class="lbc-xp">+${xpOf(l)} XP</span></span></span><span class="lbc-bar"><i style="width:${k / l.tasks.length * 100}%"></i></span></a>`;
        }).join('') + `</div>` : `<p class="lbx-none">Nenhum lab desta trilha com esse filtro.</p>`) + `</div></section>`;
    });
    if (!shown && U.s !== 'all') h += `<p class="lbx-none big">Nada aqui com esse filtro. <button type="button" class="lbx-chip" data-lf="s:all">Mostrar todos</button></p>`;
    root.innerHTML = h;
  }

  /* ---------- um lab ---------- */
  function open(id) {
    const lab = LABS().find(l => l.id === id);
    if (!lab) return list();
    const P = store.get(), p = P[id] || { k: 0, hist: [] };
    const sh = new (engine(lab))(JSON.parse(JSON.stringify(lab.cfg)));
    (p.hist || []).forEach(line => { if (!/^(submit|flag)\b/.test(line)) sh.exec(line); });
    sh.hist = (p.hist || []).slice();
    cur = { lab, sh, st: { k: p.done ? lab.tasks.length : (p.k || 0), done: !!p.done, hist: (p.hist || []).slice() }, hints: {} };
    const ix = LABS().filter(l => l.mod === lab.mod).sort((a, b) => a.n - b.n);
    const nx = ix[ix.findIndex(l => l.id === id) + 1];
    root.innerHTML =
      `<div class="lab-head ${MODS[lab.mod].cls}"><a href="#labs" class="lab-back">← Labs</a><span class="lbc-ic big">${ico(labIc(lab))}</span><div><small>Lab ${lab.n} · ${esc(MODS[lab.mod].t)} · ${esc(MODS[lab.mod].s)}</small><h1>${esc(lab.title)}</h1><p>${esc(lab.lede)}</p></div></div>` +
      `<div class="lab-grid"><aside class="lab-side" id="labSide"></aside>` +
      `<section class="lab-term" aria-label="Terminal simulado"><div class="lt-h"><span class="dots3"><i></i><i></i><i></i></span><b>${lab.shell === 'kql' ? 'Microsoft Sentinel · ' + esc(lab.cfg.host || 'workspace') : lab.shell === 'pwsh' ? 'Windows PowerShell · ' + esc(lab.cfg.host || '') : esc(lab.cfg.user) + '@' + esc(lab.cfg.host)}</b><span class="sim">simulado</span>` +
      `<button type="button" class="lt-b" data-lab="reset" title="Recomeçar o lab do zero">↺ recomeçar</button><button type="button" class="lt-b" data-lab="clear">limpar</button></div>` +
      `<div class="lt-out" id="ltOut" role="log" aria-live="polite" aria-label="Saída do terminal" tabindex="0"></div>` +
      `<label class="lt-in"><span class="lt-p" id="ltP"></span><input id="ltIn" type="text" autocomplete="off" autocapitalize="off" autocorrect="off" spellcheck="false" enterkeyhint="send" aria-label="Digite um comando" aria-describedby="ltTabHint"></label><span id="ltTabHint" class="sr-only">Tab completa comandos e arquivos. Para sair do terminal com o teclado, use Shift+Tab, ou Esc e depois Tab.</span>` +
      /* teclas que faltam no teclado do celular */
      `<div class="lt-keys" aria-label="Teclas extras">${[['Tab', 'tab'], ['↑', 'up'], ['↓', 'down'], ['|', '|'], ['/', '/'], ['~', '~'], ['-', '-'], ['.', '.'], ["'", "'"], ['"', '"'], ['*', '*'], ['$', '$'], ['⌫ linha', 'kill']].map(([t, k]) => `<button type="button" data-key="${esc(k)}" aria-label="${t === 'Tab' ? 'Tab: completar o comando' : t === '↑' ? 'Comando anterior' : t === '↓' ? 'Próximo comando' : t === '⌫ linha' ? 'Apagar a linha' : 'Digitar ' + t}">${esc(t)}</button>`).join('')}</div></section></div>` +
      (nx ? `<p class="lab-next">Próximo: <a href="#lab-${nx.id}">Lab ${nx.n}: ${esc(nx.title)} →</a></p>` : '');
    const inp = $('#ltIn');
    inp.addEventListener('keydown', onKey);
    $('#ltOut').addEventListener('click', () => { if (!getSelection().toString()) inp.focus(); });
    print(`<span class="t-d">${{
      pwsh: 'PowerShell simulado de uma máquina Windows. Digite <b>Get-Help</b> (ou <b>help</b>) para ver os comandos. Os erros aparecem em inglês, como num sistema real.',
      kql: 'Console de consultas KQL simulado, como no Microsoft Sentinel. Digite <b>search * | distinct $table</b> para ver as tabelas e <b>help</b> para os operadores. Os erros aparecem em inglês, como no produto real.'
    }[lab.shell] || 'Terminal simulado de um servidor Linux. Digite <b>help</b> para ver os comandos. Os erros aparecem em inglês, como num sistema real.'}</span>`);
    if (cur.st.hist.length) print(`<span class="t-d">Progresso restaurado: ${cur.st.hist.length === 1 ? '1 comando anterior foi refeito' : cur.st.hist.length + ' comandos anteriores foram refeitos'} nesta máquina.</span>`);
    prompt(); side();
    if (matchMedia('(min-width: 900px)').matches) inp.focus();
  }

  function side() {
    const { lab, st } = cur;
    const k = st.k, t = lab.tasks[k];
    let h = `<div class="lab-prog"><div class="pbar"><i style="width:${k / lab.tasks.length * 100}%"></i></div><span>${k} de ${lab.tasks.length} missões</span></div>`;
    if (st.done) {
      const rv = lessonsFor(lab.id).slice(0, 2).map(lid => `<a href="#${lid}-1">${esc(API.LES[lid].title)}</a>`).join(' · ');
      h += `<div class="lab-mis done"><small>Lab concluído 🎉</small><h2>Missão cumprida</h2><p>${lab.end}</p>${rv ? `<p class="lab-rev">📘 Reveja na lição: ${rv}</p>` : ''}<div class="lab-acts"><a class="hb sm pri" href="#labs">Ver os labs</a><button type="button" class="hb sm" data-lab="reset">Refazer do zero</button></div></div>`;
    } else {
      const hn = cur.hints[k] || 0;
      h += `<div class="lab-mis" aria-live="polite"><small>Missão ${k + 1}${t.ans ? ' · pergunta' : t.flag ? ' · flag' : ''}</small><h2>${esc(t.t)}</h2><p>${t.d}</p>` +
        (hn ? `<p class="lab-hint">💡 ${esc(t.hint)}</p>` : '') +
        (hn > 1 ? `<p class="lab-sol">Solução: <code>${esc([].concat(t.sol).join(' ; '))}</code> <button type="button" class="lt-b" data-lab="type">digitar</button></p>` : '') +
        `<div class="lab-acts">${hn < 2 ? `<button type="button" class="hb sm" data-lab="hint">${hn ? 'Mostrar a solução' : 'Pedir uma dica'}</button>` : ''}</div></div>`;
    }
    h += `<ol class="lab-tasks">${lab.tasks.map((x, i) => `<li class="${i < k || st.done ? 'ok' : i === k ? 'cur' : ''}"><i>${i < k || st.done ? '✓' : i + 1}</i>${esc(x.t)}</li>`).join('')}</ol>` +
      (window.CVPkt ? CVPkt.labBox(lab) : '') +
      `<div class="lab-ref"><small>Comandos deste lab</small><div>${lab.cmds.map(c => `<button type="button" data-ins="${esc(c)}">${esc(c)}</button>`).join('')}</div></div>`;
    /* feedback: não recria o bloco a cada missão, para não apagar um comentário pela metade */
    const old = $('#labSide .fb');
    if (window.CVFeedback) h += old && old.dataset.fb === 'lab:' + lab.id ? '<div class="fb-slot"></div>' : CVFeedback.html('lab', lab.id, 'este lab');
    const keep = old && old.dataset.fb === 'lab:' + lab.id ? old : null;
    $('#labSide').innerHTML = h;
    if (keep) $('#labSide .fb-slot').replaceWith(keep);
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
  let hi = null, tabOut = false;
  function onKey(e) {
    const inp = e.target;
    if (e.key === 'Enter') { const v = inp.value; inp.value = ''; hi = null; run(v); e.preventDefault(); }
    else if (e.key === 'ArrowUp' || e.key === 'ArrowDown') {
      const H = cur.st.hist; if (!H.length) return;
      hi = hi == null ? H.length : hi;
      hi = Math.max(0, Math.min(H.length, hi + (e.key === 'ArrowUp' ? -1 : 1)));
      inp.value = H[hi] || ''; e.preventDefault();
    /* acessibilidade: o Tab completa, como num terminal de verdade; para sair com o teclado,
       Shift+Tab ou Esc (com a linha vazia) e depois Tab */
    } else if (e.key === 'Tab' && !e.shiftKey && !tabOut) { complete(inp); e.preventDefault(); e.stopPropagation(); return; }
    else if (e.key === 'Tab') { tabOut = false; return; }
    else if (e.key === 'Escape' && inp.value) { inp.value = ''; hi = null; e.preventDefault(); }
    else if (e.key === 'Escape') { tabOut = true; e.preventDefault(); }
    if (e.key !== 'Escape') tabOut = false;
    if (e.key === 'Tab') return;
    else if (e.key === 'l' && e.ctrlKey) { $('#ltOut').innerHTML = ''; e.preventDefault(); }
    e.stopPropagation();
  }
  /* Tab, como no bash:
     - completa a palavra onde está o cursor: nome do comando (1ª palavra, ou logo depois de sudo, |, ;, && e ||)
       ou arquivo/pasta (com ~, caminhos absolutos e relativos; depois de cd, só pastas);
     - com uma opção só, completa inteiro (pasta ganha "/", o resto ganha espaço);
     - com várias, completa até onde todas concordam; se não der para avançar, o 2º Tab seguido lista as opções;
     - linha vazia: o 2º Tab lista todos os comandos. */
  let lastTab = null;
  function complete(inp) {
    const v = inp.value, pos = inp.selectionStart == null ? v.length : inp.selectionStart;
    const left = v.slice(0, pos), right = v.slice(pos);
    const w = /(\S*)$/.exec(left)[1], before = left.slice(0, left.length - w.length);
    const cmdPos = !before.trim() || /(\||;|&&|\|\|)\s*$/.test(before) || /(^|\s)sudo\s+$/.test(before);
    let opts;
    const Eng = engine(cur.lab), ci = cur.lab.shell === 'pwsh';
    if (typeof cur.sh.complete === 'function') opts = cur.sh.complete(w, before, cmdPos) || [];
    else if (cmdPos) opts = [...new Set(Object.keys(Object.assign({}, Eng.HELP, cur.sh.cmds)).concat(['submit']))].filter(c => ci ? c.toLowerCase().startsWith(w.toLowerCase()) : c.startsWith(w)).sort().map(c => c + ' ');
    else if (typeof cur.sh.node !== 'function') opts = [];
    else {
      const q = /^['"]/.test(w) ? w[0] : '', ww = w.slice(q.length);
      const sl = ww.lastIndexOf('/'), dir = sl >= 0 ? ww.slice(0, sl + 1) : '', pre = ww.slice(sl + 1);
      const onlyDirs = /(^|[|;&]\s*|sudo\s+)(cd|rmdir|pushd)\s+$/.test(before);
      let n = null;
      try { n = cur.sh.node(dir || '.'); } catch (e) { n = null; }
      cur.sh.euid = cur.sh.user;
      if (n && n.t === 'd' && cur.sh.can(n, 4)) {
        opts = Object.keys(n.ch).filter(x => x.startsWith(pre) && (pre.startsWith('.') || !x.startsWith('.')))
          .filter(x => !onlyDirs || n.ch[x].t === 'd').sort()
          .map(x => q + dir + x + (n.ch[x].t === 'd' ? '/' : (q || '') + ' '));
      } else opts = [];
    }
    const put = s => { if (/^\s/.test(right)) s = s.replace(/ $/, ''); inp.value = before + s + right; const c = (before + s).length; try { inp.setSelectionRange(c, c); } catch (e) {} };
    if (!opts.length) { lastTab = null; return; }
    if (opts.length === 1) { put(opts[0]); lastTab = null; return; }
    let c = opts[0];
    opts.forEach(o => { let i = 0; while (i < c.length && (ci ? c[i].toLowerCase() === (o[i] || '').toLowerCase() : c[i] === o[i])) i++; c = c.slice(0, i); });
    if (c.length > w.length) { put(c); lastTab = inp.value; return; }
    /* sem como avançar: o 2º Tab seguido mostra as opções (como no bash) */
    if (lastTab === v) {
      print(`<span class="lt-p">${esc(cur.sh.prompt())}</span> ${esc(v)}`, 'lt-cmd');
      print(opts.map(o => { const t = o.trim().replace(/^['"]|['"]$/g, ''), b = t.endsWith('/') ? t.slice(0, -1).split('/').pop() + '/' : t.split('/').pop(); return esc(b); }).join('   '), 't-d');
      lastTab = null;
    } else lastTab = v;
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
      if (!t || !t.flag) { print('Ainda não é hora do submit: termine antes as missões anteriores.', 't-y'); save(); return; }
      c = { line, flag: /^cv\{/i.test(f) ? 'CV' + f.slice(2) : f, sh: cur.sh, ok: true, code: 0, out: '', err: '', argv: [] };
      if (!t.ok(c)) { print(t.ans ? '✗ Resposta incorreta. Releia os arquivos e tente de novo (formato CV{...}).' : '✗ Flag incorreta. Confira o formato CV{...} e tente de novo.', 't-r'); save(); return; }
    } else {
      const r = cur.sh.exec(line);
      if (r.clear) $('#ltOut').innerHTML = '';
      if (r.out) print(fmt(r.out));
      if (r.err) print(fmt(r.err), 't-r');
      if (r.wire && window.CVPkt) CVPkt.dialog(cur.sh, r.wire.key, r.wire.name);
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
      print(t.ans ? `✓ Resposta certa. Missão ${k + 1} concluída: ${esc(t.t)}` : `✓ Missão ${k + 1} concluída: ${esc(t.t)}`, 't-g');
      if (window.CVGame) {
        if (t.flag && !t.ans) { CVGame.award(`lab:${lab.id}:flag`, 50, 'Flag do lab ' + lab.n); CVGame.bump('flags'); }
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

  function key(k) {
    const inp = $('#ltIn');
    if (!inp) return;
    if (k === 'tab') complete(inp);
    else if (k === 'up' || k === 'down') onKey({ key: k === 'up' ? 'ArrowUp' : 'ArrowDown', target: inp, preventDefault() {}, stopPropagation() {} });
    else if (k === 'kill') inp.value = '';
    else { const a = inp.selectionStart != null ? inp.selectionStart : inp.value.length, b = inp.selectionEnd != null ? inp.selectionEnd : a; inp.value = inp.value.slice(0, a) + k + inp.value.slice(b); inp.setSelectionRange(a + k.length, a + k.length); }
    inp.focus();
  }
  function onClick(e) {
    const kb = e.target.closest('[data-key]');
    if (kb) { key(kb.dataset.key); return; }
    const lf = e.target.closest('[data-lf]');
    if (lf) { const [k, v] = lf.dataset.lf.split(':'); const U = ui.get(); U[k] = v; ui.set(U); list(); const b = root.querySelector(`[data-lf="${k}:${v}"]`); if (b) b.focus(); return; }
    const tg = e.target.closest('[data-tog]');
    if (tg) { const U = ui.get(); if (U.f !== 'all') return; U.closed[tg.dataset.tog] = !U.closed[tg.dataset.tog]; ui.set(U); list(); const b = root.querySelector(`[data-tog="${tg.dataset.tog}"]`); if (b) b.focus(); return; }
    const ins = e.target.closest('[data-ins]');
    if (ins && cur) { const inp = $('#ltIn'); inp.value = ins.dataset.ins.replace(/^\|$/, '| ') + (ins.dataset.ins === '|' ? '' : ' '); inp.focus(); return; }
    const b = e.target.closest('[data-lab]');
    if (!b || !cur) return;
    const a = b.dataset.lab;
    if (a === 'clear') { $('#ltOut').innerHTML = ''; $('#ltIn').focus(); }
    else if (a === 'hint') { cur.hints[cur.st.k] = (cur.hints[cur.st.k] || 0) + 1; side(); }
    else if (a === 'pv' && window.CVPkt) { const k = b.dataset.cap, c = cur.lab.cfg.caps[k]; CVPkt.dialog(cur.sh, k, c.dl + '.pcap'); }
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
    forLesson: labsFor,
    init(api) { API = api; root = $('#labs'); root.addEventListener('click', onClick); root.addEventListener('pointerdown', e => { if (e.target.closest('[data-key]')) e.preventDefault(); }); },
    show(id) {
      if (!id) { cur = null; list(); return; }
      /* visualizador de pacotes (#pacotes e #pacotes-<captura>): vem no mesmo arquivo sob demanda dos labs */
      if (/^pk:/.test(id)) {
        cur = null;
        if (!window.CVPkt) root.innerHTML = '<p class="qz-load" aria-live="polite">Carregando o visualizador de pacotes…</p>';
        CVLoad.labs().then(() => CVPkt.page(root, id.slice(3)), () => { root.innerHTML = '<p class="qz-load" role="alert">Não foi possível baixar o visualizador. Confira a conexão com a internet e tente de novo.</p>'; });
        return;
      }
      /* no site publicado, o terminal e os dados completos do lab vêm num arquivo à parte */
      if (!window.CVShell) root.innerHTML = '<p class="qz-load" aria-live="polite">Carregando o laboratório…</p>';
      CVLoad.labs().then(() => open(id), () => { root.innerHTML = '<p class="qz-load" role="alert">Não foi possível baixar o laboratório. Confira a conexão com a internet e tente de novo.</p>'; });
    },
    title(id) { if (/^pk:/.test(id || '')) return window.CVPkt ? CVPkt.title(id.slice(3)) : 'Visualizador de pacotes'; const l = LABS().find(x => x.id === id); return l ? l.title : null; },
    hash: id => !id ? '#labs' : /^pk:/.test(id) ? '#pacotes' + (id.slice(3) ? '-' + id.slice(3) : '') : '#lab-' + id,
    has: id => LABS().some(l => l.id === id),
    list: () => LABS()
  };
  void API;
})();
