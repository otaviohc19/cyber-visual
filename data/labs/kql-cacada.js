/* Cyber Visual — data/labs/kql-cacada.js
   Trilha SIEM, lab 2: caça a força bruta e password spraying na SigninLogs (summarize, count, dcount,
   códigos de ResultType, bin e render). Console KQL simulado (js/kql.js).
   Formato: ver data/labs/terminal.js. Os dados vêm de window.CVAuroraSOC() (data/labs/kql-basico.js). */
(function () {
  'use strict';
  if (!window.CVAuroraSOC) return;
  const T = window.CVAuroraSOC();
  const S = T.SigninLogs.rows;
  const norm = s => String(s || '').normalize('NFD').replace(/[̀-ͯ]/g, '').toLowerCase().replace(/^cv\{|\}$/g, '').trim();
  const has = (c, col) => (c.cols || []).includes(col);
  const num = (c, r) => (c.cols || []).map(k => r[k]).filter(v => typeof v === 'number');
  const ipRow = (c, ip) => (c.rows || []).find(r => r.IPAddress === ip);
  const nFail = ip => S.filter(r => r.IPAddress === ip && r.ResultType !== '0').length;
  const nUsers45 = new Set(S.filter(r => r.IPAddress === '203.0.113.45' && r.ResultType !== '0').map(r => r.UserPrincipalName)).size;
  const MARCOS = 'marcos.alves@aurora-tech.com';

  window.LABS = window.LABS || [];
  window.LABS.push({
    id: 'kql-cacada', mod: 'siem', n: 2, ic: 'chart', shell: 'kql',
    title: 'Caçando força bruta e password spraying',
    lede: 'Uma conta foi bloqueada de madrugada e há falhas de login demais. Agrupe e conte com summarize para separar força bruta de password spraying e descobrir se alguma senha caiu.',
    min: 20, lvl: 'Intermediário',
    cmds: ['SigninLogs', '| where', '| summarize count() by', 'dcount()', '| sort by', 'bin(TimeGenerated, 10m)', '| render columnchart', '| project', 'submit'],
    cfg: { user: 'ana', host: 'law-aurora-soc', prompt: 'KQL>', now: '2026-12-03T12:00:00Z', tables: { SigninLogs: T.SigninLogs, ThreatIntelligenceIndicator: T.ThreatIntelligenceIndicator } },
    tasks: [
      { t: 'Falhas por IP', sol: 'SigninLogs | where ResultType != "0" | summarize Falhas = count() by IPAddress',
        d: 'Ler linha por linha não escala. <code>summarize</code> agrupa as linhas e calcula algo para cada grupo: <code>summarize Falhas = count() by IPAddress</code> conta quantas linhas cada IP tem (<code>Falhas =</code> dá nome à coluna; sem ele, ela se chama <code>count_</code>). Rode: <code>SigninLogs | where ResultType != "0" | summarize Falhas = count() by IPAddress</code>.',
        hint: 'SigninLogs | where ResultType != "0" | summarize Falhas = count() by IPAddress',
        ok: c => c.ok && /summarize/.test(c.line) && has(c, 'IPAddress') && c.cols.length === 2 && !!ipRow(c, '203.0.113.77') && num(c, ipRow(c, '203.0.113.77'))[0] === nFail('203.0.113.77') },
      { t: 'Do maior para o menor', sol: 'SigninLogs | where ResultType != "0" | summarize Falhas = count() by IPAddress | sort by Falhas desc',
        d: 'Acrescente <code>| sort by Falhas desc</code> para pôr no topo quem mais falhou. Um analista faz isso o tempo todo: <b>agrupar, contar, ordenar</b>. Repare que dois IPs externos se destacam do IP do escritório (192.0.2.80, que tem só uns erros de digitação).',
        hint: 'Use ↑ e acrescente | sort by Falhas desc (se não deu nome, é sort by count_ desc).',
        ok: c => c.ok && /\|\s*(sort|order|top)\b/.test(c.line) && has(c, 'IPAddress') && c.rows.length > 1 && c.rows[0].IPAddress === '203.0.113.77' },
      { t: 'O primeiro IP: quantas contas?', sol: 'SigninLogs | where IPAddress == "203.0.113.77" | summarize Tentativas = count() by UserPrincipalName, ResultType',
        d: 'O campeão de falhas é 203.0.113.77. Veja contra quem ele tentou e com qual resultado, agrupando por duas colunas: <code>SigninLogs | where IPAddress == "203.0.113.77" | summarize Tentativas = count() by UserPrincipalName, ResultType</code>. Muitas tentativas contra <b>uma conta só</b>, até o código <code>50053</code> (conta bloqueada), é o desenho clássico de <b>força bruta</b>.',
        hint: 'SigninLogs | where IPAddress == "203.0.113.77" | summarize Tentativas = count() by UserPrincipalName, ResultType',
        ok: c => c.ok && /203\.0\.113\.77/.test(c.line) && has(c, 'UserPrincipalName') && has(c, 'ResultType') && c.rows.some(r => r.ResultType === '50053') && c.rows.every(r => r.UserPrincipalName === 'carla.mendes@aurora-tech.com') },
      { t: 'Contas diferentes com dcount', sol: 'SigninLogs | where ResultType != "0" | summarize Falhas = count(), Contas = dcount(UserPrincipalName) by IPAddress | sort by Contas desc',
        d: '<code>count()</code> conta linhas; <code>dcount(Coluna)</code> conta <b>valores diferentes</b>. Para cada IP, veja quantas falhas e quantas contas diferentes ele tentou: <code>SigninLogs | where ResultType != "0" | summarize Falhas = count(), Contas = dcount(UserPrincipalName) by IPAddress | sort by Contas desc</code>.',
        hint: 'SigninLogs | where ResultType != "0" | summarize Falhas = count(), Contas = dcount(UserPrincipalName) by IPAddress | sort by Contas desc',
        ok: c => c.ok && /dcount\(\s*UserPrincipalName\s*\)/.test(c.line) && !!ipRow(c, '203.0.113.45') && num(c, ipRow(c, '203.0.113.45')).includes(nUsers45) && num(c, ipRow(c, '203.0.113.77')).includes(1) },
      { t: 'Quem está pulverizando?', sol: 'submit CV{203.0.113.45}', flag: true, ans: true,
        d: '<b>Password spraying</b> é o contrário da força bruta: poucas senhas comuns (como <i>Verao2026!</i>) testadas contra <b>muitas contas</b>, devagar, para não bloquear ninguém. Na tabela, isso aparece como poucas falhas por conta e um <code>dcount</code> alto. Qual IP faz password spraying? <code>submit CV{IP}</code>.',
        hint: 'É o IP com mais contas diferentes (coluna Contas).',
        ok: c => norm(c.flag) === '203.0.113.45' },
      { t: 'Alguma senha caiu?', sol: 'SigninLogs | where IPAddress == "203.0.113.45" and ResultType == "0"',
        d: 'O spray só precisa acertar uma vez. Procure sucessos (<code>ResultType == "0"</code>) vindos desse IP: <code>SigninLogs | where IPAddress == "203.0.113.45" and ResultType == "0"</code>.',
        hint: 'SigninLogs | where IPAddress == "203.0.113.45" and ResultType == "0"',
        ok: c => c.ok && /203\.0\.113\.45/.test(c.line) && (c.rows || []).length > 0 && c.rows.every(r => r.UserPrincipalName === MARCOS && (r.ResultType == null || r.ResultType === '0')) },
      { t: 'A linha do tempo do ataque', sol: 'SigninLogs | where IPAddress == "203.0.113.45" | summarize Tentativas = count() by bin(TimeGenerated, 10m) | render columnchart',
        d: '<code>bin(TimeGenerated, 10m)</code> arredonda cada horário para a faixa de 10 minutos; agrupando por ela, você conta eventos por faixa. <code>render columnchart</code> desenha o resultado (aqui, em texto): <code>SigninLogs | where IPAddress == "203.0.113.45" | summarize Tentativas = count() by bin(TimeGenerated, 10m) | render columnchart</code>. Veja a rajada das 06:30, o sucesso por volta das 07:00 e o acesso depois.',
        hint: 'SigninLogs | where IPAddress == "203.0.113.45" | summarize Tentativas = count() by bin(TimeGenerated, 10m) | render columnchart',
        ok: c => c.ok && /bin\(\s*TimeGenerated/.test(c.line) && /render/.test(c.line) && /203\.0\.113\.45/.test(c.line) && /█/.test(c.out) },
      { t: 'Por que entrou sem MFA?', sol: 'SigninLogs | where UserPrincipalName == "marcos.alves@aurora-tech.com" | project TimeGenerated, IPAddress, Location, AppDisplayName, ResultType, ConditionalAccessStatus',
        d: 'Veja todos os logins da conta que caiu, com o país (<b>Location</b>) e a coluna <b>ConditionalAccessStatus</b>: <code>SigninLogs | where UserPrincipalName == "marcos.alves@aurora-tech.com" | project TimeGenerated, IPAddress, Location, AppDisplayName, ResultType, ConditionalAccessStatus</code>. Nas outras contas, os sucessos aparecem com <code>success</code> (a política de <b>Acesso Condicional</b> exigiu MFA e deu certo). Nesta, aparece <code>notApplied</code>: a conta ficou fora da política, então só a senha bastou, até vinda de outro país.',
        hint: 'SigninLogs | where UserPrincipalName == "marcos.alves@aurora-tech.com" | project TimeGenerated, IPAddress, Location, AppDisplayName, ResultType, ConditionalAccessStatus',
        ok: c => c.ok && has(c, 'ConditionalAccessStatus') && (c.rows || []).length > 0 && c.rows.every(r => r.UserPrincipalName == null || r.UserPrincipalName === MARCOS) && c.rows.some(r => r.IPAddress === '203.0.113.45' || r.Location === 'NL') },
      { t: 'Enviar a flag', sol: `submit CV{${MARCOS}}`, flag: true,
        d: 'Qual conta foi comprometida pelo password spraying? Envie o UserPrincipalName: <code>submit CV{usuario@aurora-tech.com}</code>.',
        hint: 'É a conta dos sucessos vindos de 203.0.113.45.',
        ok: c => [MARCOS, 'marcos.alves'].includes(norm(c.flag)) }
    ],
    end: 'Com <code>summarize</code>, <code>count()</code> e <code>dcount()</code> você separou dois ataques que parecem iguais numa lista de falhas: <b>força bruta</b> (muitas tentativas, uma conta, até o bloqueio 50053) e <b>password spraying</b> (poucas tentativas por conta, muitas contas, sem bloquear ninguém). O spray acertou a conta que estava fora do <b>Acesso Condicional</b> com MFA. No SC-900, isso liga o Sentinel (detecção) ao Microsoft Entra ID (MFA, Acesso Condicional e o risco de entrada do <b>ID Protection</b>). No CySA+, é análise de logs de autenticação e indicadores de ataque a credenciais. A resposta: redefinir a senha do Marcos, revogar as sessões dele, pôr a conta na política de MFA e investigar o que esse IP fez depois, que é o próximo lab.'
  });
})();
