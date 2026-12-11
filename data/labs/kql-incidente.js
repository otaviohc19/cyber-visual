/* Cyber Visual — data/labs/kql-incidente.js
   Trilha SIEM, lab 3: do alerta ao incidente. Correlação entre tabelas (search, Syslog, SecurityEvent,
   ThreatIntelligenceIndicator, DeviceNetworkEvents), linha do tempo com bin(), e a ideia de uma regra de
   análise agendada (limite numa janela de tempo). Console KQL simulado (js/kql.js).
   Formato: ver data/labs/terminal.js. Os dados vêm de window.CVAuroraSOC() (data/labs/kql-basico.js). */
(function () {
  'use strict';
  if (!window.CVAuroraSOC) return;
  const T = window.CVAuroraSOC();
  const norm = s => String(s || '').normalize('NFD').replace(/[̀-ͯ]/g, '').toLowerCase().replace(/^cv\{|\}$/g, '').trim();
  const has = (c, col) => (c.cols || []).includes(col);
  const rows = c => c.rows || [];
  const txt = r => Object.values(r).join(' ');

  window.LABS = window.LABS || [];
  window.LABS.push({
    id: 'kql-incidente', mod: 'siem', n: 3, ic: 'alert', shell: 'kql',
    title: 'Do alerta ao incidente',
    lede: 'O IP do password spraying não parou na nuvem. Siga 203.0.113.45 por todas as tabelas do workspace, ache o que ele fez no srv-web e no PC-VENDAS-03, encontre o C2 e escreva a consulta que viraria uma regra de análise.',
    min: 30, lvl: 'Avançado',
    cmds: ['search', '| summarize', 'min()', 'max()', 'has', 'in (...)', 'bin(Timestamp, 1h)', '| render timechart', '| top', 'ago(1d)', 'submit'],
    cfg: { user: 'ana', host: 'law-aurora-soc', prompt: 'KQL>', now: '2026-12-03T12:00:00Z', tables: T },
    tasks: [
      { t: 'Onde mais esse IP aparece?', sol: 'search "203.0.113.45" | summarize Registros = count() by $table',
        d: 'Um <b>incidente</b> raramente fica numa tabela só. <code>search "texto"</code> procura o termo em todas as tabelas e diz de qual cada linha veio (coluna <code>$table</code>). Resuma: <code>search "203.0.113.45" | summarize Registros = count() by $table</code>. Na prática, <code>search</code> é pesado e serve para o primeiro mapa; depois você consulta cada tabela direto.',
        hint: 'search "203.0.113.45" | summarize Registros = count() by $table',
        ok: c => c.ok && /^search\b/.test(c.line) && /203\.0\.113\.45/.test(c.line) && has(c, '$table') && new Set(rows(c).map(r => r.$table)).size >= 4 },
      { t: 'O que houve no Linux', sol: 'Syslog | where SyslogMessage has "203.0.113.45" | summarize Linhas = count(), Inicio = min(TimeGenerated), Fim = max(TimeGenerated) by Computer',
        d: 'No Syslog, o IP aparece dentro do texto da mensagem, não numa coluna própria. <code>has</code> procura um termo inteiro dentro do texto (sem diferenciar maiúsculas); <code>min()</code> e <code>max()</code> dão o primeiro e o último horário. Rode: <code>Syslog | where SyslogMessage has "203.0.113.45" | summarize Linhas = count(), Inicio = min(TimeGenerated), Fim = max(TimeGenerated) by Computer</code>.',
        hint: 'Syslog | where SyslogMessage has "203.0.113.45" | summarize Linhas = count(), Inicio = min(TimeGenerated), Fim = max(TimeGenerated) by Computer',
        ok: c => c.ok && /^Syslog\b/.test(c.line) && /\bmin\(/.test(c.line) && /\bmax\(/.test(c.line) && rows(c).some(r => r.Computer === 'srv-web') },
      { t: 'A senha que caiu no SSH', sol: 'Syslog | where SyslogMessage has "Accepted" and SyslogMessage has "203.0.113.45" | project TimeGenerated, Computer, SyslogMessage',
        d: 'Força bruta por SSH termina com <i>Accepted password</i> quando dá certo. Junte as duas condições: <code>Syslog | where SyslogMessage has "Accepted" and SyslogMessage has "203.0.113.45" | project TimeGenerated, Computer, SyslogMessage</code>. É o mesmo login que você achou no lab de Linux, agora visto pelo SIEM, junto com o resto.',
        hint: 'Syslog | where SyslogMessage has "Accepted" and SyslogMessage has "203.0.113.45" | project TimeGenerated, Computer, SyslogMessage',
        ok: c => c.ok && rows(c).length > 0 && rows(c).every(r => /Accepted/.test(txt(r)) && /203\.0\.113\.45/.test(txt(r))) && /deploy/.test(c.out) },
      { t: 'E no Windows?', sol: 'SecurityEvent | where IpAddress == "203.0.113.45" | project TimeGenerated, Computer, EventID, Account, LogonType',
        d: 'Na tabela <b>SecurityEvent</b> (eventos do Windows), o IP de origem fica na coluna <code>IpAddress</code> (repare: o nome muda de tabela para tabela). Rode: <code>SecurityEvent | where IpAddress == "203.0.113.45" | project TimeGenerated, Computer, EventID, Account, LogonType</code>. <b>4625</b> é falha de logon e <b>4624</b> é logon com sucesso; <b>LogonType 10</b> é área de trabalho remota (RDP). A senha do Marcos, roubada na nuvem, abriu também o PC dele.',
        hint: 'SecurityEvent | where IpAddress == "203.0.113.45" | project TimeGenerated, Computer, EventID, Account, LogonType',
        ok: c => c.ok && /^SecurityEvent\b/.test(c.line) && has(c, 'EventID') && rows(c).some(r => r.EventID === 4624) && rows(c).every(r => r.IpAddress == null || r.IpAddress === '203.0.113.45') },
      { t: 'O que ele fez no PC', sol: 'SecurityEvent | where Computer == "PC-VENDAS-03" and EventID in (4688, 4720, 4732) | project TimeGenerated, EventID, Account, CommandLine, TargetAccount, MemberName',
        d: 'Depois do logon por RDP, procure processos criados (<b>4688</b>), contas criadas (<b>4720</b>) e contas postas num grupo (<b>4732</b>). <code>in (...)</code> testa vários valores de uma vez: <code>SecurityEvent | where Computer == "PC-VENDAS-03" and EventID in (4688, 4720, 4732) | project TimeGenerated, EventID, Account, CommandLine, TargetAccount, MemberName</code>. Procure o PowerShell baixando algo, a conta nova e o grupo em que ela entrou.',
        hint: 'SecurityEvent | where Computer == "PC-VENDAS-03" and EventID in (4688, 4720, 4732) | project TimeGenerated, EventID, Account, CommandLine, TargetAccount, MemberName',
        ok: c => c.ok && /\bin\s*\(/.test(c.line) && rows(c).some(r => r.EventID === 4720) && rows(c).some(r => r.EventID === 4688) },
      { t: 'Inteligência de ameaças', sol: 'ThreatIntelligenceIndicator | where NetworkIP in ("203.0.113.45", "198.51.100.23") | project NetworkIP, ThreatType, Description, ConfidenceScore',
        d: 'O comando do PowerShell baixou um script de <b>198.51.100.23</b>. O Sentinel recebe <b>indicadores de ameaça</b> (TI) de feeds e do Microsoft Defender Threat Intelligence. Confira os dois IPs: <code>ThreatIntelligenceIndicator | where NetworkIP in ("203.0.113.45", "198.51.100.23") | project NetworkIP, ThreatType, Description, ConfidenceScore</code>.',
        hint: 'ThreatIntelligenceIndicator | where NetworkIP in ("203.0.113.45", "198.51.100.23") | project NetworkIP, ThreatType, Description, ConfidenceScore',
        ok: c => c.ok && /^ThreatIntelligenceIndicator\b/.test(c.line) && rows(c).length >= 2 && rows(c).some(r => r.NetworkIP === '198.51.100.23') && rows(c).some(r => r.NetworkIP === '203.0.113.45') },
      { t: 'Quem fala com o C2?', sol: 'DeviceNetworkEvents | where RemoteIP == "198.51.100.23" | summarize Conexoes = count() by DeviceName, InitiatingProcessFileName, RemotePort',
        d: 'A TI diz que 198.51.100.23 é um servidor de <b>comando e controle (C2)</b>. A tabela <b>DeviceNetworkEvents</b>, do Defender for Endpoint, registra as conexões de cada máquina (a coluna de horário aqui se chama <code>Timestamp</code>). Rode: <code>DeviceNetworkEvents | where RemoteIP == "198.51.100.23" | summarize Conexoes = count() by DeviceName, InitiatingProcessFileName, RemotePort</code>. Repare nos processos e nas portas.',
        hint: 'DeviceNetworkEvents | where RemoteIP == "198.51.100.23" | summarize Conexoes = count() by DeviceName, InitiatingProcessFileName, RemotePort',
        ok: c => c.ok && /^DeviceNetworkEvents\b/.test(c.line) && /summarize/.test(c.line) && has(c, 'DeviceName') && rows(c).some(r => r.DeviceName === 'srv-web') && rows(c).some(r => r.DeviceName === 'pc-vendas-03') },
      { t: 'O ritmo do beacon', sol: 'DeviceNetworkEvents | where RemoteIP == "198.51.100.23" and RemotePort == 4444 | summarize Conexoes = count() by bin(Timestamp, 1h) | render timechart',
        d: 'Implantes de C2 fazem <b>beaconing</b>: “ligam para casa” em intervalos regulares. Conte por hora e desenhe: <code>DeviceNetworkEvents | where RemoteIP == "198.51.100.23" and RemotePort == 4444 | summarize Conexoes = count() by bin(Timestamp, 1h) | render timechart</code>. Um usuário navegando faz picos e vales; um beacon faz uma linha reta, 12 por hora (um a cada 5 minutos).',
        hint: 'DeviceNetworkEvents | where RemoteIP == "198.51.100.23" and RemotePort == 4444 | summarize Conexoes = count() by bin(Timestamp, 1h) | render timechart',
        ok: c => c.ok && /bin\(\s*Timestamp\s*,\s*1h\s*\)/.test(c.line) && /4444/.test(c.line) && rows(c).length >= 3 },
      { t: 'A consulta da regra de análise', sol: 'SigninLogs | where TimeGenerated > ago(1d) and ResultType == "50126" | summarize Falhas = count(), Contas = dcount(UserPrincipalName) by IPAddress | where Contas >= 10',
        d: 'Para não depender de alguém olhar, transforme a caça em detecção. Uma <b>regra de análise agendada</b> do Sentinel roda uma consulta KQL de tempos em tempos (por exemplo, a cada hora olhando o último dia) e gera um <b>alerta</b> quando o resultado tem linhas. A ideia é um <b>limite numa janela de tempo</b>: “um IP com senha errada em 10 contas ou mais nas últimas 24 horas”. Um <code>where</code> <b>depois</b> do summarize filtra os grupos: <code>SigninLogs | where TimeGenerated &gt; ago(1d) and ResultType == "50126" | summarize Falhas = count(), Contas = dcount(UserPrincipalName) by IPAddress | where Contas &gt;= 10</code>. Só o spray deve sobrar; o escritório e a força bruta (uma conta só) não disparam esta regra.',
        hint: 'SigninLogs | where TimeGenerated > ago(1d) and ResultType == "50126" | summarize Falhas = count(), Contas = dcount(UserPrincipalName) by IPAddress | where Contas >= 10',
        ok: c => c.ok && /ago\(/.test(c.line) && /dcount\(/.test(c.line) && /summarize[^|]*\|[^|]*\bwhere\b/.test(c.line) && rows(c).length === 1 && rows(c)[0].IPAddress === '203.0.113.45' },
      { t: 'Enviar a flag', sol: 'submit CV{suporte.ti}', flag: true,
        d: 'Para fechar o incidente, a contenção precisa remover o que o invasor deixou. Além do implante <code>svchost32.exe</code>, ele criou uma conta local no PC-VENDAS-03 e a pôs no grupo Administrators. Qual o nome dessa conta (sem o nome do computador)? <code>submit CV{conta}</code>.',
        hint: 'Está no evento 4720 (TargetAccount) ou no 4732 (MemberName), depois da barra invertida.',
        ok: c => ['suporte.ti', 'pc-vendas-03\\suporte.ti'].includes(norm(c.flag)) }
    ],
    end: 'Você seguiu um IP por cinco fontes e montou o incidente inteiro: password spray na nuvem (SigninLogs), força bruta e login no srv-web (Syslog), RDP, PowerShell e conta nova no PC-VENDAS-03 (SecurityEvent), confirmação por inteligência de ameaças e o beaconing para o C2 (DeviceNetworkEvents). No Microsoft Sentinel, a consulta da última missão vira uma <b>regra de análise agendada</b> (frequência, janela de tempo e limite), com <b>mapeamento de entidades</b> (IP, conta, host); os alertas viram um <b>incidente</b>, que um <b>playbook</b> (Logic Apps, o lado SOAR) pode responder: bloquear o IP, desabilitar a conta, isolar a máquina pelo Defender. A <b>caça</b> (hunting) é o que você fez antes: procurar sem alerta. Para o SC-900, guarde esse fluxo: conectores, regras de análise, incidentes, caça, playbooks. Para o CySA+, é correlação de eventos, IOCs, beaconing e resposta a incidente.'
  });
})();
