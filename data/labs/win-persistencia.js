/* Cyber Visual — data/labs/win-persistencia.js
   Windows, lab 3: caça à persistência e contenção (Get-ScheduledTask, chave Run, Get-Service, Get-NetTCPConnection,
   Get-FileHash x lista de IOCs, Stop-Process, Unregister-ScheduledTask, Remove-ItemProperty, Set-Service,
   Disable-LocalUser, Remove-LocalGroupMember). Terminal: js/pwsh.js, console de administrador (cfg.admin).
   O arquivo de IOCs usa {{sha256:caminho}}: o terminal troca pelo hash real. Formato: ver data/labs/terminal.js. */
window.LABS = window.LABS || [];
window.LABS.push({
  id: 'win-persistencia', mod: 'windows', n: 3, shell: 'pwsh', ic: 'clock',
  title: 'Persistência e contenção no Windows',
  lede: 'Com a conta suporte, o invasor instalou um programa no SRV-ARQ01 e garantiu três jeitos de ele voltar sozinho. Ache cada um, confirme pelo hash que é malware conhecido, corte a conexão com o C2 e feche as portas.',
  min: 30, lvl: 'Avançado',
  cmds: ['Get-ScheduledTask', 'Select-Object -ExpandProperty Actions', 'Get-ItemProperty', 'Get-Service', 'Format-List *', 'Get-NetTCPConnection -State Established', 'Get-FileHash', 'Select-String', 'Stop-Process -Id', 'Unregister-ScheduledTask', 'Remove-ItemProperty', 'Set-Service', 'Disable-LocalUser', 'Remove-LocalGroupMember', 'submit'],
  cfg: {
    user: 'ana', host: 'SRV-ARQ01', admin: true, ip: '10.0.50.30',
    users: [
      { name: 'ana', rid: 1001, full: 'Ana Souza', desc: 'Analista de segurança', lastLogon: '2026-12-03 09:01', pwdSet: '2026-11-28 10:15' },
      { name: 'bruno', rid: 1002, full: 'Bruno Lima', desc: 'Líder de segurança', lastLogon: '2026-12-02 17:11', pwdSet: '2026-10-05 09:00' },
      { name: 'suporte', rid: 1003, full: 'Suporte TI', desc: 'Conta do suporte de TI', lastLogon: '2026-12-03 03:41', pwdSet: '2025-03-10 08:30' },
      { name: 'svc-backup', rid: 1004, pwdSet: '2026-12-03 03:44', pwdReq: false }
    ],
    groups: { Administrators: ['Administrator', 'ana', 'bruno', 'suporte', 'svc-backup'], 'Remote Desktop Users': ['suporte', 'svc-backup'], Users: ['ana', 'bruno', 'suporte', 'svc-backup'] },
    dirs: { 'C:\\ProgramData\\SysCache': { hidden: true, mt: '2026-12-03 03:47' }, 'C:\\IR': { mt: '2026-12-03 08:40' } },
    files: {
      'C:\\ProgramData\\SysCache\\syshelper.exe': { c: 'MZ (programa: backdoor que se conecta a 198.51.100.23:443 e aceita comandos)', size: 1843200, mt: '2026-12-03 03:47' },
      'C:\\ProgramData\\SysCache\\cfg.dat': { c: 'c2=198.51.100.23:443\nsleep=60\njitter=15\n', mt: '2026-12-03 03:47' },
      'C:\\IR\\iocs-aurora.txt': { mt: '2026-12-03 08:40', c: `
# IOCs (indicadores de comprometimento) da Aurora Tech, atualizado em 03/12/2026 08:40
# sha256                                                            familia         observacao
eda51f404fccd78e7d32f7fdd5569f9ad9c6eb7a1764b288bd3858d969485422  Emotet          loader enviado por e-mail
ff80c82fc8955787342db30fd432be6bb511ddfdecb983a4a65f4b8e9e932f04  XMRig           minerador (visto no srv-web)
{{sha256:C:\\ProgramData\\SysCache\\syshelper.exe}}  NightOwl        backdoor; C2 em 198.51.100.23:443
979ae7d5f004576ba092b3b53d50c1e98fc3f8668b70504fa6275494a2f67666  NightOwl        versao antiga (2025)
e3b2b1e99879d56016922d0f61f6b2728ebc82f72bda72ff0c60a57b90385a85  Mimikatz        roubo de credenciais
# IPs
203.0.113.45     forca bruta em VPN e RDP
198.51.100.23    C2 do NightOwl
` },
      'C:\\Users\\ana\\Documents\\checklist-persistencia.txt': { mt: '2026-12-03 08:45', c: `
Onde o malware se esconde para voltar depois de reiniciar (Windows)
1. tarefas agendadas       Get-ScheduledTask
2. chaves Run do registro  Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run'
3. serviços                Get-Service
4. contas criadas          Get-LocalUser (feito no lab anterior: svc-backup)
Depois: conexão ativa com o C2, hash x lista de IOCs (C:\\IR\\iocs-aurora.txt) e contenção.
` }
    },
    services: [
      { name: 'SysHelperSvc', disp: 'System Helper Service', status: 'Running', start: 'Automatic', path: 'C:\\ProgramData\\SysCache\\syshelper.exe -svc', pid: 6124, desc: 'Provides system helper functions.' }
    ],
    procs: [
      { id: 3020, name: 'winlogon', user: 'SYSTEM', path: 'C:\\Windows\\system32\\winlogon.exe', si: 2, cpu: 0.4, ws: 9.2, start: '09:01:50' },
      { id: 3164, name: 'rdpclip', user: 'ana', path: 'C:\\Windows\\System32\\rdpclip.exe', si: 2, cpu: 0.1, ws: 7.8, start: '09:01:58' },
      { id: 6124, name: 'syshelper', user: 'SYSTEM', path: 'C:\\ProgramData\\SysCache\\syshelper.exe', cmd: 'C:\\ProgramData\\SysCache\\syshelper.exe -svc', si: 0, cpu: 3.27, ws: 12.6, start: '03:48:20' }
    ],
    conns: [
      { lp: 3389, ra: '10.0.50.12', rp: 51544, pid: 1288 },
      { lp: 49822, ra: '198.51.100.23', rp: 443, pid: 6124 },
      { lp: 445, ra: '10.0.60.8', rp: 50112, pid: 4 }
    ],
    tasks: [
      { path: '\\', name: 'WindowsUpdateCheck', exec: 'powershell.exe', args: '-NoProfile -WindowStyle Hidden -Command "Start-Process C:\\ProgramData\\SysCache\\syshelper.exe"', author: 'SRV-ARQ01\\suporte', desc: 'Checks for Windows updates.', date: '2026-12-03T03:49:02', trigger: '2026-12-03T03:50:00' }
    ],
    reg: { 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run': { SysHelper: 'C:\\ProgramData\\SysCache\\syshelper.exe' } },
    events: [
      { log: 'System', id: 7045, t: '2026-12-03 03:48:19', svc: 'System Helper Service', path: 'C:\\ProgramData\\SysCache\\syshelper.exe -svc' },
      { id: 4698, t: '2026-12-03 03:49:02', by: 'suporte', task: 'WindowsUpdateCheck', cmd: 'powershell.exe', args: '-NoProfile -WindowStyle Hidden -Command "Start-Process C:\\ProgramData\\SysCache\\syshelper.exe"' }
    ]
  },
  tasks: [
    { t: 'Tarefas agendadas', sol: 'Get-ScheduledTask',
      d: 'Uma <b>tarefa agendada</b> roda um programa sozinha, num horário ou a cada login. <code>Get-ScheduledTask</code> lista todas. As do Windows ficam em pastas como <code>\\Microsoft\\Windows\\...</code>; desconfie do que está na raiz <code>\\</code> com nome que imita o sistema. Qual tarefa parece fora do lugar?',
      hint: 'Get-ScheduledTask',
      ok: c => c.ok && /^get-scheduledtask\b/i.test(c.line) && /WindowsUpdateCheck/.test(c.out) },
    { t: 'O que a tarefa executa', sol: 'Get-ScheduledTask -TaskName WindowsUpdateCheck | Select-Object -ExpandProperty Actions',
      d: 'O nome engana; o que conta é a <b>ação</b>. A propriedade <b>Actions</b> é um objeto dentro do objeto, então "abra" ela com <code>Select-Object -ExpandProperty Actions</code>: <code>Get-ScheduledTask -TaskName WindowsUpdateCheck | Select-Object -ExpandProperty Actions</code>. Um PowerShell escondido (<code>-WindowStyle Hidden</code>) iniciando um .exe em <code>C:\\ProgramData</code> não é atualização do Windows. Anote o caminho do programa.',
      hint: 'Get-ScheduledTask -TaskName WindowsUpdateCheck | Select-Object -ExpandProperty Actions',
      ok: c => c.ok && /scheduledtask/i.test(c.line) && /syshelper\.exe/i.test(c.out) && /Execute/.test(c.out) },
    { t: 'A chave Run', sol: "Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run'",
      d: 'Tudo que está na chave <b>Run</b> do registro abre sozinho quando alguém faz login. A de <code>HKLM</code> vale para todos os usuários. Leia os valores: <code>Get-ItemProperty \'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\'</code> (use aspas e Tab). O <b>SecurityHealth</b> é do Windows; e o outro?',
      hint: "Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run'",
      ok: c => c.ok && /^(get-itemproperty|gp)\b/i.test(c.line) && /\bSysHelper\s+:/.test(c.out) },
    { t: 'O serviço disfarçado', sol: 'Get-Service SysHelperSvc | Format-List *',
      d: 'Um <b>serviço</b> roda como SYSTEM, sobe antes de qualquer login e o Windows reinicia se cair. Liste com <code>Get-Service</code> e procure um nome genérico que você não conhece. A tabela não mostra o executável; para ver todas as propriedades, use <code>Format-List *</code>: <code>Get-Service SysHelperSvc | Format-List *</code>. Olhe <b>BinaryPathName</b> e <b>StartType</b>.',
      hint: 'Get-Service SysHelperSvc | Format-List *',
      ok: c => c.ok && /BinaryPathName\s*:\s*C:\\ProgramData\\SysCache\\syshelper\.exe/i.test(c.out) },
    { t: 'Conexão com o C2', sol: 'Get-NetTCPConnection -State Established',
      d: 'O programa está conversando com alguém agora? <code>Get-NetTCPConnection -State Established</code> lista as conexões ativas e o <b>OwningProcess</b>, o Id do processo dono de cada uma. Procure o <b>198.51.100.23</b> e anote o processo. Para confirmar quem é, <code>Get-Process -Id &lt;Id&gt; | Format-List Name, Id, Path</code>.',
      hint: 'Get-NetTCPConnection -State Established',
      ok: c => c.ok && /^get-nettcpconnection\b/i.test(c.line) && /198\.51\.100\.23/.test(c.out) },
    { t: 'Hash contra a lista de IOCs', sol: 'Select-String -Path C:\\IR\\iocs-aurora.txt -Pattern (Get-FileHash C:\\ProgramData\\SysCache\\syshelper.exe).Hash',
      d: 'O nome do arquivo o invasor escolhe; o <b>hash</b> não dá para fingir. <code>Get-FileHash</code> calcula o SHA256 do arquivo. Compare com a lista de IOCs procurando o hash nela: <code>Select-String -Path C:\\IR\\iocs-aurora.txt -Pattern (Get-FileHash C:\\ProgramData\\SysCache\\syshelper.exe).Hash</code>. O que está entre <code>( )</code> roda primeiro e <code>.Hash</code> pega só essa propriedade. (Também vale rodar o Get-FileHash, copiar o hash e colar no -Pattern.) A lista está em minúsculas e o Get-FileHash em maiúsculas, mas o Select-String não diferencia. Qual é a família?',
      hint: 'Select-String -Path C:\\IR\\iocs-aurora.txt -Pattern (Get-FileHash C:\\ProgramData\\SysCache\\syshelper.exe).Hash',
      ok: c => c.ok && /^(select-string|sls)\b/i.test(c.line) && /(get-filehash|[0-9a-f]{64})/i.test(c.line) && /NightOwl/.test(c.out) && /198\.51\.100\.23/.test(c.out) },
    { t: 'Derrubar o processo', sol: 'Stop-Process -Id 6124 -Force',
      d: 'Contenção começa cortando o contato com o C2. Encerre o processo dono da conexão: <code>Stop-Process -Id 6124 -Force</code>. O <code>-Force</code> confirma de antemão, porque o processo é de outro usuário (SYSTEM); só um console de administrador consegue. Depois rode <code>Get-NetTCPConnection -State Established</code> de novo: a conexão some. Num Windows real, o serviço poderia subir o programa de novo; por isso a próxima missão desliga as três portas.',
      hint: 'Stop-Process -Id 6124 -Force',
      ok: c => !c.sh.procs.some(p => p.id === 6124) },
    { t: 'Remover a persistência', sol: ['Unregister-ScheduledTask -TaskName WindowsUpdateCheck -Confirm:$false', "Remove-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run' -Name SysHelper", 'Set-Service -Name SysHelperSvc -StartupType Disabled'],
      d: 'Feche os três jeitos de o malware voltar (a missão conclui quando os três estiverem feitos):<br>1. a tarefa: <code>Unregister-ScheduledTask -TaskName WindowsUpdateCheck -Confirm:$false</code> (o <code>-Confirm:$false</code> responde "sim" à pergunta de confirmação);<br>2. o valor da chave Run: <code>Remove-ItemProperty -Path \'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\' -Name SysHelper</code>;<br>3. o serviço: <code>Set-Service -Name SysHelperSvc -StartupType Disabled</code>.<br>Num caso real, antes de apagar você exportaria tudo como evidência.',
      hint: 'Rode os três comandos da missão, um de cada vez. Confira com Get-ScheduledTask, Get-ItemProperty e Get-Service.',
      ok: c => !c.sh.tasks.some(t => t.name === 'WindowsUpdateCheck') && !Object.values(c.sh.reg).some(r => 'SysHelper' in r.vals) && c.sh.svcs.some(s => s.name === 'SysHelperSvc' && s.start === 'Disabled') },
    { t: 'Fechar a porta dos fundos', sol: ['Disable-LocalUser -Name svc-backup', 'Remove-LocalGroupMember -Group Administrators -Member svc-backup'],
      d: 'Falta a conta que o invasor criou no lab anterior. Desative em vez de apagar (assim a conta e o SID continuam lá para a perícia): <code>Disable-LocalUser -Name svc-backup</code>. E tire o poder dela: <code>Remove-LocalGroupMember -Group Administrators -Member svc-backup</code>. Confira com <code>Get-LocalUser</code> e <code>Get-LocalGroupMember Administrators</code>.',
      hint: 'Disable-LocalUser -Name svc-backup ; depois Remove-LocalGroupMember -Group Administrators -Member svc-backup',
      ok: c => c.sh.users.some(u => u.name === 'svc-backup' && !u.enabled) && !c.sh.groups.find(g => g.name === 'Administrators').members.some(m => /svc-backup$/i.test(m)) },
    { t: 'Enviar a flag', sol: 'submit CV{nightowl}', flag: true,
      d: 'Envie o nome da família do malware, segundo a lista de IOCs, em minúsculas: <code>submit CV{familia}</code>.',
      hint: 'Apareceu na linha da lista de IOCs que bateu com o hash do syshelper.exe.',
      ok: c => /^CV\{nightowl\}$/i.test(c.flag) }
  ],
  end: 'Você achou as três persistências do NightOwl, cada uma com seu código no MITRE ATT&CK: tarefa agendada (<b>T1053.005</b>), chave Run do registro (<b>T1547.001</b>) e serviço do Windows (<b>T1543.003</b>), além da conta local criada no lab anterior (<b>T1136.001</b>). O hash confirmou a família sem executar o arquivo, e a conexão com 198.51.100.23 (canal de C2, <b>T1071</b>) caiu com o processo. Na ordem de resposta a incidentes cobrada no Security+ e no CySA+, você fez <b>contenção</b> (derrubar o processo, desativar a conta) e <b>erradicação</b> (remover a tarefa, a chave e o serviço). Ainda faltam: trocar a senha da conta suporte, apagar o syshelper.exe depois de guardar uma cópia como evidência, bloquear os IPs no firewall, procurar o mesmo hash nas outras máquinas e só então a <b>recuperação</b> e as lições aprendidas. Os eventos 7045 (serviço instalado, log System) e 4698 (tarefa criada) também estão no log: são eles que um SIEM usaria para alertar na hora.'
});
