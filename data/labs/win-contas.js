/* Cyber Visual — data/labs/win-contas.js
   Windows, lab 2: contas e logons (Get-LocalUser, Get-LocalGroupMember, Get-WinEvent com 4625, 4624, 4720 e 4732).
   Terminal: js/pwsh.js (lab.shell = 'pwsh'), console aberto como administrador (cfg.admin), que é o que
   permite ler o log Security. Formato: ver data/labs/terminal.js. */
(function () {
  /* Log Security: rotina normal, força bruta por RDP (com NLA, as falhas chegam como logon tipo 3),
     o logon que deu certo e a conta de porta dos fundos. */
  const EV = [];
  const ATK = '203.0.113.45', WS = 'DESKTOP-7H2K9QX';
  EV.push({ id: 4624, t: '2026-12-02 17:11:20', user: 'bruno', type: 10, ip: '10.0.50.20', ws: 'SRV-ARQ01', lid: '0x2B11A0' });
  EV.push({ id: 4672, t: '2026-12-02 17:11:20', user: 'bruno', lid: '0x2B11A0' });
  let s = 3 * 3600 + 17 * 60 + 44;
  const hh = () => { const h = s / 3600 | 0, m = (s % 3600) / 60 | 0, x = s % 60; return `2026-12-03 ${String(h).padStart(2, '0')}:${String(m).padStart(2, '0')}:${String(x).padStart(2, '0')}`; };
  const fail = (user, sub, gap) => { s += gap; EV.push({ id: 4625, t: hh(), user, type: 3, ip: ATK, ws: WS, sub }); };
  for (let i = 0; i < 6; i++) fail('admin', '0xC0000064', 21 + (i * 7) % 11);
  for (let i = 0; i < 12; i++) fail('Administrator', '0xC000006A', 28 + (i * 5) % 13);
  for (let i = 0; i < 24; i++) fail('suporte', '0xC000006A', 26 + (i * 3) % 17);
  EV.push({ id: 4624, t: '2026-12-03 03:41:07', user: 'suporte', type: 3, ip: ATK, ws: WS, lid: '0x5A2B90', elevated: 'Yes' });
  EV.push({ id: 4624, t: '2026-12-03 03:41:09', user: 'suporte', type: 10, ip: ATK, ws: 'SRV-ARQ01', lid: '0x5A2C1F', elevated: 'Yes' });
  EV.push({ id: 4672, t: '2026-12-03 03:41:09', user: 'suporte', lid: '0x5A2C1F' });
  EV.push({ id: 4720, t: '2026-12-03 03:44:30', by: 'suporte', user: 'svc-backup' });
  EV.push({ id: 4722, t: '2026-12-03 03:44:31', by: 'suporte', user: 'svc-backup' });
  EV.push({ id: 4732, t: '2026-12-03 03:44:52', by: 'suporte', member: 'svc-backup', group: 'Administrators' });
  EV.push({ id: 4732, t: '2026-12-03 03:45:10', by: 'suporte', member: 'svc-backup', group: 'Remote Desktop Users' });
  EV.push({ id: 4624, t: '2026-12-03 08:59:51', user: 'ana', type: 3, ip: '10.0.50.12', ws: 'NB-ANA', lid: '0x7C0E11' });
  EV.push({ id: 4624, t: '2026-12-03 09:01:52', user: 'ana', type: 10, ip: '10.0.50.12', ws: 'SRV-ARQ01', lid: '0x7C1D42' });
  EV.push({ id: 4672, t: '2026-12-03 09:01:52', user: 'ana', lid: '0x7C1D42' });

  window.LABS = window.LABS || [];
  window.LABS.push({
    id: 'win-contas', mod: 'windows', n: 2, shell: 'pwsh', ic: 'users',
    title: 'Contas e logons no Windows',
    lede: 'O IP que bateu na VPN também tentou o RDP do SRV-ARQ01 durante a madrugada. Descubra se ele conseguiu entrar, com qual conta, e o que fez ao chegar, lendo as contas locais e o log de eventos Security.',
    min: 25, lvl: 'Intermediário',
    cmds: ['Get-LocalUser', 'Get-LocalGroupMember Administrators', "Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625}", 'Measure-Object', 'Format-List', 'Where-Object', 'Select-Object', 'whoami /groups', 'submit'],
    cfg: {
      user: 'ana', host: 'SRV-ARQ01', admin: true, ip: '10.0.50.30',
      users: [
        { name: 'ana', rid: 1001, full: 'Ana Souza', desc: 'Analista de segurança', lastLogon: '2026-12-03 09:01', pwdSet: '2026-11-28 10:15' },
        { name: 'bruno', rid: 1002, full: 'Bruno Lima', desc: 'Líder de segurança', lastLogon: '2026-12-02 17:11', pwdSet: '2026-10-05 09:00' },
        { name: 'suporte', rid: 1003, full: 'Suporte TI', desc: 'Conta do suporte de TI', lastLogon: '2026-12-03 03:41', pwdSet: '2025-03-10 08:30' },
        { name: 'svc-backup', rid: 1004, pwdSet: '2026-12-03 03:44', pwdReq: false }
      ],
      groups: { Administrators: ['Administrator', 'ana', 'bruno', 'suporte', 'svc-backup'], 'Remote Desktop Users': ['suporte', 'svc-backup'], Users: ['ana', 'bruno', 'suporte', 'svc-backup'] },
      files: {
        'C:\\Users\\ana\\Documents\\admins-aprovados.txt': { mt: '2026-11-15 11:00', c: `
Administradores aprovados do SRV-ARQ01 (revisão de acessos de 15/11/2026)
  Administrator  conta nativa (senha no cofre)
  ana            segurança
  bruno          segurança
  suporte        suporte de TI (pendente: trocar a senha antiga, de 2025)
Qualquer outro nome no grupo Administrators é incidente.
` },
        'C:\\Users\\ana\\Documents\\tipos-de-logon.txt': { mt: '2026-11-15 11:05', c: `
Logon Type nos eventos 4624 e 4625 (cola rápida)
   2  Interactive          teclado e tela da própria máquina
   3  Network              acesso pela rede (pasta compartilhada; RDP com NLA também começa aqui)
   4  Batch                tarefa agendada
   5  Service              serviço do Windows
   7  Unlock               desbloqueio de tela
  10  RemoteInteractive    Remote Desktop (RDP)
  11  CachedInteractive    login com credencial em cache (sem falar com o domínio)
` }
      },
      procs: [
        { id: 3020, name: 'winlogon', user: 'SYSTEM', path: 'C:\\Windows\\system32\\winlogon.exe', si: 2, cpu: 0.4, ws: 9.2, start: '09:01:50' },
        { id: 3164, name: 'rdpclip', user: 'ana', path: 'C:\\Windows\\System32\\rdpclip.exe', si: 2, cpu: 0.1, ws: 7.8, start: '09:01:58' }
      ],
      conns: [{ lp: 3389, ra: '10.0.50.12', rp: 51544, pid: 1288 }],
      events: EV
    },
    tasks: [
      { t: 'Contas locais', sol: 'Get-LocalUser',
        d: 'Este console foi aberto com <b>Executar como administrador</b> (confira com <code>whoami /groups</code>: aparece <i>High Mandatory Level</i>). Sem isso, o Windows nega a leitura do log Security. Comece pelo básico: <code>Get-LocalUser</code> lista as contas locais, se estão ativas (<b>Enabled</b>) e a descrição. Alguma conta sem descrição e que você não conhece?',
        hint: 'Get-LocalUser',
        ok: c => c.ok && /^(get-localuser|glu)\b/i.test(c.line) && /svc-backup/.test(c.out) },
      { t: 'Quem é administrador', sol: 'Get-LocalGroupMember Administrators',
        d: 'Ser membro do grupo <b>Administrators</b> é o que dá poder total na máquina. Liste os membros: <code>Get-LocalGroupMember Administrators</code>. Compare com a lista aprovada em <code>Documents\\admins-aprovados.txt</code>: Administrator, ana, bruno e suporte. Tem alguém a mais?',
        hint: 'Get-LocalGroupMember Administrators',
        ok: c => c.ok && /^(get-localgroupmember|glgm)\b/i.test(c.line) && /svc-backup/.test(c.out) },
      { t: 'Quantos logons falharam', sol: "Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625} | Measure-Object",
        d: 'O Windows grava cada tentativa de login no log <b>Security</b>. O evento <b>4625</b> é <i>An account failed to log on</i>. <code>Get-WinEvent</code> lê o log; o filtro vai numa <i>hashtable</i> <code>@{ }</code>: <code>Get-WinEvent -FilterHashtable @{LogName=\'Security\'; Id=4625}</code>. Muitas linhas? Passe para <code>| Measure-Object</code>, que conta os objetos. Dezenas de falhas em poucos minutos é força bruta.',
        hint: "Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625} | Measure-Object",
        ok: c => c.ok && /4625/.test(c.line) && /Count\s*:\s*42\b/.test(c.out) },
      { t: 'Anatomia de uma falha', sol: "Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625} -MaxEvents 1 | Format-List",
        d: 'A tabela só mostra a 1ª linha da mensagem. Pegue o evento mais recente (<code>-MaxEvents 1</code>) e veja tudo com <code>| Format-List</code>. Repare em: <b>Account Name</b> (a conta atacada), <b>Logon Type 3</b> (rede: com NLA ligado, a senha do RDP é checada antes da sessão abrir, por isso a falha chega como tipo 3), <b>Source Network Address</b> (de onde veio) e <b>Sub Status</b> (0xC000006A = senha errada; 0xC0000064 = usuário não existe).',
        hint: "Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625} -MaxEvents 1 | Format-List",
        ok: c => c.ok && /An account failed to log on/.test(c.out) && /Source Network Address:\s+203\.0\.113\.45/.test(c.out) },
      { t: 'O login que deu certo', sol: "Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624} | Where-Object Message -match '203.0.113.45' | Format-List TimeCreated, Message",
        d: 'O que importa depois de uma força bruta é se alguma tentativa <b>funcionou</b>. Login bem-sucedido é o <b>4624</b>. Filtre os que vieram do IP do atacante com <code>Where-Object Message -match \'203.0.113.45\'</code> e leia com <code>Format-List TimeCreated, Message</code>. Você vai ver dois: primeiro o <b>tipo 3</b> (a checagem de senha do NLA) e logo depois o <b>tipo 10</b> (<i>RemoteInteractive</i>, a sessão de Remote Desktop aberta). Qual conta caiu?',
        hint: "Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624} | Where-Object Message -match '203.0.113.45' | Format-List TimeCreated, Message",
        ok: c => c.ok && /^get-winevent\b/i.test(c.line) && /4624/.test(c.line) && /Logon Type:\s+10\b/.test(c.out) && /203\.0\.113\.45/.test(c.out) },
      { t: 'Conta criada', sol: "Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4720} | Format-List TimeCreated, Message",
        d: 'Três minutos depois de entrar, o invasor criou uma conta. O evento é o <b>4720</b> (<i>A user account was created</i>). Leia: <code>Get-WinEvent -FilterHashtable @{LogName=\'Security\'; Id=4720} | Format-List TimeCreated, Message</code>. O bloco <b>Subject</b> diz quem criou e <b>New Account</b>, a conta nova com o SID dela.',
        hint: "Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4720} | Format-List TimeCreated, Message",
        ok: c => c.ok && /A user account was created/.test(c.out) && /svc-backup/.test(c.out) },
      { t: 'Promovida a administradora', sol: "Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4732} | Format-List TimeCreated, Message",
        d: 'Conta nova sem poder não serve ao invasor. O <b>4732</b> registra <i>A member was added to a security-enabled local group</i>. Veja: <code>Get-WinEvent -FilterHashtable @{LogName=\'Security\'; Id=4732} | Format-List TimeCreated, Message</code>. Dá para pedir vários Ids de uma vez, como <code>Id=4720,4732</code>. Repare: no bloco <b>Member</b> o Windows grava só o <b>SID</b>, e o Account Name fica "-".',
        hint: "Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4732} | Format-List TimeCreated, Message",
        ok: c => c.ok && /A member was added to a security-enabled local group/.test(c.out) },
      { t: 'De quem é esse SID', sol: 'Get-LocalUser | Select-Object Name, SID',
        d: 'O SID é a identidade de verdade de uma conta: o nome pode mudar, o SID não. Confirme a quem pertence o SID do evento 4732 pedindo só as propriedades que interessam: <code>Get-LocalUser | Select-Object Name, SID</code>. O final do SID (o RID) é sequencial: 500 é o Administrator nativo e as contas criadas depois ganham 1001, 1002, e assim por diante.',
        hint: 'Get-LocalUser | Select-Object Name, SID',
        ok: c => c.ok && /^(get-localuser|glu)\b/i.test(c.line) && /\|\s*(select-object|select|format-table|ft|format-list|fl)\b/i.test(c.line) && /S-1-5-21-[\d-]+-1004/.test(c.out) },
      { t: 'Enviar a flag', sol: 'submit CV{svc-backup}', flag: true,
        d: 'Envie o nome da conta de porta dos fundos que o invasor criou e colocou no grupo Administrators: <code>submit CV{conta}</code>.',
        hint: 'É a conta do evento 4720, que não está na lista aprovada.',
        ok: c => c.flag === 'CV{svc-backup}' }
    ],
    end: 'Linha do tempo do SRV-ARQ01: das <b>03:17 às 03:40</b>, 42 falhas (4625) vindas de 203.0.113.45 contra admin, Administrator e suporte (força bruta, MITRE ATT&CK <b>T1110</b>); às <b>03:41</b> a senha antiga da conta suporte cedeu e o atacante abriu uma sessão de RDP (4624 tipo 10; <b>T1078</b> Valid Accounts e <b>T1021.001</b> Remote Desktop Protocol); às <b>03:44</b> criou a svc-backup (4720, <b>T1136.001</b> Create Account: Local Account) e a pôs em Administrators e Remote Desktop Users (4732). Para o Security+ e o CySA+, guarde os Ids 4624, 4625, 4720 e 4732, os tipos de logon 3 e 10, e as defesas: senha forte com bloqueio de conta, MFA, RDP fora da internet (atrás de VPN ou gateway) e revisão periódica dos administradores. No próximo lab você descobre o que o invasor deixou instalado e faz a contenção.'
  });
})();
