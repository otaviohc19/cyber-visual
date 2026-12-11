/* Cyber Visual — data/labs/id-ad.js
   Trilha Identidade, lab 3: revisão de acessos no Active Directory com o módulo ActiveDirectory do PowerShell
   (Get-ADUser, Get-ADGroupMember -Recursive, Search-ADAccount, -WhatIf, Remove-ADGroupMember, Disable-ADAccount).
   Terminal: js/pwsh.js (lab.shell = 'pwsh'), com o domínio em cfg.ad. A analista usa a conta administrativa
   separada (adm.ana.souza), membro de Domain Admins, num servidor de administração (SRV-ADM01).
   Formato: ver data/labs/terminal.js. Empresa, pessoas e domínio fictícios. */
(function () {
  'use strict';
  const U = 'OU=Usuarios,OU=Aurora', ADM = 'OU=Administradores,OU=Aurora', SVC = 'OU=Servicos,OU=Aurora', GRP = 'OU=Grupos,OU=Aurora';
  let rid = 1104;
  const u = (sam, given, sur, o) => Object.assign({ sam, given, sur, ou: U, rid: rid++, lastLogon: '2026-12-10 08:' + String(10 + (rid * 7) % 45).padStart(2, '0'), pwdSet: '2026-' + String(8 + rid % 3).padStart(2, '0') + '-' + String(3 + rid % 25).padStart(2, '0') + ' 09:00', created: '2023-0' + (1 + rid % 8) + '-12 10:00' }, o || {});
  const users = [
    u('ana.souza', 'Ana', 'Souza', { title: 'Analista de segurança', dept: 'Segurança' }),
    u('adm.ana.souza', 'Ana', 'Souza', { name: 'Ana Souza (admin)', ou: ADM, desc: 'Conta administrativa da Ana Souza', lastLogon: '2026-12-10 09:58', pwdSet: '2026-11-03 10:20' }),
    u('bruno.lima', 'Bruno', 'Lima', { title: 'Líder de segurança', dept: 'Segurança' }),
    u('adm.bruno.lima', 'Bruno', 'Lima', { name: 'Bruno Lima (admin)', ou: ADM, desc: 'Conta administrativa do Bruno Lima', lastLogon: '2026-12-09 16:40', pwdSet: '2026-10-28 14:05' }),
    u('rodrigo.barros', 'Rodrigo', 'Barros', { title: 'Executivo de contas', dept: 'Comercial' }),
    u('adm.rodrigo.barros', 'Rodrigo', 'Barros', { name: 'Rodrigo Barros (admin)', ou: ADM, desc: 'Conta administrativa do Rodrigo Barros', enabled: false, lastLogon: '2026-08-14 17:52', pwdSet: '2026-02-01 08:30' }),
    u('joao.pereira', 'Joao', 'Pereira', { title: 'Coordenador de vendas', dept: 'Comercial', desc: 'Admin temporário para instalar o CRM (03/2025)' }),
    u('thiago.nunes', 'Thiago', 'Nunes', { title: 'Técnico de suporte', dept: 'TI' }),
    u('fernanda.dias', 'Fernanda', 'Dias', { title: 'Técnica de suporte', dept: 'TI' }),
    u('carla.mendes', 'Carla', 'Mendes', { dept: 'Financeiro' }),
    u('marcos.alves', 'Marcos', 'Alves', { dept: 'Comercial' }),
    u('beatriz.costa', 'Beatriz', 'Costa', { dept: 'Financeiro' }),
    u('rafael.santos', 'Rafael', 'Santos', { dept: 'Financeiro' }),
    u('juliana.rocha', 'Juliana', 'Rocha', { dept: 'Financeiro', pwdSet: '2026-12-10 11:20' }),
    u('pedro.oliveira', 'Pedro', 'Oliveira', { dept: 'Comercial', lastLogon: '2026-12-08 07:30' }),
    u('larissa.melo', 'Larissa', 'Melo', { dept: 'RH' }),
    u('patricia.gomes', 'Patricia', 'Gomes', { dept: 'RH' }),
    u('aline.teixeira', 'Aline', 'Teixeira', { dept: 'Marketing' }),
    u('vinicius.cardoso', 'Vinicius', 'Cardoso', { dept: 'TI' }),
    u('sabrina.lopes', 'Sabrina', 'Lopes', { dept: 'Comercial', created: '2026-12-09 11:30' }),
    u('ricardo.prado', 'Ricardo', 'Prado', { title: 'Diretor financeiro', dept: 'Diretoria', pwdNever: true, pwdSet: '2023-05-02 18:10' }),
    u('camila.freitas', 'Camila', 'Freitas', { dept: 'Marketing', lastLogon: '2026-07-30 18:02', pwdSet: '2026-06-01 09:00' }),
    u('lucas.martins', 'Lucas', 'Martins', { dept: 'Comercial', lastLogon: '2026-08-25 17:40', pwdSet: '2026-07-14 09:00' }),
    u('diego.ramos', 'Diego', 'Ramos', { dept: 'Financeiro', enabled: false, lastLogon: '2026-10-14 18:21', pwdSet: '2026-09-02 09:00', desc: 'Desligado em 15/10/2026' }),
    u('teste.ti', null, null, { name: 'teste.ti', desc: 'teste', pwdNever: true, created: '2024-04-02 15:12', pwdSet: '2024-04-02 15:12', lastLogon: null }),
    u('svc-sql', null, null, { name: 'svc-sql', ou: SVC, desc: 'Serviço do SQL Server (SRV-DB01)', pwdNever: true, pwdSet: '2019-06-11 10:41', created: '2019-06-11 10:40', lastLogon: '2026-12-10 06:00', spn: ['MSSQLSvc/srv-db01.corp.aurora-tech.com:1433', 'MSSQLSvc/srv-db01.corp.aurora-tech.com'] }),
    u('svc-backup', null, null, { name: 'svc-backup', ou: SVC, desc: 'Serviço do Veeam (SRV-BKP01)', pwdNever: true, pwdSet: '2021-01-15 09:12', created: '2021-01-15 09:10', lastLogon: '2026-12-10 01:00' }),
    u('svc-impressora', null, null, { name: 'svc-impressora', ou: SVC, desc: 'Scanner da multifuncional (SMTP)', pwdNever: true, pwdSet: '2022-05-03 11:00', created: '2022-05-03 11:00', lastLogon: '2026-12-10 08:09' }),
    { sam: 'krbtgt', rid: 502, enabled: false, desc: 'Key Distribution Center Service Account', created: '2019-03-04 10:14', pwdSet: '2025-11-20 22:00', spn: ['kadmin/changepw'] }
  ];
  const ALL = users.filter(x => x.ou === U).map(x => x.sam);
  const ad = {
    domain: 'corp.aurora-tech.com', netbios: 'AURORA', upnSuffix: 'aurora-tech.com',
    users,
    groups: [
      { name: 'Domain Admins', members: ['Administrator', 'adm.ana.souza', 'adm.bruno.lima', 'adm.rodrigo.barros', 'joao.pereira', 'svc-sql', 'Suporte-N2'] },
      { name: 'Enterprise Admins', members: ['Administrator'] },
      { name: 'Schema Admins', members: ['Administrator'] },
      { name: 'Administrators', members: ['Administrator', 'Domain Admins', 'Enterprise Admins'] },
      { name: 'Backup Operators', members: ['svc-backup'] },
      { name: 'Suporte-N2', ou: GRP, rid: 1201, desc: 'Suporte de segundo nível', members: ['thiago.nunes', 'fernanda.dias'] },
      { name: 'VPN-Usuarios', ou: GRP, rid: 1202, desc: 'Acesso à VPN', members: ALL.filter(s => !['sabrina.lopes', 'teste.ti'].includes(s)).concat('diego.ramos') },
      { name: 'Financeiro-Leitura', ou: GRP, rid: 1203, desc: 'Leitura das pastas do Financeiro', members: ['carla.mendes', 'beatriz.costa', 'rafael.santos', 'juliana.rocha', 'ricardo.prado', 'diego.ramos'] },
      { name: 'SQL-Admins', ou: GRP, rid: 1204, desc: 'Administradores do SQL Server', members: ['adm.bruno.lima'] }
    ],
    computers: [
      ['DC01', 'OU=Domain Controllers', 1000, '2026-12-10 10:01', 'Windows Server 2022 Datacenter', '10.0.10.10'], ['SRV-ADM01', 'OU=Servidores,OU=Aurora', 1301, '2026-12-10 09:50', 'Windows Server 2022 Standard', '10.0.10.20'],
      ['SRV-DB01', 'OU=Servidores,OU=Aurora', 1302, '2026-12-10 06:00', 'Windows Server 2019 Standard', '10.0.10.31'], ['SRV-BKP01', 'OU=Servidores,OU=Aurora', 1303, '2026-12-10 01:00', 'Windows Server 2022 Standard', '10.0.10.40'],
      ['SRV-ARQ01', 'OU=Servidores,OU=Aurora', 1304, '2026-12-10 07:15', 'Windows Server 2022 Standard', '10.0.50.30'], ['PC-VENDAS-01', 'OU=Estacoes,OU=Aurora', 1311, '2026-12-10 08:02', 'Windows 11 Pro', '10.0.50.41'],
      ['PC-VENDAS-03', 'OU=Estacoes,OU=Aurora', 1313, '2026-12-10 09:01', 'Windows 11 Pro', '10.0.50.43'], ['PC-FIN-01', 'OU=Estacoes,OU=Aurora', 1314, '2026-12-10 08:15', 'Windows 11 Pro', '10.0.50.51'],
      ['PC-OLD-07', 'OU=Estacoes,OU=Aurora', 1319, '2026-02-11 16:20', 'Windows 10 Pro', null]
    ].map(([name, ou, r, ll, os, ip]) => ({ name, ou, rid: r, lastLogon: ll, os, ip }))
  };
  const DA = ['Administrator', 'adm.ana.souza', 'adm.bruno.lima'];
  const daNow = sh => { const g = sh.ad.groups.find(x => x.name === 'Domain Admins'); return sh.adMembers(g, true).map(x => x.sam); };
  const norm = s => String(s || '').normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase().replace(/^cv\{|\}$/g, '').trim();
  const same = (a, b) => a.length === b.length && a.every(x => b.includes(x));

  window.LABS = window.LABS || [];
  window.LABS.push({
    id: 'id-ad', mod: 'identidade', n: 3, shell: 'pwsh', ic: 'users',
    title: 'Revisão de acessos no Active Directory',
    lede: 'Depois do incidente, a diretoria pediu uma revisão de acessos no AD local da Aurora Tech, que sincroniza as contas com o Entra ID. Ache contas inativas, senhas que nunca expiram, administradores demais, contas de serviço privilegiadas e desligados que ainda estão em grupos, e corrija aplicando o menor privilégio.',
    min: 35, lvl: 'Intermediário',
    cmds: ['Get-ADUser -Identity', '-Properties', "-Filter 'Enabled -eq $false'", 'Search-ADAccount -AccountInactive -TimeSpan 90.00:00:00 -UsersOnly', "Get-ADGroupMember 'Domain Admins' -Recursive", 'Format-Table', 'Get-Content', '-WhatIf', 'Remove-ADGroupMember', 'Disable-ADAccount', 'Get-Help', 'submit'],
    cfg: {
      user: 'adm.ana.souza', host: 'SRV-ADM01', domain: 'AURORA', admin: true, ip: '10.0.10.20', now: '2026-12-10T10:30:00',
      ad,
      files: {
        'C:\\Users\\adm.ana.souza\\Documents\\admins-aprovados.txt': { mt: '2026-11-01 10:00', c: `
Domain Admins aprovados (revisão de acessos de 01/11/2026)
  Administrator     conta nativa (senha no cofre; uso só em emergência)
  adm.ana.souza     segurança (conta administrativa separada)
  adm.bruno.lima    segurança (conta administrativa separada)

Regras:
- Ninguém usa a conta do dia a dia (e-mail, navegador) para administrar: quem administra tem uma conta adm.<nome>.
- Contas de serviço não entram em Domain Admins: recebem só a permissão de que o serviço precisa.
- O suporte (grupo Suporte-N2) tem delegação na OU de usuários para redefinir senhas. Não precisa de Domain Admins.
` },
        'C:\\Users\\adm.ana.souza\\Documents\\rh-movimentacoes.txt': { mt: '2026-12-01 09:00', c: `
Movimentações de pessoal (RH), atualizado em 01/12/2026
  camila.freitas    desligada em 31/07/2026
  diego.ramos       desligado em 15/10/2026 (conta desativada pela TI no mesmo dia)
  lucas.martins     licença até 15/01/2027 (volta ao Comercial)
  rodrigo.barros    passou da TI para o Comercial em 15/08/2026
` }
      }
    },
    tasks: [
      { t: 'Uma conta no AD', sol: 'Get-ADUser -Identity ana.souza',
        d: 'O <b>Active Directory</b> (AD DS) é o diretório local da empresa: contas, grupos e computadores do domínio <b>corp.aurora-tech.com</b>. O <b>Entra Connect</b> sincroniza essas contas com o Microsoft Entra ID, então uma conta esquecida aqui também vale na nuvem. O módulo <i>ActiveDirectory</i> do PowerShell lê o diretório. Comece por uma conta: <code>Get-ADUser -Identity ana.souza</code>. Repare no <b>DistinguishedName</b> (o “endereço” da conta: nome, OU e domínio), no <b>SamAccountName</b> (o login antigo, AURORA\\ana.souza), no <b>UserPrincipalName</b> (o login no formato de e-mail, igual ao do Entra) e no <b>SID</b>. Dúvidas? <code>Get-Help Get-ADUser</code>.',
        hint: 'Get-ADUser -Identity ana.souza',
        ok: c => c.ok && /^get-aduser\b/i.test(c.line) && /DistinguishedName\s*:\s*CN=Ana Souza,OU=Usuarios/.test(c.out) && !/LastLogonDate/.test(c.out) },
      { t: 'As propriedades que não vêm por padrão', sol: 'Get-ADUser -Identity ana.souza -Properties LastLogonDate, PasswordLastSet, PasswordNeverExpires, MemberOf',
        d: 'Por padrão, <code>Get-ADUser</code> traz só umas dez propriedades. O resto você pede com <b>-Properties</b>: <code>Get-ADUser -Identity ana.souza -Properties LastLogonDate, PasswordLastSet, PasswordNeverExpires, MemberOf</code>. Essas quatro são o coração de uma revisão de acessos: <b>LastLogonDate</b> (último login), <b>PasswordLastSet</b> (última troca de senha), <b>PasswordNeverExpires</b> e <b>MemberOf</b> (os grupos). Cuidado com a diferença: o <b>-Filter</b> roda no controlador de domínio e funciona com qualquer atributo, mesmo sem <b>-Properties</b>; já o <b>Where-Object</b> filtra os objetos que chegaram ao seu console, e uma propriedade que você não pediu simplesmente não está lá: o filtro dá vazio (ou, com -lt, pega todo mundo, porque $null é menor que qualquer data), sem erro.',
        hint: 'Get-ADUser -Identity ana.souza -Properties LastLogonDate, PasswordLastSet, PasswordNeverExpires, MemberOf',
        ok: c => c.ok && /^get-aduser\b/i.test(c.line) && /LastLogonDate\s*:/.test(c.out) && /PasswordNeverExpires\s*:/.test(c.out) && /MemberOf\s*:/.test(c.out) },
      { t: 'Contas inativas', sol: 'Search-ADAccount -AccountInactive -TimeSpan 90.00:00:00 -UsersOnly | Format-Table Name, SamAccountName, LastLogonDate, Enabled',
        d: 'Conta que ninguém usa é porta aberta: se a senha vazar, ninguém vai estranhar o login. <code>Search-ADAccount -AccountInactive</code> acha as contas sem login no período de <b>-TimeSpan</b> (dias.horas:minutos:segundos) ou que nunca entraram: <code>Search-ADAccount -AccountInactive -TimeSpan 90.00:00:00 -UsersOnly | Format-Table Name, SamAccountName, LastLogonDate, Enabled</code>. <b>Guest</b> e <b>krbtgt</b> são contas nativas, desativadas de propósito (a krbtgt assina os tickets do Kerberos e nunca deve ser apagada). Para as outras, cruze com o RH em <code>Documents\\rh-movimentacoes.txt</code> antes de agir: inativa não é sinônimo de desligada (o Lucas está de licença). O mesmo dá para fazer com filtro, guardando a data de corte numa variável: <code>$d = (Get-Date).AddDays(-90)</code> e depois <code>Get-ADUser -Filter {LastLogonDate -lt $d} -Properties LastLogonDate</code> (a diferença: o filtro não traz contas que nunca entraram, porque elas não têm LastLogonDate).',
        hint: 'Search-ADAccount -AccountInactive -TimeSpan 90.00:00:00 -UsersOnly | Format-Table Name, SamAccountName, LastLogonDate, Enabled',
        ok: c => c.ok && /^search-adaccount\b/i.test(c.line) && /-AccountInactive/i.test(c.line) && ['camila.freitas', 'teste.ti', 'lucas.martins'].every(x => c.out.includes(x)) && !/svc-sql/.test(c.out) },
      { t: 'Senhas que nunca expiram', sol: "Get-ADUser -Filter 'PasswordNeverExpires -eq $true' -Properties PasswordLastSet, Description | Format-Table Name, SamAccountName, PasswordLastSet, Description",
        d: 'O <b>-Filter</b> do módulo AD usa a sintaxe do PowerShell (<code>Propriedade -operador valor</code>, com <code>-and</code> e <code>-or</code>) e roda no controlador de domínio, sem trazer o diretório inteiro. Liste as contas com senha que nunca expira: <code>Get-ADUser -Filter \'PasswordNeverExpires -eq $true\' -Properties PasswordLastSet, Description | Format-Table Name, SamAccountName, PasswordLastSet, Description</code>. Use aspas simples em volta do filtro, para o <code>$true</code> chegar inteiro ao AD. Senha de junho de 2019 numa conta de serviço quer dizer que ela atravessou sete anos e meio de vazamentos sem trocar. Para contas de serviço, o certo é a <b>gMSA</b> (<i>group Managed Service Account</i>), cuja senha longa o próprio AD troca sozinho.',
        hint: "Get-ADUser -Filter 'PasswordNeverExpires -eq $true' -Properties PasswordLastSet, Description | Format-Table Name, SamAccountName, PasswordLastSet, Description",
        ok: c => c.ok && /PasswordNeverExpires/i.test(c.line) && /^get-aduser\b/i.test(c.line) && ['svc-sql', 'ricardo.prado', 'teste.ti', 'svc-backup'].every(x => c.out.includes(x)) && !/ana\.souza/.test(c.out) },
      { t: 'Quem é Domain Admin', sol: "Get-ADGroupMember -Identity 'Domain Admins' | Format-Table Name, SamAccountName, objectClass",
        d: '<b>Domain Admins</b> manda em todo o domínio: em todos os servidores, estações e contas. Liste os membros diretos: <code>Get-ADGroupMember -Identity \'Domain Admins\' | Format-Table Name, SamAccountName, objectClass</code>. Repare na linha com <b>objectClass group</b>: um grupo dentro do grupo. Quem estiver nele também é Domain Admin, mesmo sem aparecer aqui pelo nome.',
        hint: "Get-ADGroupMember -Identity 'Domain Admins' | Format-Table Name, SamAccountName, objectClass",
        ok: c => c.ok && /^get-adgroupmember\b/i.test(c.line) && !/-Recursive/i.test(c.line) && /Suporte-N2/.test(c.out) && /\bgroup\b/.test(c.out) },
      { t: 'Os grupos aninhados', sol: "Get-ADGroupMember -Identity 'Domain Admins' -Recursive | Format-Table Name, SamAccountName, objectClass",
        d: '<b>-Recursive</b> abre os grupos aninhados e devolve só as contas, que é o que importa: <code>Get-ADGroupMember -Identity \'Domain Admins\' -Recursive | Format-Table Name, SamAccountName, objectClass</code>. Agora compare com a lista aprovada: <code>Get-Content .\\Documents\\admins-aprovados.txt</code>.',
        hint: "Get-ADGroupMember -Identity 'Domain Admins' -Recursive | Format-Table Name, SamAccountName, objectClass",
        ok: c => c.ok && /-Recursive/i.test(c.line) && /thiago\.nunes/.test(c.out) && /fernanda\.dias/.test(c.out) && !/Suporte-N2/.test(c.out) },
      { t: 'Administradores demais', sol: 'submit CV{5}', flag: true, ans: true,
        d: 'Com o <code>-Recursive</code> e a lista de <code>Documents\\admins-aprovados.txt</code>, conte: quantas contas são Domain Admins <b>sem</b> estar aprovadas? Responda com o número: <code>submit CV{numero}</code>.',
        hint: 'O -Recursive lista 8 contas; a lista aprovada tem 3 (Administrator, adm.ana.souza e adm.bruno.lima).',
        ok: c => norm(c.flag) === '5' },
      { t: 'Desativadas, mas ainda nos grupos', sol: "Get-ADUser -Filter 'Enabled -eq $false' -Properties MemberOf | Format-Table Name, SamAccountName, MemberOf",
        d: 'Desativar a conta de quem saiu é o primeiro passo, mas não o último: se alguém reativar a conta por engano (ou de propósito), ela volta com todos os acessos. O processo de desligamento também tira a conta dos grupos e a move para uma OU de desligados. Veja: <code>Get-ADUser -Filter \'Enabled -eq $false\' -Properties MemberOf | Format-Table Name, SamAccountName, MemberOf</code>. Uma das contas desativadas ainda está em <b>Domain Admins</b>.',
        hint: "Get-ADUser -Filter 'Enabled -eq $false' -Properties MemberOf | Format-Table Name, SamAccountName, MemberOf",
        ok: c => c.ok && /Enabled/i.test(c.line) && /MemberOf/i.test(c.line) && /diego\.ramos/.test(c.out) && /VPN-Usuarios/.test(c.out) && /adm\.rodrigo\.barros/.test(c.out) },
      { t: 'Contas de serviço com SPN', sol: "Get-ADUser -Filter 'ServicePrincipalName -like \"*\"' -Properties ServicePrincipalName, PasswordLastSet, MemberOf | Format-List Name, ServicePrincipalName, PasswordLastSet, MemberOf",
        d: 'Um <b>SPN</b> (<i>Service Principal Name</i>) liga um serviço (como o SQL Server) à conta que o executa, para o Kerberos funcionar. Qualquer usuário do domínio pode pedir um ticket para um SPN, e esse ticket é protegido com a senha da conta de serviço: senha curta ou antiga pode ser quebrada fora da rede, sem gerar alerta (a técnica tem nome, <i>Kerberoasting</i>, MITRE ATT&CK <b>T1558.003</b>). Por isso conta com SPN precisa de senha longa e aleatória (de novo, gMSA) e nunca de privilégio alto. Liste: <code>Get-ADUser -Filter \'ServicePrincipalName -like "*"\' -Properties ServicePrincipalName, PasswordLastSet, MemberOf | Format-List Name, ServicePrincipalName, PasswordLastSet, MemberOf</code>. A krbtgt tem um SPN nativo (<i>kadmin/changepw</i>), esperado.',
        hint: "Get-ADUser -Filter 'ServicePrincipalName -like \"*\"' -Properties ServicePrincipalName, PasswordLastSet, MemberOf | Format-List Name, ServicePrincipalName, PasswordLastSet, MemberOf",
        ok: c => c.ok && /ServicePrincipalName/i.test(c.line) && /MSSQLSvc/.test(c.out) && /CN=Domain Admins/.test(c.out) },
      { t: 'Primeiro o -WhatIf', sol: "Remove-ADGroupMember -Identity 'Domain Admins' -Members joao.pereira -WhatIf",
        d: 'Hora de corrigir, com <b>menor privilégio</b>: cada conta com só o acesso de que precisa. Mudança em grupo privilegiado se testa antes. <b>-WhatIf</b> mostra o que o comando <b>faria</b>, sem fazer: <code>Remove-ADGroupMember -Identity \'Domain Admins\' -Members joao.pereira -WhatIf</code>.',
        hint: "Remove-ADGroupMember -Identity 'Domain Admins' -Members joao.pereira -WhatIf",
        ok: c => c.ok && /^remove-adgroupmember\b/i.test(c.line) && /What if: Performing the operation "Set" on target "CN=Domain Admins/.test(c.out) },
      { t: 'Limpar o Domain Admins', sol: "Remove-ADGroupMember -Identity 'Domain Admins' -Members joao.pereira, svc-sql, adm.rodrigo.barros, Suporte-N2 -Confirm:$false",
        d: 'Agora para valer. Tire de Domain Admins o vendedor (joao.pereira), a conta de serviço do SQL (svc-sql, que precisa só de direitos no SRV-DB01, via SQL-Admins e permissões locais), a conta administrativa desativada (adm.rodrigo.barros) e o grupo do suporte (Suporte-N2, que já tem a delegação para redefinir senhas). <code>Remove-ADGroupMember</code> pede confirmação; num script, você confirma de antemão: <code>Remove-ADGroupMember -Identity \'Domain Admins\' -Members joao.pereira, svc-sql, adm.rodrigo.barros, Suporte-N2 -Confirm:$false</code>. Depois, confira com <code>Get-ADGroupMember \'Domain Admins\' -Recursive</code>.',
        hint: "Remove-ADGroupMember -Identity 'Domain Admins' -Members joao.pereira, svc-sql, adm.rodrigo.barros, Suporte-N2 -Confirm:$false",
        ok: c => c.ok && !!c.sh.ad && same(daNow(c.sh), DA) },
      { t: 'Desativar quem saiu', sol: 'Disable-ADAccount -Identity camila.freitas',
        d: 'O RH confirma: a Camila saiu em julho e a conta dela continua <b>ativa</b>. Desative (sem apagar: a conta guarda o SID, o histórico e as permissões, que podem ser necessários numa auditoria): <code>Disable-ADAccount -Identity camila.freitas</code>. Confira com <code>Search-ADAccount -AccountDisabled -UsersOnly</code>. O Lucas, de licença, fica como está. A lista que sobra para o chamado de correção: tirar a diego.ramos e a adm.rodrigo.barros dos grupos, apagar a teste.ti, migrar svc-sql, svc-backup e svc-impressora para gMSA (ou senha longa trocada todo ano), tirar o PasswordNeverExpires do diretor e pôr as contas adm.* no grupo <b>Protected Users</b>.',
        hint: 'Disable-ADAccount -Identity camila.freitas',
        ok: c => c.ok && !!c.sh.ad && c.sh.ad.users.some(x => x.sam === 'camila.freitas' && !x.enabled) },
      { t: 'Enviar a flag', sol: 'submit CV{svc-sql}', flag: true,
        d: 'Qual conta reunia os três problemas ao mesmo tempo: SPN, senha que nunca expira desde 2019 e Domain Admins? Envie o SamAccountName: <code>submit CV{conta}</code>.',
        hint: 'É a conta do SQL Server.',
        ok: c => norm(c.flag) === 'svc-sql' }
    ],
    end: 'A revisão encontrou o que costuma aparecer em todo AD com alguns anos de uso: <b>contas inativas</b> (Camila, teste.ti), <b>senhas que nunca expiram</b> (contas de serviço e um diretor), <b>Domain Admins inflado</b> (de 3 aprovados para 8 contas, por aninhamento, “acesso temporário” e uma conta desativada esquecida) e uma <b>conta de serviço com SPN, senha antiga e privilégio máximo</b>, o alvo ideal. A correção segue o <b>menor privilégio</b>: cada conta só com o que precisa, contas administrativas separadas das do dia a dia, delegação em vez de Domain Admins, <b>gMSA</b> para serviços, <b>-WhatIf</b> antes de mexer e <b>revisão de acessos</b> periódica com o RH. Na SC-900, isso é governança de identidade: no Entra ID, as <b>revisões de acesso</b> (Access Reviews) e o <b>PIM</b> (Privileged Identity Management, acesso administrativo just-in-time) automatizam o que você fez à mão. No Security+, guarde: least privilege, account audit, offboarding e service accounts.'
  });
})();
