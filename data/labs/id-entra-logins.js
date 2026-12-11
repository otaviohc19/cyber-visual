/* Cyber Visual — data/labs/id-entra-logins.js
   Trilha Identidade, lab 1: logins suspeitos no Microsoft Entra ID (códigos de erro, password spraying,
   país incomum, viagem impossível e fadiga de MFA) com KQL na SigninLogs. Console KQL simulado (js/kql.js).
   Formato: ver data/labs/terminal.js. No cfg, tables = { Nome: { d, cols: { Coluna: tipo }, rows } }.

   Este arquivo também define window.CVAuroraID(): o tenant fictício aurora-tech.com em 9 e 10/12/2026,
   usado pelos três labs de KQL da trilha (id-entra-logins, id-mfa-ca e id-incidente). A história:
   - 03:10 a 03:38 UTC de 10/12: password spraying de 198.51.100.60 por IMAP4 (autenticação legada) contra
     21 contas; a senha da juliana.rocha funciona (IMAP não pede MFA, e a política que bloquearia a
     autenticação legada, CA002, está só em modo de relatório);
   - 09:31 a 09:41: de 203.0.113.88 (Japão), entrando pelo navegador com a senha da Juliana, o atacante
     dispara pedidos de MFA até ela aprovar um (fadiga de MFA). Meia hora antes ela tinha entrado do escritório,
     em São Paulo: viagem impossível;
   - 09:43 a 09:58: registra um autenticador próprio, cria uma regra de caixa de correio que encaminha e esconde
     e-mails de pagamento, consente um app OAuth (MailSync Pro) com Mail.Read e Mail.Send e baixa uma planilha;
   - 11:20: o SOC redefine a senha da Juliana. O resto da contenção é o lab 4.
   Os dados são gerados por código, sempre iguais. IPs públicos de documentação (RFC 5737). */
(function () {
  'use strict';
  window.CVAuroraID = function () {
    let seed = 20261210;
    const rnd = () => { seed = (seed * 1664525 + 1013904223) >>> 0; return seed / 4294967296; };
    const pick = a => a[Math.floor(rnd() * a.length)];
    const D = (day, h, m, s) => new Date(Date.UTC(2026, 11, day, h, m, s || 0));
    const iso = d => d.toISOString().replace(/\.000Z$/, 'Z');
    const add = (d, sec) => new Date(d.getTime() + sec * 1000);
    const byTime = (a, b) => a.TimeGenerated < b.TimeGenerated ? -1 : a.TimeGenerated > b.TimeGenerated ? 1 : 0;
    const dom = '@aurora-tech.com';
    const NAMES = ['ana.souza', 'bruno.lima', 'carla.mendes', 'marcos.alves', 'joao.pereira', 'beatriz.costa', 'rafael.santos', 'juliana.rocha', 'pedro.oliveira', 'larissa.melo',
      'thiago.nunes', 'fernanda.dias', 'lucas.martins', 'camila.freitas', 'diego.ramos', 'patricia.gomes', 'rodrigo.barros', 'aline.teixeira', 'vinicius.cardoso', 'sabrina.lopes', 'ricardo.prado'];
    const ADMINS = ['ana.souza', 'bruno.lima'];
    const APPS = ['Microsoft Teams', 'Office 365 Exchange Online', 'Microsoft 365', 'SharePoint Online', 'OneDrive'];
    const OFFICE = '192.0.2.80', HOME = ['192.0.2.140', '192.0.2.141', '192.0.2.152', '192.0.2.163'];
    const SPRAY = '198.51.100.60', ATK = '203.0.113.88', HOTEL = '198.51.100.140';
    const GEO = {
      BR: { city: 'São Paulo', state: 'São Paulo', countryOrRegion: 'BR' },
      PT: { city: 'Lisboa', state: 'Lisboa', countryOrRegion: 'PT' },
      US: { city: 'Ashburn', state: 'Virginia', countryOrRegion: 'US' },
      JP: { city: 'Tokyo', state: 'Tokyo', countryOrRegion: 'JP' }
    };
    const DESC = {
      0: '',
      50126: 'Error validating credentials due to invalid username or password.',
      50053: 'Sign-in was blocked because it came from an IP address with malicious activity.',
      50074: 'Strong Authentication is required.',
      500121: 'Authentication failed during strong authentication request.'
    };
    const CA1 = 'CA001 - Exigir MFA para todos os usuários', CA2 = 'CA002 - Bloquear autenticação legada', CA3 = 'CA003 - MFA resistente a phishing para administradores';
    const LEGACY = ['IMAP4', 'POP3', 'Authenticated SMTP', 'Exchange ActiveSync', 'Other clients'];
    /* resultado de cada política de acesso condicional, como a SigninLogs grava em ConditionalAccessPolicies.
       As políticas valem para todos os apps; o que muda é o alvo:
       - CA001 (MFA): todos os usuários menos o grupo de exclusão do diretor, e só os client apps "Navegador" e
         "Apps móveis e clientes desktop" (autenticação moderna). Login por IMAP, POP3, SMTP AUTH... não casa com
         a condição clientType, então a CA001 dá notApplied: por isso existe a CA002;
       - CA002 (bloquear autenticação legada): client apps "Exchange ActiveSync" e "Outros clientes", em report-only;
       - CA003 (MFA resistente a phishing): só o grupo de administradores.
       conditionsSatisfied / conditionsNotSatisfied dizem quais condições a entrada atendeu ou não. */
    const COND = ['application', 'users', 'clientType'];
    const pol = (name, grant, result, miss) => ({ displayName: name, enforcedGrantControls: grant, result,
      conditionsSatisfied: COND.filter(x => x !== miss).join(','), conditionsNotSatisfied: miss || 'none' });
    function caOf(user, rt, client) {
      if (rt === 50126 || rt === 50053) return { st: 'notApplied', ps: [] };
      const legacy = LEGACY.includes(client), adm = ADMINS.includes(user);
      const ca3 = r => pol(CA3, ['RequireAuthenticationStrength'], adm ? r : 'notApplied', adm ? (r === 'notApplied' ? 'clientType' : null) : 'users');
      if (legacy) return { st: 'notApplied', ps: [pol(CA1, ['Mfa'], 'notApplied', 'clientType'), pol(CA2, ['Block'], 'reportOnlyFailure'), ca3('notApplied')] };
      if (user === 'ricardo.prado') return { st: 'notApplied', ps: [pol(CA1, ['Mfa'], 'notApplied', 'users'), pol(CA2, ['Block'], 'reportOnlyNotApplied', 'clientType'), pol(CA3, ['RequireAuthenticationStrength'], 'notApplied', 'users')] };
      const r1 = rt === 0 ? 'success' : 'failure';
      return { st: r1, ps: [pol(CA1, ['Mfa'], r1), pol(CA2, ['Block'], 'reportOnlyNotApplied', 'clientType'), ca3(r1)] };
    }

    /* ---------- SigninLogs ---------- */
    const S = [];
    const sign = (t, user, ip, rt, app, loc, client, risk) => {
      const ca = caOf(user, rt, client || 'Browser');
      const mfa = rt === 50074 || rt === 500121 || (rt === 0 && ca.ps.some(p => p.result === 'success' && p.enforcedGrantControls.includes('Mfa')));
      S.push({
        TimeGenerated: iso(t), UserPrincipalName: user + dom, IPAddress: ip, Location: loc, LocationDetails: GEO[loc],
        ResultType: String(rt), ResultDescription: DESC[rt], AppDisplayName: app, ClientAppUsed: client || 'Browser',
        AuthenticationRequirement: mfa ? 'multiFactorAuthentication' : 'singleFactorAuthentication',
        ConditionalAccessStatus: ca.st, ConditionalAccessPolicies: ca.ps, RiskLevelDuringSignIn: risk || 'none'
      });
    };
    const modern = () => rnd() < 0.55 ? 'Browser' : 'Mobile Apps and Desktop clients';
    const normal = u => u !== 'juliana.rocha' && u !== 'pedro.oliveira' && u !== 'ricardo.prado';
    /* 9/12: expediente normal */
    for (let i = 0; i < 46; i++) { const u = pick(NAMES.filter(normal)); sign(add(D(9, 11, 0), Math.floor(rnd() * 9.5 * 3600)), u, rnd() < 0.75 ? OFFICE : pick(HOME), 0, pick(APPS), 'BR', modern()); }
    /* o Pedro está em Lisboa a trabalho desde o dia 8 (viagem avisada ao RH): sempre do mesmo hotel, com MFA */
    [[9, 9, 5], [9, 13, 40], [9, 16, 12], [10, 8, 20], [10, 10, 47]].forEach(([d, h, m]) => sign(D(d, h, m, 11), 'pedro.oliveira', HOTEL, 0, pick(APPS), 'PT', modern()));
    /* a impressora multifuncional manda os scans por SMTP AUTH (autenticação legada) com uma conta de serviço */
    for (let h = 11; h <= 20; h += 3) sign(D(9, h, 12, 30), 'svc-impressora', OFFICE, 0, 'Office 365 Exchange Online', 'BR', 'Authenticated SMTP');
    for (let h = 11; h <= 11; h += 3) sign(D(10, h, 15, 30), 'svc-impressora', OFFICE, 0, 'Office 365 Exchange Online', 'BR', 'Authenticated SMTP');
    sign(D(10, 8, 9, 30), 'svc-impressora', OFFICE, 0, 'Office 365 Exchange Online', 'BR', 'Authenticated SMTP');
    /* 10/12: password spraying por IMAP4, uma senha comum contra cada conta */
    NAMES.forEach((u, k) => sign(add(D(10, 3, 10), k * 57 + Math.floor(rnd() * 20)), u, SPRAY, u === 'juliana.rocha' ? 0 : 50126, 'Office 365 Exchange Online', 'US', 'IMAP4'));
    /* segunda rodada: o Entra já barra as entradas que vêm desse IP, agora conhecido por atividade maliciosa (50053).
       Não é o smart lockout: ele trava a CONTA depois de várias senhas erradas (limite padrão: 10), e aqui cada
       conta teve uma falha só. O 50053 cobre os dois casos; a descrição diz qual foi. */
    ['ana.souza', 'beatriz.costa', 'lucas.martins', 'diego.ramos', 'aline.teixeira', 'ricardo.prado'].forEach((u, k) => sign(add(D(10, 3, 31), k * 70), u, SPRAY, 50053, 'Office 365 Exchange Online', 'US', 'IMAP4'));
    /* 10/12: início do expediente */
    for (let i = 0; i < 64; i++) { const u = pick(NAMES.filter(normal)); sign(add(D(10, 7, 0), Math.floor(rnd() * 290 * 60)), u, rnd() < 0.78 ? OFFICE : pick(HOME), 0, pick(APPS), 'BR', modern()); }
    /* erros de digitação de verdade: uma falha e o acerto logo depois */
    [['thiago.nunes', 7, 48], ['larissa.melo', 8, 31], ['rafael.santos', 10, 6]].forEach(([u, h, m]) => {
      sign(D(10, h, m, 10), u, OFFICE, 50126, 'Microsoft Teams', 'BR', 'Mobile Apps and Desktop clients');
      sign(D(10, h, m, 38), u, OFFICE, 0, 'Microsoft Teams', 'BR', 'Mobile Apps and Desktop clients');
    });
    /* a Juliana de verdade, no escritório em São Paulo */
    sign(D(9, 11, 2, 40), 'juliana.rocha', OFFICE, 0, 'Microsoft Teams', 'BR', 'Mobile Apps and Desktop clients');
    sign(D(9, 14, 20, 5), 'juliana.rocha', OFFICE, 0, 'Microsoft 365', 'BR', 'Browser');
    sign(D(10, 8, 58, 14), 'juliana.rocha', OFFICE, 0, 'Microsoft Teams', 'BR', 'Mobile Apps and Desktop clients');
    sign(D(10, 9, 2, 3), 'juliana.rocha', OFFICE, 0, 'Office 365 Exchange Online', 'BR', 'Browser');
    /* o atacante, do Japão, pelo navegador: pede MFA até ela aprovar (fadiga de MFA) */
    [[9, 31, 5, 50074], [9, 31, 40, 500121], [9, 33, 10, 50074], [9, 33, 52, 500121], [9, 36, 2, 50074], [9, 36, 45, 500121], [9, 40, 30, 50074], [9, 41, 12, 0]]
      .forEach(([h, m, s, rt]) => sign(D(10, h, m, s), 'juliana.rocha', ATK, rt, 'Microsoft 365', 'JP', 'Browser', 'medium'));
    sign(D(10, 9, 43, 5), 'juliana.rocha', ATK, 0, 'My Signins', 'JP', 'Browser', 'medium');
    sign(D(10, 9, 46, 30), 'juliana.rocha', ATK, 0, 'Office 365 Exchange Online', 'JP', 'Browser', 'medium');
    sign(D(10, 9, 51, 40), 'juliana.rocha', ATK, 0, 'Microsoft 365', 'JP', 'Browser', 'medium');
    sign(D(10, 9, 56, 2), 'juliana.rocha', ATK, 0, 'SharePoint Online', 'JP', 'Browser', 'medium');
    /* o diretor financeiro ficou fora da política de MFA "a pedido" */
    [[9, 12, 10], [9, 17, 44], [10, 9, 15], [10, 11, 32]].forEach(([d, h, m]) => sign(D(d, h, m, 20), 'ricardo.prado', d === 9 ? pick(HOME) : OFFICE, 0, pick(APPS), 'BR', 'Browser'));
    S.sort(byTime);

    /* ---------- AuditLogs (Microsoft Entra ID) ---------- */
    const A = [];
    let gid = 0;
    const guid = () => { gid++; const h = n => ((seed = (seed * 1664525 + 1013904223) >>> 0) >>> 0).toString(16).padStart(8, '0').slice(0, n); return `${h(8)}-${h(4)}-4${h(3)}-a${h(3)}-${h(8)}${h(4)}`; };
    const who = (u, ip) => ({ user: { id: guid(), displayName: null, userPrincipalName: u + dom, ipAddress: ip, roles: [] } });
    const tUser = (u, mods) => ({ id: guid(), displayName: null, type: 'User', userPrincipalName: u + dom, modifiedProperties: mods || [] });
    const aud = (t, op, cat, svc, by, targets, reason) => A.push({ TimeGenerated: iso(t), OperationName: op, Category: cat, Result: 'success', ResultReason: reason || '', LoggedByService: svc, InitiatedBy: by, TargetResources: targets });
    const mp = (n, o, v) => ({ displayName: n, oldValue: o, newValue: v });
    aud(D(9, 11, 40, 2), 'Update user', 'UserManagement', 'Core Directory', who('ana.souza', OFFICE), [tUser('sabrina.lopes', [mp('Department', '[]', '["Vendas"]')])]);
    aud(D(9, 11, 41, 30), 'Add member to group', 'GroupManagement', 'Core Directory', who('ana.souza', OFFICE), [tUser('sabrina.lopes'), { id: guid(), displayName: 'Vendas', type: 'Group', modifiedProperties: [] }]);
    aud(D(9, 13, 5, 12), 'User registered security info', 'UserManagement', 'Authentication Methods', who('sabrina.lopes', OFFICE), [tUser('sabrina.lopes')], 'User registered Authenticator App with Notification and Code');
    aud(D(9, 15, 22, 48), 'Add service principal', 'ApplicationManagement', 'Core Directory', who('ana.souza', OFFICE), [{ id: guid(), displayName: 'Zoom', type: 'ServicePrincipal', modifiedProperties: [] }]);
    aud(D(9, 15, 22, 50), 'Consent to application', 'ApplicationManagement', 'Core Directory', who('ana.souza', OFFICE), [{ id: guid(), displayName: 'Zoom', type: 'ServicePrincipal', modifiedProperties: [mp('ConsentContext.IsAdminConsent', '', '"True"'), mp('ConsentAction.Permissions', '', '"Scope: User.Read Calendars.ReadWrite"')] }]);
    aud(D(9, 16, 2, 7), 'Reset user password', 'UserManagement', 'Core Directory', who('bruno.lima', OFFICE), [tUser('carla.mendes')]);
    aud(D(10, 8, 14, 33), 'Update user', 'UserManagement', 'Core Directory', who('ana.souza', OFFICE), [tUser('vinicius.cardoso', [mp('JobTitle', '["Estagiário"]', '["Analista"]')])]);
    /* o atacante, com a sessão da Juliana */
    aud(D(10, 9, 44, 21), 'User registered security info', 'UserManagement', 'Authentication Methods', who('juliana.rocha', ATK), [tUser('juliana.rocha')], 'User registered Authenticator App with Notification and Code');
    const APP = { id: guid(), displayName: 'MailSync Pro', type: 'ServicePrincipal' };
    aud(D(10, 9, 52, 15), 'Add service principal', 'ApplicationManagement', 'Core Directory', who('juliana.rocha', ATK), [Object.assign({ modifiedProperties: [] }, APP)]);
    aud(D(10, 9, 52, 17), 'Add delegated permission grant', 'ApplicationManagement', 'Core Directory', who('juliana.rocha', ATK), [{ id: guid(), displayName: 'Microsoft Graph', type: 'ServicePrincipal', modifiedProperties: [mp('DelegatedPermissionGrant.Scope', '""', '"Mail.Read Mail.Send MailboxSettings.ReadWrite offline_access User.Read"')] }, Object.assign({ modifiedProperties: [] }, APP)]);
    aud(D(10, 9, 52, 18), 'Consent to application', 'ApplicationManagement', 'Core Directory', who('juliana.rocha', ATK), [Object.assign({ modifiedProperties: [mp('ConsentContext.IsAdminConsent', '', '"False"'), mp('ConsentAction.Permissions', '', '"Scope: Mail.Read Mail.Send MailboxSettings.ReadWrite offline_access User.Read"')] }, APP)]);
    /* a primeira resposta do SOC */
    aud(D(10, 11, 20, 4), 'Reset user password', 'UserManagement', 'Core Directory', who('bruno.lima', OFFICE), [tUser('juliana.rocha')]);
    A.sort(byTime);

    /* ---------- OfficeActivity (Exchange e SharePoint) ---------- */
    const O = [];
    const off = (t, op, wl, u, ip, params, obj) => O.push({ TimeGenerated: iso(t), Operation: op, OfficeWorkload: wl, UserId: u + dom, ClientIP: ip, ResultStatus: wl === 'Exchange' ? 'True' : 'Succeeded', Parameters: params ? JSON.stringify(params) : '', OfficeObjectId: obj || '' });
    const P = o => Object.entries(o).map(([Name, Value]) => ({ Name, Value }));
    const SP = 'https://auroratechexemplo.sharepoint.com/sites/';
    off(D(9, 12, 33, 9), 'New-InboxRule', 'Exchange', 'beatriz.costa', OFFICE, P({ Name: 'Newsletters', From: 'news@example.org', MoveToFolder: 'Newsletters', StopProcessingRules: 'False', Force: 'False', AlwaysDeleteOutlookRulesBlob: 'False' }));
    for (let i = 0; i < 14; i++) { const u = pick(NAMES.filter(normal)); off(add(D(9, 11, 30), Math.floor(rnd() * 8 * 3600)), pick(['FileAccessed', 'FileAccessed', 'FileModified']), 'SharePoint', u, rnd() < 0.8 ? OFFICE : pick(HOME), null, SP + pick(['Comercial/Shared Documents/propostas-2026.docx', 'Financeiro/Shared Documents/fluxo-de-caixa.xlsx', 'RH/Shared Documents/escala-dezembro.xlsx'])); }
    for (let i = 0; i < 10; i++) { const u = pick(NAMES.filter(normal)); off(add(D(10, 7, 20), Math.floor(rnd() * 4 * 3600)), pick(['FileAccessed', 'FileModified']), 'SharePoint', u, rnd() < 0.8 ? OFFICE : pick(HOME), null, SP + pick(['Comercial/Shared Documents/propostas-2026.docx', 'Financeiro/Shared Documents/fluxo-de-caixa.xlsx'])); }
    off(D(10, 9, 47, 12), 'New-InboxRule', 'Exchange', 'juliana.rocha', ATK, P({ Name: '..', ForwardTo: 'financeiro.aurora@example.net', SubjectOrBodyContainsWords: 'fatura;boleto;pagamento;transferência', MoveToFolder: 'RSS Feeds', MarkAsRead: 'True', StopProcessingRules: 'True', Force: 'False', AlwaysDeleteOutlookRulesBlob: 'False' }));
    off(D(10, 9, 56, 40), 'FileAccessed', 'SharePoint', 'juliana.rocha', ATK, null, SP + 'Financeiro/Shared Documents/contas-a-pagar-dezembro.xlsx');
    off(D(10, 9, 57, 3), 'FileDownloaded', 'SharePoint', 'juliana.rocha', ATK, null, SP + 'Financeiro/Shared Documents/contas-a-pagar-dezembro.xlsx');
    O.sort(byTime);

    return {
      SigninLogs: { d: 'entradas (logins) no Microsoft Entra ID: quem, de onde, com qual app, se deu certo e se passou por MFA', cols: { TimeGenerated: 'datetime', UserPrincipalName: 'string', IPAddress: 'string', Location: 'string', LocationDetails: 'dynamic', ResultType: 'string', ResultDescription: 'string', AppDisplayName: 'string', ClientAppUsed: 'string', AuthenticationRequirement: 'string', ConditionalAccessStatus: 'string', ConditionalAccessPolicies: 'dynamic', RiskLevelDuringSignIn: 'string' }, rows: S },
      AuditLogs: { d: 'auditoria do Microsoft Entra ID: métodos de MFA registrados, consentimento a apps, senhas e grupos', cols: { TimeGenerated: 'datetime', OperationName: 'string', Category: 'string', Result: 'string', ResultReason: 'string', LoggedByService: 'string', InitiatedBy: 'dynamic', TargetResources: 'dynamic' }, rows: A },
      OfficeActivity: { d: 'atividade no Microsoft 365: regras de caixa de correio (Exchange) e arquivos (SharePoint)', cols: { TimeGenerated: 'datetime', Operation: 'string', OfficeWorkload: 'string', UserId: 'string', ClientIP: 'string', ResultStatus: 'string', Parameters: 'string', OfficeObjectId: 'string' }, rows: O }
    };
  };

  const T = window.CVAuroraID();
  const S = T.SigninLogs.rows;
  const SPRAY = '198.51.100.60', ATK = '203.0.113.88', JU = 'juliana.rocha@aurora-tech.com';
  const nSprayUsers = new Set(S.filter(r => r.IPAddress === SPRAY).map(r => r.UserPrincipalName)).size;
  const norm = s => String(s || '').normalize('NFD').replace(/[̀-ͯ]/g, '').toLowerCase().replace(/^cv\{|\}$/g, '').trim();
  const has = (c, col) => (c.cols || []).includes(col);
  const rows = c => c.rows || [];

  window.LABS = window.LABS || [];
  window.LABS.push({
    id: 'id-entra-logins', mod: 'identidade', n: 1, ic: 'finger', shell: 'kql',
    title: 'Logins suspeitos no Entra ID',
    lede: 'Quinta-feira, 10/12, meio-dia. A caixa de entrada do SOC amanheceu com alertas de login. Leia a SigninLogs do Microsoft Entra ID: entenda os códigos de erro, ache o password spraying, confira países e cidades e descubra qual conta caiu.',
    min: 25, lvl: 'Intermediário',
    cmds: ['SigninLogs', '| where', '| summarize count() by', 'dcount()', 'in (...)', '| project', 'LocationDetails.city', 'tostring()', '| sort by', 'submit'],
    cfg: { user: 'ana', host: 'law-aurora-identidade', prompt: 'KQL>', now: '2026-12-10T12:00:00Z', tables: { SigninLogs: T.SigninLogs } },
    tasks: [
      { t: 'Os códigos de erro do Entra', sol: 'SigninLogs | where ResultType != "0" | summarize Falhas = count() by ResultType, ResultDescription',
        d: 'Cada entrada no Microsoft Entra ID vira uma linha da <b>SigninLogs</b>. A coluna <b>ResultType</b> é o código do resultado: <code>"0"</code> é sucesso e o resto é erro, com a explicação em <b>ResultDescription</b>. No Sentinel, ResultType é <b>texto</b> (string), então o código vai entre aspas. Agrupe as falhas por código: <code>SigninLogs | where ResultType != "0" | summarize Falhas = count() by ResultType, ResultDescription</code>. Os que você vai ver: <b>50126</b> (usuário ou senha errados), <b>50053</b> (conta travada pelo <i>smart lockout</i>, ou entrada bloqueada por vir de IP com atividade maliciosa conhecida: o caso aqui, como diz a ResultDescription), <b>50074</b> (a senha estava <b>certa</b> e o Entra pediu o segundo fator) e <b>500121</b> (o segundo fator falhou: o pedido de MFA foi recusado ou expirou).',
        hint: 'SigninLogs | where ResultType != "0" | summarize Falhas = count() by ResultType, ResultDescription',
        ok: c => c.ok && /summarize/.test(c.line) && has(c, 'ResultType') && ['50126', '50053', '50074', '500121'].every(x => rows(c).some(r => r.ResultType === x)) && rows(c).every(r => r.ResultType !== '0') },
      { t: 'Muitas contas, poucas tentativas', sol: 'SigninLogs | where ResultType in ("50126", "50053") | summarize Falhas = count(), Contas = dcount(UserPrincipalName) by IPAddress | sort by Contas desc',
        d: 'Na <b>força bruta</b>, um IP tenta muitas senhas contra <b>uma</b> conta. No <b>password spraying</b> é o contrário: uma ou duas senhas comuns (Verao2026!, Aurora@123) contra <b>muitas</b> contas, para não disparar o bloqueio de nenhuma. A assinatura é um IP com muitas contas diferentes e quase uma falha por conta. Conte as duas coisas por IP: <code>SigninLogs | where ResultType in ("50126", "50053") | summarize Falhas = count(), Contas = dcount(UserPrincipalName) by IPAddress | sort by Contas desc</code>.',
        hint: 'SigninLogs | where ResultType in ("50126", "50053") | summarize Falhas = count(), Contas = dcount(UserPrincipalName) by IPAddress | sort by Contas desc',
        ok: c => c.ok && /dcount\(\s*UserPrincipalName\s*\)/.test(c.line) && has(c, 'IPAddress') && rows(c).length > 1 && rows(c)[0].IPAddress === SPRAY },
      { t: 'De onde veio o spraying?', sol: `submit CV{${SPRAY}}`, flag: true, ans: true,
        d: `Qual IP pulverizou senhas contra ${nSprayUsers - 1} ou mais contas? Responda: <code>submit CV{ip}</code>.`,
        hint: 'É o IP do topo da consulta anterior, com mais contas diferentes.',
        ok: c => norm(c.flag) === SPRAY },
      { t: 'Alguma senha funcionou?', sol: `SigninLogs | where IPAddress == "${SPRAY}" and ResultType == "0" | project TimeGenerated, UserPrincipalName, AppDisplayName, ClientAppUsed, AuthenticationRequirement`,
        d: `Spraying só importa se acertou alguma senha. Filtre os <b>sucessos</b> desse IP e veja por qual cliente entraram: <code>SigninLogs | where IPAddress == "${SPRAY}" and ResultType == "0" | project TimeGenerated, UserPrincipalName, AppDisplayName, ClientAppUsed, AuthenticationRequirement</code>. Repare em <b>ClientAppUsed</b>: <i>IMAP4</i> é um protocolo de <b>autenticação legada</b> (como POP3 e SMTP AUTH), que manda usuário e senha e não sabe pedir MFA. Por isso <b>AuthenticationRequirement</b> diz <i>singleFactorAuthentication</i>.`,
        hint: `SigninLogs | where IPAddress == "${SPRAY}" and ResultType == "0" | project TimeGenerated, UserPrincipalName, AppDisplayName, ClientAppUsed, AuthenticationRequirement`,
        ok: c => c.ok && has(c, 'UserPrincipalName') && has(c, 'ClientAppUsed') && rows(c).length === 1 && rows(c)[0].UserPrincipalName === JU && rows(c)[0].ClientAppUsed === 'IMAP4' },
      { t: 'Países que entram na empresa', sol: 'SigninLogs | where ResultType == "0" | summarize Entradas = count(), Contas = dcount(UserPrincipalName) by Location | sort by Entradas desc',
        d: 'A Aurora Tech só tem escritório em São Paulo. A coluna <b>Location</b> traz o país do IP (código ISO de duas letras). Veja de onde vêm as entradas que <b>deram certo</b>: <code>SigninLogs | where ResultType == "0" | summarize Entradas = count(), Contas = dcount(UserPrincipalName) by Location | sort by Entradas desc</code>. Quase tudo é BR; os países raros, com uma conta só, merecem um olhar.',
        hint: 'SigninLogs | where ResultType == "0" | summarize Entradas = count(), Contas = dcount(UserPrincipalName) by Location | sort by Entradas desc',
        ok: c => c.ok && has(c, 'Location') && !has(c, 'UserPrincipalName') && ['BR', 'PT', 'JP', 'US'].every(x => rows(c).some(r => r.Location === x)) && rows(c)[0].Location === 'BR' },
      { t: 'Quem está lá fora?', sol: 'SigninLogs | where ResultType == "0" and Location != "BR" | summarize Entradas = count(), Inicio = min(TimeGenerated), Fim = max(TimeGenerated) by UserPrincipalName, Location, IPAddress',
        d: 'Agora, quem entrou de fora do Brasil, de qual IP e em que intervalo: <code>SigninLogs | where ResultType == "0" and Location != "BR" | summarize Entradas = count(), Inicio = min(TimeGenerated), Fim = max(TimeGenerated) by UserPrincipalName, Location, IPAddress</code>. País incomum <b>não é prova</b> de ataque: o RH avisou que o Pedro está em Lisboa a trabalho desde o dia 8, e as entradas dele são de um IP só, por dias, com MFA. Contexto separa o falso positivo do incidente. Duas linhas são da mesma pessoa, de dois países diferentes, no mesmo dia.',
        hint: 'SigninLogs | where ResultType == "0" and Location != "BR" | summarize Entradas = count(), Inicio = min(TimeGenerated), Fim = max(TimeGenerated) by UserPrincipalName, Location, IPAddress',
        ok: c => c.ok && has(c, 'UserPrincipalName') && has(c, 'Location') && rows(c).some(r => r.Location === 'JP' && r.UserPrincipalName === JU) && rows(c).some(r => r.Location === 'PT') && rows(c).every(r => r.Location !== 'BR') },
      { t: 'Viagem impossível', sol: `SigninLogs | where UserPrincipalName == "${JU}" and TimeGenerated > datetime(2026-12-10T08:00:00Z) | project TimeGenerated, IPAddress, Cidade = tostring(LocationDetails.city), ResultType, AppDisplayName`,
        d: `A coluna <b>LocationDetails</b> é do tipo <b>dynamic</b> (um objeto JSON com cidade, estado e país). Um campo de dentro se lê com ponto: <code>LocationDetails.city</code>, e <code>tostring()</code> transforma em texto. Veja a manhã da Juliana: <code>SigninLogs | where UserPrincipalName == "${JU}" and TimeGenerated &gt; datetime(2026-12-10T08:00:00Z) | project TimeGenerated, IPAddress, Cidade = tostring(LocationDetails.city), ResultType, AppDisplayName</code>. Às 09:02 ela entra do escritório em São Paulo; às 09:31 alguém entra de Tóquio, a 18.500 km. Ninguém viaja isso em meia hora: é a <b>viagem impossível</b>, um dos sinais que o Entra ID Protection usa para calcular o risco da entrada.`,
        hint: `SigninLogs | where UserPrincipalName == "${JU}" and TimeGenerated > datetime(2026-12-10T08:00:00Z) | project TimeGenerated, IPAddress, Cidade = tostring(LocationDetails.city), ResultType, AppDisplayName`,
        ok: c => c.ok && /LocationDetails/.test(c.line) && rows(c).some(r => Object.values(r).includes('Tokyo')) && rows(c).some(r => Object.values(r).includes('São Paulo')) && rows(c).every(r => !r.UserPrincipalName || r.UserPrincipalName === JU) },
      { t: 'Fadiga de MFA', sol: `SigninLogs | where IPAddress == "${ATK}" | summarize Tentativas = count(), Primeira = min(TimeGenerated) by ResultType, ResultDescription | sort by Primeira asc`,
        d: `O atacante de Tóquio já tinha a senha (ela caiu no spraying). Faltava o segundo fator. Resuma o que esse IP conseguiu: <code>SigninLogs | where IPAddress == "${ATK}" | summarize Tentativas = count(), Primeira = min(TimeGenerated) by ResultType, ResultDescription | sort by Primeira asc</code>. Vários <b>50074</b> (senha certa, MFA pedido) e <b>500121</b> (pedido recusado), e depois um <b>0</b>: de tanto receber notificações no celular, a Juliana aprovou uma. É a <b>fadiga de MFA</b> (<i>MFA fatigue</i> ou <i>push bombing</i>). A defesa é o <b>number matching</b> (o usuário digita no app o número mostrado na tela de login), o contexto geográfico na notificação e métodos resistentes a phishing, como FIDO2 e Windows Hello for Business.`,
        hint: `SigninLogs | where IPAddress == "${ATK}" | summarize Tentativas = count(), Primeira = min(TimeGenerated) by ResultType, ResultDescription | sort by Primeira asc`,
        ok: c => c.ok && new RegExp(ATK.replace(/\./g, '\\.')).test(c.line) && has(c, 'ResultType') && ['50074', '500121', '0'].every(x => rows(c).some(r => r.ResultType === x)) },
      { t: 'Enviar a flag', sol: `submit CV{${JU}}`, flag: true,
        d: 'Qual conta foi comprometida (senha descoberta no spraying e MFA aprovado por fadiga)? Envie o UserPrincipalName: <code>submit CV{usuario@aurora-tech.com}</code>.',
        hint: 'É a conta que teve sucesso pelo IMAP4 de madrugada e entrou de Tóquio de manhã.',
        ok: c => [JU, 'juliana.rocha'].includes(norm(c.flag)) }
    ],
    end: 'Resumo da madrugada e da manhã: das <b>03:10 às 03:38</b>, 198.51.100.60 pulverizou uma senha comum contra 21 contas por <b>IMAP4</b> (MITRE ATT&CK <b>T1110.003</b> Password Spraying) e acertou a da Juliana, sem MFA porque o protocolo é legado. Às <b>09:31</b>, de Tóquio, o atacante usou essa senha no navegador e bombardeou a Juliana com pedidos de MFA até ela aprovar às <b>09:41</b> (<b>T1621</b> Multi-Factor Authentication Request Generation), meia hora depois de ela entrar do escritório em São Paulo. Guarde os códigos <b>0</b>, <b>50126</b>, <b>50053</b>, <b>50074</b> e <b>500121</b> (no KQL, entre aspas: a coluna ResultType é texto), e a diferença entre força bruta (um alvo, muitas senhas) e spraying (muitos alvos, poucas senhas). Na SC-900, isso é o <b>Microsoft Entra ID Protection</b> (risco de entrada e de usuário, viagem impossível, IP anônimo) e o <b>bloqueio inteligente</b> (<i>smart lockout</i>, que trava a conta depois de senhas erradas demais). No próximo lab, você descobre por que a autenticação legada passou e o que o acesso condicional deveria ter barrado.'
  });
})();
