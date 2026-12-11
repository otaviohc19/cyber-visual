/* Cyber Visual — data/labs/id-incidente.js
   Trilha Identidade, lab 4: incidente de conta comprometida no Microsoft 365 (SigninLogs, AuditLogs e OfficeActivity):
   método de MFA do atacante, consentimento a app OAuth, regra de caixa de correio, linha do tempo com search e
   o plano de contenção. Console KQL simulado (js/kql.js). Formato: ver data/labs/terminal.js.
   Os dados vêm de window.CVAuroraID() (data/labs/id-entra-logins.js). */
(function () {
  'use strict';
  if (!window.CVAuroraID) return;
  const T = window.CVAuroraID();
  const ATK = '203.0.113.88', JU = 'juliana.rocha@aurora-tech.com', FWD = 'financeiro.aurora@example.net';
  const nAtk = ['SigninLogs', 'AuditLogs', 'OfficeActivity'].reduce((n, k) => n + T[k].rows.filter(r => JSON.stringify(r).includes(ATK)).length, 0);
  const norm = s => String(s || '').normalize('NFD').replace(/[̀-ͯ]/g, '').toLowerCase().replace(/^cv\{|\}$/g, '').trim();
  const has = (c, col) => (c.cols || []).includes(col);
  const rows = c => c.rows || [];
  const vals = r => Object.values(r).map(v => typeof v === 'object' && v ? JSON.stringify(v) : String(v));

  window.LABS = window.LABS || [];
  window.LABS.push({
    id: 'id-incidente', mod: 'identidade', n: 4, ic: 'alert', shell: 'kql',
    title: 'Incidente: conta comprometida no Microsoft 365',
    lede: 'O atacante ficou 15 minutos dentro da conta da Juliana. Às 11:20 o SOC redefiniu a senha dela, mas isso basta? Cruze a SigninLogs com a auditoria do Entra ID e a atividade do Microsoft 365, monte a linha do tempo e descubra o que ficou para trás.',
    min: 30, lvl: 'Avançado',
    cmds: ['AuditLogs', 'OfficeActivity', 'search "203.0.113.88"', 'tostring(InitiatedBy.user.userPrincipalName)', 'TargetResources[0].displayName', '| where ... has', '| project', '| sort by TimeGenerated asc', 'submit'],
    cfg: { user: 'ana', host: 'law-aurora-identidade', prompt: 'KQL>', now: '2026-12-10T12:00:00Z', tables: { SigninLogs: T.SigninLogs, AuditLogs: T.AuditLogs, OfficeActivity: T.OfficeActivity } },
    tasks: [
      { t: 'As fontes do incidente', sol: '.show tables',
        d: 'Num incidente de identidade, três tabelas contam a história: <b>SigninLogs</b> (quem entrou, de onde), <b>AuditLogs</b> (o que mudou no diretório do Entra ID: métodos de MFA, apps, senhas, grupos) e <b>OfficeActivity</b> (o que foi feito no Exchange e no SharePoint). Confira: <code>.show tables</code>.',
        hint: '.show tables',
        ok: c => c.ok && /show tables|^tables$/i.test(c.line) && /AuditLogs/.test(c.out) && /OfficeActivity/.test(c.out) },
      { t: 'O que mudou no diretório', sol: `AuditLogs | where TimeGenerated > datetime(2026-12-10T09:41:00Z) | project TimeGenerated, OperationName, Usuario = tostring(InitiatedBy.user.userPrincipalName), IP = tostring(InitiatedBy.user.ipAddress)`,
        d: 'A entrada do atacante deu certo às 09:41. Veja o que aconteceu na <b>AuditLogs</b> a partir daí. Quem fez cada ação fica em <b>InitiatedBy</b>, uma coluna dynamic: <code>InitiatedBy.user.userPrincipalName</code> é a conta e <code>InitiatedBy.user.ipAddress</code>, o IP. Rode: <code>AuditLogs | where TimeGenerated &gt; datetime(2026-12-10T09:41:00Z) | project TimeGenerated, OperationName, Usuario = tostring(InitiatedBy.user.userPrincipalName), IP = tostring(InitiatedBy.user.ipAddress)</code>.',
        hint: 'AuditLogs | where TimeGenerated > datetime(2026-12-10T09:41:00Z) | project TimeGenerated, OperationName, Usuario = tostring(InitiatedBy.user.userPrincipalName), IP = tostring(InitiatedBy.user.ipAddress)',
        ok: c => c.ok && /^AuditLogs\b/.test(c.line) && /InitiatedBy/.test(c.line) && rows(c).some(r => vals(r).includes('User registered security info') && vals(r).includes(ATK)) && rows(c).some(r => vals(r).includes('Consent to application')) },
      { t: 'Um MFA para o atacante', sol: 'AuditLogs | where OperationName == "User registered security info" | project TimeGenerated, Usuario = tostring(InitiatedBy.user.userPrincipalName), IP = tostring(InitiatedBy.user.ipAddress), ResultReason',
        d: 'A primeira coisa que o atacante fez, às 09:44, foi <b>registrar um método de MFA</b> dele na conta da Juliana. Assim, mesmo que a senha mude, quem tiver a nova senha passa no segundo fator com o celular do atacante (é persistência: MITRE ATT&CK <b>T1098.005</b> Device Registration). Compare com o cadastro legítimo da Sabrina, recém-contratada, feito do escritório: <code>AuditLogs | where OperationName == "User registered security info" | project TimeGenerated, Usuario = tostring(InitiatedBy.user.userPrincipalName), IP = tostring(InitiatedBy.user.ipAddress), ResultReason</code>.',
        hint: 'AuditLogs | where OperationName == "User registered security info" | project TimeGenerated, Usuario = tostring(InitiatedBy.user.userPrincipalName), IP = tostring(InitiatedBy.user.ipAddress), ResultReason',
        ok: c => c.ok && /User registered security info/.test(c.line) && has(c, 'ResultReason') && rows(c).length === 2 && rows(c).some(r => vals(r).includes(ATK)) },
      { t: 'Um app com acesso ao e-mail', sol: 'AuditLogs | where OperationName == "Consent to application" | project TimeGenerated, Usuario = tostring(InitiatedBy.user.userPrincipalName), App = tostring(TargetResources[0].displayName), Detalhes = tostring(TargetResources[0].modifiedProperties)',
        d: 'Às 09:52, a conta da Juliana <b>consentiu</b> um aplicativo OAuth. Com o consentimento, o app ganha um token para agir em nome dela, com as permissões pedidas, sem precisar da senha (<b>T1528</b> Steal Application Access Token: é o “phishing de consentimento”). O app e as permissões ficam em <b>TargetResources</b>, uma lista: <code>TargetResources[0]</code> é o primeiro item. Rode: <code>AuditLogs | where OperationName == "Consent to application" | project TimeGenerated, Usuario = tostring(InitiatedBy.user.userPrincipalName), App = tostring(TargetResources[0].displayName), Detalhes = tostring(TargetResources[0].modifiedProperties)</code>. Compare o consentimento do Zoom, dado por uma administradora (<i>IsAdminConsent True</i>), com o do outro app, dado pela própria usuária, com <b>Mail.Read</b> e <b>Mail.Send</b> (ler e enviar e-mail como ela).',
        hint: 'AuditLogs | where OperationName == "Consent to application" | project TimeGenerated, Usuario = tostring(InitiatedBy.user.userPrincipalName), App = tostring(TargetResources[0].displayName), Detalhes = tostring(TargetResources[0].modifiedProperties)',
        ok: c => c.ok && /Consent to application/.test(c.line) && /TargetResources/.test(c.line) && rows(c).some(r => vals(r).includes('MailSync Pro')) && rows(c).some(r => vals(r).includes('Zoom')) },
      { t: 'A regra de caixa de correio', sol: `OfficeActivity | where Operation == "New-InboxRule" | project TimeGenerated, UserId, ClientIP, Parameters`,
        d: 'Regras de caixa de correio são a persistência favorita de quem rouba conta de e-mail: continuam funcionando no servidor mesmo depois da troca de senha. Veja as regras criadas: <code>OfficeActivity | where Operation == "New-InboxRule" | project TimeGenerated, UserId, ClientIP, Parameters</code>. A da Beatriz organiza newsletters. A outra tem nome <b>“..”</b> (feito para passar despercebido), pega e-mails com <i>fatura</i>, <i>boleto</i> e <i>pagamento</i>, <b>encaminha</b> para fora (<i>ForwardTo</i>), marca como lida e esconde na pasta <i>RSS Feeds</i>. É o roteiro de uma fraude de pagamento (BEC, <i>business email compromise</i>): o atacante acompanha as cobranças e pede a um cliente que pague numa conta “nova”.',
        hint: 'OfficeActivity | where Operation == "New-InboxRule" | project TimeGenerated, UserId, ClientIP, Parameters',
        ok: c => c.ok && /New-InboxRule/.test(c.line) && has(c, 'Parameters') && rows(c).some(r => String(r.Parameters).includes('ForwardTo')) },
      { t: 'Para onde vão as cópias?', sol: `submit CV{${FWD}}`, flag: true, ans: true,
        d: 'Para qual endereço externo a regra encaminha os e-mails de pagamento? Responda: <code>submit CV{endereco}</code>.',
        hint: 'Está no Parameters da regra “..”, no item ForwardTo.',
        ok: c => norm(c.flag) === FWD },
      { t: 'A linha do tempo', sol: `search "${ATK}" | project TimeGenerated, $table, ResultType, OperationName, Operation | sort by TimeGenerated asc`,
        d: `Junte tudo numa linha do tempo. <code>search</code> procura um texto em <b>todas</b> as tabelas, inclusive dentro das colunas dynamic, e diz de qual tabela veio cada linha (<code>$table</code>): <code>search "${ATK}" | project TimeGenerated, $table, ResultType, OperationName, Operation | sort by TimeGenerated asc</code>. Leia de cima para baixo: os pedidos de MFA, a aprovação às 09:41, o método de MFA, a regra, o consentimento e o download de uma planilha do Financeiro às 09:57.`,
        hint: `search "${ATK}" | project TimeGenerated, $table, ResultType, OperationName, Operation | sort by TimeGenerated asc`,
        ok: c => c.ok && /^search\b/.test(c.line) && rows(c).length === nAtk && rows(c).some(r => r.$table === 'AuditLogs') && rows(c).some(r => r.$table === 'OfficeActivity') && rows(c).every((r, i, a) => !i || r.TimeGenerated >= a[i - 1].TimeGenerated) },
      { t: 'O que o SOC já fez', sol: 'AuditLogs | where TimeGenerated > datetime(2026-12-10T10:00:00Z) | project TimeGenerated, OperationName, Por = tostring(InitiatedBy.user.userPrincipalName), Alvo = tostring(TargetResources[0].userPrincipalName)',
        d: 'Confira a resposta até agora: <code>AuditLogs | where TimeGenerated &gt; datetime(2026-12-10T10:00:00Z) | project TimeGenerated, OperationName, Por = tostring(InitiatedBy.user.userPrincipalName), Alvo = tostring(TargetResources[0].userPrincipalName)</code>. Só um <b>Reset user password</b>. Trocar a senha é necessário, mas não basta: o <b>método de MFA</b> do atacante continua registrado, a <b>regra</b> continua encaminhando e-mail no servidor e o <b>consentimento</b> do app continua valendo. A contenção completa, nesta ordem: (1) <b>revogar as sessões</b> (no portal, “Revogar sessões”; no PowerShell, <code>Revoke-MgUserSignInSession</code>), que invalida os tokens de atualização; (2) redefinir a senha; (3) <b>remover o método de MFA</b> desconhecido e exigir novo registro; (4) <b>apagar a regra</b> e conferir encaminhamentos; (5) <b>revogar o consentimento</b> e desativar o app no tenant; (6) bloquear os IPs, ligar a CA002 e avisar o Financeiro e os clientes sobre pedidos de troca de conta.',
        hint: 'AuditLogs | where TimeGenerated > datetime(2026-12-10T10:00:00Z) | project TimeGenerated, OperationName, Por = tostring(InitiatedBy.user.userPrincipalName), Alvo = tostring(TargetResources[0].userPrincipalName)',
        ok: c => c.ok && /^AuditLogs\b/.test(c.line) && rows(c).length === 1 && vals(rows(c)[0]).includes('Reset user password') && vals(rows(c)[0]).includes(JU) },
      { t: 'Enviar a flag', sol: 'submit CV{MailSync Pro}', flag: true,
        d: 'A troca de senha não desfaz um consentimento OAuth. Qual app precisa ter o consentimento revogado e ser desativado no tenant? Envie o nome: <code>submit CV{Nome do App}</code>.',
        hint: 'É o app do “Consent to application” das 09:52, com Mail.Read e Mail.Send.',
        ok: c => ['mailsync pro', 'mailsyncpro', 'mailsync-pro'].includes(norm(c.flag)) }
    ],
    end: 'Linha do tempo: <b>03:16</b> senha descoberta no spraying por IMAP; <b>09:31 a 09:41</b> fadiga de MFA até a aprovação; <b>09:44</b> autenticador do atacante registrado; <b>09:47</b> regra “..” encaminhando cobranças para fora; <b>09:52</b> consentimento ao MailSync Pro com Mail.Read e Mail.Send; <b>09:57</b> download do contas-a-pagar; <b>11:20</b> senha redefinida. A contenção de uma conta comprometida vai além da senha: <b>revogar sessões</b>, <b>remover métodos de MFA</b> desconhecidos, <b>apagar regras</b> e encaminhamentos, <b>revogar consentimentos</b> OAuth, bloquear os indicadores e caçar o mesmo padrão em outras contas. A prevenção: bloquear a autenticação legada, number matching e MFA resistente a phishing, e o <b>fluxo de consentimento do administrador</b> (usuários pedem, o administrador aprova). Na SC-900, isso cruza o Entra ID (identidade e consentimento), o Microsoft Sentinel (SIEM com AuditLogs e OfficeActivity) e o Defender XDR, que junta alertas de identidade, e-mail e nuvem num só incidente.'
  });
})();
