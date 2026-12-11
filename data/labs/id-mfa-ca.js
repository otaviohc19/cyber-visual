/* Cyber Visual — data/labs/id-mfa-ca.js
   Trilha Identidade, lab 2: MFA e acesso condicional no Entra ID (AuthenticationRequirement, ConditionalAccessStatus,
   ConditionalAccessPolicies com mv-expand, autenticação legada e modo de relatório). Console KQL simulado (js/kql.js).
   Formato: ver data/labs/terminal.js. Os dados vêm de window.CVAuroraID() (data/labs/id-entra-logins.js). */
(function () {
  'use strict';
  if (!window.CVAuroraID) return;
  const T = window.CVAuroraID();
  const S = T.SigninLogs.rows;
  const RP = 'ricardo.prado@aurora-tech.com', CA2 = 'CA002 - Bloquear autenticação legada';
  const LEG = '("IMAP4", "POP3", "Authenticated SMTP", "Exchange ActiveSync", "Other clients")';
  const nRO = S.filter(r => r.ConditionalAccessPolicies.some(p => p.result === 'reportOnlyFailure')).length;
  const norm = s => String(s || '').normalize('NFD').replace(/[̀-ͯ]/g, '').toLowerCase().replace(/^cv\{|\}$/g, '').trim();
  const has = (c, col) => (c.cols || []).includes(col);
  const rows = c => c.rows || [];
  const vals = r => Object.values(r).map(String);

  window.LABS = window.LABS || [];
  window.LABS.push({
    id: 'id-mfa-ca', mod: 'identidade', n: 2, ic: 'lock', shell: 'kql',
    title: 'MFA e acesso condicional',
    lede: 'A senha da Juliana entrou por IMAP sem nenhum segundo fator. A Aurora Tech tem política de MFA para todos, então como? Audite quem entra sem MFA, quais políticas de acesso condicional se aplicaram a cada entrada e o que a autenticação legada ainda deixa passar.',
    min: 25, lvl: 'Intermediário',
    cmds: ['SigninLogs', '| where', '| summarize count() by', 'AuthenticationRequirement', '| mv-expand ConditionalAccessPolicies', 'tostring(ConditionalAccessPolicies.result)', 'in (...)', '| project', 'submit'],
    cfg: { user: 'ana', host: 'law-aurora-identidade', prompt: 'KQL>', now: '2026-12-10T12:00:00Z', tables: { SigninLogs: T.SigninLogs } },
    tasks: [
      { t: 'Com ou sem MFA?', sol: 'SigninLogs | where ResultType == 0 | summarize Entradas = count() by AuthenticationRequirement',
        d: 'A coluna <b>AuthenticationRequirement</b> diz o que a entrada exigiu: <i>multiFactorAuthentication</i> (senha e um segundo fator, como o app Microsoft Authenticator) ou <i>singleFactorAuthentication</i> (só a senha). Conte as entradas que deram certo em cada caso: <code>SigninLogs | where ResultType == 0 | summarize Entradas = count() by AuthenticationRequirement</code>. Numa empresa com “MFA para todos”, o grupo de fator único deveria ser vazio ou quase.',
        hint: 'SigninLogs | where ResultType == 0 | summarize Entradas = count() by AuthenticationRequirement',
        ok: c => c.ok && has(c, 'AuthenticationRequirement') && !has(c, 'UserPrincipalName') && rows(c).some(r => r.AuthenticationRequirement === 'singleFactorAuthentication') && rows(c).some(r => r.AuthenticationRequirement === 'multiFactorAuthentication') },
      { t: 'Quem entra só com a senha', sol: 'SigninLogs | where ResultType == 0 and AuthenticationRequirement == "singleFactorAuthentication" | summarize Entradas = count() by UserPrincipalName, ClientAppUsed',
        d: 'Descubra <b>quem</b> são e <b>por qual cliente</b> entram: <code>SigninLogs | where ResultType == 0 and AuthenticationRequirement == "singleFactorAuthentication" | summarize Entradas = count() by UserPrincipalName, ClientAppUsed</code>. <b>ClientAppUsed</b> separa a autenticação <b>moderna</b> (<i>Browser</i>, <i>Mobile Apps and Desktop clients</i>, que usam OAuth 2.0 e sabem pedir MFA) da <b>legada</b> (<i>IMAP4</i>, <i>POP3</i>, <i>Authenticated SMTP</i>, <i>Exchange ActiveSync</i>, <i>Other clients</i>), que só manda usuário e senha.',
        hint: 'SigninLogs | where ResultType == 0 and AuthenticationRequirement == "singleFactorAuthentication" | summarize Entradas = count() by UserPrincipalName, ClientAppUsed',
        ok: c => c.ok && has(c, 'UserPrincipalName') && has(c, 'ClientAppUsed') && [RP, 'svc-impressora@aurora-tech.com', 'juliana.rocha@aurora-tech.com'].every(u => rows(c).some(r => r.UserPrincipalName === u)) && rows(c).every(r => r.UserPrincipalName !== 'ana.souza@aurora-tech.com') },
      { t: 'O acesso condicional decidiu?', sol: 'SigninLogs | where ResultType == 0 | summarize Entradas = count() by ConditionalAccessStatus',
        d: 'O <b>acesso condicional</b> é o motor de políticas do Entra ID: “<i>se</i> estas condições (usuário, app, local, dispositivo, risco, cliente), <i>então</i> exija isto (MFA, dispositivo em conformidade) ou bloqueie”. <b>ConditionalAccessStatus</b> resume o efeito numa entrada: <i>success</i> (alguma política se aplicou e foi cumprida), <i>failure</i> (se aplicou e não foi cumprida, ou bloqueou) e <i>notApplied</i> (nenhuma política valeu para essa entrada). Conte: <code>SigninLogs | where ResultType == 0 | summarize Entradas = count() by ConditionalAccessStatus</code>. Entradas com sucesso e <i>notApplied</i> passaram sem nenhuma política.',
        hint: 'SigninLogs | where ResultType == 0 | summarize Entradas = count() by ConditionalAccessStatus',
        ok: c => c.ok && has(c, 'ConditionalAccessStatus') && rows(c).some(r => r.ConditionalAccessStatus === 'notApplied') && rows(c).some(r => r.ConditionalAccessStatus === 'success') },
      { t: 'Política por política', sol: `SigninLogs | where UserPrincipalName == "${RP}" and ResultType == 0 | mv-expand ConditionalAccessPolicies | project TimeGenerated, AppDisplayName, Politica = tostring(ConditionalAccessPolicies.displayName), Resultado = tostring(ConditionalAccessPolicies.result)`,
        d: `A coluna <b>ConditionalAccessPolicies</b> é uma <b>lista</b> (dynamic) com cada política avaliada e o resultado. <code>mv-expand</code> abre a lista: cada item vira uma linha. Veja o diretor financeiro, que entra sempre sem MFA: <code>SigninLogs | where UserPrincipalName == "${RP}" and ResultType == 0 | mv-expand ConditionalAccessPolicies | project TimeGenerated, AppDisplayName, Politica = tostring(ConditionalAccessPolicies.displayName), Resultado = tostring(ConditionalAccessPolicies.result)</code>. A <b>CA001</b> dá <i>notApplied</i> para ele: ele está num grupo de <b>exclusão</b> da política, criado “a pedido” para não ser incomodado. Exclusões são necessárias (contas de emergência, por exemplo), mas cada uma precisa de dono, motivo e revisão periódica.`,
        hint: `SigninLogs | where UserPrincipalName == "${RP}" and ResultType == 0 | mv-expand ConditionalAccessPolicies | project TimeGenerated, AppDisplayName, Politica = tostring(ConditionalAccessPolicies.displayName), Resultado = tostring(ConditionalAccessPolicies.result)`,
        ok: c => c.ok && /mv-expand/.test(c.line) && rows(c).length > 0 && rows(c).some(r => vals(r).some(v => /^CA001/.test(v)) && vals(r).includes('notApplied')) && !rows(c).some(r => vals(r).includes('success')) },
      { t: 'Quem está fora da regra?', sol: `submit CV{${RP}}`, flag: true, ans: true,
        d: 'Qual conta de pessoa está excluída da política de MFA para todos (CA001)? Responda com o UserPrincipalName: <code>submit CV{usuario@aurora-tech.com}</code>.',
        hint: 'É o diretor financeiro da consulta anterior.',
        ok: c => [RP, 'ricardo.prado'].includes(norm(c.flag)) },
      { t: 'O placar das políticas', sol: 'SigninLogs | mv-expand ConditionalAccessPolicies | summarize Avaliacoes = count() by Politica = tostring(ConditionalAccessPolicies.displayName), Resultado = tostring(ConditionalAccessPolicies.result) | sort by Politica asc',
        d: 'Agora todas as entradas, contando o resultado de cada política: <code>SigninLogs | mv-expand ConditionalAccessPolicies | summarize Avaliacoes = count() by Politica = tostring(ConditionalAccessPolicies.displayName), Resultado = tostring(ConditionalAccessPolicies.result) | sort by Politica asc</code>. Repare na <b>CA002</b>: os resultados começam com <i>reportOnly</i>. Ela está em <b>modo somente relatório</b> (<i>report-only</i>): o Entra avalia e registra o que <b>teria</b> feito, mas não aplica. É o jeito certo de testar uma política antes de ligar; o erro é esquecer de ligar. <i>reportOnlyFailure</i> quer dizer “esta entrada teria sido bloqueada”.',
        hint: 'SigninLogs | mv-expand ConditionalAccessPolicies | summarize Avaliacoes = count() by Politica = tostring(ConditionalAccessPolicies.displayName), Resultado = tostring(ConditionalAccessPolicies.result) | sort by Politica asc',
        ok: c => c.ok && /mv-expand/.test(c.line) && /summarize/.test(c.line) && rows(c).some(r => vals(r).includes(CA2) && vals(r).includes('reportOnlyFailure') && vals(r).includes(String(nRO))) },
      { t: 'Autenticação legada', sol: `SigninLogs | where ClientAppUsed in ${LEG} | summarize Entradas = count() by UserPrincipalName, ClientAppUsed, ResultType | sort by Entradas desc`,
        d: `Liste tudo o que entrou (ou tentou) por protocolo legado: <code>SigninLogs | where ClientAppUsed in ${LEG} | summarize Entradas = count() by UserPrincipalName, ClientAppUsed, ResultType | sort by Entradas desc</code>. Duas contas aparecem com sucesso (<i>ResultType 0</i>): a da impressora, que manda os scans por <b>SMTP AUTH</b> (uso legítimo, mas que precisa migrar), e a da Juliana por <b>IMAP4</b>, que é o spraying da madrugada. O resto são as falhas do próprio spraying: atacantes preferem protocolos legados justamente porque eles não pedem MFA.`,
        hint: `SigninLogs | where ClientAppUsed in ${LEG} | summarize Entradas = count() by UserPrincipalName, ClientAppUsed, ResultType | sort by Entradas desc`,
        ok: c => c.ok && /ClientAppUsed/.test(c.line) && has(c, 'ClientAppUsed') && has(c, 'UserPrincipalName') && rows(c).some(r => r.ClientAppUsed === 'IMAP4' && r.ResultType === '0') && rows(c).some(r => r.ClientAppUsed === 'Authenticated SMTP') && rows(c).every(r => !['Browser', 'Mobile Apps and Desktop clients'].includes(r.ClientAppUsed)) },
      { t: 'O que a CA002 teria barrado', sol: 'SigninLogs | mv-expand ConditionalAccessPolicies | where tostring(ConditionalAccessPolicies.result) == "reportOnlyFailure" | project TimeGenerated, UserPrincipalName, IPAddress, ClientAppUsed',
        d: 'Antes de ligar uma política, o administrador confere o <b>impacto</b>: quem seria bloqueado? Filtre depois do <code>mv-expand</code>: <code>SigninLogs | mv-expand ConditionalAccessPolicies | where tostring(ConditionalAccessPolicies.result) == "reportOnlyFailure" | project TimeGenerated, UserPrincipalName, IPAddress, ClientAppUsed</code>. Só duas contas: a impressora (migrar para um conector SMTP do Exchange Online ou para envio por OAuth/Graph, e então bloquear) e o atacante. Ligada, a CA002 teria barrado a entrada da madrugada, e a senha da Juliana sozinha não valeria nada.',
        hint: 'SigninLogs | mv-expand ConditionalAccessPolicies | where tostring(ConditionalAccessPolicies.result) == "reportOnlyFailure" | project TimeGenerated, UserPrincipalName, IPAddress, ClientAppUsed',
        ok: c => c.ok && /reportOnlyFailure/.test(c.line) && rows(c).length === nRO && rows(c).some(r => r.IPAddress === '198.51.100.60') },
      { t: 'Enviar a flag', sol: 'submit CV{CA002}', flag: true,
        d: 'Qual política deve sair do modo de relatório e ser ligada já (depois de migrar a impressora)? Envie o código dela: <code>submit CV{CA00x}</code>.',
        hint: 'É a política de bloqueio da autenticação legada, a que só teve resultados reportOnly.',
        ok: c => /^ca002\b/.test(norm(c.flag)) }
    ],
    end: 'O que deu errado na Aurora Tech não foi a falta de MFA, e sim os <b>buracos</b> em volta dele: a <b>CA001</b> exige MFA só no navegador e nos apps modernos, a <b>CA002</b>, que bloquearia a autenticação legada, ficou esquecida em <b>modo de relatório</b>, e um diretor foi <b>excluído</b> da regra sem prazo. A lista de correções: ligar a CA002 depois de migrar a impressora; revisar e dar prazo às exclusões (deixando só as contas de emergência, <i>break-glass</i>, monitoradas); trocar a notificação simples por <b>number matching</b> e, para administradores, métodos <b>resistentes a phishing</b> (CA003). Na SC-900: o acesso condicional usa <b>sinais</b> (usuário, local, dispositivo, app, risco) para <b>decidir</b> (permitir, exigir MFA, bloquear), e o modo <b>report-only</b> mede o impacto antes de aplicar. Os <b>padrões de segurança</b> (<i>security defaults</i>) do Entra, para quem não tem acesso condicional, já bloqueiam a autenticação legada. Base também para o Zero Trust: verificar explicitamente, sempre.'
  });
})();
