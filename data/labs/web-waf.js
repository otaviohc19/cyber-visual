/* Cyber Visual — data/labs/web-waf.js
   Segurança web (OWASP Top 10), lab 4: o WAF (ModSecurity v3 + OWASP CRS 4) colocado na frente da loja.
   O aluno lê a configuração e o error.log do nginx: o que o CRS bloqueou, o que só foi detectado por causa
   de uma exceção "temporária" para /api/, a força bruta segurada pelo limit_req e o login que passou; revisa
   o trecho PHP da busca (SQL concatenado e saída sem escape) e fecha o relatório com categoria e severidade.
   Linhas do ModSecurity resumidas (sem alguns campos como rev, maturity e tag). Formato: ver data/labs/escopo.js. */
(function () {
  const norm = s => String(s || '').toLowerCase().replace(/^cv\{|\}$/g, '').trim();
  const nrm = s => norm(s).normalize('NFD').replace(/[\u0300-\u036f]/g, '');
  const H = 'loja.aurora-tech.com', SQ = '203.0.113.77', BF = '203.0.113.61';
  const CRS = '/usr/share/modsecurity-crs/rules/';
  const E = [], A = [];
  let cid = 4400, uid = 0;
  const ts = t => `2026/12/10 ${t}`;
  /* ModSecurity: um Warning por regra que casou e, se a soma passar do limite, o 949110 (Access denied ou só Warning) */
  const modsec = (t, ip, uri, req, rule, blocked) => {
    cid++; uid++;
    const tail = `[uri "${uri}"] [unique_id "17338${String(uid).padStart(5, '0')}"], client: ${ip}, server: ${H}, request: "${req} HTTP/1.1", host: "${H}"`;
    E.push(`${ts(t)} [error] 812#812: *${cid} [client ${ip}] ModSecurity: Warning. ${rule.m} [file "${CRS}${rule.f}"] [line "${rule.l}"] [id "${rule.id}"] [msg "${rule.msg}"] [severity "2"] ${tail}`);
    E.push(`${ts(t)} [error] 812#812: *${cid} [client ${ip}] ModSecurity: ${blocked ? 'Access denied with code 403 (phase 2). ' : 'Warning. '}Matched "Operator \`Ge' with parameter \`5' against variable \`TX:BLOCKING_INBOUND_ANOMALY_SCORE' (Value: \`5' ) [file "${CRS}REQUEST-949-BLOCKING-EVALUATION.conf"] [line "222"] [id "949110"] [msg "Inbound Anomaly Score Exceeded (Total Score: 5)"] [severity "0"] ${tail}`);
  };
  const SQLI = { id: '942100', f: 'REQUEST-942-APPLICATION-ATTACK-SQLI.conf', l: '46', m: 'detected SQLi using libinjection.', msg: 'SQL Injection Attack Detected via libinjection' };
  const XSS = { id: '941100', f: 'REQUEST-941-APPLICATION-ATTACK-XSS.conf', l: '55', m: 'detected XSS using libinjection.', msg: 'XSS Attack Detected via libinjection' };
  const TRV = { id: '930100', f: 'REQUEST-930-APPLICATION-ATTACK-LFI.conf', l: '31', m: 'Matched "Operator `Rx\' with parameter `(?i)(?:[/\\x5c]|%(?:2(?:f|5(?:2f|5c)))...\' against variable `REQUEST_URI_RAW\'.', msg: 'Path Traversal Attack (/../) or (/.../)' };
  /* access.log (combined) */
  const UA = { sqlmap: '"sqlmap/1.8.11#stable (https://sqlmap.org)"', chrome: '"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"', py: '"python-requests/2.32.3"', app: '"AuroraLoja/3.2 (Android 14)"' };
  const acc = (ip, t, req, st, b, ua) => A.push(`${ip} - - [10/Dec/2026:${t} -0300] "${req} HTTP/1.1" ${st} ${b} "-" ${ua}`);

  acc('192.0.2.14', '21:58:12', 'GET /', 200, 5120, UA.chrome);
  acc('192.0.2.37', '22:02:40', 'GET /api/busca?q=fone', 200, 1840, UA.app);
  /* o atacante do lab 1 volta: agora o WAF bloqueia a loja... */
  [['22:14:05', '/produtos', '/produtos?id=12%27', SQLI], ['22:14:07', '/produtos', '/produtos?id=-1%20UNION%20SELECT%20nome,email%20FROM%20clientes--', SQLI],
    ['22:16:30', '/busca', '/busca?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E', XSS], ['22:18:02', '/download', '/download?arquivo=..%2F..%2F..%2Fetc%2Fpasswd', TRV]].forEach(([t, uri, u, r]) => {
    modsec(t, SQ, uri, 'GET ' + u, r, true);
    acc(SQ, t, 'GET ' + u, 403, 146, UA.sqlmap);
  });
  /* ...mas a API passa: a exceção id:1001 pôs /api/ em DetectionOnly */
  acc(SQ, '22:21:44', 'GET /api/busca?q=fone', 200, 1840, UA.sqlmap);
  modsec('22:21:46', SQ, '/api/busca', "GET /api/busca?q=fone%27", SQLI, false);
  acc(SQ, '22:21:46', 'GET /api/busca?q=fone%27', 500, 98, UA.sqlmap);
  modsec('22:23:10', SQ, '/api/busca', 'GET /api/busca?q=x%27%20UNION%20SELECT%20nome,email,senha_hash%20FROM%20clientes--', SQLI, false);
  acc(SQ, '22:23:10', 'GET /api/busca?q=x%27%20UNION%20SELECT%20nome,email,senha_hash%20FROM%20clientes--', 200, 61877, UA.sqlmap);
  acc('192.0.2.88', '22:40:15', 'GET /produtos?id=31', 200, 7120, UA.chrome);
  /* força bruta no login: 401 até o limit_req (503), e um 302 no fim */
  let n = 0;
  for (let m = 0; m < 3; m++) for (let s = 0; s < 60; s += 4) {
    const t = `23:0${m}:${String(s).padStart(2, '0')}`;
    n++;
    if (n % 3 === 0) { acc(BF, t, 'POST /conta/login', 503, 197, UA.py); cid++; E.push(`${ts(t)} [error] 812#812: *${cid} limiting requests, excess: 5.${String(100 + n * 7).slice(-3)} by zone "login", client: ${BF}, server: ${H}, request: "POST /conta/login HTTP/1.1", host: "${H}"`); }
    else acc(BF, t, 'POST /conta/login', 401, 512, UA.py);
  }
  acc(BF, '23:03:02', 'POST /conta/login', 302, 0, UA.py);
  acc(BF, '23:03:03', 'GET /conta', 200, 6230, UA.py);
  acc('192.0.2.52', '23:10:40', 'GET /', 200, 5120, UA.chrome);
  const ERR = E.join('\n') + '\n', ACC = A.join('\n') + '\n';

  const MAIN = [
    '# /etc/nginx/modsec/main.conf - WAF da loja (ModSecurity v3 + OWASP CRS 4)',
    'Include /etc/nginx/modsec/modsecurity.conf',
    'Include /usr/share/modsecurity-crs/crs-setup.conf',
    '',
    '# On = bloqueia; DetectionOnly = só registra no log',
    'SecRuleEngine On',
    '',
    '# Pontuação de anomalia: cada regra que casa soma pontos (crítica = 5);',
    '# se a soma chegar ao limite, a regra 949110 bloqueia a requisição.',
    'SecAction "id:900000,phase:1,pass,nolog,setvar:tx.blocking_paranoia_level=1"',
    'SecAction "id:900110,phase:1,pass,nolog,setvar:tx.inbound_anomaly_score_threshold=5"',
    '',
    '# TEMPORARIO (chamado 7781, 02/12): o app mobile dava falso positivo na busca.',
    '# Desliga o bloqueio de toda a API ate o time ajustar. REMOVER!',
    'SecRule REQUEST_URI "@beginsWith /api/" "id:1001,phase:1,pass,nolog,ctl:ruleEngine=DetectionOnly"',
    '',
    'Include /usr/share/modsecurity-crs/rules/*.conf',
    ''
  ].join('\n');
  const BUSCA = [
    '<?php',
    '// api/busca.php - busca de produtos usada pelo site e pelo app',
    "require __DIR__ . '/../inc/db.php';",
    '',
    "$sql = \"SELECT id, nome, preco FROM produtos WHERE nome LIKE '%\" . $_GET['q'] . \"%' LIMIT 20\";",
    '$res = $pdo->query($sql);',
    '',
    "echo '<p>Resultados para: ' . $_GET['q'] . '</p>';",
    "foreach ($res as $p) echo '<li>' . htmlspecialchars($p['nome']) . '</li>';",
    ''
  ].join('\n');
  const RASCUNHO = [
    'Relatório de segurança web - loja.aurora-tech.com - RASCUNHO',
    'Analista: Ana Souza    Período: 09 a 11/12/2026',
    '',
    'ID      Achado                                         OWASP 2021  CVSS 3.1  Severidade',
    'WEB-01  SQL injection na busca da API (/api/busca)     A03         9.1       ???',
    'WEB-02  Exceção do WAF põe /api/ em DetectionOnly      A05         -         Alta',
    'WEB-03  Login sem bloqueio por conta: senha adivinhada A07         8.2       Alta',
    'WEB-04  XSS refletido no termo da busca                A03         6.1       Média',
    '',
    'WEB-01  CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N',
    'WEB-03  CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N',
    'WEB-04  CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N',
    '',
    'Escala do CVSS 3.1: 0.1-3.9 Baixa | 4.0-6.9 Média | 7.0-8.9 Alta | 9.0-10.0 Crítica',
    ''
  ].join('\n');

  window.LABS = window.LABS || [];
  window.LABS.push({
    id: 'web-waf', mod: 'web', n: 4, ic: 'filter',
    title: 'O WAF, o que passou e o relatório',
    lede: 'Depois do incidente, a loja ganhou um WAF (ModSecurity com o OWASP Core Rule Set) na frente do nginx. Na noite de 10/12, o mesmo atacante voltou. Leia a configuração e os logs: o que o WAF bloqueou, o que passou e por quê, a força bruta no login, a causa no código, e feche o relatório com categoria e severidade.',
    min: 30, lvl: 'Intermediário',
    cmds: ['cat', "grep -o '\\[msg \"[^\"]*\"\\]'", 'sort | uniq -c | sort -rn', "grep 'Access denied'", 'grep -v', 'grep -n', "awk '{print $1, $9, $10}'", "awk '{print $9}'", 'submit'],
    cfg: {
      user: 'ana', host: 'loja-web', sudo: false,
      users: { ana: { uid: 1000, groups: ['ana', 'adm', 'devs'], home: '/home/ana' }, 'www-data': { uid: 33, groups: ['www-data'], home: '/var/www' } },
      dirs: { '/var/log/nginx': { owner: 'root', group: 'adm', mode: '755' }, '/etc/nginx/modsec': { owner: 'root', mode: '755' }, '/srv/loja/api': { owner: 'www-data', group: 'devs', mode: '755' }, '/home/ana/relatorio': { owner: 'ana', mt: 'Dec 11 09:30' } },
      files: {
        '/etc/nginx/modsec/main.conf': { c: MAIN, mt: 'Dec  2 18:20' },
        '/var/log/nginx/error.log': { c: ERR, owner: 'www-data', group: 'adm', mode: '640', mt: 'Dec 10 23:03' },
        '/var/log/nginx/access.log': { c: ACC, owner: 'www-data', group: 'adm', mode: '640', mt: 'Dec 10 23:10' },
        '/srv/loja/api/busca.php': { c: BUSCA, owner: 'www-data', group: 'devs', mt: 'Oct 14 10:05' },
        '/home/ana/relatorio/rascunho.txt': { c: RASCUNHO, mt: 'Dec 11 09:30' }
      }
    },
    tasks: [
      { t: 'Ler a configuração do WAF', sol: 'cat /etc/nginx/modsec/main.conf',
        d: 'Um <b>WAF</b> (<i>Web Application Firewall</i>) examina cada requisição HTTP antes de ela chegar à aplicação. Aqui é o <b>ModSecurity</b> com o <b>OWASP Core Rule Set</b> (CRS), um conjunto aberto de regras para SQL injection, XSS, path traversal e outros. O CRS trabalha por <b>pontuação de anomalia</b>: cada regra que casa soma pontos, e a requisição só é bloqueada quando a soma chega ao limite. Leia a configuração: <code>cat /etc/nginx/modsec/main.conf</code>. Repare no <code>SecRuleEngine</code> e no comentário “TEMPORARIO”.',
        hint: 'cat /etc/nginx/modsec/main.conf',
        ok: c => c.ok && /^(cat|less|more)\b/.test(c.line) && /SecRuleEngine On/.test(c.out) },
      { t: 'Que ataques o WAF viu', sol: "grep -o '\\[msg \"[^\"]*\"\\]' /var/log/nginx/error.log | sort | uniq -c | sort -rn",
        d: 'O ModSecurity escreve no <code>error.log</code> do nginx, e cada linha traz campos entre colchetes: <code>[id "..."]</code> é o número da regra, <code>[msg "..."]</code> é a descrição e <code>[uri "..."]</code> é o caminho atacado. Extraia só as mensagens e conte: <code>grep -o \'\\[msg "[^"]*"\\]\' /var/log/nginx/error.log | sort | uniq -c | sort -rn</code>. O <code>\\[</code> é um colchete de verdade (sem a barra, ele abriria uma lista na expressão regular) e o <code>[^"]*</code> pega tudo até a próxima aspa. A mensagem “Inbound Anomaly Score Exceeded” é a regra <b>949110</b>, que soma os pontos e decide o bloqueio.',
        hint: "grep -o '\\[msg \"[^\"]*\"\\]' /var/log/nginx/error.log | sort | uniq -c | sort -rn",
        ok: c => c.ok && /grep\s+-\w*o/.test(c.line) && /uniq\s+-c/.test(c.line) && /\d+ \[msg "SQL Injection Attack Detected via libinjection"\]/.test(c.out) && /Inbound Anomaly/.test(c.out) },
      { t: 'O que foi bloqueado', sol: "grep 'Access denied' /var/log/nginx/error.log | grep -o '\\[uri \"[^\"]*\"\\]' | sort | uniq -c",
        d: 'Quando bloqueia, o ModSecurity escreve <code>Access denied with code 403</code>. Veja em quais caminhos isso aconteceu: <code>grep \'Access denied\' /var/log/nginx/error.log | grep -o \'\\[uri "[^"]*"\\]\' | sort | uniq -c</code>. As tentativas contra <code>/produtos</code>, <code>/busca</code> e <code>/download</code>, as mesmas do lab 1, agora pararam no WAF com 403.',
        hint: "grep 'Access denied' /var/log/nginx/error.log | grep -o '\\[uri \"[^\"]*\"\\]' | sort | uniq -c",
        ok: c => c.ok && /Access denied/.test(c.line) && /\[uri "\/produtos"\]/.test(c.out) && /\[uri "\/download"\]/.test(c.out) && !/\/api\//.test(c.out) },
      { t: 'O que passou', sol: "grep 949110 /var/log/nginx/error.log | grep -v 'Access denied'",
        d: 'A regra 949110 aparece em todo ataque que somou pontos suficientes. Se ela aparece <b>sem</b> o “Access denied”, o WAF <b>viu</b> o ataque, mas <b>não bloqueou</b>. Inverta o filtro com <code>-v</code>, que mostra as linhas que <b>não</b> casam: <code>grep 949110 /var/log/nginx/error.log | grep -v \'Access denied\'</code>. Olhe o <code>[uri ...]</code> e o <code>request:</code> no fim das linhas.',
        hint: "grep 949110 /var/log/nginx/error.log | grep -v 'Access denied'",
        ok: c => c.ok && /grep\s+-v/.test(c.line) && /ModSecurity: Warning\. Matched "Operator/.test(c.out) && /\[uri "\/api\/busca"\]/.test(c.out) && !/Access denied/.test(c.out) },
      { t: 'Por que a API passou', sol: 'grep -n DetectionOnly /etc/nginx/modsec/main.conf',
        d: 'O motor está em <code>On</code>, então algo mudou o comportamento só para a API. Procure onde: <code>grep -n DetectionOnly /etc/nginx/modsec/main.conf</code>. A regra casa toda URI que começa com <code>/api/</code> e usa <code>ctl:ruleEngine=DetectionOnly</code> para pôr o WAF em modo <b>só registra</b> naquela requisição. Era para ser temporária, por causa de um falso positivo no app, e ficou: o ajuste certo seria uma exclusão estreita (só a regra e o parâmetro que davam falso positivo), não desligar o bloqueio da API inteira.',
        hint: 'grep -n DetectionOnly /etc/nginx/modsec/main.conf',
        ok: c => c.ok && /\bgrep\b/.test(c.line) && /-\w*n/.test(c.line) && /^\d+:SecRule REQUEST_URI/m.test(c.out) },
      { t: 'Qual regra abriu a brecha?', sol: 'submit CV{1001}', flag: true, ans: true,
        d: 'Qual é o <code>id</code> da regra de exceção que pôs a API em DetectionOnly? Responda só o número: <code>submit CV{id}</code>. Esse é o achado de configuração do relatório: o WAF existe, mas uma exceção larga demais o desliga justamente onde o atacante encontrou a falha.',
        hint: 'Está logo depois de "id:" na linha do SecRule.',
        ok: c => ['1001', 'id:1001'].includes(norm(c.flag)) },
      { t: 'Os dados saíram de novo?', sol: "grep /api/busca /var/log/nginx/access.log | awk '{print $1, $9, $10}'",
        d: 'O WAF só registrou; quem diz o que o cliente recebeu é o <code>access.log</code>. Veja IP, status e tamanho das buscas na API: <code>grep /api/busca /var/log/nginx/access.log | awk \'{print $1, $9, $10}\'</code>. Uma busca normal devolve cerca de 2 KB. Compare com a resposta à requisição com <code>UNION SELECT</code>.',
        hint: "grep /api/busca /var/log/nginx/access.log | awk '{print $1, $9, $10}'",
        ok: c => c.ok && /\bawk\b/.test(c.line) && /203\.0\.113\.77 200 61877/.test(c.out) },
      { t: 'Força bruta no login', sol: "grep 'limiting requests' /var/log/nginx/error.log | grep -o 'client: [0-9.]*' | sort | uniq -c",
        d: 'O CRS não conta tentativas de senha; para isso a loja usa o <b>limit_req</b> do nginx, que limita quantas requisições por segundo um IP faz numa zona (aqui, <code>login</code>). O excesso recebe <b>503</b> e gera a mensagem <code>limiting requests</code> no error.log. Veja quem estourou o limite: <code>grep \'limiting requests\' /var/log/nginx/error.log | grep -o \'client: [0-9.]*\' | sort | uniq -c</code>.',
        hint: "grep 'limiting requests' /var/log/nginx/error.log | grep -o 'client: [0-9.]*' | sort | uniq -c",
        ok: c => c.ok && /limiting requests/.test(c.line) && /^\s*15 client: 203\.0\.113\.61$/m.test(c.out) },
      { t: 'Alguma senha funcionou?', sol: "grep 203.0.113.61 /var/log/nginx/access.log | awk '{print $9}' | sort | uniq -c",
        d: 'O limite <b>atrasa</b> a força bruta, mas não a impede: as tentativas dentro do limite continuam chegando ao login. Conte os status das respostas a esse IP: <code>grep 203.0.113.61 /var/log/nginx/access.log | awk \'{print $9}\' | sort | uniq -c</code>. O <b>401</b> é senha errada, o <b>503</b> é o limit_req barrando e o <b>302</b> é o redirecionamento para a área do cliente, ou seja, um <b>login que deu certo</b>, seguido de um <code>GET /conta</code> com 200.',
        hint: "grep 203.0.113.61 /var/log/nginx/access.log | awk '{print $9}' | sort | uniq -c",
        ok: c => c.ok && /uniq\s+-c/.test(c.line) && /^\s*1 302$/m.test(c.out) && /^\s*30 401$/m.test(c.out) },
      { t: 'Categoria da força bruta', sol: 'submit CV{A07}', flag: true, ans: true,
        d: 'Uma conta tomada porque o login aceitou dezenas de senhas erradas, sem bloqueio por conta, sem CAPTCHA e sem MFA, cai na categoria <i>Identification and Authentication Failures</i> do OWASP Top 10 2021. Qual é o código? Responda: <code>submit CV{Axx}</code>. A correção: bloqueio progressivo por <b>conta</b> (não só por IP, já que o atacante pode trocar de IP), MFA, checagem de senhas vazadas e alerta de login depois de muitas falhas.',
        hint: 'É a sétima categoria da lista de 2021.',
        ok: c => ['a07', 'a07:2021'].includes(norm(c.flag)) },
      { t: 'A causa no código', sol: "grep -n '\\$_GET' /srv/loja/api/busca.php",
        d: 'O WAF é uma camada a mais; a correção de verdade é no código. Veja onde a busca usa o que veio do cliente: <code>grep -n \'\\$_GET\' /srv/loja/api/busca.php</code> (no GNU grep, com a expressão básica, o <code>$</code> só é âncora de “fim da linha” no fim do padrão, então aqui o <code>\\</code> é opcional; escapar é um bom hábito, porque com <code>-E</code> (em qualquer posição) ou no fim do padrão o <code>$</code> sem escape vira âncora). Dois problemas. Na consulta, o termo é <b>concatenado</b> no texto do SQL com o ponto do PHP: a aspa do atacante fecha a string e o resto vira SQL. A correção é a <b>consulta parametrizada</b>: <code>$q = $_GET[\'q\'] ?? \'\'; $st = $pdo-&gt;prepare("... WHERE nome LIKE ? LIMIT 20"); $st-&gt;execute([\'%\' . $q . \'%\']);</code>, em que o banco recebe o valor separado do comando. Na saída, o termo volta para a página <b>sem escape</b>, o que permite o XSS refletido; a correção é <code>htmlspecialchars($q, ENT_QUOTES)</code>, como a própria linha de baixo já faz com o nome do produto.',
        hint: "grep -n '\\$_GET' /srv/loja/api/busca.php",
        ok: c => c.ok && /busca\.php/.test(c.line) && /^5:.*LIKE '%" \. \$_GET\['q'\]/m.test(c.out) && /^8:echo/m.test(c.out) },
      { t: 'O rascunho do relatório', sol: 'cat /home/ana/relatorio/rascunho.txt',
        d: 'Todo achado vira uma linha do relatório: o que é, a <b>categoria OWASP</b> (para o time saber que tipo de falha é e onde estudar), a nota <b>CVSS</b> (quão grave é, de 0 a 10, calculada a partir do vetor: acesso pela rede, sem login, sem ajuda da vítima, impacto em confidencialidade e integridade) e a <b>severidade</b>, que traduz a nota numa faixa. Leia o rascunho: <code>cat ~/relatorio/rascunho.txt</code>. Falta uma severidade.',
        hint: 'cat ~/relatorio/rascunho.txt',
        ok: c => c.ok && /^(cat|less|more)\b/.test(c.line) && /rascunho/.test(c.line) && /WEB-01/.test(c.out) },
      { t: 'Enviar a flag', sol: 'submit CV{critica}', flag: true,
        d: 'Pela escala do CVSS 3.1 no fim do rascunho, qual é a severidade do WEB-01, com nota 9.1? Envie em minúsculas e sem acento: <code>submit CV{severidade}</code>. É o achado que abre o relatório e que precisa de correção imediata: consulta parametrizada na busca e remoção da exceção 1001 do WAF.',
        hint: 'Notas de 9.0 a 10.0 ficam na faixa mais alta da escala.',
        ok: c => ['critica', 'critical'].includes(nrm(c.flag)) }
    ],
    end: 'Seu relatório: o WAF (ModSecurity + OWASP CRS) bloqueou com 403 as tentativas de SQL injection, XSS e path traversal contra <code>/produtos</code>, <code>/busca</code> e <code>/download</code>. Mas a exceção <b>id:1001</b>, criada como temporária, pôs toda a <code>/api/</code> em <b>DetectionOnly</b>, e o atacante achou ali uma <b>SQL injection</b> na busca: o WAF registrou a regra 942100 e a 949110 só como Warning, e o access.log mostra a resposta de <b>61 KB</b> ao <code>UNION SELECT</code> (WEB-01, <b>A03</b>, CVSS 9.1, <b>crítica</b>; WEB-02, <b>A05</b>). O <b>limit_req</b> segurou parte da força bruta de 203.0.113.61, mas 30 tentativas chegaram ao login e uma deu <b>302</b> (WEB-03, <b>A07</b>). No código, a busca <b>concatena</b> o termo no SQL e o devolve <b>sem escape</b> (WEB-04, XSS refletido). Recomendações, por ordem: consulta parametrizada e <code>htmlspecialchars</code> na busca; trocar a exceção 1001 por uma exclusão estreita da regra que dava falso positivo; bloqueio por conta, MFA e alerta no login; e tratar o vazamento como incidente. O WAF é defesa em profundidade: ganha tempo, mas a correção mora no código e na configuração.'
  });
})();
