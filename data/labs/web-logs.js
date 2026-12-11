/* Cyber Visual — data/labs/web-logs.js
   Segurança web (OWASP Top 10), lab 1: ler o access.log do nginx da loja e reconhecer tentativas de
   SQL injection, XSS e path traversal (grep -E, awk, sort | uniq -c), achar o IP, o horário e a
   requisição com resposta 200 suspeita. Lado defensivo: os payloads aparecem só como evidência no log.
   IPs de documentação (RFC 5737). Formato: ver data/labs/terminal.js e data/labs/escopo.js (ans: true). */
(function () {
  const norm = s => String(s || '').toLowerCase().replace(/^cv\{|\}$/g, '').trim();
  const L = [];
  const UA = {
    chrome: '"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"',
    phone: '"Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Mobile Safari/537.36"',
    mac: '"Mozilla/5.0 (Macintosh; Intel Mac OS X 14_6) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15"',
    sqlmap: '"sqlmap/1.8.11#stable (https://sqlmap.org)"',
    fox: '"Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"',
    py: '"python-requests/2.32.3"'
  };
  /* formato "combined" do nginx: IP - usuário [data] "requisição" status bytes "referer" "user-agent" */
  const add = (ip, t, req, st, b, ua, ref) => L.push(`${ip} - - [09/Dec/2026:${t} -0300] "${req} HTTP/1.1" ${st} ${b} "${ref || '-'}" ${ua}`);
  const R = 'https://loja.aurora-tech.com/';
  const SQ = '203.0.113.77', XS = '198.51.100.23', TR = '203.0.113.140';
  add('192.0.2.14', '01:58:12', 'GET /', 200, 5120, UA.chrome);
  add('192.0.2.14', '01:58:13', 'GET /static/app.css', 200, 18213, UA.chrome, R);
  add('192.0.2.37', '02:03:40', 'GET /produtos?id=12', 200, 7342, UA.phone);
  add('192.0.2.37', '02:04:02', 'GET /busca?q=smart+tv', 200, 4410, UA.phone, R);
  add(TR, '02:11:05', 'GET /robots.txt', 200, 96, UA.py);
  add(TR, '02:11:06', 'GET /download?arquivo=../../../../etc/passwd', 403, 162, UA.py);
  add(TR, '02:11:07', 'GET /download?arquivo=..%2F..%2F..%2F..%2Fetc%2Fpasswd', 403, 162, UA.py);
  add(TR, '02:11:08', 'GET /download?arquivo=%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fshadow', 403, 162, UA.py);
  add(TR, '02:11:09', 'GET /download?arquivo=....//....//....//etc/passwd', 404, 153, UA.py);
  add(TR, '02:11:10', 'GET /static/..%252f..%252f..%252fetc/passwd', 400, 150, UA.py);
  add(TR, '02:11:11', 'GET /download?arquivo=..%5c..%5c..%5cwindows%5cwin.ini', 403, 162, UA.py);
  add(TR, '02:11:12', 'GET /download?arquivo=/etc/passwd', 404, 153, UA.py);
  add('192.0.2.52', '02:19:31', 'GET /', 200, 5120, UA.mac);
  add('192.0.2.52', '02:19:44', 'GET /download?arquivo=manual-tv-55.pdf', 200, 2381904, UA.mac, R + 'produtos?id=12');
  add(XS, '02:26:50', 'GET /busca?q=notebook', 200, 4388, UA.fox);
  add(XS, '02:27:15', 'GET /busca?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E', 200, 3120, UA.fox);
  add(XS, '02:27:41', 'GET /busca?q=%22%3E%3Cimg%20src%3Dx%20onerror%3Dalert(1)%3E', 200, 3141, UA.fox);
  add(XS, '02:28:05', 'GET /busca?q=javascript%3Aalert(document.cookie)', 200, 3098, UA.fox);
  add('192.0.2.88', '02:31:10', 'GET /produtos?id=31', 200, 7120, UA.phone);
  add('192.0.2.88', '02:31:33', 'GET /carrinho', 200, 3904, UA.phone, R + 'produtos?id=31');
  add(SQ, '02:45:02', 'GET /produtos?id=12', 200, 7342, UA.sqlmap);
  add(SQ, '02:45:03', 'GET /produtos?id=12%27', 500, 312, UA.sqlmap);
  add(SQ, '02:45:05', 'GET /produtos?id=12%27%20OR%20%271%27=%271', 200, 7342, UA.sqlmap);
  add(SQ, '02:46:18', 'GET /produtos?id=12%20UNION%20SELECT%20NULL--', 500, 312, UA.sqlmap);
  add(SQ, '02:47:31', 'GET /produtos?id=-1%20UNION%20SELECT%20nome,email,senha_hash,NULL%20FROM%20clientes--', 200, 48211, UA.sqlmap);
  add('192.0.2.37', '02:52:08', 'GET /produtos?id=7', 200, 7311, UA.phone);
  add('192.0.2.14', '03:05:51', 'GET /carrinho', 200, 3904, UA.chrome, R);
  add('192.0.2.14', '03:06:20', 'POST /checkout', 302, 0, UA.chrome, R + 'carrinho');
  add('192.0.2.52', '03:12:40', 'GET /produtos?id=12', 200, 7342, UA.mac);
  add('192.0.2.88', '03:40:02', 'GET /busca?q=fone+bluetooth', 200, 4475, UA.phone);
  const LOG = L.join('\n') + '\n';

  window.LABS = window.LABS || [];
  window.LABS.push({
    id: 'web-logs', mod: 'web', n: 1, ic: 'search',
    title: 'O access.log conta o ataque',
    lede: 'A equipe da loja.aurora-tech.com estranhou erros 500 de madrugada. Você é do time de segurança e recebeu acesso de leitura ao log do nginx. Sem tocar na aplicação, só lendo o log, descubra quem tentou SQL injection, XSS e path traversal, quando, e se alguma tentativa deu certo.',
    min: 20, lvl: 'Iniciante',
    cmds: ['head -n 5', "awk '{print $1}'", 'sort | uniq -c | sort -rn', 'grep -iE', 'grep IP', "awk '{print $4, $7, $9, $10}'", 'submit'],
    cfg: {
      user: 'ana', host: 'loja-web', sudo: false,
      users: { ana: { uid: 1000, groups: ['ana', 'adm'], home: '/home/ana' }, 'www-data': { uid: 33, groups: ['www-data'], home: '/var/www' } },
      dirs: { '/var/log/nginx': { owner: 'root', group: 'adm', mode: '755' } },
      files: {
        '/var/log/nginx/access.log': { c: LOG, owner: 'www-data', group: 'adm', mode: '640', mt: 'Dec  9 03:40' },
        '/home/ana/chamado.txt': 'Chamado 9120 - erros 500 na loja durante a madrugada de 09/12\nAberto por: Diego Prado (desenvolvimento)\n\nO monitoramento mostrou picos de erro 500 entre 02h e 03h.\nPedido ao time de segurança: ver no /var/log/nginx/access.log se foi ataque\ne se algum dado saiu. Não mexer em nada no servidor: só leitura.\n'
      }
    },
    tasks: [
      { t: 'Conhecer o formato do log', sol: 'head -n 5 /var/log/nginx/access.log',
        d: 'O nginx grava uma linha por requisição no formato <b>combined</b>: o <b>IP</b> do cliente, a <b>data</b> entre colchetes, a <b>requisição</b> entre aspas (método, caminho com os parâmetros e protocolo), o <b>código de status</b> (200 deu certo, 3xx redirecionou, 4xx erro do cliente, 5xx erro do servidor), o <b>tamanho</b> da resposta em bytes, o <i>referer</i> e o <i>user-agent</i>, que o próprio cliente informa e pode ser falso. Veja as primeiras linhas: <code>head -n 5 /var/log/nginx/access.log</code>.',
        hint: 'head -n 5 /var/log/nginx/access.log',
        ok: c => c.ok && /^head\b/.test(c.line) && /access\.log/.test(c.line) && /192\.0\.2\.14 - - \[09\/Dec/.test(c.out) },
      { t: 'Quem mais fez pedidos', sol: "awk '{print $1}' /var/log/nginx/access.log | sort | uniq -c | sort -rn",
        d: 'Um bom começo em qualquer log é contar <b>quem fala mais</b>. O <code>awk \'{print $1}\'</code> imprime só a 1ª coluna (o IP); o <code>sort</code> junta os iguais; o <code>uniq -c</code> conta cada grupo; e o <code>sort -rn</code> põe o maior número em cima. Rode: <code>awk \'{print $1}\' /var/log/nginx/access.log | sort | uniq -c | sort -rn</code>. Volume alto não prova ataque (pode ser um cliente fiel), mas diz por onde começar.',
        hint: "awk '{print $1}' /var/log/nginx/access.log | sort | uniq -c | sort -rn",
        ok: c => c.ok && /uniq\s+-c/.test(c.line) && /^\s*8 203\.0\.113\.140$/m.test(c.out) },
      { t: 'Procurar SQL injection', sol: "grep -iE 'union|select|%27' /var/log/nginx/access.log",
        d: 'Na <b>SQL injection</b>, o atacante põe pedaços de SQL num parâmetro (aqui, o <code>id</code> do produto) esperando que a aplicação os cole na consulta ao banco. No log, os sinais típicos são a aspa simples (que chega <b>codificada na URL</b> como <code>%27</code>), palavras como <code>UNION</code> e <code>SELECT</code> e o comentário <code>--</code>, que corta o resto da consulta. Procure tudo de uma vez, sem diferenciar maiúsculas: <code>grep -iE \'union|select|%27\' /var/log/nginx/access.log</code>. O <code>|</code> dentro do padrão é “ou” na expressão regular estendida (<code>-E</code>).',
        hint: "grep -iE 'union|select|%27' /var/log/nginx/access.log",
        ok: c => c.ok && /\bgrep\b/.test(c.line) && /UNION%20SELECT/.test(c.out) && /%27/.test(c.out) && !/192\.0\.2\./.test(c.out) },
      { t: 'De onde veio a injeção?', sol: 'submit CV{203.0.113.77}', flag: true, ans: true,
        d: 'Todas as tentativas de SQL injection vêm do mesmo endereço, e o user-agent nem disfarça: é uma ferramenta automática de teste de injeção. Qual é o IP? Responda: <code>submit CV{IP}</code>.',
        hint: 'É o IP no começo das linhas que mostram UNION SELECT.',
        ok: c => norm(c.flag) === '203.0.113.77' },
      { t: 'Alguma tentativa deu certo?', sol: "grep 203.0.113.77 /var/log/nginx/access.log | awk '{print $4, $7, $9, $10}'",
        d: 'Tentativa não é incidente: o que importa é a <b>resposta</b>. Filtre as linhas desse IP e mostre só a data (<code>$4</code>), o caminho (<code>$7</code>), o status (<code>$9</code>) e o tamanho (<code>$10</code>): <code>grep 203.0.113.77 /var/log/nginx/access.log | awk \'{print $4, $7, $9, $10}\'</code>. Os <b>500</b> mostram que a aspa quebrou a consulta (sinal de que a entrada chega ao SQL sem tratamento). Agora compare os tamanhos: a página normal de um produto tem cerca de 7 KB. Uma resposta <b>200</b> muito maior que o normal, logo depois de um <code>UNION SELECT ... FROM clientes</code>, é o sinal de que dados saíram.',
        hint: "grep 203.0.113.77 /var/log/nginx/access.log | awk '{print $4, $7, $9, $10}'",
        ok: c => c.ok && /\bawk\b/.test(c.line) && /203\.0\.113\.77/.test(c.line) && /FROM%20clientes--\s+200\s+48211/.test(c.out) },
      { t: 'Quando os dados saíram?', sol: 'submit CV{02:47:31}', flag: true, ans: true,
        d: 'Em que horário foi a requisição com status 200 e 48211 bytes? Responda no formato HH:MM:SS: <code>submit CV{HH:MM:SS}</code>. Esse horário entra no relatório do incidente: é o momento a partir do qual os dados dos clientes (nome, e-mail e hash da senha) devem ser tratados como vazados, o que, pela LGPD, pode exigir comunicar a ANPD e os titulares.',
        hint: 'Está na data entre colchetes, depois de 09/Dec/2026:',
        ok: c => norm(c.flag).replace(/^09\/dec\/2026:/, '') === '02:47:31' },
      { t: 'Procurar XSS', sol: "grep -iE '%3Cscript|onerror|javascript' /var/log/nginx/access.log",
        d: 'No <b>XSS</b> (<i>cross-site scripting</i>), o atacante tenta fazer a página devolver um código JavaScript dele, que roda no navegador de quem abrir o link. Nos parâmetros, aparece como <code>&lt;script&gt;</code> codificado (<code>%3Cscript%3E</code>), atributos de evento como <code>onerror=</code> ou o esquema <code>javascript:</code>. Procure: <code>grep -iE \'%3Cscript|onerror|javascript\' /var/log/nginx/access.log</code>. O status 200 aqui <b>não prova</b> que funcionou: a busca sempre responde 200. Para saber, é preciso ver se a página devolve o termo sem escape, o que você fará na revisão do código no lab 4.',
        hint: "grep -iE '%3Cscript|onerror|javascript' /var/log/nginx/access.log",
        ok: c => c.ok && /\bgrep\b/.test(c.line) && /198\.51\.100\.23/.test(c.out) && /onerror/.test(c.out) && !/UNION/.test(c.out) },
      { t: 'Procurar path traversal', sol: "grep -iE '\\.\\.|%2e%2e' /var/log/nginx/access.log",
        d: 'O <b>path traversal</b> abusa de um parâmetro que recebe nome de arquivo (aqui, <code>/download?arquivo=</code>) usando <code>../</code> para subir pastas e ler arquivos fora da pasta permitida, como o <code>/etc/passwd</code>. Para driblar filtros, o <code>../</code> aparece codificado (<code>%2e%2e%2f</code>, <code>..%2F</code>) e até duplamente codificado (<code>%252f</code>). Procure os dois pontos, escapados com barra invertida porque o ponto sozinho casa com qualquer caractere: <code>grep -iE \'\\.\\.|%2e%2e\' /var/log/nginx/access.log</code>. Repare nos status: <b>403</b>, 404 e 400. Nenhuma voltou 200; os 403 vêm de uma regra do nginx; os 404 e 400 são do roteamento e da validação da aplicação.',
        hint: "grep -iE '\\.\\.|%2e%2e' /var/log/nginx/access.log",
        ok: c => c.ok && /\bgrep\b/.test(c.line) && /203\.0\.113\.140/.test(c.out) && /etc%2fshadow/.test(c.out) && !/UNION/.test(c.out) },
      { t: 'Enviar a flag', sol: 'submit CV{A03}', flag: true,
        d: 'Para o relatório, cada achado ganha uma categoria do <b>OWASP Top 10 2021</b>, a lista das falhas mais críticas em aplicações web. Na versão 2021, SQL injection e XSS ficam na mesma categoria, porque as duas são dado do usuário interpretado como código (SQL no banco, JavaScript no navegador). Qual é o código dessa categoria? Envie no formato <code>submit CV{Axx}</code>.',
        hint: 'É a categoria “Injection” do OWASP Top 10 2021, a terceira da lista.',
        ok: c => ['a03', 'a03:2021', 'a03-injection', 'a03 injection'].includes(norm(c.flag)) }
    ],
    end: 'Seu laudo: entre 02h e 03h de 09/12, três IPs atacaram a loja. <b>203.0.113.140</b> tentou <b>path traversal</b> no <code>/download</code> e nenhuma tentativa voltou 200 (403 de uma regra do nginx; 404 e 400 do roteamento e da validação da aplicação). <b>198.51.100.23</b> testou <b>XSS</b> na busca; o status 200 não basta para saber se funcionou, e a revisão do código vai dizer. <b>203.0.113.77</b>, com uma ferramenta automática, achou uma <b>SQL injection</b> no <code>id</code> do produto: os erros 500 mostraram que a aspa quebrava a consulta, e às <b>02:47:31</b> um <code>UNION SELECT</code> contra a tabela de clientes voltou <b>200 com 48 KB</b>, sete vezes o tamanho normal. Isso é um incidente com vazamento de dados pessoais (categoria <b>A03: Injection</b>). Próximos passos: corrigir a consulta com parâmetros, bloquear o IP, forçar a troca de senha dos clientes, avaliar a comunicação à ANPD e colocar um WAF na frente da loja, que você vai revisar no lab 4.'
  });
})();
