/* Cyber Visual — data/labs/web-cabecalhos.js
   Segurança web (OWASP Top 10), lab 2: revisar cabeçalhos HTTP de segurança e atributos de cookie a
   partir de respostas salvas com curl (HSTS, redirecionamento para HTTPS, CSP, X-Content-Type-Options,
   vazamento de versão, Set-Cookie com Secure, HttpOnly e SameSite). Compara a loja com o portal, que
   já está certo. Só leitura de arquivos. Formato: ver data/labs/terminal.js e data/labs/escopo.js. */
(function () {
  const norm = s => String(s || '').toLowerCase().replace(/^cv\{|\}$/g, '').trim();
  const D = '/home/ana/revisao';
  const MT = 'Dec 10 10:12';
  /* A loja: nginx e PHP antigos, HTTP/1.1, cabeçalhos faltando. */
  const LOJA_HOME = [
    'HTTP/1.1 200 OK',
    'Server: nginx/1.18.0 (Ubuntu)',
    'Date: Thu, 10 Dec 2026 13:05:12 GMT',
    'Content-Type: text/html; charset=UTF-8',
    'Connection: keep-alive',
    'X-Powered-By: PHP/7.4.3',
    "Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.anuncios.example",
    'X-Frame-Options: SAMEORIGIN',
    'Cache-Control: no-cache',
    ''
  ].join('\n');
  const LOJA_80 = [
    'HTTP/1.1 200 OK',
    'Server: nginx/1.18.0 (Ubuntu)',
    'Date: Thu, 10 Dec 2026 13:05:40 GMT',
    'Content-Type: text/html; charset=UTF-8',
    'Connection: keep-alive',
    'X-Powered-By: PHP/7.4.3',
    ''
  ].join('\n');
  const LOJA_LOGIN = [
    'HTTP/1.1 302 Found',
    'Server: nginx/1.18.0 (Ubuntu)',
    'Date: Thu, 10 Dec 2026 13:06:02 GMT',
    'Content-Type: text/html; charset=UTF-8',
    'Location: /conta',
    'X-Powered-By: PHP/7.4.3',
    'Set-Cookie: PHPSESSID=q8v2k1m9f0aj3c7d2e5b6n4p1r; path=/',
    'Set-Cookie: carrinho=3f9a1c; path=/; HttpOnly',
    ''
  ].join('\n');
  /* O portal: HTTP/2 (cabeçalhos em minúsculas) e a configuração recomendada. */
  const PORTAL_HOME = [
    'HTTP/2 200 ',
    'server: nginx',
    'date: Thu, 10 Dec 2026 13:07:15 GMT',
    'content-type: text/html; charset=utf-8',
    'strict-transport-security: max-age=31536000; includeSubDomains',
    "content-security-policy: default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'",
    'x-content-type-options: nosniff',
    'referrer-policy: strict-origin-when-cross-origin',
    'permissions-policy: camera=(), microphone=(), geolocation=()',
    ''
  ].join('\n');
  const PORTAL_80 = [
    'HTTP/1.1 301 Moved Permanently',
    'Server: nginx',
    'Date: Thu, 10 Dec 2026 13:07:30 GMT',
    'Content-Type: text/html',
    'Content-Length: 162',
    'Location: https://portal.aurora-tech.com/',
    ''
  ].join('\n');
  const PORTAL_LOGIN = [
    'HTTP/2 302 ',
    'server: nginx',
    'date: Thu, 10 Dec 2026 13:07:52 GMT',
    'location: /inicio',
    'set-cookie: __Host-sessao=Zk3h9QwX2b7Lp0Vt; Path=/; Secure; HttpOnly; SameSite=Lax',
    'strict-transport-security: max-age=31536000; includeSubDomains',
    ''
  ].join('\n');

  window.LABS = window.LABS || [];
  window.LABS.push({
    id: 'web-cabecalhos', mod: 'web', n: 2, ic: 'shield',
    title: 'Cabeçalhos de segurança e cookies',
    lede: 'Antes de corrigir a loja, a Aurora Tech pediu uma revisão de configuração do HTTP. As respostas da loja e do portal (que já passou por uma revisão) foram salvas com curl. Compare as duas e aponte o que falta na loja: HTTPS forçado, CSP, cabeçalhos que endurecem o navegador, versões expostas e cookies de sessão.',
    min: 20, lvl: 'Iniciante',
    cmds: ['cat', 'head -n 1', 'grep -i', 'grep -ic', 'grep -iE', 'submit'],
    cfg: {
      user: 'ana', host: 'revisao', sudo: false,
      users: { ana: { uid: 1000, groups: ['ana'], home: '/home/ana' } },
      dirs: { [D]: { owner: 'ana', mt: MT } },
      files: {
        [D + '/LEIA-ME.txt']: { c: 'Revisão de cabeçalhos HTTP - pedido 7790\n\nRespostas salvas em 10/12 com:\n  curl -sI https://loja.aurora-tech.com/          > loja-home.http\n  curl -sI http://loja.aurora-tech.com/           > loja-http80.http\n  curl -si -d @login.txt https://loja.aurora-tech.com/conta/login | sed \'/^\\r$/q\' > loja-login.http\n(o mesmo para portal.aurora-tech.com, que já foi revisado e serve de referência)\n\nO -I pede só o cabeçalho (método HEAD). No login, o corpo foi cortado: só o cabeçalho interessa.\nOs valores dos cookies foram trocados por valores fictícios.\n', mt: MT },
        [D + '/loja-home.http']: { c: LOJA_HOME, mt: MT },
        [D + '/loja-http80.http']: { c: LOJA_80, mt: MT },
        [D + '/loja-login.http']: { c: LOJA_LOGIN, mt: MT },
        [D + '/portal-home.http']: { c: PORTAL_HOME, mt: MT },
        [D + '/portal-http80.http']: { c: PORTAL_80, mt: MT },
        [D + '/portal-login.http']: { c: PORTAL_LOGIN, mt: MT }
      }
    },
    tasks: [
      { t: 'Ler uma resposta HTTP', sol: 'cat /home/ana/revisao/loja-home.http',
        d: 'Uma resposta HTTP começa pela <b>linha de status</b> (versão do protocolo, código e frase) e segue com os <b>cabeçalhos</b>, um por linha, no formato <code>Nome: valor</code>. Vários deles não mudam nada na página, mas dizem ao navegador como se proteger. As respostas foram salvas com <code>curl -sI</code> (o <code>-I</code> pede só o cabeçalho). Leia a da página inicial da loja: <code>cat ~/revisao/loja-home.http</code>.',
        hint: 'cat ~/revisao/loja-home.http',
        ok: c => c.ok && /^(cat|less|more)\b/.test(c.line) && /X-Powered-By: PHP/.test(c.out) && /HTTP\/1\.1 200 OK/.test(c.out) },
      { t: 'O HTTP sem cadeado', sol: 'head -n 1 /home/ana/revisao/loja-http80.http /home/ana/revisao/portal-http80.http',
        d: 'Os arquivos <code>*-http80.http</code> guardam o que cada site responde no endereço <b>sem</b> criptografia, <code>http://</code> (porta 80). O certo é responder só com um <b>redirecionamento permanente</b> (301 ou 308) para o <code>https://</code>. Compare a primeira linha dos dois com o curinga <code>*</code> (o <code>head</code> mostra o nome de cada arquivo antes): <code>head -n 1 ~/revisao/*-http80.http</code>. Se o site entrega a página em HTTP, tudo o que passa por ali, inclusive o cookie de sessão, pode ser lido e alterado por quem estiver na mesma rede (um Wi-Fi público, por exemplo).',
        hint: 'head -n 1 ~/revisao/*-http80.http',
        ok: c => c.ok && /^head\b/.test(c.line) && /==> .*loja-http80\.http <==\nHTTP\/1\.1 200 OK/.test(c.out) && /301 Moved/.test(c.out) },
      { t: 'HSTS: HTTPS sempre', sol: 'grep -ic strict-transport-security /home/ana/revisao/loja-home.http /home/ana/revisao/portal-home.http',
        d: 'Com o redirecionamento sozinho, cada visita digitada como <code>http://</code> passa primeiro em claro, e quem estiver no meio do caminho pode responder no lugar do site. O cabeçalho <b>Strict-Transport-Security</b> (HSTS) evita isso a partir da <b>segunda</b> visita: ao recebê-lo uma vez, o navegador lembra e passa a usar só HTTPS naquele site pelo tempo do <code>max-age</code> (em segundos), sem nem tentar o HTTP. A primeira visita continua exposta; quem cobre também a primeira é a <b>lista de preload</b> do HSTS, embutida nos navegadores (o site pede a inclusão com a diretiva <code>preload</code>). Conte quantas vezes ele aparece em cada página inicial: <code>grep -ic strict-transport-security ~/revisao/*-home.http</code>. O <code>-c</code> conta as linhas e o <code>-i</code> ignora maiúsculas, o que é obrigatório aqui: nomes de cabeçalho não diferenciam maiúsculas, e no HTTP/2 (o portal) eles vêm sempre em minúsculas.',
        hint: 'grep -ic strict-transport-security ~/revisao/*-home.http',
        ok: c => c.ok && /\bgrep\b/.test(c.line) && /-\w*c/.test(c.line) && /loja-home\.http:0/.test(c.out) && /portal-home\.http:1/.test(c.out) },
      { t: 'A política de conteúdo (CSP)', sol: 'grep -i content-security-policy /home/ana/revisao/loja-home.http /home/ana/revisao/portal-home.http',
        d: 'A <b>Content-Security-Policy</b> (CSP) diz ao navegador de onde a página pode carregar scripts, estilos, imagens e quadros. É a principal defesa em profundidade contra XSS: mesmo que um script injetado chegue à página, o navegador se recusa a rodá-lo se ele não vier de uma origem permitida. Compare as duas: <code>grep -i content-security-policy ~/revisao/*-home.http</code>. No portal, repare também em <code>frame-ancestors \'none\'</code>, que impede outro site de abrir a página dentro de um quadro (a defesa contra <i>clickjacking</i>, sucessora do X-Frame-Options).',
        hint: 'grep -i content-security-policy ~/revisao/*-home.http',
        ok: c => c.ok && /\bgrep\b/.test(c.line) && /unsafe-inline/.test(c.out) && /frame-ancestors/.test(c.out) },
      { t: 'O que enfraquece a CSP da loja?', sol: 'submit CV{unsafe-inline}', flag: true, ans: true,
        d: 'A loja tem CSP, mas a diretiva <code>script-src</code> dela inclui uma palavra-chave que libera scripts escritos <b>dentro</b> do próprio HTML (em <code>&lt;script&gt;</code> sem <code>src</code> e em atributos como <code>onerror=</code>). É exatamente o formato de um XSS refletido, então a CSP da loja não barraria as tentativas que você viu no lab 1. Qual é essa palavra-chave, sem as aspas? Responda: <code>submit CV{palavra}</code>. A correção é tirar os scripts do HTML para arquivos .js, ou usar <i>nonces</i> ou hashes.',
        hint: 'Está entre aspas simples na script-src da loja, depois de \'self\'.',
        ok: c => norm(c.flag).replace(/'/g, '') === 'unsafe-inline' },
      { t: 'Versões expostas e o nosniff', sol: "grep -iE '^(server|x-powered-by|x-content-type-options):' /home/ana/revisao/loja-home.http /home/ana/revisao/portal-home.http",
        d: 'Dois detalhes que todo revisor confere. Primeiro, a loja anuncia a <b>versão exata</b> do nginx e do PHP nos cabeçalhos <code>Server</code> e <code>X-Powered-By</code>: isso não é uma falha em si, mas entrega de graça a quem procura software desatualizado (o PHP 7.4 já não recebe correções de segurança). Segundo, o <b>X-Content-Type-Options: nosniff</b> proíbe o navegador de “adivinhar” o tipo de um arquivo, o que evita que um arquivo enviado como imagem seja executado como script. Puxe os três: <code>grep -iE \'^(server|x-powered-by|x-content-type-options):\' ~/revisao/*-home.http</code>.',
        hint: "grep -iE '^(server|x-powered-by|x-content-type-options):' ~/revisao/*-home.http",
        ok: c => c.ok && /\bgrep\b/.test(c.line) && /PHP\/7\.4\.3/.test(c.out) && /nosniff/.test(c.out) },
      { t: 'Cookies de sessão', sol: 'grep -i set-cookie /home/ana/revisao/loja-login.http /home/ana/revisao/portal-login.http',
        d: 'Depois do login, o servidor entrega um <b>cookie de sessão</b>: quem tiver esse valor <b>é</b> o usuário, sem precisar de senha. Por isso ele precisa de três atributos. <b>Secure</b>: o navegador só envia o cookie por HTTPS. <b>HttpOnly</b>: o JavaScript da página não consegue ler o cookie, então um XSS não o rouba. <b>SameSite</b> (<code>Lax</code> ou <code>Strict</code>): o cookie não vai junto em requisições disparadas por outros sites, o que corta a maior parte do CSRF. Atenção: com <code>Lax</code>, o cookie ainda vai numa navegação de topo com GET (clicar num link de outro site que abre a página); por isso, ou <code>Strict</code>, ou <code>Lax</code> com proteção CSRF (token) nos POST e nenhuma ação que mude dados por GET. O prefixo <code>__Host-</code> do portal ainda obriga Secure e prende o cookie ao domínio exato. Compare: <code>grep -i set-cookie ~/revisao/*-login.http</code>.',
        hint: 'grep -i set-cookie ~/revisao/*-login.http',
        ok: c => c.ok && /\bgrep\b/.test(c.line) && /PHPSESSID=/.test(c.out) && /SameSite=Lax/.test(c.out) },
      { t: 'O atributo que falta com o HTTP aberto', sol: 'submit CV{Secure}', flag: true, ans: true,
        d: 'O <code>PHPSESSID</code> da loja não tem nenhum dos três atributos. Junte com o que você viu na missão 2: a loja responde em <code>http://</code> sem redirecionar. Qual atributo, se estivesse no cookie, impediria o navegador de mandar a sessão pela conexão sem criptografia? Responda: <code>submit CV{atributo}</code>.',
        hint: 'É o atributo que limita o envio do cookie a conexões HTTPS.',
        ok: c => norm(c.flag) === 'secure' },
      { t: 'Enviar a flag', sol: 'submit CV{A05}', flag: true,
        d: 'Nada do que você achou neste lab é um erro de código: são <b>configurações</b> do servidor e da aplicação (cabeçalhos ausentes, HTTP sem redirecionamento, versões expostas, cookie sem atributos). No OWASP Top 10 2021, isso tem categoria própria, <i>Security Misconfiguration</i>. Qual é o código dela? Envie: <code>submit CV{Axx}</code>.',
        hint: 'É a quinta categoria do OWASP Top 10 2021.',
        ok: c => ['a05', 'a05:2021', 'a05-security misconfiguration', 'a05 security misconfiguration'].includes(norm(c.flag)) }
    ],
    end: 'Seu relatório de configuração da loja (categoria <b>A05: Security Misconfiguration</b>): a loja <b>entrega a página em HTTP</b> em vez de redirecionar com 301 e <b>não envia HSTS</b>; a <b>CSP</b> existe, mas o <code>\'unsafe-inline\'</code> a deixa inútil contra XSS; faltam <b>X-Content-Type-Options: nosniff</b> e <b>Referrer-Policy</b>; os cabeçalhos <code>Server</code> e <code>X-Powered-By</code> expõem o <b>nginx 1.18</b> e o <b>PHP 7.4</b>, que já está fora de suporte; e o cookie de sessão <code>PHPSESSID</code> vai sem <b>Secure</b>, <b>HttpOnly</b> e <b>SameSite</b>. A recomendação é copiar o modelo do portal: <code>return 301 https://...</code> na porta 80, <code>Strict-Transport-Security: max-age=31536000; includeSubDomains</code>, CSP sem <code>unsafe-inline</code> e com <code>frame-ancestors \'none\'</code>, <code>nosniff</code>, <code>server_tokens off</code> e <code>expose_php = Off</code>, e o cookie de sessão com <code>Secure; HttpOnly; SameSite=Lax</code> (no PHP, <code>session.cookie_secure</code>, <code>session.cookie_httponly</code> e <code>session.cookie_samesite</code>). Cabeçalho é defesa em profundidade: não corrige o código, mas reduz o estrago quando algo escapa.'
  });
})();
