/* Cyber Visual — data/labs/net-sniffing.js
   Redes e captura de tráfego, lab 1: o que é sniffing, HTTP em texto claro x HTTPS, e as camadas de um pacote.
   As capturas (cfg.caps) viram pacotes de verdade em js/netcap.js; scripts/pcap.mjs gera os mesmos .pcap para baixar.
   Formato dos labs: ver data/labs/terminal.js. Tarefas com ans: true são perguntas respondidas com submit CV{...}. */
(function () {
  const norm = s => String(s || '').normalize('NFD').replace(/[̀-ͯ]/g, '').toLowerCase().replace(/^cv\{|\}$/g, '').trim();
  const H = {
    ana: ['10.20.0.15', '0a:16:3e:a0:00:15', 'nb-ana.aurora-tech.com'],
    gw: ['10.20.0.1', '0a:16:3e:a0:00:01', 'gw.aurora-tech.com'],
    dns: ['10.20.0.53', '0a:16:3e:a0:00:53', 'dns.aurora-tech.com'],
    chamados: ['10.20.0.80', '0a:16:3e:a0:00:80', 'chamados.aurora-tech.com'],
    portal: ['203.0.113.10', '0a:16:3e:a0:00:01', 'portal.aurora-tech.com', 54]
  };
  const UA = 'Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0';
  const form = 'usuario=teste.ana&senha=Verao2026';
  const html = '<html><body>\n<h1>Chamados de teste.ana</h1>\n<p>#4512 Impressora do 2o andar sem toner</p>\n<!-- flag do lab: CV{texto-claro} -->\n</body></html>\n';
  const C = 'ana:51544', S = 'chamados:80', T = 'ana:51602', W = 'portal:443';
  window.LABS = window.LABS || [];
  window.LABS.push({
    id: 'net-sniffing', mod: 'net', n: 1, ic: 'wave',
    title: 'Sniffing: o que a rede entrega',
    lede: 'Duas capturas feitas no seu próprio notebook, com autorização: um login no sistema de chamados antigo (HTTP) e um acesso ao portal (HTTPS). Leia os pacotes com tcpdump e tshark e veja o que cada um deixa à mostra.',
    min: 20, lvl: 'Iniciante',
    cmds: ['cat', 'tcpdump -r', 'tcpdump -nn -r', 'tcpdump -nn -A -r', 'tshark -r', '-V', '-Y', 'submit'],
    cfg: {
      user: 'ana', host: 'nb-ana', sudo: false,
      users: { ana: { uid: 1000, groups: ['ana'], home: '/home/ana' } },
      dirs: { '/home/ana/capturas': { owner: 'ana' } },
      files: {
        '/home/ana/capturas/LEIA-ME.txt': `
Ana, as duas capturas desta pasta foram feitas no SEU notebook (nb-ana),
na rede do escritório, com autorização minha, para a demonstração de amanhã:

  chamados-http.pcap   login no sistema de chamados antigo (HTTP, sem criptografia)
  portal-https.pcap    acesso ao portal da empresa (HTTPS, TLS 1.3)

O login foi feito com a conta de TESTE teste.ana, criada só para isso.

Regras para qualquer captura de tráfego:
- só em rede própria ou com autorização por escrito de quem responde por ela;
- capture o mínimo necessário (filtre por host e porta) e pelo menor tempo;
- captura tem dados pessoais (LGPD): guarde em local protegido e apague quando acabar.

Bruno (líder de segurança)
`
      },
      caps: {
        '/home/ana/capturas/chamados-http.pcap': {
          dl: 'chamados-http', t0: 1796300401, seed: 'chamados', h: H,
          p: [
            { t: 0, s: 'ana:40211', d: 'dns:53', dns: { id: 0x1a2b, q: 'chamados.aurora-tech.com' } },
            { t: 0.001874, s: 'dns:53', d: 'ana:40211', dns: { id: 0x1a2b, q: 'chamados.aurora-tech.com', a: ['10.20.0.80'] } },
            { t: 0.002390, s: C, d: S, f: 'S' },
            { t: 0.002871, s: S, d: C, f: 'SA' },
            { t: 0.002905, s: C, d: S, f: 'A' },
            { t: 0.003120, s: C, d: S, f: 'PA', x: `POST /login HTTP/1.1\r\nHost: chamados.aurora-tech.com\r\nUser-Agent: ${UA}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: ${form.length}\r\n\r\n${form}` },
            { t: 0.003502, s: S, d: C, f: 'A' },
            { t: 0.009877, s: S, d: C, f: 'PA', x: 'HTTP/1.1 302 Found\r\nServer: nginx/1.24.0 (Ubuntu)\r\nLocation: /painel\r\nSet-Cookie: sessao=7f3c9a12e4b8; Path=/; HttpOnly\r\nContent-Length: 0\r\n\r\n' },
            { t: 0.009921, s: C, d: S, f: 'A' },
            { t: 0.012044, s: C, d: S, f: 'PA', x: `GET /painel HTTP/1.1\r\nHost: chamados.aurora-tech.com\r\nUser-Agent: ${UA}\r\nCookie: sessao=7f3c9a12e4b8\r\n\r\n` },
            { t: 0.016310, s: S, d: C, f: 'PA', x: `HTTP/1.1 200 OK\r\nServer: nginx/1.24.0 (Ubuntu)\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: ${html.length}\r\n\r\n${html}` },
            { t: 0.016352, s: C, d: S, f: 'A' },
            { t: 5.020112, s: C, d: S, f: 'FA' },
            { t: 5.020590, s: S, d: C, f: 'FA' },
            { t: 5.020631, s: C, d: S, f: 'A' }
          ]
        },
        '/home/ana/capturas/portal-https.pcap': {
          dl: 'portal-https', t0: 1796300460, seed: 'portal', h: H,
          p: [
            { t: 0, s: 'ana:39150', d: 'dns:53', dns: { id: 0x5c01, q: 'portal.aurora-tech.com' } },
            { t: 0.002011, s: 'dns:53', d: 'ana:39150', dns: { id: 0x5c01, q: 'portal.aurora-tech.com', a: ['203.0.113.10'] } },
            { t: 0.002604, s: T, d: W, f: 'S' },
            { t: 0.021337, s: W, d: T, f: 'SA' },
            { t: 0.021390, s: T, d: W, f: 'A' },
            { t: 0.022106, s: T, d: W, f: 'PA', tls: [{ ch: 'portal.aurora-tech.com' }] },
            { t: 0.040870, s: W, d: T, f: 'A' },
            { t: 0.043512, s: W, d: T, f: 'PA', tls: [{ sh: 13 }, { ccs: 1 }, { app: 1180 }] },
            { t: 0.043560, s: T, d: W, f: 'A' },
            { t: 0.045019, s: T, d: W, f: 'PA', tls: [{ ccs: 1 }, { app: 53 }] },
            { t: 0.045377, s: T, d: W, f: 'PA', tls: [{ app: 412 }] },
            { t: 0.064211, s: W, d: T, f: 'A' },
            { t: 0.071833, s: W, d: T, f: 'PA', tls: [{ app: 1320 }] },
            { t: 0.071880, s: T, d: W, f: 'A' },
            { t: 4.102552, s: T, d: W, f: 'FA' },
            { t: 4.121301, s: W, d: T, f: 'FA' },
            { t: 4.121344, s: T, d: W, f: 'A' }
          ]
        }
      }
    },
    tasks: [
      { t: 'Antes de capturar', sol: 'cat ~/capturas/LEIA-ME.txt',
        d: '<b>Sniffing</b> é capturar o tráfego que passa por uma interface de rede e ler os pacotes. É uma ferramenta de diagnóstico e de investigação, mas também de ataque: por isso só se captura em <b>rede própria ou com autorização</b>, e o arquivo de captura é tratado como dado pessoal (LGPD). Leia o recado: <code>cat ~/capturas/LEIA-ME.txt</code>.',
        hint: 'cat ~/capturas/LEIA-ME.txt',
        ok: c => c.ok && /^(cat|less|more)\b.*LEIA-ME\.txt$/.test(c.line) },
      { t: 'Abrir uma captura', sol: 'tcpdump -r ~/capturas/chamados-http.pcap',
        d: 'Arquivos <code>.pcap</code> guardam pacotes capturados. O <code>tcpdump -r</code> lê um arquivo e mostra <b>uma linha por pacote</b>: hora, <code>IP</code>, origem<code>.porta</code> <code>&gt;</code> destino<code>.porta</code>, as flags do TCP e o tamanho da carga (<code>length</code>). Abra: <code>tcpdump -r ~/capturas/chamados-http.pcap</code>. Repare que ele troca IPs por nomes (<code>nb-ana.aurora-tech.com</code>) e portas por serviços (<code>http</code>, <code>domain</code> = DNS).',
        hint: 'tcpdump -r ~/capturas/chamados-http.pcap',
        ok: c => c.ok && /^tcpdump\b/.test(c.line) && /chamados-http\.pcap/.test(c.line) && / -r\b|-\w*r /.test(c.line) },
      { t: 'Sem resolver nomes', sol: 'tcpdump -nn -r ~/capturas/chamados-http.pcap',
        d: 'Na prática, analistas quase sempre desligam a tradução de nomes: é mais rápido, mostra o dado cru e não dispara consultas DNS (que podem avisar o dono do IP de que alguém está olhando). No tcpdump atual, <code>-n</code> já deixa IPs e portas como números; o <code>-nn</code>, que nas versões antigas era preciso para as portas, continua valendo e virou hábito. Rode de novo com <code>-nn</code> (o <code>-n</code> também serve): <code>tcpdump -nn -r ~/capturas/chamados-http.pcap</code>. Agora dá para ver a consulta DNS (porta 53) e a conversa TCP com <code>10.20.0.80</code> na porta 80.',
        hint: 'tcpdump -nn -r ~/capturas/chamados-http.pcap',
        ok: c => c.ok && /^tcpdump\b/.test(c.line) && /\s-\w*n/.test(c.line) && /chamados-http\.pcap/.test(c.line) },
      { t: 'Ler o que foi enviado', sol: 'tcpdump -nn -A -r ~/capturas/chamados-http.pcap',
        d: 'A opção <code>-A</code> mostra o conteúdo de cada pacote como texto (o que não é texto vira ponto). Com HTTP, que não tem criptografia, tudo aparece: <code>tcpdump -nn -A -r ~/capturas/chamados-http.pcap</code>. Procure o <code>POST /login</code>: no fim dele está o formulário que o navegador enviou.',
        hint: 'tcpdump -nn -A -r ~/capturas/chamados-http.pcap',
        ok: c => c.ok && /^tcpdump\b/.test(c.line) && /\s-\w*A/.test(c.line) && /senha=/.test(c.out) },
      { t: 'A senha em texto claro', sol: 'submit CV{Verao2026}', flag: true, ans: true,
        d: 'Qual é a senha da conta de teste que passou pela rede? Responda <code>submit CV{senha}</code>. Qualquer um no caminho (Wi-Fi aberto, um switch mal configurado, um roteador comprometido) leria o mesmo. Repare também no <code>Set-Cookie: sessao=...</code> da resposta: quem copia o cookie de sessão entra sem precisar da senha.',
        hint: 'Está depois de senha= no POST.',
        ok: c => norm(c.flag) === 'verao2026' },
      { t: 'Agora com HTTPS', sol: 'tcpdump -nn -A -r ~/capturas/portal-https.pcap',
        d: 'Faça o mesmo com o acesso ao portal, que usa HTTPS (HTTP dentro de TLS): <code>tcpdump -nn -A -r ~/capturas/portal-https.pcap</code>. O tcpdump não interpreta TLS: só mostra o tamanho dos pacotes da porta 443, e o conteúdo vira uma sopa de pontos e símbolos, porque está <b>cifrado</b>. Mas procure bem no primeiro pacote com dados, o <b>ClientHello</b>, que o navegador manda antes de a criptografia começar.',
        hint: 'tcpdump -nn -A -r ~/capturas/portal-https.pcap',
        ok: c => c.ok && /^tcpdump\b/.test(c.line) && /\s-\w*[AX]/.test(c.line) && /portal-https\.pcap/.test(c.line) },
      { t: 'O que o HTTPS não esconde', sol: 'submit CV{portal.aurora-tech.com}', flag: true, ans: true,
        d: 'Mesmo cifrado, um nome de site aparece legível no ClientHello: é o <b>SNI</b> (Server Name Indication), que diz ao servidor qual site o navegador quer. Qual é o nome? Responda <code>submit CV{nome}</code>. A consulta DNS do começo também entrega o nome. Quem observa a rede sabe <b>com quem</b> você fala e <b>quanto</b>, mas não <b>o quê</b>: senha, páginas e cookies vão cifrados. Uma extensão mais nova do TLS, o <b>ECH</b> (Encrypted Client Hello), cifra também o SNI, mas ela ainda é pouco usada.',
        hint: 'Aparece no ClientHello e na consulta DNS (porta 53).',
        ok: c => norm(c.flag) === 'portal.aurora-tech.com' },
      { t: 'As camadas de um pacote', sol: `tshark -r ~/capturas/chamados-http.pcap -Y 'http.request.method == "POST"' -V`,
        d: 'Um pacote é um envelope dentro de outro: <b>Ethernet</b> (MACs, entrega no enlace local) → <b>IP</b> (endereços de origem e destino, TTL) → <b>TCP</b> (portas, números de sequência, flags) → <b>HTTP</b> (a aplicação). O <code>tshark</code>, o Wireshark de terminal, mostra essa pilha com <code>-V</code>. Veja o pacote do login: <code>tshark -r ~/capturas/chamados-http.pcap -Y \'http.request.method == "POST"\' -V</code>. O <code>-Y</code> (filtro de exibição) deixa só o pedido com método POST. Cuidado com o <code>-c</code> nesse caso: ele conta os pacotes <b>lidos</b> do arquivo, não os que passaram no filtro, então <code>-Y http.request -c 1</code> pararia no primeiro pacote da captura (a consulta DNS) e não mostraria nada.',
        hint: `tshark -r ~/capturas/chamados-http.pcap -Y 'http.request.method == "POST"' -V`,
        ok: c => c.ok && /^tshark\b/.test(c.line) && /\s-V\b/.test(c.line) && /Ethernet II/.test(c.out) && /Hypertext Transfer Protocol/.test(c.out) },
      { t: 'Quem recebe o quadro?', sol: 'submit CV{0a:16:3e:a0:00:80}', flag: true, ans: true,
        d: 'Na camada Ethernet do POST, qual é o MAC de <b>destino</b>? Responda <code>submit CV{mac}</code>. O servidor de chamados está na mesma rede local que você, então o quadro vai direto para o MAC dele. Se o destino estivesse na internet (como o portal), o MAC de destino seria o do <b>roteador</b> (gateway): o IP diz o destino final; o MAC, só o próximo salto.',
        hint: 'Linha "Destination:" logo abaixo de "Ethernet II".',
        ok: c => norm(c.flag) === '0a:16:3e:a0:00:80' },
      { t: 'Enviar a flag', sol: 'submit CV{texto-claro}', flag: true,
        d: 'A página que o servidor devolveu depois do login tem uma flag escondida num comentário HTML. Ela já passou pela sua tela no <code>-A</code>. Com o tshark: <code>tshark -r ~/capturas/chamados-http.pcap -Y http.response -T fields -e http.file_data | xxd -r -p</code>. O campo <code>http.file_data</code> é o corpo da resposta em <b>bytes</b>, e o tshark imprime bytes em hexadecimal (<code>3c68746d6c3e</code> é <code>&lt;html&gt;</code>), porque o corpo pode ser qualquer coisa, até uma imagem; o <code>xxd -r -p</code> faz o caminho de volta, de hexadecimal para texto. Envie com <code>submit CV{...}</code>.',
        hint: 'Procure CV{ na resposta HTTP/1.1 200 OK.',
        ok: c => c.flag === 'CV{texto-claro}' }
    ],
    end: 'Você leu tráfego como um analista: <code>tcpdump -nn -A</code> mostrou que o <b>HTTP entrega tudo em texto claro</b> (senha, cookie de sessão, conteúdo), enquanto no <b>HTTPS</b> só ficam visíveis os metadados: IPs, portas, tamanhos, horários, a consulta DNS e o <b>SNI</b>. E o <code>tshark -V</code> mostrou as camadas Ethernet → IP → TCP → HTTP de um único pacote. Por isso: HTTPS em tudo, inclusive na rede interna.' +
      '<br><br><b>Pratique no Wireshark de verdade:</b> baixe <a href="pcap/chamados-http.pcap" download>chamados-http.pcap</a> e <a href="pcap/portal-https.pcap" download>portal-https.pcap</a> (os mesmos pacotes deste lab) e abra no Wireshark. Tente: o filtro <code>http.request</code>; clique com o botão direito no POST e use <b>Follow &gt; TCP Stream</b> para ler a conversa inteira; no portal, o filtro <code>tls.handshake.type == 1</code> e o campo SNI; e <b>Statistics &gt; Conversations</b> para ver quem falou com quem.'
  });
})();
