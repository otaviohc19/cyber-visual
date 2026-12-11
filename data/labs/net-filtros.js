/* Cyber Visual — data/labs/net-filtros.js
   Redes e captura de tráfego, lab 3: filtro de captura (BPF, do tcpdump) x filtro de exibição (do Wireshark/tshark).
   Uma captura da porta espelhada do switch do 2º andar com tráfego misturado: ARP, DNS, ping, HTTP, HTTPS,
   SSH e uma varredura de portas. Os pacotes são montados por funções curtas abaixo e ordenados pelo tempo.
   Formato dos labs: ver data/labs/terminal.js. */
(function () {
  const norm = s => String(s || '').normalize('NFD').replace(/[̀-ͯ]/g, '').toLowerCase().replace(/^cv\{|\}$/g, '').trim();
  const H = {
    gw: ['10.20.0.1', '0a:16:3e:a0:00:01', 'gw.aurora-tech.com'],
    srv: ['10.20.0.10', '0a:16:3e:a0:00:10', 'srv-web.aurora-tech.com'],
    dns: ['10.20.0.53', '0a:16:3e:a0:00:53', 'dns.aurora-tech.com'],
    chamados: ['10.20.0.80', '0a:16:3e:a0:00:80', 'chamados.aurora-tech.com'],
    impressora: ['10.20.0.90', '0a:16:3e:a0:00:90', 'impressora-2andar.aurora-tech.com'],
    bruno: ['10.20.0.31', '0a:16:3e:a0:00:31', 'nb-bruno.aurora-tech.com'],
    carla: ['10.20.0.42', '0a:16:3e:a0:00:42', 'nb-carla.aurora-tech.com'],
    lab07: ['10.20.0.66', '0a:16:3e:a0:00:66', 'lab-07.aurora-tech.com'],
    portal: ['203.0.113.10', '0a:16:3e:a0:00:01', 'portal.aurora-tech.com', 54],
    mail: ['203.0.113.25', '0a:16:3e:a0:00:01', 'mail.aurora-tech.com', 54],
    files: ['198.51.100.77', '0a:16:3e:a0:00:01', '', 49]
  };
  const p = [];
  const dns = (t, c, port, id, q, ip) => p.push({ t, s: c + ':' + port, d: 'dns:53', dns: { id, q } }, { t: t + 0.0019, s: 'dns:53', d: c + ':' + port, dns: { id, q, a: [ip] } });
  const open3 = (t, c, s, rtt) => p.push({ t, s: c, d: s, f: 'S' }, { t: t + rtt, s, d: c, f: 'SA' }, { t: t + rtt + 0.00005, s: c, d: s, f: 'A' });
  const tls13 = (t, c, s, sni, rtt, up) => {
    open3(t, c, s, rtt);
    t += rtt + 0.0006;
    p.push({ t, s: c, d: s, f: 'PA', tls: [{ ch: sni }] }, { t: t + rtt, s, d: c, f: 'PA', tls: [{ sh: 13 }, { ccs: 1 }, { app: 1150 }] },
      { t: t + rtt + 0.0015, s: c, d: s, f: 'PA', tls: [{ ccs: 1 }, { app: 53 }] });
    (up || [380]).forEach((n, k) => p.push({ t: t + rtt + 0.002 + k * 0.0004, s: c, d: s, f: 'PA', tls: [{ app: n }] }));
    p.push({ t: t + 2 * rtt + 0.004, s, d: c, f: 'A' });
  };
  /* o Bruno pergunta o MAC do gateway (ARP é broadcast) */
  p.push({ t: 0, s: 'bruno', d: 'gw', arp: 'req' }, { t: 0.00061, s: 'gw', d: 'bruno', arp: 'rep' });
  dns(0.104, 'carla', 41877, 0x3e10, 'portal.aurora-tech.com', '203.0.113.10');
  tls13(0.1072, 'carla:52010', 'portal:443', 'portal.aurora-tech.com', 0.0183);
  p.push({ t: 0.5, s: 'bruno', d: 'impressora', icmp: 'req', id: 7, seq: 1 }, { t: 0.50072, s: 'impressora', d: 'bruno', icmp: 'rep', id: 7, seq: 1 },
    { t: 1.5003, s: 'bruno', d: 'impressora', icmp: 'req', id: 7, seq: 2 }, { t: 1.50101, s: 'impressora', d: 'bruno', icmp: 'rep', id: 7, seq: 2 });
  dns(0.80, 'bruno', 38211, 0x7a02, 'mail.aurora-tech.com', '203.0.113.25');
  tls13(0.8034, 'bruno:50122', 'mail:443', 'mail.aurora-tech.com', 0.0211);
  /* varredura de portas (SYN scan) do lab-07 contra o srv-web: aberta responde SYN-ACK e leva RST; fechada responde RST-ACK */
  [21, 22, 23, 25, 80, 110, 139, 443, 445, 3306, 3389, 8080].forEach((port, k) => {
    const t = 1.0021 + k * 0.0113, sc = 'lab07:61443', tg = 'srv:' + port;
    p.push({ t, s: sc, d: tg, f: 'S', o: 'mss' });
    if ([22, 80, 443].includes(port)) p.push({ t: t + 0.00031, s: tg, d: sc, f: 'SA' }, { t: t + 0.00036, s: sc, d: tg, f: 'R' });
    else p.push({ t: t + 0.00029, s: tg, d: sc, f: 'RA' });
  });
  const aviso = 'Lembrete do time de seguranca:\nfiltro de captura (BPF) decide o que e gravado;\nfiltro de exibicao decide o que e mostrado.\nflag: CV{filtro-certo-na-hora-certa}\n';
  open3(2.0011, 'carla:52030', 'chamados:80', 0.0004);
  p.push({ t: 2.0019, s: 'carla:52030', d: 'chamados:80', f: 'PA', x: 'GET /avisos/filtros.txt HTTP/1.1\r\nHost: chamados.aurora-tech.com\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0\r\nAccept: */*\r\n\r\n' },
    { t: 2.0023, s: 'chamados:80', d: 'carla:52030', f: 'A' },
    { t: 2.0051, s: 'chamados:80', d: 'carla:52030', f: 'PA', x: `HTTP/1.1 200 OK\r\nServer: nginx/1.24.0 (Ubuntu)\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: ${aviso.length}\r\n\r\n${aviso}` },
    { t: 2.0052, s: 'carla:52030', d: 'chamados:80', f: 'A' });
  dns(2.4, 'lab07', 45120, 0x0b9d, 'files.example.net', '198.51.100.77');
  tls13(2.4031, 'lab07:40400', 'files:443', 'files.example.net', 0.0412, [1380, 1380, 1380, 640]);
  open3(3.0102, 'bruno:50188', 'srv:22', 0.0005);
  p.sort((a, b) => a.t - b.t);

  window.LABS = window.LABS || [];
  window.LABS.push({
    id: 'net-filtros', mod: 'net', n: 3, ic: 'filter',
    title: 'Filtros de captura e de exibição',
    lede: 'O IDS avisou de uma varredura de portas no 2º andar. Você tem a captura da porta espelhada do switch: use filtros BPF no tcpdump e filtros de exibição no tshark para achar quem varreu, quantas portas e para onde ele mandou dados.',
    min: 25, lvl: 'Intermediário',
    cmds: ['capinfos', 'tcpdump -nn -r', "'host 10.20.0.42 and port 80'", "'tcp[tcpflags] == tcp-syn'", 'tshark -r', "-Y 'ip.src == 10.20.0.66'", '-T fields -e', '| sort -u', '| wc -l', 'submit'],
    cfg: {
      user: 'ana', host: 'nb-ana', sudo: false,
      users: { ana: { uid: 1000, groups: ['ana'], home: '/home/ana' } },
      dirs: { '/home/ana/capturas': { owner: 'ana' } },
      files: {
        '/home/ana/capturas/LEIA-ME.txt': `
escritorio.pcap: 3 segundos de tráfego da porta espelhada (SPAN) do switch do 2º andar,
gravados às 09:52:30 de 03/12 a pedido do Bruno, depois do alerta do IDS:
"possível varredura de portas contra srv-web (10.20.0.10)".
Rede do andar: 10.20.0.0/24. Gateway 10.20.0.1, DNS 10.20.0.53.
Trate como dado sensível: apague depois da investigação.
`
      },
      caps: { '/home/ana/capturas/escritorio.pcap': { dl: 'escritorio', t0: 1796302350, seed: 'escritorio', h: H, p } }
    },
    tasks: [
      { t: 'Conhecer a captura', sol: 'capinfos ~/capturas/escritorio.pcap',
        d: 'Antes de filtrar, veja o tamanho do problema: <code>capinfos ~/capturas/escritorio.pcap</code> resume o arquivo (quantos pacotes, de quando a quando, quantos bytes). Numa investigação real são milhões de pacotes: sem filtro, não se acha nada.',
        hint: 'capinfos ~/capturas/escritorio.pcap',
        ok: c => c.ok && /^capinfos\b/.test(c.line) && /Number of packets/.test(c.out) },
      { t: 'Filtro BPF: host e porta', sol: "tcpdump -nn -r ~/capturas/escritorio.pcap 'host 10.20.0.42 and port 80'",
        d: 'O tcpdump usa a linguagem <b>BPF</b> (Berkeley Packet Filter), escrita no fim do comando: primitivos como <code>host 10.20.0.42</code>, <code>net 10.20.0.0/24</code>, <code>port 80</code>, <code>src</code>/<code>dst</code> (direção) e protocolos (<code>tcp</code>, <code>udp</code>, <code>icmp</code>, <code>arp</code>), ligados por <code>and</code>, <code>or</code> e <code>not</code>. Veja só o tráfego web da Carla: <code>tcpdump -nn -r ~/capturas/escritorio.pcap \'host 10.20.0.42 and port 80\'</code> (as aspas evitam que o shell mexa no filtro).',
        hint: "tcpdump -nn -r ~/capturas/escritorio.pcap 'host 10.20.0.42 and port 80'",
        ok: c => c.ok && /^tcpdump\b/.test(c.line) && /escritorio\.pcap/.test(c.line) && /host 10\.20\.0\.42/.test(c.line) && /port 80/.test(c.line) && /GET|HTTP/.test(c.out) },
      { t: 'Filtro BPF: só os SYN', sol: "tcpdump -nn -r ~/capturas/escritorio.pcap 'tcp[tcpflags] == tcp-syn'",
        d: 'Uma varredura de portas manda muitos <b>SYN</b> (pedidos de conexão) para portas diferentes. O BPF consegue olhar bits dentro do cabeçalho: <code>tcp[tcpflags] == tcp-syn</code> pega pacotes com <b>só</b> o SYN ligado (o SYN-ACK fica de fora). Rode: <code>tcpdump -nn -r ~/capturas/escritorio.pcap \'tcp[tcpflags] == tcp-syn\'</code>.',
        hint: "tcpdump -nn -r ~/capturas/escritorio.pcap 'tcp[tcpflags] == tcp-syn'",
        ok: c => c.ok && /^tcpdump\b/.test(c.line) && /tcp\[(tcpflags|13)\]/.test(c.line) && /Flags \[S\]/.test(c.out) && !/Flags \[S\.\]/.test(c.out) },
      { t: 'Quem está varrendo?', sol: 'submit CV{10.20.0.66}', flag: true, ans: true,
        d: 'Um IP manda SYN para um monte de portas do <code>10.20.0.10</code> (21, 22, 23, 25, 80...), todas da mesma porta de origem e em poucos milissegundos: é o padrão de uma ferramenta de varredura (SYN scan). Repare também no <code>win 1024</code> e no <code>options [mss 1460]</code>, bem diferentes dos SYN de um navegador. Qual é o IP? Responda <code>submit CV{ip}</code>.',
        hint: 'É o IP de origem dos SYN para portas como 21, 23 e 3389.',
        ok: c => norm(c.flag) === '10.20.0.66' },
      { t: 'Sintaxe errada no lugar errado', sol: "tcpdump -nn -r ~/capturas/escritorio.pcap 'ip.addr == 10.20.0.66'",
        d: 'Erro clássico: usar no tcpdump a sintaxe do Wireshark. Tente: <code>tcpdump -nn -r ~/capturas/escritorio.pcap \'ip.addr == 10.20.0.66\'</code> e veja o erro. O <b>filtro de captura</b> (BPF) roda no kernel, enquanto os pacotes chegam, e decide o que é <b>gravado</b>: é simples e rápido (<code>host 10.20.0.66</code>). O <b>filtro de exibição</b> do Wireshark/tshark roda depois, sobre pacotes já interpretados, e decide o que é <b>mostrado</b>: entende campos de cada protocolo (<code>ip.addr == 10.20.0.66</code>, <code>http.request</code>). No Wireshark, o de captura fica na tela inicial; o de exibição, na barra verde acima dos pacotes.',
        hint: "tcpdump -nn -r ~/capturas/escritorio.pcap 'ip.addr == 10.20.0.66'",
        ok: c => /^tcpdump\b/.test(c.line) && /ip\.(addr|src|dst)/.test(c.line) && /syntax error/.test(c.err) },
      { t: 'Filtro de exibição: as portas testadas', sol: "tshark -r ~/capturas/escritorio.pcap -Y 'ip.src == 10.20.0.66 && ip.dst == 10.20.0.10 && tcp.flags.syn == 1 && tcp.flags.ack == 0' -T fields -e tcp.dstport",
        d: 'Agora no tshark, que usa o filtro de exibição com <code>-Y</code>: campos com ponto, comparação com <code>==</code> e lógica com <code>&amp;&amp;</code>, <code>||</code> e <code>!</code>. Com <code>-T fields -e campo</code>, ele imprime só os campos pedidos, um pacote por linha. Liste a porta de destino de cada SYN do scanner: <code>tshark -r ~/capturas/escritorio.pcap -Y \'ip.src == 10.20.0.66 &amp;&amp; ip.dst == 10.20.0.10 &amp;&amp; tcp.flags.syn == 1 &amp;&amp; tcp.flags.ack == 0\' -T fields -e tcp.dstport</code>.',
        hint: "tshark -r ~/capturas/escritorio.pcap -Y 'ip.src == 10.20.0.66 && ip.dst == 10.20.0.10 && tcp.flags.syn == 1 && tcp.flags.ack == 0' -T fields -e tcp.dstport",
        ok: c => c.ok && /^tshark\b/.test(c.line) && /-Y/.test(c.line) && /-e tcp\.(dst)?port/.test(c.line) && /3389/.test(c.out) },
      { t: 'Quantas portas?', sol: 'submit CV{12}', flag: true, ans: true,
        d: 'Quantas portas diferentes o scanner testou? Conte na saída anterior ou deixe o terminal contar: acrescente <code>| sort -u | wc -l</code> no fim do comando. Responda <code>submit CV{número}</code>. Dica de investigação: das testadas, só 22, 80 e 443 responderam com SYN-ACK (abertas); as outras, com RST (fechadas).',
        hint: 'Rode o mesmo tshark terminando com | sort -u | wc -l',
        ok: c => norm(c.flag) === '12' },
      { t: 'Para onde vão os dados?', sol: "tshark -r ~/capturas/escritorio.pcap -Y 'tls.handshake.type == 1' -T fields -e ip.src -e tls.handshake.extensions_server_name",
        d: 'Mesmo sem abrir o HTTPS, o filtro de exibição lê o <b>SNI</b> de cada conexão TLS. O Client Hello é a mensagem de handshake tipo 1: <code>tshark -r ~/capturas/escritorio.pcap -Y \'tls.handshake.type == 1\' -T fields -e ip.src -e tls.handshake.extensions_server_name</code>.',
        hint: "tshark -r ~/capturas/escritorio.pcap -Y 'tls.handshake.type == 1' -T fields -e ip.src -e tls.handshake.extensions_server_name",
        ok: c => c.ok && /^tshark\b/.test(c.line) && /server_name/.test(c.line) && /files\.example\.net/.test(c.out) },
      { t: 'O destino estranho', sol: 'submit CV{files.example.net}', flag: true, ans: true,
        d: 'Dois nomes são serviços da empresa (<code>*.aurora-tech.com</code>). O terceiro não é, e saiu justamente da máquina que fez a varredura, com vários pacotes grandes de subida logo depois. Qual é o nome? Responda <code>submit CV{nome}</code>. Para conferir o volume: <code>tshark -r ~/capturas/escritorio.pcap -Y \'ip.dst == 198.51.100.77\'</code>.',
        hint: 'O SNI que não termina em aurora-tech.com.',
        ok: c => norm(c.flag) === 'files.example.net' },
      { t: 'Enviar a flag', sol: 'submit CV{filtro-certo-na-hora-certa}', flag: true,
        d: 'Por último, um pedido HTTP comum: a Carla baixou um aviso do sistema de chamados. Mostre só o corpo das respostas HTTP: <code>tshark -r ~/capturas/escritorio.pcap -Y http.response -T fields -e http.file_data | xxd -r -p</code>. O tshark imprime o <code>http.file_data</code> em hexadecimal (o corpo é tratado como bytes, que podem nem ser texto); o <code>xxd -r -p</code> converte de volta para texto. Também dá para ler o texto dos pacotes com <code>tcpdump -nn -A -r ~/capturas/escritorio.pcap \'port 80\'</code>. Envie a flag que estiver no aviso com <code>submit CV{...}</code>.',
        hint: 'tshark -r ~/capturas/escritorio.pcap -Y http.response -T fields -e http.file_data | xxd -r -p',
        ok: c => c.flag === 'CV{filtro-certo-na-hora-certa}' }
    ],
    end: 'Dois filtros, duas linguagens: o <b>BPF</b> (<code>host</code>, <code>net</code>, <code>port</code>, <code>src</code>/<code>dst</code>, <code>tcp</code>/<code>udp</code>/<code>icmp</code>, <code>and</code>/<code>or</code>/<code>not</code>, <code>tcp[tcpflags]</code>) decide o que o tcpdump (ou o Wireshark, na tela de captura) <b>grava</b>; o <b>filtro de exibição</b> (<code>ip.addr == …</code>, <code>tcp.port == 443</code>, <code>http.request</code>, <code>tls.handshake.type == 1</code>, <code>tls.handshake.extensions_server_name</code>) decide o que o Wireshark/tshark <b>mostra</b>. Com eles você achou a varredura (12 portas a partir do 10.20.0.66) e uma conexão suspeita da mesma máquina para <code>files.example.net</code>: próximos passos seriam isolar o lab-07 e investigar o que foi enviado.' +
      '<br><br><b>Pratique no Wireshark de verdade:</b> baixe <a href="pcap/escritorio.pcap" download>escritorio.pcap</a> e abra no Wireshark. Tente os filtros de exibição <code>ip.addr == 10.20.0.66</code>, <code>tcp.flags.syn == 1 &amp;&amp; tcp.flags.ack == 0</code>, <code>tcp.flags.reset == 1</code> e <code>dns</code>; use <b>Statistics &gt; Conversations</b> (aba TCP) para ver as 12 tentativas do scanner e <b>Statistics &gt; Endpoints</b> para os IPs; e, no pedido HTTP da Carla, <b>Follow &gt; TCP Stream</b>.'
  });
})();
