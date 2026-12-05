/* Cyber Visual — data/lessons/redes.js
   Lição: Fundamentos de redes: OSI, TCP/IP e endereços (ISC2 CC 4.1; base para Security+ 3.0/4.0).
   Modelos OSI e TCP/IP → MAC, IPv4, IPv6 e portas → DHCP e DNS → TCP × UDP e handshake
   → encapsulamento e quem enxerga o quê → ataques por camada → defesas por camada
   → Wi-Fi, IoT e sistemas embarcados → resumo.
   Endereços usam faixas privadas (RFC 1918) e de documentação (RFC 5737 e 3849): não são reais.
   Formato da cena e marcações do console: ver data/lessons/ransomware.js. */
(function () {
  const N = (id, o) => Object.assign({ id }, o || {});
  const B = (sx, sy, w, d, h, c, ic, lb) => ({ cx: (sx + sy) / 2, cy: (sy - sx) / 2, w, d, h, c, ic, lb });

  const BASE = ['pc', 'sw', 'rt', 'fw', 'net', 'dns', 'web'];
  const LINKS = [['pc', 'sw'], ['sw', 'rt'], ['rt', 'fw'], ['fw', 'net'], ['net', 'dns'], ['net', 'web']];
  const REQ = [{ p: ['pc', 'sw', 'rt', 'fw', 'net', 'web'], d: 3 }, { p: ['web', 'net', 'fw', 'rt', 'sw', 'pc'], d: 3, w: 1.6 }];

  const L = {
    id: 'redes',
    title: 'Fundamentos de redes: OSI, TCP/IP e endereços',
    lede: 'O que acontece entre clicar num link e a página aparecer? Siga um pedido da Ana pela rede, camada por camada, e descubra onde cada ataque e cada defesa entram.',
    min: 15, lvl: 'Iniciante',
    metrics: ['Camada em foco', 'Endereço / unidade', 'Protocolo', 'Situação'],
    legend: [['ok', 'tráfego normal'], ['bad', 'ataque'], ['alert', 'controle da rede (DHCP, DNS, ARP)'], ['rest', 'resposta / bloqueio']],

    pos: {
      pc:  B(-24, -6,  2.2, 2.2, 30, 'slate',  'pc',     'PC da Ana'),
      ap:  B(-23,  6,  2,   2,   30, 'slate',  'wifi',   'Ponto de acesso Wi-Fi'),
      cam: B(-17, 14,  1.8, 1.8, 26, 'slate',  'eye',    'Câmera IoT'),
      sw:  B(-13, -2,  2.4, 2.4, 22, 'blue',   'switch', 'Switch'),
      rt:  B(-4,   2,  2.4, 2.4, 30, 'blue',   'router', 'Roteador (DHCP + NAT)'),
      fw:  B(5,    0,  1.6, 2.8, 50, 'amber',  'wall',   'Firewall'),
      net: B(13,  -3,  2.2, 2.2, 34, 'slate',  'globe',  'Internet'),
      dns: B(15, -14,  2.2, 2.2, 40, 'violet', 'server', 'Servidor DNS'),
      web: B(22,  -2,  2.4, 2.4, 46, 'green',  'server', 'Site da loja'),
      atk: B(18,   9,  2.2, 2.2, 36, 'red',    'hood',   'Atacante')
    },
    zones: [
      { id: 'lan', lb: 'REDE LOCAL (LAN)', c: 'blue',  ids: ['pc', 'ap', 'cam', 'sw', 'rt'] },
      { id: 'wan', lb: 'INTERNET',         c: 'violet', ids: ['net', 'dns', 'web', 'atk'], lx: 2.4 }
    ],

    learn: [
      { t: 'Comparar os modelos OSI e TCP/IP', at: 0 },
      { t: 'Diferenciar MAC, IPv4, IPv6 e portas', at: 1 },
      { t: 'Entender DHCP e DNS', at: 2 },
      { t: 'Diferenciar TCP e UDP e o handshake', at: 3 },
      { t: 'Saber o que cada equipamento enxerga', at: 4 },
      { t: 'Ligar ataques e defesas às camadas', at: 5 },
      { t: 'Proteger Wi-Fi, IoT e sistemas embarcados', at: 7 }
    ],

    exam: {
      items: [
        'O modelo <b>OSI</b> tem 7 camadas: física, enlace, rede, transporte, sessão, apresentação e aplicação. O modelo <b>TCP/IP</b> tem 4: acesso à rede, internet, transporte e aplicação.',
        'Na prática, fala-se em “camada 2” para switch e endereço MAC, “camada 3” para roteador e IP, “camada 4” para portas, TCP e UDP, e “camada 7” para a aplicação.',
        'O endereço <b>MAC</b> é o endereço da placa de rede, tem 48 bits e só vale na rede local. O <b>IPv4</b> tem 32 bits, como 192.168.1.20, e as faixas privadas 10.0.0.0/8, 172.16.0.0/12 e 192.168.0.0/16 saem para a internet via <b>NAT</b> (tradução de endereços). O <b>IPv6</b> tem 128 bits e é escrito em hexadecimal, como 2001:db8::20.',
        'O <b>TCP</b> é confiável e orientado a conexão, que é aberta pelo handshake SYN, SYN-ACK e ACK. O <b>UDP</b> não tem conexão e é mais rápido, por isso é usado em DNS, voz e vídeo. As portas comuns são 22 (SSH), 25 (SMTP), 53 (DNS), 80 (HTTP), 443 (HTTPS) e 3389 (RDP).',
        'O <b>DHCP</b> entrega o endereço IP em quatro passos: Discover, Offer, Request e Ack. O <b>DNS</b> traduz nomes em endereços IP. O <b>ARP</b> descobre o endereço MAC de um IPv4 na rede local, e no IPv6 esse papel é do NDP.',
        'Saiba associar ataque e camada: o <b>ARP spoofing</b> é da camada 2, o <b>IP spoofing</b> é da camada 3, o <b>SYN flood</b> é da camada 4, e o <b>DNS spoofing</b> e a <b>SQL injection</b> são da camada 7.',
        'Entre as defesas estão 802.1X e port security no switch, ACL (lista de controle de acesso), firewall, WAF (firewall de aplicação web) e TLS. Dispositivos <b>IoT</b> (internet das coisas) e <b>ICS</b> (sistemas de controle industrial) ficam numa rede separada.'
      ],
      terms: ['Modelo OSI', 'TCP/IP', 'Camada 2', 'Camada 3', 'Camada 4', 'Camada 7', 'MAC', 'IPv4', 'IPv6', 'IP privado', 'NAT', 'Porta', 'TCP', 'UDP', 'Handshake', 'DHCP', 'DNS', 'ARP', 'Encapsulamento', 'ARP spoofing', 'SYN flood', 'WPA3', 'IoT', 'ICS / SCADA', 'Sistema embarcado']
    },

    termAll: [
      ['whoami', 'analista — redes da Aurora Tech'],
      ['date', 'qua 02 dez 2026 14:00:00 -03']
    ],

    steps: [
      /* 1 */ {
        k: 'con', short: 'Camadas', t: 'Rede é conversa com regras',
        body: [
          'Para a Ana abrir o site da loja, vários aparelhos precisam concordar em <b>como</b> conversar. Essas regras são os <b>protocolos</b>, e eles se organizam em <b>camadas</b>: cada uma resolve um problema e confia na de baixo.',
          'O <b>modelo OSI</b> divide o trabalho em 7 camadas e é a referência para estudar. O <b>TCP/IP</b>, com 4, é o que a internet usa de fato. Nesta lição vamos seguir um pedido da Ana de cima a baixo e de volta.'
        ],
        tip: ['key', 'Decoreba útil: de baixo para cima, OSI = <b>F</b>ísica, <b>E</b>nlace, <b>R</b>ede, <b>T</b>ransporte, <b>S</b>essão, <b>A</b>presentação, <b>A</b>plicação.'],
        cap: 'O pedido da Ana atravessa switch, roteador e firewall até o site da loja, e a resposta faz o caminho de volta.',
        m: ['todas', '—', 'HTTP sobre TCP/IP', 'normal'],
        scene: { nodes: BASE, links: LINKS, packets: REQ },
        term: {
          chips: ['camadas comparar'],
          cmds: [
            ['camadas comparar', '[b]OSI                 TCP/IP            EXEMPLOS[/]\n7 Aplicação         Aplicação         HTTP, DNS, SMTP\n6 Apresentação      (Aplicação)       TLS, formatos\n5 Sessão            (Aplicação)       sessões\n4 Transporte        Transporte        [c]TCP, UDP, portas[/]\n3 Rede              Internet          [c]IP, roteador[/]\n2 Enlace            Acesso à rede     [c]Ethernet, MAC, switch[/]\n1 Física            Acesso à rede     cabo, rádio, fibra']
          ]
        }
      },

      /* 2 */ {
        k: 'con', short: 'Endereços', t: 'MAC, IP e porta: três endereços',
        body: [
          'Cada mensagem leva três “endereços”. O <b>MAC</b> identifica a placa de rede e só vale dentro da rede local (camada 2). O <b>IP</b> identifica o aparelho na rede e permite atravessar redes (camada 3). A <b>porta</b> identifica o programa dentro do aparelho (camada 4): 443 é o site HTTPS.',
          'O PC da Ana tem o IPv4 <b>192.168.1.20</b>, de uma faixa <b>privada</b>, que não sai para a internet. O roteador troca esse endereço pelo IP público da empresa: é o <b>NAT</b>. O <b>IPv6</b> tem 128 bits e endereços de sobra, como <b>2001:db8::20</b>.'
        ],
        tip: ['key', 'Analogia: o IP é o endereço do prédio, a porta é o número do apartamento e o MAC é o crachá de quem entrega dentro do prédio.'],
        cap: 'No PC da Ana, o IP privado; no roteador, a tradução para o IP público.',
        chg: [['+', 'MAC: 3c:52:82:4a:10:7e (camada 2)'], ['+', 'IP: 192.168.1.20 → NAT → 203.0.113.10 (camada 3)'], ['+', 'Porta de destino: 443 (camada 4)']],
        cmd: 'ip addr',
        m: ['2, 3 e 4', 'MAC · IP · porta', 'Ethernet, IP, TCP', 'normal'],
        scene: {
          nodes: [N('pc', { tag: ['192.168.1.20', 'blue'] }), 'sw', N('rt', { bd: ['NAT → 203.0.113.10', 'blue'] }), 'fw', 'net', 'dns', N('web', { bd: [':443', 'green'] })],
          links: LINKS, packets: REQ
        },
        term: {
          chips: ['ip addr', 'ipv4 privado?'],
          cmds: [
            ['ip addr', '2: eth0: <BROADCAST,MULTICAST,UP>\n    link/ether [c]3c:52:82:4a:10:7e[/]                 ← MAC (48 bits)\n    inet [c]192.168.1.20/24[/]                         ← IPv4 (32 bits)\n    inet6 [c]2001:db8::20/64[/]                        ← IPv6 (128 bits)\n[d]Endereços de exemplo: faixa privada e faixas reservadas para documentação.[/]'],
            ['ipv4 privado?', '[b]FAIXA PRIVADA (RFC 1918)   TAMANHO[/]\n10.0.0.0/8                  ~16 milhões de endereços\n172.16.0.0/12               ~1 milhão\n192.168.0.0/16              ~65 mil\n[d]Privado não sai para a internet: precisa de NAT.[/]']
          ]
        }
      },

      /* 3 */ {
        k: 'con', short: 'DHCP e DNS', t: 'Quem dá o endereço e quem acha o site',
        body: [
          'Quando o PC liga, ele ainda não tem IP. Ele grita na rede pedindo um (<b>Discover</b>), o roteador oferece (<b>Offer</b>), o PC aceita (<b>Request</b>) e o roteador confirma (<b>Ack</b>). Esse é o <b>DHCP</b>, que entrega IP, máscara, gateway e servidor DNS.',
          'Depois, a Ana digita <b>loja.aurora-tech.com</b>. Computador não entende nome: o <b>DNS</b> traduz o nome no IP do site. Dentro da rede local, o <b>ARP</b> descobre qual MAC tem o IP do roteador, para a mensagem sair.'
        ],
        tip: ['warn', 'DHCP, DNS e ARP confiam em quem responde primeiro. Por isso são alvos clássicos: servidor DHCP falso, DNS envenenado e ARP spoofing.'],
        cap: 'O PC recebe o IP do roteador (DHCP) e pergunta ao servidor DNS o endereço do site.',
        chg: [['+', 'DHCP: IP, gateway e DNS recebidos'], ['+', 'DNS: loja.aurora-tech.com → 198.51.100.80'], ['+', 'ARP: MAC do roteador descoberto']],
        cmd: 'dig +short loja.aurora-tech.com',
        m: ['2, 3 e 7', 'nome → IP', 'DHCP, DNS, ARP', 'normal'],
        scene: {
          nodes: [N('pc', { bd: ['DHCP OK', 'violet'] }), 'sw', N('rt', { tag: ['ofereço 192.168.1.20', 'violet'] }), 'fw', 'net', N('dns', { tag: ['198.51.100.80', 'violet'] }), 'web'],
          links: LINKS,
          packets: [{ p: ['rt', 'sw', 'pc'], k: 'alert', d: 1.6 }, { p: ['pc', 'sw', 'rt', 'fw', 'net', 'dns'], k: 'alert', d: 2.8, w: 1.4 }, { p: ['dns', 'net', 'fw', 'rt', 'sw', 'pc'], k: 'alert', d: 2.8, w: 3 }]
        },
        term: {
          chips: ['dhcp log', 'dig +short loja.aurora-tech.com', 'arp -n'],
          cmds: [
            ['dhcp log', '14:00:01  [c]DISCOVER[/] de 3c:52:82:4a:10:7e\n14:00:01  [c]OFFER[/]    192.168.1.20 (gateway 192.168.1.1, DNS 192.168.1.1)\n14:00:01  [c]REQUEST[/]  192.168.1.20\n14:00:01  [g]ACK[/]      empréstimo por 24 h'],
            ['dig +short loja.aurora-tech.com', '[c]198.51.100.80[/]\n[d]Endereço de documentação (RFC 5737), usado aqui como exemplo.[/]'],
            ['arp -n', 'Endereço        MAC                 Interface\n192.168.1.1     [c]a4:2b:b0:11:22:01[/]   eth0   ← roteador']
          ]
        }
      },

      /* 4 */ {
        k: 'con', short: 'TCP e UDP', t: 'TCP confere, UDP só envia',
        body: [
          'Para abrir o site, o PC usa <b>TCP</b>, que garante entrega e ordem. Antes de mandar dados, faz o <b>handshake de três vias</b>: <b>SYN</b> (“posso falar?”), <b>SYN-ACK</b> (“pode”), <b>ACK</b> (“combinado”). Pacote perdido é reenviado.',
          'A consulta DNS do passo anterior usou <b>UDP</b>: sem conexão, sem confirmação, mais leve. Serve para mensagens curtas e para voz e vídeo, onde chegar rápido vale mais que chegar tudo.'
        ],
        tip: ['key', 'TCP = carta registrada (tem aviso de recebimento). UDP = cartão-postal (vai e torce).'],
        cap: 'Os três pacotes do handshake abrem a conexão TCP com a porta 443 do site.',
        chg: [['+', 'SYN → SYN-ACK → ACK com 198.51.100.80:443'], ['~', 'DNS foi por UDP na porta 53']],
        cmd: 'tcpdump -n host 198.51.100.80',
        m: ['4 (transporte)', 'porta 443', 'TCP (e UDP no DNS)', 'normal'],
        scene: {
          nodes: [N('pc', { tag: ['SYN → · ← SYN-ACK · ACK →', 'blue'] }), 'sw', 'rt', 'fw', 'net', 'dns', N('web', { bd: ['TCP :443', 'green'] })],
          links: LINKS,
          packets: [{ p: ['pc', 'sw', 'rt', 'fw', 'net', 'web'], d: 2.2 }, { p: ['web', 'net', 'fw', 'rt', 'sw', 'pc'], d: 2.2, w: 1.1 }, { p: ['pc', 'sw', 'rt', 'fw', 'net', 'web'], d: 2.2, w: 2.2 }]
        },
        term: {
          chips: ['tcpdump -n host 198.51.100.80', 'portas comuns'],
          cmds: [
            ['tcpdump -n host 198.51.100.80', '14:00:03.101 192.168.1.20.51544 > 198.51.100.80.443: Flags [[c]S[/]]\n14:00:03.142 198.51.100.80.443 > 192.168.1.20.51544: Flags [[c]S.[/]]\n14:00:03.143 192.168.1.20.51544 > 198.51.100.80.443: Flags [[c].[/]]\n[d]S = SYN · S. = SYN-ACK · . = ACK. Conexão aberta.[/]'],
            ['portas comuns', '[b]PORTA   PROTOCOLO   USO[/]\n22      TCP         SSH (acesso remoto seguro)\n25      TCP         SMTP (e-mail entre servidores)\n53      UDP/TCP     DNS\n80      TCP         HTTP\n443     TCP         HTTPS\n3389    TCP         RDP (área de trabalho remota)']
          ]
        }
      },

      /* 5 */ {
        k: 'con', short: 'Encapsulamento', t: 'Envelope dentro de envelope',
        body: [
          'Cada camada põe o dado num envelope com o próprio endereço: o pedido HTTP vira <b>segmento</b> (com portas), que vira <b>pacote</b> (com IPs), que vira <b>quadro</b> (com MACs), que vira <b>bits</b> no cabo ou no ar. Isso é o <b>encapsulamento</b>.',
          'Cada equipamento abre só o envelope que lhe interessa. O <b>switch</b> olha o MAC (camada 2), o <b>roteador</b> olha o IP (camada 3) e o <b>firewall</b> olha IP e porta (camada 4), ou até o conteúdo, se for de nova geração (camada 7).'
        ],
        tip: ['key', 'Saber em que camada um equipamento trabalha diz o que ele <b>consegue</b> bloquear: um switch comum não sabe o que é a porta 443.'],
        cap: 'Switch, roteador e firewall leem envelopes diferentes do mesmo pedido.',
        chg: [['+', 'Switch: decide pelo MAC'], ['+', 'Roteador: decide pelo IP'], ['+', 'Firewall: decide por IP, porta e aplicação']],
        cmd: 'quem enxerga o que',
        m: ['2, 3, 4 e 7', 'quadro · pacote · segmento', 'Ethernet, IP, TCP, HTTP', 'normal'],
        scene: {
          nodes: ['pc', N('sw', { tag: ['lê o MAC', 'blue'] }), N('rt', { tag: ['lê o IP', 'blue'] }), N('fw', { tag: ['lê IP, porta, app', 'amber'] }), 'net', 'dns', 'web'],
          links: LINKS, packets: REQ
        },
        term: {
          chips: ['quem enxerga o que'],
          cmds: [
            ['quem enxerga o que', '[b]EQUIPAMENTO    CAMADA   DECIDE POR          UNIDADE[/]\nSwitch         2        MAC                 quadro\nRoteador       3        IP de destino       pacote\nFirewall       3–4      IP + porta          pacote / segmento\nNGFW / WAF     7        aplicação, conteúdo  mensagem\n[d]Dado → segmento (portas) → pacote (IPs) → quadro (MACs) → bits.[/]']
          ]
        }
      },

      /* 6 */ {
        k: 'atk', short: 'Ataques', t: 'Cada camada tem seu ataque',
        body: [
          'Um atacante pode mirar qualquer camada. Na <b>2</b>, o <b>ARP spoofing</b> se passa pelo roteador na rede local e põe o atacante no meio da conversa. Na <b>3</b>, o <b>IP spoofing</b> forja o endereço de origem. Na <b>4</b>, o <b>SYN flood</b> abre milhares de handshakes e nunca termina, esgotando o servidor.',
          'Na <b>7</b>, os ataques usam a própria aplicação: <b>DNS spoofing</b> devolve o IP errado e <b>SQL injection</b> abusa de um formulário. Hoje, um SYN flood vindo de fora tenta derrubar o site da loja.'
        ],
        tip: ['warn', 'Na prova, identifique a camada pelo que o ataque engana: MAC → 2; IP → 3; conexão/porta → 4; conteúdo da aplicação → 7.'],
        cap: 'Milhares de SYN sem resposta chegam ao site e enchem a fila de conexões.',
        chg: [['!', 'SYN flood contra 198.51.100.80:443'], ['!', 'Fila de conexões quase cheia']],
        cmd: 'ss -s',
        m: ['4 (transporte)', 'porta 443', 'TCP (SYN flood)', 'EM RISCO'],
        scene: {
          nodes: ['pc', 'sw', 'rt', 'fw', 'net', 'dns', N('web', { st: 'infected', bd: ['FILA 97%', 'red'] }), N('atk', { tag: ['SYN, SYN, SYN…', 'red'] })],
          links: LINKS.concat([['atk', 'net', 'bad']]),
          packets: [{ p: ['atk', 'net', 'web'], k: 'bad', d: 1.2, g: 0.2 }, { p: ['pc', 'sw', 'rt', 'fw', 'net', 'web'], d: 3, w: 0.8 }]
        },
        term: {
          chips: ['ss -s', 'ataques por camada'],
          cmds: [
            ['ss -s', 'TCP: 18.402 (estab 211, [r]syn-recv 18.140[/], timewait 51)\n[r]Milhares de conexões paradas no meio do handshake: SYN flood.[/]'],
            ['ataques por camada', '[b]CAMADA   ATAQUE              ENGANA[/]\n2        ARP spoofing        qual MAC tem o IP do roteador\n3        IP spoofing         o endereço de origem\n4        SYN flood           a fila de conexões TCP\n7        DNS spoofing        a tradução nome → IP\n7        SQL injection       a consulta ao banco']
          ]
        }
      },

      /* 7 */ {
        k: 'def', short: 'Defesas', t: 'Uma defesa para cada camada',
        body: [
          'Contra o SYN flood, o site liga os <b>SYN cookies</b> (só reserva memória quando o handshake termina) e o provedor filtra o volume antes de chegar: o serviço volta. A lição maior é a <b>defesa em profundidade</b>: um controle em cada camada.',
          'Na 2: <b>802.1X</b> e <b>port security</b> no switch, e inspeção de ARP. Na 3: <b>ACLs</b> e filtro de origem falsificada no roteador. Na 4: <b>firewall</b> com estado e limite de conexões. Na 7: <b>WAF</b>, <b>TLS</b> e DNS com validação.'
        ],
        tip: ['key', 'Nenhuma camada protege as outras sozinha. Um firewall perfeito não impede SQL injection; um WAF não impede ARP spoofing na rede local.'],
        cap: 'O tráfego falso é barrado antes do site, e o pedido da Ana volta a passar.',
        chg: [['+', 'SYN cookies no servidor'], ['+', 'Filtro de volume no provedor'], ['+', '802.1X e port security no switch'], ['+', 'ACL anti-spoofing no roteador']],
        cmd: 'controles por camada',
        m: ['todas', '—', 'controles em camadas', 'PROTEGIDA'],
        scene: {
          nodes: ['pc', N('sw', { bd: ['802.1X', 'green'] }), N('rt', { bd: ['ACL', 'green'] }), N('fw', { bd: ['LIMITE', 'green'] }), 'net', 'dns', N('web', { bd: ['SYN COOKIES', 'green'] }), 'atk'],
          links: LINKS.concat([['atk', 'net', 'bad']]),
          packets: [{ p: ['atk', 'net'], k: 'bad', d: 1.2, blk: true }].concat(REQ)
        },
        term: {
          chips: ['controles por camada', 'sysctl net.ipv4.tcp_syncookies'],
          cmds: [
            ['controles por camada', '[b]CAMADA   CONTROLE                         ONDE[/]\n2        802.1X, port security, DAI       switch\n3        ACL, anti-spoofing               roteador\n4        firewall com estado, limites     firewall\n7        WAF, TLS, DNSSEC                 aplicação\n[d]Defesa em profundidade: cada camada cobre o que a outra não vê.[/]'],
            ['sysctl net.ipv4.tcp_syncookies', 'net.ipv4.tcp_syncookies = [g]1[/]\n[d]Com SYN cookies, o servidor só guarda estado quando o handshake termina.[/]']
          ]
        }
      },

      /* 8 */ {
        k: 'def', short: 'Wi-Fi e IoT', t: 'Wi-Fi, IoT e sistemas embarcados',
        body: [
          'Nem tudo chega por cabo. O <b>Wi-Fi</b> leva a camada 1 para o ar, onde qualquer um por perto escuta: use <b>WPA3</b> (ou WPA2-Enterprise com 802.1X), e nunca redes abertas ou WEP. Visitantes vão para uma rede de convidados separada.',
          'Câmeras, impressoras e sensores são <b>IoT</b>: computadores pequenos, com <b>sistema embarcado</b> raramente atualizado e senha padrão. Sistemas industriais (<b>ICS/SCADA</b>) controlam máquinas e muitas vezes não podem parar para patch. Os dois ficam em <b>redes separadas</b>, sem acesso direto à internet.'
        ],
        tip: ['warn', 'Antes de ligar um aparelho IoT, troque a senha padrão. Botnets inteiras foram montadas só com câmeras e roteadores de senha de fábrica.'],
        cap: 'A câmera IoT fica numa rede separada; o Wi-Fi usa WPA3.',
        chg: [['+', 'Wi-Fi com WPA3'], ['+', 'Rede de convidados separada'], ['+', 'IoT em VLAN própria, sem saída para a internet'], ['-', 'Senha padrão da câmera removida']],
        cmd: 'wifi status',
        m: ['1 e 2', 'rádio · VLAN', 'WPA3, 802.1Q', 'CONTROLADO'],
        scene: {
          nodes: ['pc', N('ap', { bd: ['WPA3', 'green'] }), N('cam', { tag: ['VLAN IoT · sem internet', 'green'] }), 'sw', 'rt', 'fw', 'net', 'dns', 'web'],
          links: LINKS.concat([['ap', 'sw'], ['cam', 'sw']]),
          packets: [{ p: ['ap', 'sw', 'rt', 'fw', 'net', 'web'], d: 3 }, { p: ['cam', 'sw'], k: 'alert', d: 1.4, w: 1 }]
        },
        term: {
          chips: ['wifi status', 'iot inventario'],
          cmds: [
            ['wifi status', '[b]REDE              SEGURANÇA            VLAN[/]\nAURORA-CORP       [g]WPA3-Enterprise[/]      10 (escritório)\nAURORA-VISITANTE  [g]WPA3-Personal[/]        90 (só internet)\n[d]Sem redes abertas e sem WEP.[/]'],
            ['iot inventario', '[b]APARELHO        FIRMWARE   SENHA PADRÃO   VLAN[/]\ncamera-recepcao  2.4.1      [g]trocada[/]        30 (IoT)\nimpressora-2     1.9.0      [g]trocada[/]        30 (IoT)\nsensor-estoque   [y]0.8 (fim de suporte)[/]  trocada  30 (IoT)']
          ]
        }
      },

      /* 9 */ {
        k: 'sum', short: 'Resumo', t: 'Resumo: o caminho de um clique',
        body: [
          'O pedido da Ana pegou um IP pelo <b>DHCP</b>, achou o site pelo <b>DNS</b>, abriu uma conexão <b>TCP</b> com handshake e atravessou switch (<b>MAC</b>, camada 2), roteador (<b>IP</b>, camada 3, com <b>NAT</b>) e firewall (<b>portas</b>, camada 4).',
          'Cada camada tem seus ataques (ARP spoofing, IP spoofing, SYN flood, DNS spoofing) e seus controles. Wi-Fi com <b>WPA3</b> e <b>IoT</b> isolado fecham o quadro.'
        ],
        tip: ['key', 'Na prova: “endereço da placa” → MAC; “traduz privado em público” → NAT; “entrega IP automaticamente” → DHCP; “sem conexão” → UDP; “SYN, SYN-ACK, ACK” → handshake TCP.'],
        cap: 'Rede com controles em cada camada, Wi-Fi protegido e IoT isolado.',
        chg: [['+', 'Camadas → OSI (7) e TCP/IP (4)'], ['+', 'Endereços → MAC, IPv4, IPv6, portas'], ['+', 'Serviços → DHCP, DNS, ARP'], ['+', 'Transporte → TCP e UDP'], ['+', 'Segurança → um controle por camada']],
        cmd: 'redes resumo',
        m: ['todas', 'mapeados', 'em camadas', 'CONTROLADO'],
        scene: {
          nodes: ['pc', N('ap', { bd: ['WPA3', 'green'] }), 'cam', N('sw', { bd: ['802.1X', 'green'] }), N('rt', { bd: ['NAT + ACL', 'blue'] }), 'fw', 'net', 'dns', 'web', 'atk'],
          links: LINKS.concat([['ap', 'sw'], ['cam', 'sw'], ['atk', 'net', 'bad']]),
          packets: [{ p: ['atk', 'net'], k: 'bad', d: 1.2, blk: true }].concat(REQ)
        },
        term: {
          chips: ['redes resumo'],
          cmds: [
            ['redes resumo', '[b]CAMADA   ENDEREÇO / PROTOCOLO     ATAQUE          CONTROLE[/]\n[c]2[/]        MAC, Ethernet, ARP       ARP spoofing    802.1X, port security\n[c]3[/]        IPv4, IPv6, NAT          IP spoofing     ACL, anti-spoofing\n[c]4[/]        portas, TCP, UDP         SYN flood       firewall, SYN cookies\n[c]7[/]        HTTP, DNS, DHCP          DNS spoofing    WAF, TLS, DNSSEC']
          ]
        }
      }
    ]
  };

  window.LESSONS[L.id] = L;
})();
