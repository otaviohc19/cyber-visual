/* Cyber Visual — data/lessons/firewall.js
   Lição: Firewall, IDS/IPS e proxy.
   Filtro de pacotes → stateful → ataque pela porta liberada → NGFW → IDS (alerta) → IPS (bloqueia)
   → proxy de saída → proxy reverso.
   Formato da cena e marcações do console: ver data/lessons/ransomware.js. */
(function () {
  const N = (id, o) => Object.assign({ id }, o || {});
  const B = (sx, sy, w, d, h, c, ic, lb) => ({ cx: (sx + sy) / 2, cy: (sy - sx) / 2, w, d, h, c, ic, lb });

  const BASE = ['net', 'fw', 'core', 'pc1', 'pc2', 'web1', 'web2'];
  const LINKS = [['net', 'fw'], ['fw', 'core'], ['core', 'pc1'], ['core', 'pc2'], ['core', 'web1'], ['core', 'web2']];
  const ATK = [['atk', 'net', 'bad']];
  const OUT = { p: ['pc1', 'core', 'fw', 'net'], d: 2.4 };
  const BACK = { p: ['net', 'fw', 'core', 'pc1'], k: 'rest', d: 2.4, w: 1.4 };
  const VISIT = { p: ['net', 'fw', 'core', 'web1'], d: 2.4, w: 0.4 };

  const L = {
    id: 'firewall',
    title: 'Firewall, IDS/IPS e proxy',
    lede: 'Do filtro de pacotes ao NGFW, do IDS que só avisa ao IPS que bloqueia, do proxy dos usuários ao proxy dos servidores: veja o que cada equipamento da borda enxerga.',
    min: 15, lvl: 'Iniciante',
    metrics: ['Equipamento', 'Enxerga até', 'Decide por', 'Ataque'],
    legend: [['ok', 'tráfego de saída / entrada'], ['rest', 'resposta liberada'], ['bad', 'ataque'], ['alert', 'cópia / alerta']],

    pos: {
      atk:  B(-20, -9,  2.2, 2.2, 36, 'red',    'hood',   'Atacante'),
      net:  B(-26,  1,  2.2, 2.2, 28, 'slate',  'cloud',  'Internet'),
      fw:   B(-16,  0,  1.6, 2.8, 54, 'amber',  'wall',   'Firewall'),
      ids:  B(-10,  0,  2,   2,   32, 'violet', 'eye',    'Sensor IDS / IPS'),
      core: B(-3,   0,  2.4, 1.6, 22, 'blue',   'switch', 'Switch central'),
      prx:  B(-8,  -14, 2,   2,   34, 'green',  'filter', 'Proxy de saída'),
      pc1:  B(0,  -12, 2,   2,   30, 'slate',  'pc',     'PC Ana'),
      pc2:  B(5,  -15, 2,   2,   30, 'slate',  'pc',     'PC Bruno'),
      rprx: B(0,   10,  2.2, 2.2, 38, 'green',  'shield', 'Proxy reverso'),
      web1: B(8,   12,  2.2, 2.2, 42, 'blue',   'server', 'Web 1'),
      web2: B(12,   8,  2.2, 2.2, 42, 'blue',   'server', 'Web 2'),
      siem: B(12,  -8,  2.2, 2.2, 36, 'violet', 'eye',    'SIEM')
    },
    zones: [
      { id: 'inet', lb: 'INTERNET',   c: 'red',    ids: ['atk', 'net'] },
      { id: 'usr',  lb: 'USUÁRIOS',   c: 'green',  ids: ['prx', 'pc1', 'pc2'] },
      { id: 'srv',  lb: 'SERVIDORES', c: 'blue',   ids: ['rprx', 'web1', 'web2'] },
      { id: 'soc',  lb: 'SOC',        c: 'violet', ids: ['siem'] }
    ],

    learn: [
      { t: 'Diferenciar firewall stateless e stateful', at: 1 },
      { t: 'Entender por que a porta liberada é a mais perigosa', at: 2 },
      { t: 'Usar NGFW para decidir por aplicação e usuário', at: 3 },
      { t: 'Diferenciar IDS (alerta) de IPS (bloqueia)', at: 5 },
      { t: 'Escolher entre fail-open e fail-closed', at: 5 },
      { t: 'Usar proxy de saída e proxy reverso', at: 7 }
    ],

    exam: {
      items: [
        'O firewall <b>stateless</b> (filtro de pacotes) avalia cada pacote isoladamente, só por IP e porta. O <b>stateful</b> lembra as conexões abertas e libera as respostas automaticamente.',
        'O <b>NGFW</b> (firewall de próxima geração) enxerga a camada 7, ou seja, aplicação, usuário e URL, e pode inspecionar tráfego TLS. O <b>UTM</b> (gerenciamento unificado de ameaças) junta vários recursos de segurança num só equipamento, e o <b>WAF</b> (firewall de aplicação web) protege aplicações web.',
        'O <b>IDS</b> (sistema de detecção de intrusão) detecta e alerta, fora do caminho do tráfego, recebendo uma cópia dele por porta SPAN ou TAP. O <b>IPS</b> (sistema de prevenção de intrusão) fica <b>em linha</b> e bloqueia. Os dois detectam por <b>assinaturas</b> (ataques conhecidos) e por <b>anomalia ou comportamento</b> (desvios do normal).',
        'No modo <b>fail-open</b>, se o equipamento falhar, o tráfego continua passando, o que prioriza a disponibilidade. No <b>fail-closed</b>, se ele falhar, todo o tráfego para, o que prioriza a segurança.',
        'O <b>proxy de saída</b> (<i>forward proxy</i>) filtra e registra a navegação dos usuários. O <b>proxy reverso</b> fica na frente dos servidores e pode cuidar de TLS, WAF e balanceamento de carga.'
      ],
      terms: ['ACL', 'Negação implícita', 'Stateless', 'Stateful', 'NGFW', 'UTM', 'WAF', 'Inspeção TLS', 'IDS', 'IPS', 'Assinatura', 'Anomalia', 'Falso positivo', 'SPAN / TAP', 'Fail-open / fail-closed', 'Proxy de saída', 'Proxy reverso']
    },

    termAll: [
      ['whoami', 'analista — segurança de rede da Aurora Tech'],
      ['date', 'qua 09 dez 2026 10:20:47 -03']
    ],

    steps: [
      /* 1 */ {
        k: 'con', short: 'Stateless', t: 'Filtro de pacotes: só endereço e porta',
        body: [
          'O firewall mais simples confere cada pacote contra uma lista de regras (<b>ACL</b>): de onde vem, para onde vai, qual porta. “Da internet para o site na 443: permitir. Para a porta 3389 (área de trabalho remota): negar.”',
          'Ele é <b>stateless</b>: olha cada pacote sozinho, sem memória. Para a resposta de um site voltar ao PC da Ana, é preciso uma regra liberando pacotes vindos da porta 443 para dentro, e um atacante pode forjar pacotes que se encaixam nessa regra.',
          'As regras são lidas <b>de cima para baixo</b> e vale a <b>primeira que casar</b>: uma exceção específica (como bloquear um IP) precisa vir antes da regra geral que liberaria aquele tráfego. A última regra nega tudo o que não foi liberado antes (<b>negação implícita</b>).'
        ],
        tip: ['key', 'Filtro de pacotes atua nas camadas 3 e 4 (IP e porta). Ele não tem ideia do <b>conteúdo</b> do que passa.'],
        cap: 'A Ana navega normalmente; a tentativa de acesso remoto (porta 3389) é barrada pela ACL.',
        m: ['Filtro de pacotes', 'camadas 3/4 (IP e porta)', 'regra por pacote', 'BLOQUEADO'],
        scene: {
          nodes: ['atk', 'net', N('fw', { bd: ['ACL', 'amber'] }), 'core', 'pc1', 'pc2', 'web1', 'web2'],
          links: LINKS.concat(ATK),
          packets: [OUT, BACK, { p: ['atk', 'net', 'fw'], k: 'bad', d: 1.8, w: 0.6, blk: true }]
        },
        term: {
          chips: ['fw acl mostrar', 'tail -n 2 fw.log'],
          cmds: [
            ['fw acl mostrar', '[b]#  AÇÃO      ORIGEM         DESTINO          PORTA[/]\n1  permitir  qualquer       site (dmz)       tcp 443\n2  permitir  10.0.0.0/8     qualquer         tcp 443\n3  permitir  qualquer:443   10.0.0.0/8       tcp >1023  [y]← para as respostas voltarem[/]\n4  negar     qualquer       qualquer         qualquer\n[d]A regra 3 aceita qualquer pacote que diga vir da porta 443. Sem memória, não há como saber se é resposta de verdade.[/]'],
            ['tail -n 2 fw.log', '10:21:03  [g]PERMITIDO[/]  10.0.10.10:51234 → 142.250.79.36:443\n10:21:05  [r]NEGADO[/]     203.0.113.45:40112 → 203.0.113.10:3389  (regra 4)']
          ]
        }
      },

      /* 2 */ {
        k: 'con', short: 'Stateful', t: 'Stateful: o firewall com memória',
        body: [
          'O firewall <b>stateful</b> guarda uma <b>tabela de conexões</b>. Quando a Ana abre uma conexão para fora, ele anota; a resposta que volta casa com a anotação e entra sozinha, sem regra extra.',
          'Pacotes que chegam da internet sem ninguém ter pedido não casam com nada e são descartados. A regra perigosa do passo anterior pode ser apagada.'
        ],
        tip: ['key', 'Hoje praticamente todo firewall é stateful. Na prova, “mantém o estado das conexões” ou “tabela de sessões” apontam para ele.'],
        cap: 'A resposta (verde) volta porque casa com uma conexão aberta; o pacote não solicitado é descartado.',
        chg: [['+', 'Tabela de conexões (stateful)'], ['-', 'Regra de “retorno” aberta para a porta 443']],
        cmd: 'fw conexoes',
        m: ['Firewall stateful', 'camadas 3/4 + estado', 'conexões abertas', 'BLOQUEADO'],
        scene: {
          nodes: ['atk', 'net', N('fw', { bd: ['STATEFUL', 'amber'] }), 'core', 'pc1', 'pc2', 'web1', 'web2'],
          links: LINKS.concat(ATK),
          packets: [OUT, BACK, { p: ['atk', 'net', 'fw'], k: 'bad', d: 1.8, w: 0.8, blk: true }]
        },
        term: {
          chips: ['fw conexoes', 'tail -n 1 fw.log'],
          cmds: [
            ['fw conexoes', '[b]ORIGEM               DESTINO              ESTADO[/]\n10.0.10.10:51234     142.250.79.36:443    [g]ESTABLISHED[/]\n10.0.10.11:49822     151.101.1.69:443     [g]ESTABLISHED[/]\n[d]As respostas dessas conexões entram sozinhas.[/]'],
            ['tail -n 1 fw.log', '10:24:11  [r]DESCARTADO[/]  203.0.113.45:443 → 10.0.10.10:51999  (sem conexão correspondente)']
          ]
        }
      },

      /* 3 */ {
        k: 'atk', short: 'Porta liberada', t: 'O ataque que entra pela porta liberada',
        body: [
          'O PC do Bruno foi infectado por um anexo. O malware se comunica com o servidor do atacante pela porta <b>443</b>, a mesma de qualquer site. Ao mesmo tempo, o atacante manda uma injeção de SQL ao site, também pela 443.',
          'Para o firewall stateful, está tudo certo: porta permitida, conexão legítima. Ele vê <b>endereços e portas</b>, não o que está sendo dito dentro da conexão. A porta que precisa ficar aberta é justamente a mais usada pelos ataques.'
        ],
        tip: ['warn', 'Quase todo tráfego hoje vai pela 443, cifrado. Decidir só por porta é como um porteiro que só confere se a pessoa entrou pela porta da frente.'],
        cap: 'O canal do malware e a injeção de SQL passam pelo firewall, porque usam a porta 443 liberada.',
        chg: [['!', 'Malware no PC do Bruno falando pela 443'], ['!', 'SQL injection no site pela 443']],
        cmd: 'tail -n 2 fw.log',
        m: ['Firewall stateful', 'camadas 3/4 + estado', 'porta 443 liberada', 'PASSOU'],
        scene: {
          nodes: ['atk', 'net', N('fw', { bd: ['STATEFUL', 'amber'] }), 'core', 'pc1', N('pc2', { st: 'infected', tag: ['malware', 'red'] }), N('web1', { st: 'infected', tag: ['SQLi', 'red'] }), 'web2'],
          links: LINKS.concat(ATK),
          packets: [{ p: ['pc2', 'core', 'fw', 'net', 'atk'], k: 'bad', d: 2.8 }, { p: ['atk', 'net', 'fw', 'core', 'web1'], k: 'bad', d: 2.8, w: 1.4 }]
        },
        term: {
          chips: ['tail -n 2 fw.log'],
          cmds: [
            ['tail -n 2 fw.log', '10:31:40  [g]PERMITIDO[/]  10.0.10.11 (PC Bruno) → 198.51.100.107:443   [d]parece navegação comum[/]\n10:31:52  [g]PERMITIDO[/]  203.0.113.45 → site:443                       [d]parece visita comum[/]\n[y]O firewall não sabe que um é um canal de comando e o outro uma injeção de SQL.[/]']
          ]
        }
      },

      /* 4 */ {
        k: 'def', short: 'NGFW', t: 'NGFW: enxergando a aplicação',
        body: [
          'O firewall é trocado por um <b>NGFW</b> (firewall de próxima geração). Além de IP e porta, ele identifica a <b>aplicação</b>, o <b>usuário</b> e a <b>categoria do site</b>, e consulta listas de reputação de endereços maliciosos.',
          'A conexão do PC do Bruno vai para um destino conhecido como servidor de comando de malware: bloqueada, mesmo na porta 443. Com <b>inspeção TLS</b>, o NGFW consegue olhar dentro do tráfego cifrado (com cuidado com privacidade e com a lei).'
        ],
        tip: ['key', 'Um equipamento que junta firewall, IPS, antivírus de rede e filtro de conteúdo é chamado de <b>UTM</b> (gerenciamento unificado de ameaças).'],
        cap: 'O NGFW reconhece o destino como servidor de comando de malware e corta a conexão do PC do Bruno.',
        chg: [['+', 'Regras por aplicação, usuário e categoria'], ['+', 'Reputação de IPs e domínios'], ['+', 'Inspeção TLS nos destinos permitidos']],
        cmd: 'ngfw sessoes --bloqueadas',
        m: ['NGFW', 'camada 7 (aplicação)', 'app, usuário, URL', 'BLOQUEADO'],
        scene: {
          nodes: ['atk', 'net', N('fw', { bd: ['NGFW', 'green'] }), 'core', 'pc1', N('pc2', { st: 'infected' }), 'web1', 'web2'],
          links: LINKS.concat(ATK),
          packets: [{ p: ['pc2', 'core', 'fw'], k: 'bad', d: 1.8, blk: true }, OUT, BACK]
        },
        term: {
          chips: ['ngfw sessoes --bloqueadas', 'ngfw politica'],
          cmds: [
            ['ngfw sessoes --bloqueadas', '[b]USUÁRIO      DESTINO              APP              CATEGORIA          AÇÃO[/]\nbruno.lima   198.51.100.107:443    ssl (desconhecido) [r]malware / C2[/]       [r]BLOQUEADO[/]'],
            ['ngfw politica', '[b]REGRA                   QUEM           APP / CATEGORIA          AÇÃO[/]\nnavegação               todos          web, exceto categorias   [g]permitir[/]\nameaças                 todos          malware, phishing, C2    [r]bloquear[/]\nacesso remoto           grupo TI       ssh, rdp                 [g]permitir[/] (via jump)\npadrão                  todos          qualquer                 [r]bloquear[/]']
          ]
        }
      },

      /* 5 */ {
        k: 'con', short: 'IDS', t: 'IDS: o alarme que observa',
        body: [
          'Um <b>IDS</b> (sistema de detecção de intrusão) recebe uma <b>cópia</b> do tráfego, por uma porta espelhada do switch (<b>SPAN</b>) ou um <b>TAP</b>. Ele não fica no caminho: só observa e avisa.',
          'Detecta de dois jeitos: por <b>assinatura</b>, reconhecendo padrões de ataques conhecidos como <code>UNION SELECT</code>, e por <b>anomalia</b>, percebendo desvios do normal, como um servidor mandando 40 vezes mais dados que o de costume. O alerta vai para o SIEM, mas o ataque segue o caminho.'
        ],
        tip: ['warn', '<b>Falso positivo</b>: alerta para algo inofensivo. <b>Falso negativo</b>: ataque real sem alerta, o mais perigoso. Ajustar as regras é trabalho contínuo.'],
        cap: 'O IDS recebe uma cópia (violeta), reconhece a injeção de SQL e alerta o SIEM, mas não a impede.',
        chg: [['+', 'Sensor IDS numa porta espelhada (SPAN)'], ['+', 'Alertas enviados ao SIEM']],
        cmd: 'ids alertas',
        m: ['IDS', 'até a camada 7', 'assinatura + anomalia', 'DETECTADO'],
        scene: {
          nodes: ['atk', 'net', N('fw', { bd: ['NGFW', 'green'] }), N('ids', { tag: ['alerta: SQL injection', 'violet'] }), 'core', 'pc1', 'pc2', N('web1', { st: 'infected' }), 'web2', 'siem'],
          links: LINKS.concat(ATK, [['core', 'ids', 'mgmt'], ['ids', 'siem', 'mgmt']]),
          packets: [{ p: ['atk', 'net', 'fw', 'core', 'web1'], k: 'bad', d: 2.8 }, { p: ['core', 'ids'], k: 'alert', d: 1, w: 1.6 }, { p: ['ids', 'siem'], k: 'alert', d: 1.8, w: 2.4 }]
        },
        term: {
          chips: ['ids alertas'],
          cmds: [
            ['ids alertas', '[b]HORA      TIPO         REGRA                                       AÇÃO[/]\n10:40:12  [c]assinatura[/]   SQL Injection – UNION SELECT em parâmetro   [y]alertado[/]\n10:52:30  [c]anomalia[/]     web1 enviou 4,1 GB (média: 100 MB/h)        [y]alertado[/]\n[d]IDS não bloqueia: ele só registra e avisa.[/]']
          ]
        }
      },

      /* 6 */ {
        k: 'def', short: 'IPS', t: 'IPS: o segurança no meio do caminho',
        body: [
          'O mesmo sensor é colocado <b>em linha</b>, entre o firewall e o switch: todo o tráfego passa por dentro dele. Agora ele é um <b>IPS</b> (prevenção de intrusão): quando uma assinatura bate, descarta o pacote na hora.',
          'Estar no caminho tem um preço: se o IPS travar, o que acontece? Em <b>fail-closed</b>, tudo para (seguro, mas o site cai). Em <b>fail-open</b>, o tráfego passa sem inspeção (disponível, mas sem proteção). A escolha depende do que é mais crítico para o negócio.'
        ],
        tip: ['key', 'Resumo rápido: IDS = <b>detecta</b>, fora do caminho. IPS = <b>previne</b>, em linha. Um falso positivo no IPS bloqueia tráfego legítimo, por isso as regras novas costumam começar em modo de alerta.'],
        cap: 'Com o IPS em linha, a injeção de SQL é descartada antes de chegar ao servidor.',
        chg: [['+', 'Sensor em linha (IPS)'], ['~', 'Modo fail-closed para a rede de servidores']],
        cmd: 'tail -n 2 ips.log',
        m: ['IPS', 'até a camada 7', 'assinatura + anomalia', 'BLOQUEADO'],
        scene: {
          nodes: ['atk', 'net', N('fw', { bd: ['NGFW', 'green'] }), N('ids', { bd: ['EM LINHA', 'green'] }), 'core', 'pc1', 'pc2', 'web1', 'web2', 'siem'],
          links: [['net', 'fw'], ['fw', 'ids'], ['ids', 'core'], ['core', 'pc1'], ['core', 'pc2'], ['core', 'web1'], ['core', 'web2'], ['ids', 'siem', 'mgmt']].concat(ATK),
          packets: [{ p: ['atk', 'net', 'fw', 'ids'], k: 'bad', d: 2.2, blk: true }, { p: ['net', 'fw', 'ids', 'core', 'web1'], d: 2.8, w: 0.8 }, { p: ['ids', 'siem'], k: 'alert', d: 1.8, w: 2 }]
        },
        term: {
          chips: ['ips status', 'tail -n 2 ips.log'],
          cmds: [
            ['ips status', 'modo:           [g]em linha (prevenção)[/]\nem caso de falha: [y]fail-closed[/] (rede de servidores) · fail-open (rede de usuários)\nassinaturas:    41.228 ativas · atualizadas há 2 h'],
            ['tail -n 2 ips.log', '10:58:03  [r]DESCARTADO[/]  203.0.113.45 → web1:443  SQL Injection – UNION SELECT\n10:58:03  alerta enviado ao SIEM']
          ]
        }
      },

      /* 7 */ {
        k: 'def', short: 'Proxy de saída', t: 'Proxy de saída: a navegação dos usuários',
        body: [
          'Os PCs não saem mais direto para a internet: toda navegação passa por um <b>proxy de saída</b> (<i>forward proxy</i>). Ele fala com os sites em nome dos usuários.',
          'No caminho, o proxy filtra por <b>URL e categoria</b> (sites de malware, phishing, jogos de azar), registra quem acessou o quê, guarda cópias para acelerar e esconde os endereços internos. O link suspeito que o Bruno clicou nem chega a abrir.'
        ],
        tip: ['key', 'Proxy <b>de saída</b> protege os <b>usuários</b> saindo para a internet. Proxy <b>reverso</b>, no próximo passo, protege os <b>servidores</b> recebendo gente de fora.'],
        cap: 'A navegação da Ana sai pelo proxy; o link malicioso do Bruno é barrado nele.',
        chg: [['+', 'Toda navegação passa pelo proxy'], ['+', 'Filtro de URL e categoria'], ['+', 'Registro de acessos por usuário']],
        cmd: 'proxy log --hoje',
        m: ['Proxy de saída', 'camada 7 (HTTP/S)', 'URL e categoria', 'BLOQUEADO'],
        scene: {
          nodes: ['atk', 'net', N('fw', { bd: ['NGFW', 'green'] }), 'ids', 'core', N('prx', { tag: ['filtro de URL', 'green'] }), 'pc1', 'pc2', 'web1', 'web2'],
          links: [['net', 'fw'], ['fw', 'ids'], ['ids', 'core'], ['core', 'prx'], ['pc1', 'prx'], ['pc2', 'prx'], ['core', 'web1'], ['core', 'web2']].concat(ATK),
          packets: [{ p: ['pc1', 'prx', 'core', 'ids', 'fw', 'net'], d: 3 }, { p: ['pc2', 'prx'], k: 'bad', d: 1.4, w: 1, blk: true }]
        },
        term: {
          chips: ['proxy log --hoje'],
          cmds: [
            ['proxy log --hoje', '[b]HORA   USUÁRIO      URL                                 CATEGORIA     AÇÃO[/]\n11:02  ana.souza    https://nfe.fazenda.example         governo       [g]permitido[/]\n11:05  bruno.lima   https://[r]fatura-2026.example/x.zip[/]     [r]malware[/]       [r]bloqueado[/]\n11:07  bruno.lima   https://aposta-facil.example        jogos de azar [r]bloqueado[/]']
          ]
        }
      },

      /* 8 */ {
        k: 'def', short: 'Proxy reverso', t: 'Proxy reverso: a porta de entrada dos servidores',
        body: [
          'Do lado dos servidores, quem atende a internet agora é um <b>proxy reverso</b>. Os visitantes falam só com ele; os servidores web ficam escondidos atrás.',
          'Ele cuida do <b>TLS</b> (certificado e criptografia num lugar só), aplica regras de <b>WAF</b> contra ataques web, <b>balanceia</b> a carga entre Web 1 e Web 2 e tira de rotação um servidor que parar de responder.'
        ],
        tip: ['key', 'Na prova, “esconde os servidores internos e distribui as requisições” costuma apontar para proxy reverso ou balanceador de carga; com regras contra ataques web, WAF.'],
        cap: 'Os visitantes chegam ao proxy reverso, que reparte entre os dois servidores e barra o ataque.',
        chg: [['+', 'Proxy reverso na frente dos servidores'], ['+', 'TLS, WAF e balanceamento num só ponto']],
        cmd: 'rproxy config',
        m: ['Proxy reverso', 'camada 7 (HTTP/S)', 'rotas e regras WAF', 'BLOQUEADO'],
        scene: {
          nodes: ['atk', 'net', N('fw', { bd: ['NGFW', 'green'] }), 'ids', 'core', 'prx', 'pc1', 'pc2', N('rprx', { tag: ['TLS + WAF + balanceamento', 'green'] }), 'web1', 'web2'],
          links: [['net', 'fw'], ['fw', 'ids'], ['ids', 'core'], ['core', 'prx'], ['pc1', 'prx'], ['pc2', 'prx'], ['core', 'rprx'], ['rprx', 'web1'], ['rprx', 'web2']].concat(ATK),
          packets: [{ p: ['net', 'fw', 'ids', 'core', 'rprx', 'web1'], d: 3 }, { p: ['net', 'fw', 'ids', 'core', 'rprx', 'web2'], d: 3, w: 1.5 }, { p: ['atk', 'net', 'fw', 'ids', 'core', 'rprx'], k: 'bad', d: 3, w: 0.8, blk: true }]
        },
        term: {
          chips: ['rproxy config'],
          cmds: [
            ['rproxy config', 'escuta:        443 (TLS, certificado de loja.aurora-tech.com)\nWAF:           [g]ativo[/] (regras OWASP)\ngrupo “web”:   web1:8080 [g]saudável[/] · web2:8080 [g]saudável[/]\nbalanceamento: menor número de conexões\n[d]Os servidores web nem têm IP público.[/]']
          ]
        }
      },

      /* 9 */ {
        k: 'sum', short: 'Resumo', t: 'Resumo: quem enxerga o quê',
        body: [
          'O <b>filtro de pacotes</b> decide por IP e porta; o <b>stateful</b> lembra as conexões; o <b>NGFW</b> enxerga aplicação, usuário e URL. O <b>IDS</b> observa uma cópia e alerta; o <b>IPS</b> fica no caminho e bloqueia.',
          'O <b>proxy de saída</b> controla a navegação dos usuários e o <b>proxy reverso</b> protege a entrada dos servidores. Juntos, formam camadas: o que escapa de uma é pego pela seguinte.'
        ],
        tip: ['key', 'Na prova: “só observa” → IDS; “em linha” → IPS; “camada 7 / aplicação” → NGFW; “tabela de estados” → stateful; “usuários navegando” → proxy de saída; “na frente dos servidores” → proxy reverso.'],
        cap: 'Borda completa: NGFW, IPS em linha, proxy de saída para os usuários e proxy reverso para os servidores.',
        chg: [['+', 'IP e porta → filtro de pacotes / stateful'], ['+', 'Aplicação e usuário → NGFW'], ['+', 'Detectar → IDS · bloquear → IPS'], ['+', 'Usuários → proxy de saída · servidores → proxy reverso']],
        cmd: 'borda resumo',
        m: ['NGFW + IPS + proxies', 'camada 7', 'contexto completo', 'BLOQUEADO'],
        scene: {
          nodes: ['atk', 'net', N('fw', { bd: ['NGFW', 'green'] }), N('ids', { bd: ['IPS', 'green'] }), 'core', 'prx', 'pc1', 'pc2', 'rprx', 'web1', 'web2', 'siem'],
          links: [['net', 'fw'], ['fw', 'ids'], ['ids', 'core'], ['core', 'prx'], ['pc1', 'prx'], ['pc2', 'prx'], ['core', 'rprx'], ['rprx', 'web1'], ['rprx', 'web2'], ['ids', 'siem', 'mgmt']].concat(ATK),
          packets: [{ p: ['pc1', 'prx', 'core', 'ids', 'fw', 'net'], d: 3 }, { p: ['net', 'fw', 'ids', 'core', 'rprx', 'web2'], d: 3, w: 1.2 }, { p: ['atk', 'net', 'fw', 'ids'], k: 'bad', d: 2.2, w: 0.6, blk: true }]
        },
        term: {
          chips: ['borda resumo'],
          cmds: [
            ['borda resumo', '[b]EQUIPAMENTO        ENXERGA              AGE COMO[/]\n[c]Filtro de pacotes[/]  IP e porta           permite/nega cada pacote\n[c]Stateful[/]           + estado da conexão  libera respostas, barra o não pedido\n[c]NGFW[/]               + app, usuário, URL  regras por contexto, inspeção TLS\n[v]IDS[/]                cópia do tráfego     alerta (fora do caminho)\n[v]IPS[/]                tráfego em linha     bloqueia na hora\n[g]Proxy de saída[/]     navegação            filtra URL, registra, esconde IPs\n[g]Proxy reverso[/]      entrada dos sites    TLS, WAF, balanceamento']
          ]
        }
      }
    ]
  };

  window.LESSONS[L.id] = L;
})();
