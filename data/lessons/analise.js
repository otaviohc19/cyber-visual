/* Cyber Visual — data/lessons/analise.js
   Lição: Análise na prática: logs, e-mail, pacotes e arquivos (CySA+ V4: operações e resposta;
   Security+ 4.4/4.8; ISC2 CC 5.2).
   Triagem de um alerta → logs do Windows → logs Linux e web com grep/regex → cabeçalho de e-mail
   → captura de pacotes (beaconing, DNS) → arquivo suspeito (hash, strings, sandbox)
   → automação com script → caixa de ferramentas → resumo.
   IDs de evento do Windows, campos de cabeçalho e filtros do Wireshark são reais; nomes, IPs
   (faixas de documentação), hashes e domínios são fictícios.
   Formato da cena e marcações do console: ver data/lessons/ransomware.js. */
(function () {
  const N = (id, o) => Object.assign({ id }, o || {});
  const B = (sx, sy, w, d, h, c, ic, lb) => ({ cx: (sx + sy) / 2, cy: (sy - sx) / 2, w, d, h, c, ic, lb });

  const SRC = ['pc', 'web', 'dc', 'mx', 'fw'];
  const BASE = ['c2', 'fw', 'pc', 'web', 'dc', 'mx', 'siem', 'ana'];
  const NET = [['c2', 'fw'], ['fw', 'pc'], ['fw', 'web'], ['fw', 'mx'], ['mx', 'pc'], ['pc', 'dc']];
  const LOGS = [['pc', 'siem', 'mgmt'], ['web', 'siem', 'mgmt'], ['dc', 'siem', 'mgmt'], ['mx', 'siem', 'mgmt'], ['fw', 'siem', 'mgmt'], ['siem', 'ana', 'mgmt']];
  const FEED = [{ p: ['dc', 'siem'], k: 'alert', d: 2 }, { p: ['web', 'siem'], k: 'alert', d: 2, w: 0.7 }, { p: ['fw', 'siem'], k: 'alert', d: 2.4, w: 1.4 }];

  const L = {
    id: 'analise',
    title: 'Análise na prática: logs, e-mail, pacotes e arquivos',
    lede: 'Um alerta acende no SIEM. Antes de chamar de incidente, o analista precisa provar com dados. Aprenda a ler logs do Windows e do Linux, cabeçalhos de e-mail, capturas de pacotes e arquivos suspeitos, e a automatizar o que se repete.',
    min: 17, lvl: 'Intermediário',
    metrics: ['Fonte em análise', 'Ferramenta', 'Achado', 'Situação'],
    legend: [['ok', 'tráfego normal'], ['bad', 'atividade maliciosa'], ['alert', 'logs e telemetria'], ['rest', 'resposta']],

    pos: {
      c2:   B(-27, -8,  2.2, 2.2, 36, 'red',    'hood',   'Servidor do atacante'),
      phi:  B(-24,  6,  2,   2,   30, 'red',    'mail',   'Remetente falso'),
      fw:   B(-15,  0,  1.6, 2.8, 50, 'amber',  'wall',   'Firewall'),
      mx:   B(-8,   9,  2.2, 2.2, 34, 'blue',   'mail',   'Servidor de e-mail'),
      pc:   B(-5,  -2,  2.2, 2.2, 30, 'slate',  'pc',     'PC do RH'),
      web:  B(0,  -12,  2.4, 2.4, 44, 'blue',   'server', 'Servidor web (Linux)'),
      dc:   B(2,    6,  2.4, 2.4, 44, 'violet', 'key',    'AD (Windows)'),
      siem: B(13,  -5,  2.4, 2.4, 44, 'violet', 'eye',    'SIEM'),
      sbx:  B(20,  -9,  2,   2,   32, 'green',  'filter', 'Sandbox'),
      ana:  B(16,   6,  2.2, 2.2, 30, 'green',  'user',   'Analista do SOC')
    },
    zones: [
      { id: 'net', lb: 'INTERNET',  c: 'red',    ids: ['c2', 'phi'] },
      { id: 'emp', lb: 'EMPRESA',   c: 'blue',   ids: ['mx', 'pc', 'web', 'dc'], lx: 2 },
      { id: 'soc', lb: 'SOC',       c: 'green',  ids: ['siem', 'sbx', 'ana'], lx: 2.4 }
    ],

    learn: [
      { t: 'Fazer a triagem de um alerta com dados', at: 0 },
      { t: 'Ler eventos de segurança do Windows', at: 1 },
      { t: 'Procurar padrões em logs com grep e regex', at: 2 },
      { t: 'Analisar o cabeçalho de um e-mail', at: 3 },
      { t: 'Achar beaconing e túnel DNS numa captura', at: 4 },
      { t: 'Avaliar um arquivo com hash, strings e sandbox', at: 5 },
      { t: 'Automatizar a extração de indicadores', at: 6 }
    ],

    exam: {
      items: [
        'Os eventos do Windows que mais caem na prova são <b>4624</b> (logon com sucesso), <b>4625</b> (falha de logon), <b>4688</b> (processo criado), <b>4720</b> (conta criada), <b>4740</b> (conta bloqueada), <b>7045</b> (serviço instalado) e <b>1102</b> (log de auditoria apagado).',
        'No Linux, os logins ficam em <code>/var/log/auth.log</code> (ou em <code>/var/log/secure</code>, dependendo da distribuição), e as requisições ficam nos logs de acesso do servidor web. Para analisar, o <b>grep</b> com <b>regex</b> (expressões regulares) encontra padrões, o <b>jq</b> lê arquivos JSON, e <b>Python</b>, <b>PowerShell</b> e <b>bash</b> servem para automatizar.',
        'Para analisar o cabeçalho de um e-mail, leia as linhas <b>Received</b> de baixo para cima e compare os campos <b>From</b>, <b>Reply-To</b> e <b>Return-Path</b>. Depois, veja no campo <b>Authentication-Results</b> se a mensagem passou nas verificações <b>SPF</b>, <b>DKIM</b> e <b>DMARC</b>, que confirmam a autenticidade do remetente.',
        'Na captura de pacotes, com ferramentas como <b>Wireshark</b> e <b>tcpdump</b>, o <b>beaconing</b> aparece como contato com o servidor de comando e controle (C2) em intervalos regulares. Nomes de DNS longos e aleatórios sugerem um <b>túnel DNS</b>, e um volume de saída fora do padrão sugere exfiltração de dados.',
        'Diante de um arquivo suspeito, calcule o <b>hash</b> e consulte a reputação dele, leia as <b>strings</b> (os textos legíveis dentro do arquivo) e execute-o numa <b>sandbox</b>. Assim você vê o comportamento dele, como processos, conexões de rede e persistência, sem correr risco.'
      ],
      terms: ['Triagem', 'Falso positivo', 'Evento 4624', 'Evento 4625', 'Evento 4688', 'Evento 7045', 'auth.log', 'grep', 'Regex', 'jq', 'Cabeçalho de e-mail', 'Received', 'Return-Path', 'Authentication-Results', 'Wireshark', 'tcpdump', 'Filtro de exibição', 'Beaconing', 'Túnel DNS', 'Hash', 'strings', 'Sandbox', 'Script', 'SOAR']
    },

    termAll: [
      ['whoami', 'analista N2 — SOC da Aurora Tech'],
      ['date', 'ter 15 dez 2026 08:40:00 -03']
    ],

    steps: [
      /* 1 */ {
        k: 'con', short: 'Triagem', t: 'Um alerta não é um incidente (ainda)',
        body: [
          '08h40. O SIEM dispara: <b>“login de administrador fora do padrão no AD”</b>. Pode ser um ataque, pode ser a TI trabalhando cedo. A primeira tarefa do analista é a <b>triagem</b>: confirmar ou descartar com dados, e rápido.',
          'As respostas estão espalhadas: eventos do <b>Windows</b> no AD, logs do <b>Linux</b> e do site, o <b>e-mail</b> que alguém recebeu, os <b>pacotes</b> que passaram pelo firewall e algum <b>arquivo</b> estranho num PC. Esta lição percorre cada fonte com a ferramenta certa.'
        ],
        tip: ['key', 'Triagem responde três perguntas: <b>é real?</b> (ou falso positivo), <b>qual o tamanho?</b> (quem e o quê), <b>qual a urgência?</b> Só depois vem a resposta completa.'],
        cap: 'Todas as fontes mandam logs ao SIEM, que alerta o analista.',
        m: ['alerta do SIEM', 'SIEM', 'login de admin fora do padrão', 'EM ANDAMENTO'],
        scene: {
          nodes: BASE.concat([]).map(id => id === 'siem' ? N('siem', { tag: ['ALERTA 08:40', 'amber'] }) : id),
          links: NET.concat(LOGS),
          packets: FEED.concat([{ p: ['siem', 'ana'], k: 'alert', d: 1.6, w: 2 }])
        },
        term: {
          chips: ['siem alerta 55120'],
          cmds: [
            ['siem alerta 55120', 'Regra:     login de conta administrativa fora do horário e da origem habituais\nConta:     adm.rh\nOrigem:    PC-RH-04 → DC01\nHorário:   08:31 (essa conta costuma logar às 10h, só da TI)\nSeveridade: [y]média[/] · Situação: [y]em triagem[/]']
          ]
        }
      },

      /* 2 */ {
        k: 'imp', short: 'Windows', t: 'O que os eventos do Windows contam',
        body: [
          'No AD, a consulta pelos eventos da conta mostra a história: dezenas de <b>4625</b> (falha de logon) contra várias contas a partir do PC do RH, depois um <b>4624</b> (sucesso) com a conta <b>adm.rh</b>. É o padrão de <b>password spraying</b>: poucas senhas comuns contra muitas contas.',
          'Logo depois, no PC do RH: <b>4688</b> mostra o PowerShell sendo iniciado por um documento do Word, e <b>7045</b> registra um serviço novo instalado. Não é a TI trabalhando cedo: o alerta é <b>verdadeiro</b>.'
        ],
        tip: ['warn', 'Sozinho, um 4624 é rotina. O que importa é a <b>sequência</b>: muitas falhas, um sucesso e, logo depois, processo e serviço estranhos.'],
        cap: 'O AD e o PC do RH contam a mesma história: muitas falhas, um acerto e um processo suspeito.',
        chg: [['!', '63 falhas (4625) contra 21 contas, vindas do PC-RH-04'], ['!', 'Logon com sucesso (4624) de adm.rh às 08:31'], ['!', 'Word iniciou PowerShell (4688) e serviço novo (7045)']],
        cmd: 'siem buscar host=DC01 evento=4625,4624 desde=08:00',
        m: ['eventos do Windows', 'consulta no SIEM', 'password spraying + logon', 'CONFIRMADO'],
        scene: {
          nodes: ['c2', 'fw', N('pc', { st: 'infected', bd: ['4688 · 7045', 'red'] }), 'web', N('dc', { tag: ['63× 4625 → 4624', 'red'] }), 'mx', 'siem', 'ana'],
          links: NET.map(l => (l[0] === 'pc' && l[1] === 'dc' ? ['pc', 'dc', 'bad'] : l)).concat(LOGS),
          packets: [{ p: ['pc', 'dc'], k: 'bad', d: 1.2, g: 0.3 }, { p: ['dc', 'siem', 'ana'], k: 'alert', d: 2.2, w: 1 }]
        },
        term: {
          chips: ['siem buscar host=DC01 evento=4625,4624 desde=08:00', 'siem buscar host=PC-RH-04 evento=4688,7045'],
          cmds: [
            ['siem buscar host=DC01 evento=4625,4624 desde=08:00', '[b]HORA    EVENTO  CONTA        ORIGEM      DETALHE[/]\n08:22   4625    ana.souza    PC-RH-04    senha incorreta\n08:22   4625    bruno.lima   PC-RH-04    senha incorreta\n…       [r]4625    (63 eventos, 21 contas diferentes)[/]\n08:31   [r]4624    adm.rh       PC-RH-04    logon tipo 3 (rede)[/]\n[d]Mesma senha tentada em muitas contas: password spraying.[/]'],
            ['siem buscar host=PC-RH-04 evento=4688,7045', '[b]HORA    EVENTO  DETALHE[/]\n08:19   4688    WINWORD.EXE → [r]powershell.exe -nop -w hidden -enc JABjAD0A…[/]\n08:34   7045    serviço novo: [r]"WinUpdHelper"[/] → C:\\ProgramData\\wuh.exe\n[d]Documento abrindo PowerShell oculto e serviço com nome de atualização: persistência.[/]']
          ]
        }
      },

      /* 3 */ {
        k: 'con', short: 'Linux e web', t: 'grep, regex e o log do servidor web',
        body: [
          'O atacante também tocou o <b>servidor web Linux</b>? No <code>auth.log</code>, <b>grep</b> mostra tentativas de SSH vindas de um IP externo, todas falhas. No log de acesso do site, uma <b>expressão regular</b> (regex) procura padrões de ataque, como <code>UNION SELECT</code> ou <code>../</code>.',
          'A busca acha tentativas de SQL injection, todas respondidas com <b>403</b> pelo WAF, e nenhuma com <b>200</b>. Resultado útil: o site foi sondado, mas não há sinal de invasão por ali. Descartar também é análise.'
        ],
        tip: ['key', 'Regex é o canivete do analista: <code>grep -E "UNION|SELECT|\\.\\./"</code> encontra em segundos o que levaria horas lendo linha por linha.'],
        cap: 'O servidor web foi sondado, mas os logs mostram que nada passou.',
        chg: [['~', 'SSH: 212 falhas, nenhum sucesso'], ['~', 'SQLi: 38 tentativas, todas bloqueadas (403)'], ['-', 'Servidor web descartado como ponto de entrada']],
        cmd: 'grep -E "UNION|SELECT|\\.\\./" access.log | awk \'{print $9}\' | sort | uniq -c',
        m: ['logs do Linux e do site', 'grep + regex', 'sondagem sem sucesso', 'EM ANDAMENTO'],
        scene: {
          nodes: ['c2', 'fw', N('pc', { st: 'infected' }), N('web', { bd: ['SÓ 403', 'green'] }), 'dc', 'mx', 'siem', 'ana'],
          links: NET.map(l => (l[0] === 'fw' && l[1] === 'web' ? ['fw', 'web', 'bad'] : l)).concat(LOGS),
          packets: [{ p: ['c2', 'fw', 'web'], k: 'bad', d: 2, blk: true }, { p: ['web', 'siem'], k: 'alert', d: 1.8, w: 1 }]
        },
        term: {
          chips: ['grep "Failed password" /var/log/auth.log | wc -l', 'grep -E "UNION|SELECT|\\.\\./" access.log | awk \'{print $9}\' | sort | uniq -c'],
          cmds: [
            ['grep "Failed password" /var/log/auth.log | wc -l', '[y]212[/]\n[d]grep "Accepted" /var/log/auth.log → só logins da equipe de TI, de IPs internos.[/]'],
            ['grep -E "UNION|SELECT|\\.\\./" access.log | awk \'{print $9}\' | sort | uniq -c', '     [g]38 403[/]\n[d]Coluna 9 do log de acesso = código de resposta. Nenhum 200: o WAF barrou todas.\nExemplo de linha: 203.0.113.77 - - [15/Dec/2026:07:58:12] "GET /busca?q=1%27+UNION+SELECT… HTTP/1.1" 403[/]']
          ]
        }
      },

      /* 4 */ {
        k: 'atk', short: 'E-mail', t: 'O cabeçalho do e-mail que começou tudo',
        body: [
          'Como o PC do RH foi infectado? A funcionária recebeu um “currículo” em Word às 08h15. O <b>cabeçalho</b> do e-mail, que o leitor comum não mostra, entrega a fraude: o <b>From</b> diz uma recrutadora conhecida, mas o <b>Return-Path</b> e o <b>Reply-To</b> apontam para outro domínio.',
          'Lendo os campos <b>Received</b> de baixo para cima, a mensagem saiu de um servidor desconhecido. Em <b>Authentication-Results</b>: SPF <b>falhou</b>, DKIM <b>ausente</b>, DMARC <b>falhou</b>. A política do domínio verdadeiro era só “none”, então o e-mail foi entregue mesmo assim.'
        ],
        tip: ['key', 'From é só um texto que qualquer um escreve. Confie no que o servidor <b>verificou</b>: o resultado de SPF, DKIM e DMARC.'],
        cap: 'O e-mail falso entra pelo servidor de e-mail e chega ao PC do RH com o anexo.',
        chg: [['!', 'Remetente falsificado: Return-Path de outro domínio'], ['!', 'SPF fail · DKIM none · DMARC fail'], ['+', 'Mensagem e anexo retirados de todas as caixas']],
        cmd: 'email cabecalho MSG-77120',
        m: ['cabeçalho do e-mail', 'leitura dos campos', 'phishing com anexo', 'CONFIRMADO'],
        scene: {
          nodes: ['c2', N('phi', { tag: ['“currículo.docm”', 'red'] }), 'fw', N('mx', { bd: ['DMARC FAIL', 'red'] }), N('pc', { st: 'infected' }), 'web', 'dc', 'siem', 'ana'],
          links: [['phi', 'fw', 'bad'], ['fw', 'mx', 'bad'], ['mx', 'pc', 'bad'], ['c2', 'fw'], ['fw', 'pc'], ['fw', 'web'], ['pc', 'dc']].concat(LOGS),
          packets: [{ p: ['phi', 'fw', 'mx', 'pc'], k: 'bad', d: 2.6 }, { p: ['mx', 'siem'], k: 'alert', d: 1.8, w: 1.6 }]
        },
        term: {
          chips: ['email cabecalho MSG-77120'],
          cmds: [
            ['email cabecalho MSG-77120', 'From:         "Carla Mendes" <carla@recruta-parceira.exemplo>\n[r]Reply-To:     carla.mendes@rh-vagas-br.exemplo[/]\n[r]Return-Path:  <bounce@rh-vagas-br.exemplo>[/]\nReceived: from mx.aurora-tech.com … (por último)\nReceived: from [r]srv-envio-91.exemplo (198.51.100.23)[/] … (primeiro: a origem real)\nAuthentication-Results: mx.aurora-tech.com;\n   spf=[r]fail[/] smtp.mailfrom=rh-vagas-br.exemplo; dkim=[r]none[/]; dmarc=[r]fail[/] (p=none)\nAnexo: curriculo_carla.docm (macro)']
          ]
        }
      },

      /* 5 */ {
        k: 'atk', short: 'Pacotes', t: 'A captura de pacotes não mente',
        body: [
          'O firewall guardou uma <b>captura de pacotes</b> (pcap) do PC do RH. No <b>Wireshark</b>, o filtro <code>ip.addr == 203.0.113.50</code> mostra conexões HTTPS para o mesmo IP <b>a cada 60 segundos</b>, com variação de poucos segundos: é <b>beaconing</b>, o malware perguntando ao C2 se há ordens.',
          'O filtro <code>dns</code> revela consultas com subdomínios longos e aleatórios sob um mesmo domínio: dados escondidos no nome, sinal de <b>túnel DNS</b>. E um único POST de 48 MB numa manhã sugere <b>exfiltração</b>.'
        ],
        tip: ['key', 'Comportamento de máquina denuncia malware: pessoas não acessam um site exatamente a cada 60 segundos, a noite inteira.'],
        cap: 'O PC infectado conversa com o servidor do atacante em intervalos regulares.',
        chg: [['!', 'Beacon a cada 60 s para 203.0.113.50'], ['!', 'Túnel DNS em sync-cdn.exemplo'], ['!', 'POST de 48 MB para o C2']],
        cmd: 'tshark -r pc-rh-04.pcap -Y "ip.addr==203.0.113.50" -T fields -e frame.time_relative',
        m: ['captura de pacotes', 'Wireshark / tshark', 'beaconing + túnel DNS', 'CONFIRMADO'],
        scene: {
          nodes: [N('c2', { tag: ['a cada 60 s', 'red'] }), N('fw', { bd: ['PCAP', 'amber'] }), N('pc', { st: 'infected' }), 'web', 'dc', 'mx', 'siem', 'ana'],
          links: [['c2', 'fw', 'bad'], ['fw', 'pc', 'bad'], ['fw', 'web'], ['fw', 'mx'], ['mx', 'pc'], ['pc', 'dc']].concat(LOGS),
          packets: [{ p: ['pc', 'fw', 'c2'], k: 'bad', d: 1.8, g: 0.9 }, { p: ['fw', 'siem'], k: 'alert', d: 2.2, w: 1 }]
        },
        term: {
          chips: ['tshark -r pc-rh-04.pcap -Y "ip.addr==203.0.113.50" -T fields -e frame.time_relative', 'tshark -r pc-rh-04.pcap -Y dns -T fields -e dns.qry.name', 'filtros wireshark'],
          cmds: [
            ['tshark -r pc-rh-04.pcap -Y "ip.addr==203.0.113.50" -T fields -e frame.time_relative', '0.000\n[r]60.412[/]\n[r]119.873[/]\n[r]180.301[/]\n[r]240.955[/]\n[d]Intervalos de ~60 s com pequena variação (jitter): beaconing.[/]'],
            ['tshark -r pc-rh-04.pcap -Y dns -T fields -e dns.qry.name', '[r]6a3f9c1be20d47aa91c0.sync-cdn.exemplo[/]\n[r]f02b77ce1a9d5e3b8c41.sync-cdn.exemplo[/]\n[r]9d1e4b6a0c73f2e85b19.sync-cdn.exemplo[/]\nportal.aurora-tech.com\n[d]Subdomínios únicos, longos e sem sentido: dados codificados no nome (túnel DNS).[/]'],
            ['filtros wireshark', '[b]FILTRO                                      MOSTRA[/]\nip.addr == 203.0.113.50                     tráfego com um IP\ndns                                         consultas e respostas DNS\nhttp.request.method == "POST"               envios HTTP\ntcp.flags.syn == 1 && tcp.flags.ack == 0    início de conexões (varredura?)\ntls.handshake.extensions_server_name        nome do site no TLS (SNI)']
          ]
        }
      },

      /* 6 */ {
        k: 'def', short: 'Arquivo', t: 'O arquivo suspeito: hash, strings e sandbox',
        body: [
          'O EDR recolheu o <code>wuh.exe</code>, instalado como serviço. Primeiro passo: o <b>hash</b> SHA-256, que vira identidade do arquivo e é consultado em bases de reputação. Depois, <b>strings</b>: o texto legível dentro do binário já mostra o domínio do C2 e um caminho de registro.',
          'Por fim, a <b>sandbox</b>: o arquivo roda numa máquina isolada e descartável, que registra tudo o que ele faz. Resultado: cria chave de inicialização no registro, injeta código num processo legítimo e chama o mesmo IP do beacon. Os indicadores batem.'
        ],
        tip: ['warn', 'Nunca execute amostra suspeita no seu computador ou na rede da empresa. Sandbox existe para isso, e mesmo ela fica isolada da rede de produção.'],
        cap: 'A amostra vai do PC para a sandbox, onde mostra o que faz sem causar dano.',
        chg: [['+', 'SHA-256 calculado e consultado'], ['+', 'Strings revelam domínio e chave de registro'], ['+', 'Sandbox confirma persistência e C2']],
        cmd: 'sandbox relatorio wuh.exe',
        m: ['arquivo wuh.exe', 'hash · strings · sandbox', 'persistência + C2', 'CONFIRMADO'],
        scene: {
          nodes: ['c2', 'fw', N('pc', { st: 'infected' }), 'web', 'dc', 'mx', 'siem', N('sbx', { tag: ['executando isolado', 'green'] }), 'ana'],
          links: NET.concat(LOGS, [['pc', 'sbx', 'mgmt'], ['sbx', 'ana', 'mgmt']]),
          packets: [{ p: ['pc', 'sbx'], k: 'alert', d: 2.2 }, { p: ['sbx', 'ana'], k: 'rest', d: 1.6, w: 1.6 }]
        },
        term: {
          chips: ['sha256sum wuh.exe', 'strings -n 8 wuh.exe | head', 'sandbox relatorio wuh.exe'],
          cmds: [
            ['sha256sum wuh.exe', '[c]4b1e…a90f[/]  wuh.exe   [d](hash fictício)[/]\nReputação: [r]37 de 70 mecanismos marcam como malicioso[/] · primeira vez visto há 9 dias'],
            ['strings -n 8 wuh.exe | head', '!This program cannot be run in DOS mode.\n[r]https://203.0.113.50/api/v2/poll[/]\n[r]Software\\Microsoft\\Windows\\CurrentVersion\\Run[/]\nWinUpdHelper\n[r]sync-cdn.exemplo[/]'],
            ['sandbox relatorio wuh.exe', '[b]COMPORTAMENTO OBSERVADO (5 min)[/]\n[r]✗[/] cria valor em HKCU\\…\\CurrentVersion\\Run (persistência)\n[r]✗[/] injeta código em explorer.exe\n[r]✗[/] HTTPS para 203.0.113.50 a cada 60 s\n[r]✗[/] consultas DNS para *.sync-cdn.exemplo\nVeredito: [r]malicioso[/] · família: trojan de acesso remoto (RAT)']
          ]
        }
      },

      /* 7 */ {
        k: 'def', short: 'Automação', t: 'Script para o que se repete',
        body: [
          'O mesmo trabalho vai aparecer de novo: extrair IPs, domínios e hashes de logs e relatórios. Um <b>script</b> curto em <b>Python</b> com <b>regex</b> faz isso em segundos e entrega a lista pronta para bloqueio. O SIEM exporta em <b>JSON</b>, e <b>jq</b> filtra só os campos úteis.',
          'A lista alimenta o <b>SOAR</b>: o playbook bloqueia IP e domínio no firewall e no DNS, isola o PC pelo EDR e abre o chamado. O analista revisa e aprova; a máquina faz o repetitivo.'
        ],
        tip: ['key', 'Automatize o que é <b>frequente, repetitivo e bem definido</b>. Decisões com contexto, como chamar de incidente ou avisar a diretoria, continuam com pessoas.'],
        cap: 'O script extrai os indicadores e o SOAR aplica os bloqueios aprovados pelo analista.',
        chg: [['+', 'Script extrai 9 indicadores em 2 s'], ['+', 'Bloqueio de IP e domínio aplicado'], ['+', 'PC do RH isolado pelo EDR']],
        cmd: 'python3 extrair_iocs.py relatorio_sandbox.txt',
        m: ['relatórios e logs', 'Python + jq + SOAR', '9 indicadores bloqueados', 'CONTIDO'],
        scene: {
          nodes: [N('c2', { st: 'locked' }), N('fw', { bd: ['BLOQUEADO', 'green'] }), N('pc', { st: 'isolated' }), 'web', 'dc', 'mx', N('siem', { bd: ['SOAR', 'green'] }), 'sbx', N('ana', { tag: ['aprovou o playbook', 'green'] })],
          links: [['c2', 'fw', 'cut'], ['fw', 'pc', 'cut'], ['fw', 'web'], ['fw', 'mx'], ['pc', 'dc', 'cut']].concat(LOGS, [['siem', 'fw', 'mgmt']]),
          packets: [{ p: ['ana', 'siem', 'fw'], k: 'rest', d: 2.2 }, { p: ['c2', 'fw'], k: 'bad', d: 1.4, w: 0.8, blk: true }]
        },
        term: {
          chips: ['cat extrair_iocs.py', 'python3 extrair_iocs.py relatorio_sandbox.txt', 'jq \'.[] | select(.event_id==4625) | .account\' eventos.json | sort | uniq -c | sort -rn | head -3'],
          cmds: [
            ['cat extrair_iocs.py', 'import re, sys\ntexto = open(sys.argv[1]).read()\nips  = set(re.findall(r"\\b(?:\\d{1,3}\\.){3}\\d{1,3}\\b", texto))\ndoms = set(re.findall(r"\\b[\\w-]+(?:\\.[\\w-]+)*\\.exemplo\\b", texto))\nshas = set(re.findall(r"\\b[a-f0-9]{64}\\b", texto))\nfor tipo, itens in (("ip", ips), ("dominio", doms), ("sha256", shas)):\n    for i in sorted(itens): print(tipo, i)'],
            ['python3 extrair_iocs.py relatorio_sandbox.txt', 'ip 203.0.113.50\nip 198.51.100.23\ndominio sync-cdn.exemplo\ndominio rh-vagas-br.exemplo\n…\n[g]9 indicadores extraídos[/] → enviados ao playbook “bloquear-iocs” (aguardando aprovação)'],
            ['jq \'.[] | select(.event_id==4625) | .account\' eventos.json | sort | uniq -c | sort -rn | head -3', '      4 "ana.souza"\n      3 "bruno.lima"\n      3 "carla.rh"\n[d]jq filtra o JSON exportado do SIEM: falhas de logon por conta.[/]']
          ]
        }
      },

      /* 8 */ {
        k: 'con', short: 'Ferramentas', t: 'A caixa de ferramentas do analista',
        body: [
          'Cada pergunta pede uma ferramenta. <b>SIEM</b> para juntar e consultar logs de tudo; <b>EDR</b> para ver e agir no endpoint; <b>Wireshark</b> e <b>tcpdump</b> para pacotes; <b>sandbox</b> para arquivos; <b>grep</b>, regex e scripts para texto; <b>nmap</b> e scanners de vulnerabilidade para descobrir o que existe e o que está exposto.',
          'O que separa um bom analista não é decorar comandos, e sim escolher a <b>fonte certa</b> para a pergunta e <b>documentar</b> cada achado com evidência: horário, origem, comando usado e resultado.'
        ],
        tip: ['key', 'Na prova, a pergunta costuma descrever o que você precisa descobrir. Associe: “o que o arquivo faz?” → sandbox; “com quem o host falou?” → pcap/NetFlow; “quem logou?” → logs de autenticação.'],
        cap: 'SIEM, EDR, pacotes e sandbox: cada um responde uma parte da investigação.',
        chg: [['+', 'Caso INC-5531 documentado com evidências'], ['+', 'Regra nova: Word iniciando PowerShell']],
        cmd: 'ferramentas analista',
        m: ['todas', 'caixa de ferramentas', 'caso documentado', 'CONTROLADO'],
        scene: {
          nodes: ['c2', 'fw', N('pc', { st: 'restoring' }), 'web', 'dc', 'mx', N('siem', { tag: ['INC-5531 documentado', 'violet'] }), 'sbx', 'ana'],
          links: NET.concat(LOGS, [['sbx', 'ana', 'mgmt']]),
          packets: FEED
        },
        term: {
          chips: ['ferramentas analista'],
          cmds: [
            ['ferramentas analista', '[b]PERGUNTA                         FERRAMENTA[/]\nQuem logou, de onde, quando?      [c]SIEM[/] (logs de autenticação)\nO que rodou nesta máquina?        [c]EDR[/] (processos, linha de comando)\nCom quem o host conversou?        [c]Wireshark / tcpdump / NetFlow[/]\nO que este arquivo faz?           [c]sandbox[/] + hash + strings\nAchar padrão em muito texto?      [c]grep / regex / jq / script[/]\nO que existe e está exposto?      [c]nmap / scanner de vulnerabilidades[/]']
          ]
        }
      },

      /* 9 */ {
        k: 'sum', short: 'Resumo', t: 'Resumo: do alerta à evidência',
        body: [
          'Um alerta de login virou um caso confirmado porque cada fonte contou uma parte: <b>eventos do Windows</b> mostraram o spraying e o processo suspeito; o <b>cabeçalho do e-mail</b>, a fraude de origem; a <b>captura de pacotes</b>, o beaconing e o túnel DNS; o <b>hash, strings e sandbox</b>, o que o malware faz.',
          'Os <b>logs do Linux</b> serviram para descartar um caminho. E um <b>script</b> transformou os achados em bloqueios via SOAR. Análise é isso: perguntas certas, fontes certas e evidência documentada.'
        ],
        tip: ['key', 'Na prova: “muitas falhas e um sucesso” → password spraying ou força bruta; “intervalo regular para o mesmo IP” → beaconing; “subdomínios longos e aleatórios” → túnel DNS; “SPF fail no Authentication-Results” → remetente falsificado.'],
        cap: 'Ambiente limpo, indicadores bloqueados e uma regra nova no SIEM.',
        chg: [['+', 'Windows → 4625/4624, 4688, 7045'], ['+', 'Linux e web → grep, regex, códigos de resposta'], ['+', 'E-mail → Received, Return-Path, SPF/DKIM/DMARC'], ['+', 'Pacotes → beaconing e túnel DNS'], ['+', 'Arquivo → hash, strings, sandbox'], ['+', 'Automação → script + SOAR']],
        cmd: 'analise resumo',
        m: ['todas', 'SIEM, EDR, pcap, sandbox', 'caso encerrado', 'CONTROLADO'],
        scene: {
          nodes: [N('c2', { st: 'locked' }), 'fw', 'pc', 'web', 'dc', 'mx', 'siem', 'sbx', 'ana'],
          links: [['c2', 'fw', 'cut'], ['fw', 'pc'], ['fw', 'web'], ['fw', 'mx'], ['mx', 'pc'], ['pc', 'dc']].concat(LOGS),
          packets: FEED
        },
        term: {
          chips: ['analise resumo'],
          cmds: [
            ['analise resumo', '[b]FONTE              FERRAMENTA          ACHADO[/]\n[c]Eventos Windows[/]    SIEM                spraying (4625) → logon (4624) → 4688, 7045\n[c]Logs Linux/web[/]     grep + regex        sondagem, tudo 403 (descartado)\n[c]E-mail[/]             cabeçalho           Return-Path falso, DMARC fail\n[c]Pacotes[/]            Wireshark/tshark    beacon 60 s, túnel DNS, POST 48 MB\n[c]Arquivo[/]            hash/strings/sandbox RAT com persistência\n[c]Automação[/]          Python + jq + SOAR  9 IoCs bloqueados']
          ]
        }
      }
    ]
  };

  window.LESSONS[L.id] = L;
})();
