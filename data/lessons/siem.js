/* Cyber Visual — data/lessons/siem.js
   Lição: Logs, SIEM e alertas.
   Logs espalhados → ataque invisível por 21 dias → coleta central (agentes, syslog, NTP) → correlação
   → triagem e falsos positivos → SOAR → NetFlow, pcap e metadados → retenção, integridade e painéis.
   Formato da cena e marcações do console: ver data/lessons/ransomware.js. */
(function () {
  const N = (id, o) => Object.assign({ id }, o || {});
  const B = (sx, sy, w, d, h, c, ic, lb) => ({ cx: (sx + sy) / 2, cy: (sy - sx) / 2, w, d, h, c, ic, lb });

  const SRC = ['fw', 'ad', 'pc', 'web'];
  const BIZ = [['fw', 'pc'], ['fw', 'web'], ['pc', 'ad'], ['web', 'ad']];
  const SHIP = [['fw', 'col', 'mgmt'], ['ad', 'col', 'mgmt'], ['pc', 'col', 'mgmt'], ['web', 'col', 'mgmt'], ['col', 'siem']];
  const ATK = [['atk', 'fw', 'bad']];
  const LOGS = SRC.map((s, i) => ({ p: [s, 'col'], k: 'alert', d: 1.4, w: i * 0.35 })).concat([{ p: ['col', 'siem'], k: 'alert', d: 1.4, w: 1.6 }]);
  const ATTACK = [{ p: ['atk', 'fw', 'pc'], k: 'bad', d: 2 }, { p: ['pc', 'ad'], k: 'bad', d: 1.4, w: 1.2 }, { p: ['pc', 'fw', 'atk'], k: 'bad', d: 2, w: 2 }];
  const LOCAL = ['LOG LOCAL', 'amber'];

  const L = {
    id: 'siem',
    title: 'Logs, SIEM e alertas',
    lede: 'Cada sistema registra um pedaço da história. Veja um ataque passar despercebido por semanas e como coleta central, correlação e automação transformam ruído em alerta útil.',
    min: 15, lvl: 'Iniciante',
    metrics: ['Logs', 'Tempo até detectar', 'Alertas por dia', 'Situação'],
    legend: [['ok', 'uso normal'], ['bad', 'ataque'], ['alert', 'log / alerta'], ['rest', 'ação de resposta']],

    pos: {
      atk:  B(-24, -6,  2.2, 2.2, 36, 'red',    'hood',   'Atacante'),
      fw:   B(-17,  0,  1.6, 2.8, 52, 'amber',  'wall',   'Firewall'),
      ad:   B(-10, -8,  2.2, 2.2, 46, 'violet', 'key',    'AD (logins)'),
      pc:   B(-12,  8,  2,   2,   30, 'slate',  'pc',     'PC Ana'),
      web:  B(-5,   0,  2.2, 2.2, 42, 'blue',   'server', 'Servidor web'),
      ntp:  B(-2,  -14, 1.8, 1.8, 26, 'slate',  'globe',  'Hora certa (NTP)'),
      col:  B(2,   -6,  2,   2,   30, 'green',  'filter', 'Coletor'),
      siem: B(10,  -4,  2.6, 2.6, 48, 'violet', 'eye',    'SIEM'),
      soar: B(16,  -8,  2.2, 2.2, 36, 'green',  'split',  'SOAR'),
      ana:  B(18,   4,  2,   2,   30, 'slate',  'user',   'Analista'),
      arch: B(10,   8,  2.2, 2.2, 38, 'blue',   'db',     'Arquivo de logs')
    },
    zones: [
      { id: 'inet', lb: 'INTERNET', c: 'red',    ids: ['atk'] },
      { id: 'src',  lb: 'FONTES',   c: 'blue',   ids: SRC },
      { id: 'soc',  lb: 'SOC',      c: 'violet', ids: ['siem', 'soar', 'ana', 'arch'] }
    ],

    learn: [
      { t: 'Listar as fontes de log que importam', at: 0 },
      { t: 'Entender por que logs espalhados escondem ataques', at: 1 },
      { t: 'Centralizar com agentes, syslog e NTP', at: 2 },
      { t: 'Criar uma regra de correlação', at: 3 },
      { t: 'Tratar falsos positivos com ajuste de regras', at: 4 },
      { t: 'Automatizar a resposta com SOAR', at: 5 },
      { t: 'Usar NetFlow, captura de pacotes e metadados', at: 6 },
      { t: 'Reter logs com integridade', at: 7 }
    ],

    exam: {
      items: [
        'As fontes de log que caem são firewall, IDS e IPS (sistemas de detecção e de prevenção de intrusão), eventos de segurança do sistema operacional, aplicações, endpoints (pelo EDR), autenticação, DNS, rede (NetFlow), metadados e captura de pacotes.',
        'O <b>SIEM</b> (gerenciamento de informações e eventos de segurança) agrega, normaliza e <b>correlaciona</b> os logs e gera alertas. Ele depende de horário sincronizado por <b>NTP</b> para montar a linha do tempo corretamente.',
        'A coleta pode ser <b>com agente</b>, um programa instalado no sistema, ou <b>sem agente</b>, via syslog ou API. As <b>SNMP traps</b> são avisos que os equipamentos de rede enviam quando algo acontece.',
        'Na resposta a alertas, você faz a triagem, o <b>ajuste</b> das regras contra falsos positivos, a quarentena e a <b>validação</b> da correção. O <b>SOAR</b> (orquestração, automação e resposta de segurança) automatiza essas etapas com playbooks.',
        'O <b>NetFlow</b> mostra quem falou com quem e quanto, ou seja, só os metadados, enquanto a <b>captura de pacotes</b> guarda o conteúdo completo. Para servirem de evidência, os logs precisam de retenção e de integridade garantida.'
      ],
      terms: ['Log', 'Syslog', 'Agente', 'Normalização', 'NTP', 'SIEM', 'Correlação', 'Falso positivo', 'Falso negativo', 'Alert fatigue', 'Ajuste de regras', 'SOAR', 'Playbook', 'NetFlow', 'Captura de pacotes', 'Metadados', 'Retenção']
    },

    termAll: [
      ['whoami', 'analista — SOC da Aurora Tech'],
      ['date', 'qui 10 dez 2026 09:15:33 -03']
    ],

    steps: [
      /* 1 */ {
        k: 'con', short: 'Fontes', t: 'Cada sistema conta um pedaço',
        body: [
          'Todo sistema escreve um diário: o <b>log</b>. O firewall registra conexões, o AD registra logins, o PC registra programas abertos, o servidor web registra cada visita. Cada um é uma <b>fonte</b>.',
          'Na Aurora Tech, cada log fica guardado no próprio equipamento, em formato diferente, com relógio diferente. Para responder “o que aconteceu com a conta da Ana ontem?”, alguém precisaria entrar em quatro lugares e juntar tudo na mão.'
        ],
        tip: ['key', 'Log que ninguém lê não protege nada. Mas sem log, nem dá para investigar depois: registrar vem antes de analisar.'],
        cap: 'Cada sistema guarda o próprio log, em formato e horário diferentes.',
        m: ['espalhados em 4 lugares', '—', '0', '—'],
        scene: {
          nodes: SRC.map(s => N(s, { bd: LOCAL })),
          links: BIZ,
          packets: [{ p: ['fw', 'pc'], d: 1.6 }, { p: ['pc', 'ad'], d: 1.2, w: 0.8 }, { p: ['fw', 'web'], d: 1.6, w: 1.4 }]
        },
        term: {
          chips: ['tail -n 1 fw.log ad.log pc.log web.log'],
          cmds: [
            ['tail -n 1 fw.log ad.log pc.log web.log', '==> fw.log <==\nDec 10 12:15:31 fw01 ALLOW src=10.0.10.21 dst=142.250.79.36 dport=443   [d](horário UTC)[/]\n==> ad.log <==\n10/12/2026 09:15:29 EventID=4624 Conta=ana.souza Tipo=3              [d](horário local)[/]\n==> pc.log <==\n2026-12-10T09:22:02 Sysmon 1 Image=chrome.exe                        [r](relógio 7 min adiantado)[/]\n==> web.log <==\n203.0.113.9 - - [10/Dec/2026:09:15:30 -0300] "GET / HTTP/2" 200\n[y]Quatro formatos e três relógios diferentes.[/]']
          ]
        }
      },

      /* 2 */ {
        k: 'atk', short: 'Ataque invisível', t: 'O ataque espalhado em quatro diários',
        body: [
          'Um atacante entra pelo PC da Ana com um anexo. Cada etapa deixa rastro num log diferente: o PC registra um <code>powershell.exe</code> novo; o AD registra 12 falhas de login e um sucesso a partir do PC; o firewall registra uma conexão de saída para um IP nunca visto.',
          'Sozinho, cada evento parece banal. Ninguém olha os quatro diários juntos. O atacante fica <b>21 dias</b> na rede antes de alguém perceber, e só porque um cliente reclamou de dados vazados.'
        ],
        tip: ['warn', 'O tempo entre a invasão e a descoberta (<i>dwell time</i>) é o que define o tamanho do estrago. Quanto mais tempo, mais longe o atacante vai.'],
        cap: 'O ataque deixa uma pista em cada sistema, mas nenhuma delas vira alerta.',
        chg: [['!', 'Processo estranho no PC da Ana'], ['!', 'Falhas e sucesso de login no AD'], ['!', 'Conexão de saída para IP raro']],
        cmd: 'grep 198.51.100.107 fw.log',
        m: ['espalhados', '21 dias', '0', 'INVISÍVEL'],
        scene: {
          nodes: ['atk', N('fw', { bd: LOCAL, tag: ['saída para IP raro', 'red'] }), N('ad', { bd: LOCAL, tag: ['12 falhas + 1 sucesso', 'red'] }), N('pc', { st: 'infected', bd: LOCAL, tag: ['powershell.exe novo', 'red'] }), N('web', { bd: LOCAL })],
          links: BIZ.concat(ATK),
          packets: ATTACK
        },
        term: {
          chips: ['grep 198.51.100.107 fw.log', 'grep PC-ANA ad.log | tail -n 2'],
          cmds: [
            ['grep 198.51.100.107 fw.log', 'Nov 19 05:02:11 fw01 ALLOW src=10.0.10.21 dst=[r]198.51.100.107[/] dport=443 bytes=2.1M\nNov 19 05:07:40 fw01 ALLOW src=10.0.10.21 dst=[r]198.51.100.107[/] dport=443 bytes=3.4M\n[d]… repetido todo dia, por 21 dias. Ninguém leu.[/]'],
            ['grep PC-ANA ad.log | tail -n 2', '19/11/2026 02:04:55 EventID=[r]4625[/] (falha) Conta=adm.joao Origem=PC-ANA   [d]× 12[/]\n19/11/2026 02:05:12 EventID=[r]4624[/] (sucesso) Conta=adm.joao Origem=PC-ANA']
          ]
        }
      },

      /* 3 */ {
        k: 'def', short: 'Coleta central', t: 'Coleta central: tudo num lugar só',
        body: [
          'Os logs passam a ser enviados para um <b>coletor</b>: por <b>agentes</b> instalados nos PCs e servidores, e <b>sem agente</b> (syslog, API) no firewall e nos equipamentos de rede. O coletor <b>normaliza</b>: data, usuário e IP ficam no mesmo formato.',
          'Todos os relógios passam a seguir o mesmo servidor de hora (<b>NTP</b>). Tudo chega ao <b>SIEM</b>, que guarda, indexa e permite buscar em todas as fontes de uma vez.'
        ],
        tip: ['key', 'Sem horário sincronizado, a linha do tempo de um incidente fica errada: o efeito aparece antes da causa. NTP é pré-requisito de qualquer investigação.'],
        cap: 'As quatro fontes enviam logs (violeta) ao coletor, que normaliza e entrega ao SIEM.',
        chg: [['+', 'Agentes em PCs e servidores'], ['+', 'Syslog no firewall'], ['+', 'Todos os relógios via NTP'], ['+', 'SIEM com busca em todas as fontes']],
        cmd: 'siem fontes',
        m: ['centralizados', '—', '—', 'normal'],
        scene: {
          nodes: SRC.concat(['ntp', N('col', { bd: ['NORMALIZA', 'green'] }), N('siem', { tag: ['tudo num lugar só', 'violet'] })]),
          links: BIZ.concat(SHIP, [['ntp', 'col', 'mgmt']]),
          packets: LOGS.concat([{ p: ['ntp', 'col'], k: 'alert', d: 1.2, w: 0.5 }])
        },
        term: {
          chips: ['siem fontes', 'chronyc tracking'],
          cmds: [
            ['siem fontes', '[b]FONTE          MÉTODO        EVENTOS/S   ÚLTIMO EVENTO[/]\nfw01           syslog        320         há 1 s\nDC01 (AD)      agente        85          há 2 s\nPCs (210)      agente (EDR)  640         há 1 s\nweb01          agente        150         há 1 s'],
            ['chronyc tracking', 'Reference ID : ntp.aurora-tech.com\nSystem time  : [g]0.000012 segundos[/] de diferença\n[d]Todos os sistemas no mesmo relógio.[/]']
          ]
        }
      },

      /* 4 */ {
        k: 'con', short: 'Correlação', t: 'Correlação: ligando os pontos',
        body: [
          'Com tudo no mesmo lugar, o SIEM faz o que ninguém fazia: <b>correlação</b>. Uma regra junta eventos de fontes diferentes: “falhas seguidas de sucesso no AD, <b>mais</b> processo novo no mesmo PC, <b>mais</b> saída para IP raro, em menos de 15 minutos”.',
          'Cada evento isolado continua banal; os três juntos, no mesmo PC, em sequência, são um alerta de severidade alta. O mesmo ataque que levou 21 dias para ser notado agora gera alerta em <b>15 minutos</b>.'
        ],
        tip: ['key', 'Correlação é o coração do SIEM: transformar milhões de eventos soltos em poucas histórias que fazem sentido.'],
        cap: 'Os rastros do ataque chegam ao SIEM, que junta as três pistas num alerta só.',
        chg: [['+', 'Regra de correlação “conta comprometida”'], ['+', 'Alerta de severidade alta']],
        cmd: 'siem regra mostrar conta-comprometida',
        m: ['centralizados + correlação', '15 minutos', '1', 'DETECTADO'],
        scene: {
          nodes: ['atk', 'fw', 'ad', N('pc', { st: 'infected' }), 'web', 'ntp', 'col', N('siem', { tag: ['ALERTA ALTO', 'red'] })],
          links: BIZ.concat(SHIP, ATK),
          packets: ATTACK.concat([{ p: ['fw', 'col', 'siem'], k: 'alert', d: 1.8, w: 0.8 }, { p: ['ad', 'col', 'siem'], k: 'alert', d: 1.8, w: 1.4 }, { p: ['pc', 'col', 'siem'], k: 'alert', d: 1.8, w: 2 }])
        },
        term: {
          chips: ['siem regra mostrar conta-comprometida', 'siem alertas --abertos'],
          cmds: [
            ['siem regra mostrar conta-comprometida', 'QUANDO, no mesmo host e em até 15 min:\n  [c]AD[/]       ≥ 10 falhas de login (4625) seguidas de 1 sucesso (4624)\n  [c]EDR[/]      processo novo: powershell.exe com comando codificado\n  [c]firewall[/] saída para IP visto pela 1ª vez na empresa\nENTÃO alerta [r]ALTO[/] · enriquecer com reputação do IP'],
            ['siem alertas --abertos', '[b]HORA      SEVERIDADE  REGRA                    HOST     DETALHE[/]\n05:07:52  [r]ALTA[/]        conta-comprometida       PC-ANA   adm.joao · 198.51.100.107 (reputação: C2 conhecido)']
          ]
        }
      },

      /* 5 */ {
        k: 'con', short: 'Triagem', t: 'Triagem e falsos positivos',
        body: [
          'No primeiro mês, o SIEM gera <b>3.000 alertas por dia</b>. A analista não dá conta e começa a ignorar a maioria: é a <b>fadiga de alertas</b>. Quando o alerta verdadeiro chega, ele se perde no meio do ruído.',
          'A equipe passa a <b>ajustar</b> as regras: tira o que é <b>falso positivo</b> recorrente (o scanner de vulnerabilidades da própria empresa, por exemplo), define severidades e enriquece os alertas com contexto. Caem para 40 por dia, quase todos relevantes.'
        ],
        tip: ['warn', 'Cuidado no ajuste: regra apertada demais cria <b>falso negativo</b> (ataque real sem alerta), o erro mais perigoso. Toda mudança de regra precisa de revisão.'],
        cap: 'Os alertas chegam à analista (violeta); depois do ajuste, sobra o que importa.',
        chg: [['!', '3.000 alertas por dia (fadiga)'], ['+', 'Regras ajustadas e severidades'], ['+', 'Enriquecimento com reputação e dono do ativo']],
        cmd: 'siem alertas --resumo',
        m: ['centralizados', '15 minutos', '3.000 → 40', 'DETECTADO'],
        scene: {
          nodes: ['fw', 'ad', 'pc', 'web', 'col', N('siem', { bd: ['AJUSTADO', 'green'] }), N('ana', { tag: ['3.000 → 40 por dia', 'amber'] })],
          links: BIZ.concat(SHIP, [['siem', 'ana']]),
          packets: [0, 0.3, 0.6, 0.9, 1.2].map(w => ({ p: ['siem', 'ana'], k: 'alert', d: 1, w, g: 0.3 }))
        },
        term: {
          chips: ['siem alertas --resumo', 'cat glossario_alertas.txt'],
          cmds: [
            ['siem alertas --resumo', '[b]REGRA                        ANTES/DIA  DEPOIS  MOTIVO DO AJUSTE[/]\nvarredura de portas          1.900      3       ignorar o scanner interno autorizado\nlogin fora do horário        820        12      considerar escala de plantão\nconta-comprometida           2          2       [g]mantida[/]\nmacro em documento           240        23      só usuários sem exceção aprovada'],
            ['cat glossario_alertas.txt', '[g]Verdadeiro positivo[/]  alerta e era ataque\n[y]Falso positivo[/]       alerta, mas não era ataque (ruído)\n[r]Falso negativo[/]       ataque real sem alerta (o pior)\nVerdadeiro negativo  sem alerta e sem ataque']
          ]
        }
      },

      /* 6 */ {
        k: 'def', short: 'SOAR', t: 'Do alerta à ação: SOAR',
        body: [
          'Às 5h da manhã ninguém está olhando a tela. Um <b>SOAR</b> (orquestração, automação e resposta) recebe o alerta e executa um <b>playbook</b>: isola o PC pelo EDR, desativa a conta suspeita no AD, bloqueia o IP no firewall e abre um chamado.',
          'Tudo em menos de um minuto. A analista chega e encontra o incidente <b>contido</b>, com o histórico pronto para investigar e <b>validar</b> que a ação funcionou.'
        ],
        tip: ['key', 'Automatize o que é repetitivo e seguro (isolar, bloquear, coletar evidência). Decisões de impacto alto continuam com uma pessoa aprovando.'],
        cap: 'O SOAR recebe o alerta e dispara ações (verde): isola o PC, desativa a conta e bloqueia o IP.',
        chg: [['+', 'Playbook “conta comprometida”'], ['+', 'Isolamento, bloqueio e chamado automáticos']],
        cmd: 'soar execucoes --hoje',
        m: ['SIEM + SOAR', '15 minutos', '40', 'CONTIDO'],
        scene: {
          nodes: ['atk', N('fw', { bd: ['IP BLOQUEADO', 'green'] }), N('ad', { bd: ['CONTA DESATIVADA', 'green'] }), N('pc', { st: 'isolated', tag: ['isolado', 'amber'] }), 'web', 'col', 'siem', N('soar', { tag: ['playbook em 40 s', 'green'] }), 'ana'],
          links: BIZ.concat(SHIP, ATK, [['siem', 'soar', 'mgmt'], ['siem', 'ana'], ['soar', 'ad', 'mgmt'], ['soar', 'fw', 'mgmt']]),
          packets: [{ p: ['siem', 'soar'], k: 'alert', d: 1.2 }, { p: ['soar', 'ad'], k: 'rest', d: 1.6, w: 1.2 }, { p: ['soar', 'fw'], k: 'rest', d: 2, w: 1.6 }, { p: ['atk', 'fw'], k: 'bad', d: 1.4, w: 2.4, blk: true }]
        },
        term: {
          chips: ['soar execucoes --hoje'],
          cmds: [
            ['soar execucoes --hoje', 'Playbook: [c]conta-comprometida[/] · disparado por alerta #5521\n05:07:53  [g]✓[/] EDR: PC-ANA isolado da rede\n05:07:55  [g]✓[/] AD: conta adm.joao desativada\n05:07:58  [g]✓[/] firewall: 198.51.100.107 bloqueado\n05:08:01  [g]✓[/] evidências coletadas (memória e processos)\n05:08:33  [g]✓[/] chamado INC-2231 aberto para o plantão\nTempo total: [g]40 s[/]']
          ]
        }
      },

      /* 7 */ {
        k: 'con', short: 'Outras fontes', t: 'NetFlow, captura de pacotes e metadados',
        body: [
          'Logs dizem o que cada sistema anotou. Outras fontes completam o quadro. <b>NetFlow</b> registra cada conversa da rede: quem falou com quem, por qual porta, quanto tempo e <b>quantos bytes</b>, sem o conteúdo. Foi ele que mostrou 4 GB saindo do PC da Ana.',
          'A <b>captura de pacotes</b> (pcap) guarda o conteúdo completo, mas ocupa muito espaço; costuma ser usada por pouco tempo ou só em pontos críticos. E <b>metadados</b>, como cabeçalhos de e-mail e propriedades de arquivos, mostram origem, autor e datas.'
        ],
        tip: ['key', 'Na prova: “quem falou com quem e quanto” → NetFlow. “Conteúdo completo da comunicação” → captura de pacotes. “Dados sobre os dados” → metadados.'],
        cap: 'O firewall exporta NetFlow ao SIEM e mostra o volume que saiu do PC da Ana.',
        chg: [['+', 'NetFlow do firewall e dos switches'], ['+', 'Captura de pacotes nos últimos 3 dias'], ['+', 'Metadados de e-mail e arquivos']],
        cmd: 'netflow top --saida',
        m: ['+ NetFlow, pcap, metadados', '15 minutos', '40', 'normal'],
        scene: {
          nodes: [N('fw', { bd: ['NETFLOW', 'violet'] }), 'ad', 'pc', N('web', { bd: ['PCAP', 'violet'] }), 'col', N('siem', { tag: ['4 GB saindo do PC Ana', 'violet'] }), 'ana'],
          links: BIZ.concat(SHIP, [['siem', 'ana']]),
          packets: [{ p: ['fw', 'col', 'siem'], k: 'alert', d: 2 }, { p: ['web', 'col', 'siem'], k: 'alert', d: 2, w: 0.8 }]
        },
        term: {
          chips: ['netflow top --saida', 'metadados email fatura_vencida.eml'],
          cmds: [
            ['netflow top --saida', '[b]ORIGEM        DESTINO            PORTA  CONEXÕES  BYTES[/]\n[r]10.0.10.21[/]    [r]198.51.100.107[/]      443    1.204     [r]4,1 GB[/]\n10.0.10.30    142.250.79.36      443    880       310 MB\n10.0.30.10    151.101.1.69       443    402       95 MB'],
            ['metadados email fatura_vencida.eml', 'Received: from mail.aur0ra-tech.com (198.51.100.109)\nDate: Thu, 19 Nov 2026 01:58:02 +0000\nX-Mailer: [y]envio-em-massa 2.3[/]\nAnexo: fatura.pdf.exe · criado em 18/11/2026 · autor: “admin”']
          ]
        }
      },

      /* 8 */ {
        k: 'def', short: 'Retenção', t: 'Retenção, integridade e painéis',
        body: [
          'Logs viram <b>evidência</b>: na investigação, na auditoria e até na Justiça. Por isso ficam guardados pelo tempo da política (aqui, 12 meses) num <b>arquivo imutável</b>, com hash de cada lote para provar que ninguém alterou nada.',
          'Por cima, <b>painéis</b> e <b>relatórios</b>: alertas por severidade, tempo médio para detectar e para conter, fontes que pararam de enviar. Uma fonte silenciosa também é um alerta: pode ser falha ou um atacante apagando rastros.'
        ],
        tip: ['warn', 'Um dos primeiros passos de um atacante experiente é desligar ou apagar logs. Enviar tudo para fora do sistema de origem, em tempo real, protege o histórico.'],
        cap: 'O SIEM arquiva os logs de forma imutável e alimenta os painéis da analista.',
        chg: [['+', 'Retenção de 12 meses em armazenamento imutável'], ['+', 'Hash de cada lote arquivado'], ['+', 'Painel com tempo de detecção e de resposta']],
        cmd: 'siem retencao',
        m: ['retidos por 12 meses', '15 minutos', '40', 'normal'],
        scene: {
          nodes: ['fw', 'ad', 'pc', 'web', 'col', 'siem', 'soar', N('ana', { bd: ['PAINEL', 'blue'] }), N('arch', { bd: ['IMUTÁVEL', 'green'] })],
          links: BIZ.concat(SHIP, [['siem', 'ana'], ['siem', 'arch'], ['siem', 'soar', 'mgmt']]),
          packets: LOGS.concat([{ p: ['siem', 'arch'], k: 'alert', d: 1.4, w: 2.2 }])
        },
        term: {
          chips: ['siem retencao', 'siem painel --mes'],
          cmds: [
            ['siem retencao', 'Quente (busca rápida):   90 dias\nArquivo (imutável):      12 meses · bloqueio contra exclusão ativo\nIntegridade:             SHA-256 por lote diário · [g]últimos 365 lotes conferem[/]'],
            ['siem painel --mes', 'Alertas altos:                      18 (todos tratados)\nTempo médio para detectar (MTTD):   [g]14 min[/]\nTempo médio para conter (MTTR):     [g]9 min[/]\nFontes silenciosas:                 [y]1 (switch do 2º andar, desde 08:40)[/]']
          ]
        }
      },

      /* 9 */ {
        k: 'sum', short: 'Resumo', t: 'Resumo: do log ao alerta útil',
        body: [
          '<b>Fontes</b> geram logs; o <b>coletor</b> junta e normaliza, com horário via <b>NTP</b>; o <b>SIEM</b> guarda, busca e <b>correlaciona</b>; o <b>ajuste</b> separa sinal de ruído; o <b>SOAR</b> age rápido; <b>NetFlow</b>, pcap e metadados completam a visão; a <b>retenção</b> imutável preserva a evidência.',
          'O mesmo ataque que passou 21 dias escondido agora é detectado em 15 minutos e contido em menos de um.'
        ],
        tip: ['key', 'Na prova: “juntar e correlacionar logs” → SIEM; “automatizar a resposta” → SOAR; “alertas demais” → ajuste de regras; “horário inconsistente” → NTP.'],
        cap: 'Do evento solto ao alerta útil, com resposta automática e histórico preservado.',
        chg: [['+', 'Espalhado → coleta central + NTP'], ['+', 'Eventos soltos → correlação'], ['+', 'Ruído → ajuste de regras'], ['+', 'Resposta lenta → SOAR'], ['+', 'Evidência → retenção imutável']],
        cmd: 'siem resumo',
        m: ['centralizados e retidos', '15 minutos', '40', 'CONTIDO'],
        scene: {
          nodes: ['atk', 'fw', 'ad', 'pc', 'web', 'ntp', 'col', 'siem', 'soar', 'ana', 'arch'],
          links: BIZ.concat(SHIP, ATK, [['ntp', 'col', 'mgmt'], ['siem', 'ana'], ['siem', 'arch'], ['siem', 'soar', 'mgmt']]),
          packets: LOGS.concat([{ p: ['atk', 'fw'], k: 'bad', d: 1.4, w: 0.4, blk: true }, { p: ['siem', 'soar'], k: 'alert', d: 1.2, w: 2.2 }])
        },
        term: {
          chips: ['siem resumo'],
          cmds: [
            ['siem resumo', '[b]ETAPA          FERRAMENTA / CONCEITO          RESULTADO[/]\n[c]Registrar[/]      logs, NetFlow, pcap, metadados   cada fonte conta sua parte\n[c]Centralizar[/]    agente, syslog, NTP             mesmo formato, mesmo relógio\n[c]Correlacionar[/]  SIEM                            alerta em 15 min (antes: 21 dias)\n[c]Ajustar[/]        severidade, exceções            3.000 → 40 alertas/dia\n[c]Responder[/]      SOAR + playbook                 contido em 40 s\n[c]Preservar[/]      retenção imutável + hash        evidência confiável']
          ]
        }
      }
    ]
  };

  window.LESSONS[L.id] = L;
})();
