/* Cyber Visual — data/lessons/risco.js
   Lição: Ameaça, vulnerabilidade e risco.
   Monta o vocabulário peça por peça (ativo → vulnerabilidade → ameaça → risco),
   mostra o risco virando incidente, faz as contas (SLE, ARO, ALE) e termina no tratamento e no risco residual.
   Formato da cena e marcações do console: ver data/lessons/ransomware.js. */
(function () {
  const N = (id, o) => Object.assign({ id }, o || {});
  const B = (sx, sy, w, d, h, c, ic, lb) => ({ cx: (sx + sy) / 2, cy: (sy - sx) / 2, w, d, h, c, ic, lb });

  const LINKS = [['net', 'web'], ['web', 'db']];
  const ATK = [['atk', 'net', 'bad']];
  const DEF = [['net', 'waf'], ['waf', 'web'], ['web', 'db'], ['ins', 'db', 'mgmt']];
  const NORMAL = { p: ['net', 'web', 'db'], d: 2.2 };
  const NORMAL_WAF = { p: ['net', 'waf', 'web', 'db'], d: 2.6 };
  const SCAN = { p: ['atk', 'net', 'web'], k: 'bad', d: 2, w: 0.8 };
  const VULN = ['plugin 2.1 vulnerável', 'amber'];
  const PATCH = ['PATCH 2.4', 'green'];

  const L = {
    id: 'risco',
    title: 'Ameaça, vulnerabilidade e risco',
    lede: 'Ativo, ameaça, vulnerabilidade, risco: monte o vocabulário peça por peça, faça as contas que caem na prova e decida como tratar o risco.',
    min: 14, lvl: 'Iniciante',
    metrics: ['Ameaça', 'Vulnerabilidade', 'Risco', 'Perda anual (ALE)'],
    legend: [['ok', 'tráfego'], ['bad', 'ataque'], ['alert', 'gestão de risco']],

    pos: {
      atk: B(-18, -3,  2.2, 2.2, 38, 'red',    'hood',   'Grupo criminoso'),
      net: B(-22,  1,  2.4, 2.4, 28, 'slate',  'cloud',  'Internet'),
      waf: B(-12,  0,  2,   2,   36, 'green',  'shield', 'WAF'),
      web: B(-4,   0,  2.4, 2.4, 46, 'blue',   'server', 'Site da loja'),
      db:  B(4,    0,  2.6, 2.6, 52, 'blue',   'db',     'Dados de clientes'),
      ins: B(14,  -6,  2.2, 2.2, 32, 'amber',  'doc',    'Seguro cibernético'),
      mgr: B(7,   10,  2.2, 2.2, 32, 'violet', 'user',   'Dona do risco')
    },
    zones: [
      { id: 'inet', lb: 'INTERNET',   c: 'red',    ids: ['atk', 'net'] },
      { id: 'loja', lb: 'AURORA TECH', c: 'blue',  ids: ['web', 'db'] },
      { id: 'terc', lb: 'TERCEIROS',  c: 'violet', ids: ['ins'], pad: 1.7 },
      { id: 'gov',  lb: 'GESTÃO',     c: 'green',  ids: ['mgr'] }
    ],

    learn: [
      { t: 'Diferenciar ativo, ameaça, vulnerabilidade e risco', at: 2 },
      { t: 'Classificar um risco com a matriz probabilidade × impacto', at: 3 },
      { t: 'Calcular SLE e ALE', at: 5 },
      { t: 'Escolher entre mitigar, transferir, evitar e aceitar', at: 6 },
      { t: 'Registrar o risco residual com um dono', at: 7 }
    ],

    exam: {
      items: [
        'A <b>ameaça</b> é quem ou o que pode causar dano, e a <b>vulnerabilidade</b> é a fraqueza. O <b>risco</b> é a chance de a ameaça explorar a vulnerabilidade, multiplicada pelo impacto no ativo.',
        'As contas que caem são <b>SLE = AV × EF</b> e <b>ALE = SLE × ARO</b>. A SLE é a perda esperada em uma ocorrência, o AV é o valor do ativo e o EF é o fator de exposição, ou seja, a fração do valor que se perde. A ALE é a perda anual esperada, e a ARO é quantas vezes por ano o evento acontece, normalmente com números redondos.',
        'Há quatro formas de tratar um risco: <b>mitigar</b> (com controles), <b>transferir</b> (com seguro ou terceirização), <b>evitar</b> (parando a atividade) e <b>aceitar</b> (com uma decisão documentada). Ignorar o risco não é tratamento.',
        'O <b>risco inerente</b> é o risco antes dos controles, e o <b>risco residual</b> é o que sobra depois deles. O dono do risco decide se o residual cabe no <b>apetite de risco</b> da empresa.',
        'Os atores de ameaça que caem são crime organizado, hacktivista, estado-nação, ameaça interna, atacante sem habilidade e shadow IT (tecnologia usada sem aprovação da empresa). O que muda entre eles é a motivação e os recursos.'
      ],
      terms: ['Ativo', 'Ameaça', 'Vulnerabilidade', 'Exploit', 'Risco', 'Probabilidade × impacto', 'CVSS', 'SLE / ARO / ALE', 'Mitigar', 'Transferir', 'Evitar', 'Aceitar', 'Risco residual', 'Apetite de risco', 'Registro de riscos']
    },

    termAll: [
      ['whoami', 'analista — time de riscos da Aurora Tech'],
      ['date', 'qua 02 dez 2026 16:02:44 -03']
    ],

    steps: [
      /* 1 */ {
        k: 'con', short: 'Ativo', t: 'Ativo: o que tem valor',
        body: [
          'Antes de falar em ataque, a pergunta é: <b>o que vale a pena proteger?</b> Isso é um <b>ativo</b>. Na Aurora Tech, o mais valioso é o banco com os dados de 50 mil clientes.',
          'Todo ativo tem um <b>dono</b> (quem responde por ele), um <b>valor</b> e uma <b>classificação</b> (público, interno, confidencial). Sem isso, não dá para saber quanto investir em proteção.'
        ],
        tip: ['key', 'Ativo não é só equipamento: dados, sistemas, pessoas, reputação e até processos são ativos.'],
        cap: 'Clientes acessam o site, que consulta o banco de dados: o ativo principal desta lição.',
        m: ['—', '—', 'Baixo', '—'],
        scene: { nodes: ['net', 'web', N('db', { tag: ['ATIVO · R$ 2 mi', 'green'] })], links: LINKS, packets: [NORMAL] },
        term: {
          chips: ['cat inventario_ativos.csv'],
          cmds: [
            ['cat inventario_ativos.csv', '[b]ATIVO               DONO                VALOR          CLASSIFICAÇÃO[/]\nDados de clientes   Diretoria comercial [c]R$ 2.000.000[/]   [r]Confidencial[/]\nSite da loja        TI                  R$ 300.000     Interno\nCatálogo público    Marketing           R$ 20.000      Público\n[d]O valor considera multas da LGPD, perda de vendas e custo de resposta.[/]']
          ]
        }
      },

      /* 2 */ {
        k: 'con', short: 'Vulnerabilidade', t: 'Vulnerabilidade: a porta destrancada',
        body: [
          'Um scanner encontra no site um <b>plugin de pagamentos desatualizado</b> (versão 2.1). Ele tem uma falha conhecida que permite injeção de SQL sem login.',
          'Isso é uma <b>vulnerabilidade</b>: uma fraqueza que pode ser explorada. A gravidade vem do <b>CVSS</b>, uma nota de 0 a 10. Esta é 9,8, crítica.'
        ],
        tip: ['warn', 'Vulnerabilidade sozinha ainda não é incidente. Mas, num site aberto para a internet, alguém vai procurar por ela.'],
        cap: 'O site continua funcionando normalmente, mas tem uma fraqueza conhecida.',
        chg: [['!', 'Plugin de pagamentos 2.1 com falha crítica']],
        cmd: 'vuln-scan loja.aurora-tech.com',
        m: ['—', 'ABERTA', 'Médio', '—'],
        scene: { nodes: ['net', N('web', { tag: VULN }), 'db'], links: LINKS, packets: [NORMAL] },
        term: {
          chips: ['nmap -sV loja.aurora-tech.com', 'vuln-scan loja.aurora-tech.com'],
          cmds: [
            ['nmap -sv loja.aurora-tech.com', 'PORT    STATE SERVICE  VERSION\n80/tcp  open  http     nginx 1.24 (redireciona para 443)\n443/tcp open  https    nginx 1.24\n[d]O nmap mostra o que está exposto. Para achar falhas, é preciso um scanner de vulnerabilidades.[/]'],
            ['vuln-scan loja.aurora-tech.com', '[b]COMPONENTE              SEVERIDADE  CVSS  PROBLEMA[/]\nplugin-pagamentos 2.1   [r]CRÍTICA[/]     9.8   injeção de SQL sem autenticação\nnginx 1.24              [g]ok[/]          —     —\nCorreção: atualizar plugin-pagamentos para [g]2.4[/]\n[d](falha fictícia, criada para esta lição)[/]']
          ]
        }
      },

      /* 3 */ {
        k: 'con', short: 'Ameaça', t: 'Ameaça: quem pode explorar',
        body: [
          'Um grupo criminoso varre a internet atrás de lojas com esse plugin. Ele é a <b>ameaça</b>: alguém (ou algo) com motivação e capacidade de causar dano. A motivação aqui é dinheiro.',
          'Ameaças nem sempre são pessoas de fora: podem ser um funcionário, um erro humano ou uma enchente no datacenter. O caminho que elas usam é o <b>vetor</b>, aqui o próprio site.'
        ],
        tip: ['key', 'Junte as peças: <b>ameaça</b> + <b>vulnerabilidade</b> + <b>ativo</b> de valor = <b>risco</b>. Tire qualquer uma e o risco cai.'],
        cap: 'O grupo criminoso faz varreduras (vermelho) procurando o plugin vulnerável.',
        chg: [['+', 'Grupo criminoso varrendo lojas']],
        cmd: 'threat-intel plugin-pagamentos',
        m: ['ATIVA', 'ABERTA', 'Alto', '—'],
        scene: {
          nodes: [N('atk', { tag: ['motivação: dinheiro', 'red'] }), 'net', N('web', { tag: VULN }), 'db'],
          links: LINKS.concat(ATK), packets: [NORMAL, SCAN]
        },
        term: {
          chips: ['threat-intel plugin-pagamentos', 'cat atores.txt'],
          cmds: [
            ['threat-intel plugin-pagamentos', '[y]ALERTA[/] de inteligência de ameaças (feed do setor de varejo)\nExploração em massa de plugin-pagamentos < 2.4 desde 28/11\nIPs de varredura: 203.0.113.32/27, 192.0.2.128/25\n[d]Inteligência de ameaças ajuda a saber se a vulnerabilidade já está sendo usada de verdade.[/]'],
            ['cat atores.txt', '[b]ATOR                    MOTIVAÇÃO               RECURSOS[/]\nCrime organizado        dinheiro                [y]altos[/]\nEstado-nação            espionagem, sabotagem   [r]muito altos[/]\nHacktivista             ideologia               médios\nAmeaça interna          vingança, dinheiro      [y]acesso de dentro[/]\nAtacante sem habilidade curiosidade, fama       baixos\nShadow IT               conveniência            [d]não intencional[/]']
          ]
        }
      },

      /* 4 */ {
        k: 'con', short: 'Matriz', t: 'Risco = probabilidade × impacto',
        body: [
          'O risco junta duas perguntas: <b>qual a chance</b> de acontecer e <b>quanto dói</b> se acontecer. Uma matriz de 5 × 5 transforma isso numa nota.',
          'Exploração ativa e falha crítica: probabilidade <b>3 (possível)</b>. Vazamento de 50 mil cadastros: impacto <b>5 (severo)</b>. Resultado: 15, risco <b>alto</b>. Essa é a análise <b>qualitativa</b>.'
        ],
        tip: ['key', 'Antes de qualquer controle, esse é o <b>risco inerente</b>. Guarde o número: no fim, vamos comparar com o risco residual.'],
        cap: 'Ameaça ativa + falha aberta + ativo valioso: o risco sobe para alto.',
        cmd: 'risco matriz',
        m: ['ATIVA', 'ABERTA', 'Alto', '?'],
        scene: {
          nodes: [N('atk', { tag: ['motivação: dinheiro', 'red'] }), 'net', N('web', { tag: VULN }), N('db', { tag: ['risco ALTO', 'red'] })],
          links: LINKS.concat(ATK), packets: [NORMAL, SCAN]
        },
        term: {
          chips: ['risco matriz'],
          cmds: [
            ['risco matriz', '              IMPACTO →  1    2    3    4    5\nPROBABILIDADE   5        [y]·[/]    [y]·[/]    [r]·[/]    [r]·[/]    [r]·[/]\n                4        [g]·[/]    [y]·[/]    [y]·[/]    [r]·[/]    [r]·[/]\n                3        [g]·[/]    [y]·[/]    [y]·[/]    [y]·[/]   [r][X][/]\n                2        [g]·[/]    [g]·[/]    [y]·[/]    [y]·[/]    [y]·[/]\n                1        [g]·[/]    [g]·[/]    [g]·[/]    [g]·[/]    [y]·[/]\n\nProbabilidade 3 × impacto 5 = [r]15 → ALTO[/]\n[d]1–4 baixo · 5–9 médio · 10–15 alto · 16–25 crítico (a escala varia por empresa)[/]']
          ]
        }
      },

      /* 5 */ {
        k: 'imp', short: 'Incidente', t: 'Quando o risco vira incidente',
        body: [
          'O grupo encontra a loja e explora a falha: com uma injeção de SQL pelo plugin, lê a tabela de clientes inteira e copia tudo para fora.',
          'Risco era <b>possibilidade</b>; agora é <b>incidente</b>. Vêm a notificação à ANPD e aos titulares exigida pela LGPD, a investigação, o atendimento aos clientes e o estrago na reputação.'
        ],
        tip: ['warn', 'O <b>exploit</b> é o código ou técnica que aproveita a vulnerabilidade. Falha conhecida com exploit público é prioridade máxima de correção.'],
        cap: 'A falha é explorada e os dados dos clientes saem da empresa (exfiltração).',
        chg: [['!', 'Injeção de SQL pelo plugin'], ['!', '50 mil cadastros copiados']],
        cmd: 'grep "UNION SELECT" access.log',
        m: ['ATIVA', 'EXPLORADA', 'Crítico', '—'],
        scene: {
          nodes: ['atk', 'net', N('web', { st: 'infected', tag: ['explorado', 'red'] }), N('db', { st: 'infected', tag: ['dados vazados', 'red'] })],
          links: [['net', 'web', 'bad'], ['web', 'db', 'bad']].concat(ATK),
          packets: [{ p: ['atk', 'net', 'web', 'db'], k: 'bad', d: 2.4 }, { p: ['db', 'web', 'net', 'atk'], k: 'bad', d: 2.4, w: 1.4 }]
        },
        term: {
          chips: ['grep "UNION SELECT" access.log', 'tail -n 2 firewall.log'],
          cmds: [
            ['grep "union select" access.log', '02:14:51 203.0.113.45 GET /pagamentos/status?id=1[r]%20UNION%20SELECT%20nome,email,cpf%20FROM%20clientes--[/]  200  18.2 MB\n02:15:03 203.0.113.45 GET /pagamentos/status?id=1[r]%20UNION%20SELECT%20...[/]  200  21.7 MB\n[d]Respostas de 20 MB numa rota que devolve poucos bytes: sinal claro de exfiltração.[/]'],
            ['tail -n 2 firewall.log', '02:15:40 ALLOW 10.0.2.20 → 203.0.113.45:443  [r]2.1 GB enviados[/]\n02:16:02 ALLOW 10.0.2.20 → 203.0.113.45:443  [r]1.4 GB enviados[/]']
          ]
        }
      },

      /* 6 */ {
        k: 'con', short: 'SLE / ALE', t: 'Quanto custa? SLE, ARO e ALE',
        body: [
          'A análise <b>quantitativa</b> põe o risco em reais. O ativo vale <b>AV</b> = R$ 2 milhões e um vazamento destrói 40% desse valor (<b>EF</b>, fator de exposição). Uma ocorrência custa <b>SLE = AV × EF</b> = R$ 800 mil.',
          'Sem correção, espera-se um incidente assim a cada dois anos: <b>ARO</b> = 0,5. A perda esperada por ano é <b>ALE = SLE × ARO</b> = R$ 400 mil. É esse número que justifica (ou não) o investimento em controles.'
        ],
        tip: ['key', 'Decore as siglas em inglês: <b>A</b>sset <b>V</b>alue, <b>E</b>xposure <b>F</b>actor, <b>S</b>ingle <b>L</b>oss <b>E</b>xpectancy, <b>A</b>nnualized <b>R</b>ate of <b>O</b>ccurrence, <b>A</b>nnualized <b>L</b>oss <b>E</b>xpectancy.'],
        cap: 'Cada incidente como este custa R$ 800 mil; por ano, a perda esperada é de R$ 400 mil.',
        cmd: 'risco calc --av 2000000 --ef 0.4 --aro 0.5',
        m: ['ATIVA', 'ABERTA', 'Alto', 'R$ 400 mil'],
        scene: {
          nodes: ['atk', 'net', N('web', { tag: VULN }), N('db', { tag: ['SLE R$ 800 mil', 'red'] })],
          links: LINKS.concat(ATK), packets: [NORMAL, SCAN]
        },
        term: {
          chips: ['risco calc --av 2000000 --ef 0.4 --aro 0.5'],
          cmds: [
            ['risco calc --av 2000000 --ef 0.4 --aro 0.5', 'AV  (valor do ativo)          R$ 2.000.000\nEF  (fator de exposição)      40%\n[c]SLE = AV × EF[/]                 [y]R$ 800.000[/]  por ocorrência\nARO (ocorrências por ano)     0,5  (uma a cada 2 anos)\n[c]ALE = SLE × ARO[/]               [r]R$ 400.000[/]  por ano']
          ]
        }
      },

      /* 7 */ {
        k: 'def', short: 'Tratamento', t: 'Tratar o risco: as 4 saídas',
        body: [
          'A empresa pode <b>mitigar</b> (corrigir o plugin e pôr um WAF na frente), <b>transferir</b> parte do prejuízo (seguro cibernético), <b>evitar</b> (tirar o recurso do ar) ou <b>aceitar</b> (decisão consciente e documentada).',
          'A Aurora Tech combina duas: mitiga com o patch 2.4 e um <b>WAF</b>, que barra a injeção de SQL antes de chegar ao site, e transfere parte do impacto com um seguro.'
        ],
        tip: ['warn', 'Transferir o risco passa o <b>custo</b> para outro, não a <b>responsabilidade</b>. Perante a LGPD e os clientes, a empresa continua respondendo pelo vazamento.'],
        cap: 'O WAF bloqueia a tentativa de exploração; o plugin já está corrigido e há um seguro cobrindo parte do impacto.',
        chg: [['+', 'Plugin atualizado para 2.4 (mitigar)'], ['+', 'WAF na frente do site (mitigar)'], ['+', 'Seguro cibernético (transferir)']],
        cmd: 'risco tratar --listar',
        m: ['ATIVA', 'CORRIGIDA', 'Baixo', 'R$ 40 mil'],
        scene: {
          nodes: ['atk', 'net', N('waf', { tag: ['BLOQUEADO', 'green'] }), N('web', { bd: PATCH }), 'db', N('ins', { tag: ['transferir', 'amber'] })],
          links: DEF.concat(ATK),
          packets: [NORMAL_WAF, { p: ['atk', 'net', 'waf'], k: 'bad', d: 2, w: 0.8, blk: true }]
        },
        term: {
          chips: ['risco tratar --listar', 'vuln-scan loja.aurora-tech.com'],
          cmds: [
            ['risco tratar --listar', '[b]OPÇÃO       O QUE É                                 NESTE CASO[/]\n[g]Mitigar[/]     reduzir probabilidade ou impacto        patch 2.4 + WAF\n[y]Transferir[/]  passar o custo para terceiros           seguro cibernético\n[c]Evitar[/]      deixar de fazer a atividade             tirar o plugin do ar (descartado)\n[v]Aceitar[/]     conviver com o risco, por escrito       o residual, no próximo passo'],
            ['vuln-scan loja.aurora-tech.com', '[b]COMPONENTE              SEVERIDADE  CVSS  PROBLEMA[/]\nplugin-pagamentos 2.4   [g]ok[/]          —     —\nnginx 1.24              [g]ok[/]          —     —\n[g]Nenhuma vulnerabilidade conhecida encontrada.[/]']
          ]
        }
      },

      /* 8 */ {
        k: 'def', short: 'Residual', t: 'Risco residual e registro de riscos',
        body: [
          'Mesmo com os controles, sobra um <b>risco residual</b>: pode surgir uma falha nova amanhã. Com a probabilidade menor, o ARO cai para 0,05 (uma vez a cada 20 anos) e o ALE para R$ 40 mil por ano.',
          'A <b>dona do risco</b>, a diretora comercial, compara com o <b>apetite de risco</b> da empresa e aceita o residual por escrito. Tudo fica no <b>registro de riscos</b>, revisado a cada trimestre.'
        ],
        tip: ['key', 'Controle bom custa menos do que evita: aqui, R$ 60 mil por ano para cortar a perda esperada de R$ 400 mil para R$ 40 mil.'],
        cap: 'A dona do risco aceita formalmente o risco residual, que fica registrado e monitorado.',
        chg: [['+', 'Risco residual calculado'], ['+', 'Aceite formal da dona do risco'], ['~', 'Revisão trimestral no registro']],
        cmd: 'cat registro_riscos.csv',
        m: ['ATIVA', 'CORRIGIDA', 'Baixo', 'R$ 40 mil'],
        scene: {
          nodes: ['atk', 'net', 'waf', N('web', { bd: PATCH }), N('db', { tag: ['risco BAIXO', 'green'] }), 'ins', N('mgr', { bd: ['ACEITE', 'green'] })],
          links: DEF.concat(ATK, [['mgr', 'db', 'mgmt']]),
          packets: [NORMAL_WAF, { p: ['mgr', 'db'], k: 'alert', d: 1.4, w: 0.6 }]
        },
        term: {
          chips: ['cat registro_riscos.csv', 'risco calc --av 2000000 --ef 0.4 --aro 0.05'],
          cmds: [
            ['cat registro_riscos.csv', '[b]ID     RISCO                         INERENTE  TRATAMENTO              RESIDUAL  DONO[/]\nR-014  Vazamento de dados de clientes [r]Alto 15[/]   mitigar + transferir    [g]Baixo 4[/]   Dir. comercial\n       Aceite: [g]sim[/] (02/12/2026) · próxima revisão: 02/03/2027'],
            ['risco calc --av 2000000 --ef 0.4 --aro 0.05', 'SLE = AV × EF      [y]R$ 800.000[/]\nARO                0,05 (uma a cada 20 anos)\nALE = SLE × ARO    [g]R$ 40.000[/] por ano\n\nRedução da perda esperada: R$ 400.000 → R$ 40.000  [g](−R$ 360.000/ano)[/]\nCusto dos controles:        [c]R$ 60.000/ano[/]  → compensa']
          ]
        }
      },

      /* 9 */ {
        k: 'sum', short: 'Resumo', t: 'Resumo: do ativo ao risco residual',
        body: [
          'Um <b>ativo</b> tem valor. Uma <b>vulnerabilidade</b> é a fraqueza nele. Uma <b>ameaça</b> pode explorá-la. O <b>risco</b> combina probabilidade e impacto; quando acontece, vira <b>incidente</b>.',
          'Mede-se o risco de forma qualitativa (matriz) ou quantitativa (SLE, ARO, ALE), escolhe-se o tratamento e o que sobra, o <b>residual</b>, é aceito por um dono e acompanhado no registro.'
        ],
        tip: ['key', 'Pergunta típica da prova: “a empresa contratou um seguro”. Resposta: <b>transferência</b> de risco.'],
        cap: 'Ativo protegido por correção, WAF e seguro; o risco que sobra tem dono e está registrado.',
        chg: [['+', 'Ativo → inventário e dono'], ['+', 'Vulnerabilidade → varredura e patch'], ['+', 'Ameaça → inteligência e WAF'], ['+', 'Risco → matriz, ALE e registro']],
        cmd: 'risco resumo',
        m: ['ATIVA', 'CORRIGIDA', 'Baixo', 'R$ 40 mil'],
        scene: {
          nodes: ['atk', 'net', N('waf', { tag: ['BLOQUEADO', 'green'] }), N('web', { bd: PATCH }), 'db', 'ins', 'mgr'],
          links: DEF.concat(ATK, [['mgr', 'db', 'mgmt']]),
          packets: [NORMAL_WAF, { p: ['atk', 'net', 'waf'], k: 'bad', d: 2, w: 1.2, blk: true }]
        },
        term: {
          chips: ['risco resumo'],
          cmds: [
            ['risco resumo', '[b]CONCEITO          NESTA LIÇÃO[/]\n[c]Ativo[/]             dados de 50 mil clientes (R$ 2 mi)\n[c]Vulnerabilidade[/]   plugin-pagamentos 2.1, CVSS 9,8\n[c]Ameaça[/]            grupo criminoso, motivação financeira\n[c]Risco inerente[/]    3 × 5 = 15 (alto) · ALE R$ 400 mil\n[c]Tratamento[/]        mitigar (patch + WAF) + transferir (seguro)\n[c]Risco residual[/]    baixo · ALE R$ 40 mil · aceito pela dona']
          ]
        }
      }
    ]
  };

  window.LESSONS[L.id] = L;
})();
