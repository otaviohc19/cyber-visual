/* Cyber Visual — data/lessons/grc.js
   Lição: Gestão de riscos e BIA (continuidade do negócio).
   Processos críticos → BIA (MTD) → RTO e RPO → datacenter alagado → failover para site morno
   → MTBF, MTTR e testes do plano → risco de fornecedor → apetite, tolerância, registro e KRIs.
   Complementa a lição "risco" (módulo 01), que cobre SLE/ALE e tratamento.
   Formato da cena e marcações do console: ver data/lessons/ransomware.js. */
(function () {
  const N = (id, o) => Object.assign({ id }, o || {});
  const B = (sx, sy, w, d, h, c, ic, lb) => ({ cx: (sx + sy) / 2, cy: (sy - sx) / 2, w, d, h, c, ic, lb });

  const BASE = ['vendas', 'pag', 'folha', 'app', 'db', 'gw', 'saas'];
  const LINKS = [['vendas', 'app'], ['pag', 'app'], ['folha', 'saas'], ['app', 'db'], ['app', 'gw']];
  const DR = [['db', 'db2', 'mgmt'], ['app2', 'db2']];
  const NORMAL = [{ p: ['vendas', 'app', 'db'], d: 2 }, { p: ['pag', 'app', 'gw'], d: 2, w: 0.9 }, { p: ['folha', 'saas'], d: 1.6, w: 1.8 }];
  const REPL = { p: ['db', 'db2'], k: 'alert', d: 1.6, w: 0.4 };

  const L = {
    id: 'grc',
    title: 'Gestão de riscos e BIA',
    lede: 'Quanto custa cada hora parada? Descubra os processos que mantêm a empresa viva, defina RTO e RPO, sobreviva a um desastre no datacenter e controle o risco que vem dos fornecedores.',
    min: 15, lvl: 'Iniciante',
    metrics: ['Processo em foco', 'RTO / RPO', 'Parado há', 'Situação'],
    legend: [['ok', 'operação normal'], ['bad', 'falha / interrupção'], ['alert', 'replicação / gestão'], ['rest', 'retomada']],

    pos: {
      vendas: B(-24, -6,  2.2, 2.2, 32, 'blue',   'server', 'Vendas online'),
      pag:    B(-20,  2,  2.2, 2.2, 32, 'blue',   'bank',   'Pagamentos'),
      folha:  B(-16, 10,  2.2, 2.2, 32, 'blue',   'user',   'Folha de pagamento'),
      app:    B(-6,  -6,  2.4, 2.4, 46, 'slate',  'server', 'Aplicação'),
      db:     B(-2, -12,  2.4, 2.4, 50, 'slate',  'db',     'Banco de dados'),
      app2:   B(8,   -2,  2.4, 2.4, 46, 'green',  'server', 'Aplicação (reserva)'),
      db2:    B(12,  -8,  2.4, 2.4, 50, 'green',  'db',     'Banco (réplica)'),
      gw:     B(10,  14,  2.2, 2.2, 36, 'amber',  'bank',   'Gateway de pagamento'),
      saas:   B(16,  16,  2.2, 2.2, 34, 'amber',  'doc',    'Folha (SaaS)'),
      mgr:    B(12, -22,  2,   2,   30, 'violet', 'user',   'Comitê de riscos'),
      reg:    B(18, -20,  2,   2,   30, 'violet', 'doc',    'Registro de riscos')
    },
    zones: [
      { id: 'neg', lb: 'PROCESSOS DO NEGÓCIO',   c: 'blue',   ids: ['vendas', 'pag', 'folha'] },
      { id: 'dc',  lb: 'DATACENTER PRINCIPAL',   c: 'blue',   ids: ['app', 'db'], lx: 3 },
      { id: 'for', lb: 'FORNECEDORES',           c: 'amber',  ids: ['gw', 'saas'], lx: 3.4 },
      { id: 'dr',  lb: 'CONTINGÊNCIA',           c: 'green',  ids: ['app2', 'db2'], pad: 1.6 },
      { id: 'gov', lb: 'GOVERNANÇA',             c: 'violet', ids: ['mgr', 'reg'] }
    ],

    learn: [
      { t: 'Mapear processos críticos e suas dependências', at: 0 },
      { t: 'Fazer uma BIA e definir o MTD', at: 1 },
      { t: 'Diferenciar RTO e RPO', at: 2 },
      { t: 'Escolher entre site quente, morno e frio', at: 4 },
      { t: 'Usar MTBF, MTTR e testes do plano', at: 5 },
      { t: 'Gerenciar o risco de fornecedores', at: 6 },
      { t: 'Separar apetite e tolerância e usar KRIs', at: 7 }
    ],

    exam: {
      items: [
        'A <b>BIA</b> (análise de impacto no negócio) identifica os processos críticos e quanto custa cada um ficar parado. Ela define o <b>MTD</b> (tempo máximo tolerável de parada), o <b>RTO</b> (meta de tempo para voltar a funcionar) e o <b>RPO</b> (quanto dado se pode perder). O RTO precisa ser menor que o MTD.',
        'O <b>MTBF</b> (tempo médio entre falhas) mede a confiabilidade. O <b>MTTR</b> (tempo médio para reparar) mede a rapidez da recuperação.',
        'O site de contingência <b>quente</b> está pronto e volta em minutos ou horas, mas é caro. O <b>morno</b> está parcialmente pronto e volta em horas ou dias, e o <b>frio</b> tem só espaço e energia, voltando em dias ou semanas.',
        'A <b>dispersão geográfica</b> coloca o site de contingência longe do principal, para que o mesmo desastre não atinja os dois.',
        'Na gestão de terceiros, você avalia o fornecedor, monitora continuamente e garante o <b>direito de auditoria</b>. Os acordos que caem são o <b>SLA</b> (acordo de nível de serviço), o <b>MSA</b> (contrato-mestre de serviços), o <b>MOU</b> (memorando de entendimento), o <b>NDA</b> (acordo de confidencialidade) e o <b>BPA</b> (acordo de parceria comercial).',
        'O <b>apetite</b> de risco é quanto risco a empresa aceita correr para atingir seus objetivos, e pode ser expansionista, neutro ou conservador. A <b>tolerância</b> é o desvio aceitável em torno desse apetite, e os <b>KRIs</b> (indicadores-chave de risco) avisam quando o limite está se aproximando.',
        'Para escolher um fornecedor, você pode usar <b>RFI</b> (pedido de informação), <b>RFP</b> (pedido de proposta), <b>RFQ</b> (pedido de cotação) e <b>EOI</b> (manifestação de interesse). Antes de fechar, faça a <b>due diligence</b> (investigação prévia) e verifique se há <b>conflito de interesse</b>.',
        'Nos contratos aparecem o <b>SOW</b> (declaração do escopo do trabalho), o <b>SLO</b> (meta de nível de serviço) e o <b>MOA</b> (memorando de acordo). Fique atento também ao risco de <b>aprisionamento</b> ao fornecedor (<i>vendor lock-in</i>).',
        'Para garantir energia, use <b>nobreak</b> (UPS), fonte redundante, <b>gerador</b> e protetor contra surtos.'
      ],
      terms: ['BIA', 'Processo crítico', 'MTD', 'RTO', 'RPO', 'MTBF', 'MTTR', 'Site quente', 'Site morno', 'Site frio', 'Dispersão geográfica', 'Failover', 'Tabletop', 'Processamento paralelo', 'SLA', 'MSA', 'NDA', 'Direito de auditoria', 'Apetite de risco', 'Tolerância', 'KRI', 'RFI', 'RFP', 'RFQ', 'EOI', 'Conflito de interesse', 'SOW', 'SLO', 'MOA', 'Vendor lock-in', 'Nobreak (UPS)', 'Gerador']
    },

    termAll: [
      ['whoami', 'analista — continuidade e riscos da Aurora Tech'],
      ['date', 'seg 14 dez 2026 10:00:00 -03']
    ],

    steps: [
      /* 1 */ {
        k: 'con', short: 'Processos', t: 'O que mantém a empresa viva',
        body: [
          'Continuidade começa pelo negócio, não pela tecnologia. A pergunta é: <b>quais processos</b>, se pararem, machucam a empresa? Na Aurora Tech: vendas online, recebimento de pagamentos e folha de pagamento.',
          'Cada processo depende de sistemas: vendas usa a aplicação e o banco do datacenter; pagamentos também usam um <b>gateway</b> de um fornecedor; a folha roda num SaaS. Mapear essas <b>dependências</b> mostra onde uma falha derruba o quê.'
        ],
        tip: ['key', 'Comece pelos processos e desça até os sistemas. Fazer o contrário costuma proteger muito bem algo que não importa tanto.'],
        cap: 'Três processos do negócio e os sistemas e fornecedores de que cada um depende.',
        m: ['vendas online', '?', '—', 'normal'],
        scene: { nodes: BASE, links: LINKS, packets: NORMAL },
        term: {
          chips: ['processos listar'],
          cmds: [
            ['processos listar', '[b]PROCESSO            DONO            DEPENDE DE[/]\nVendas online       Dir. comercial  aplicação, banco de dados, gateway\nPagamentos          Dir. financeira aplicação, gateway de pagamento\nFolha de pagamento  RH              Folha (SaaS)\n[d]Cada dependência é um ponto onde algo pode parar o processo.[/]']
          ]
        }
      },

      /* 2 */ {
        k: 'con', short: 'BIA', t: 'BIA: quanto custa cada hora parada',
        body: [
          'A <b>análise de impacto no negócio</b> (BIA) entrevista os donos de cada processo: quanto se perde por hora parada, em dinheiro, multas, clientes e reputação? Até quando dá para aguentar?',
          'A resposta da última pergunta é o <b>MTD</b>, o tempo máximo tolerável de parada. Vendas online perdem R$ 40 mil por hora e aguentam no máximo 8 horas. Pagamentos podem esperar 24 horas antes das multas. A folha aguenta 3 dias.'
        ],
        tip: ['key', 'A BIA não decide controles: ela mostra <b>o que é mais importante</b> e <b>quanto vale proteger</b>. É a base para escolher RTO, RPO e o tipo de contingência.'],
        cap: 'Cada processo ganha o seu custo de parada e o seu tempo máximo tolerável.',
        chg: [['+', 'Impacto por hora de cada processo'], ['+', 'MTD definido com os donos']],
        cmd: 'bia resultado',
        m: ['vendas online', '?', '—', 'normal'],
        scene: {
          nodes: [N('vendas', { tag: ['R$ 40 mil/h · MTD 8 h', 'red'] }), N('pag', { tag: ['MTD 24 h', 'amber'] }), N('folha', { tag: ['MTD 3 dias', 'green'] }), 'app', 'db', 'gw', 'saas'],
          links: LINKS, packets: NORMAL
        },
        term: {
          chips: ['bia resultado'],
          cmds: [
            ['bia resultado', '[b]PROCESSO            IMPACTO POR HORA          MTD[/]\nVendas online       [r]R$ 40 mil + clientes[/]      [r]8 horas[/]\nPagamentos          multas após 24 h          [y]24 horas[/]\nFolha de pagamento  baixo até o dia do crédito [g]3 dias[/]\n[d]MTD = tempo máximo que o negócio aguenta parado.[/]']
          ]
        }
      },

      /* 3 */ {
        k: 'con', short: 'RTO / RPO', t: 'RTO e RPO: a meta de volta e a perda aceitável',
        body: [
          'Do MTD saem duas metas técnicas. <b>RTO</b>: em quanto tempo o sistema precisa voltar. Para vendas, 4 horas, com folga dentro do MTD de 8. <b>RPO</b>: quanto dado se pode perder, medido em tempo. Para vendas, no máximo 1 hora de pedidos.',
          'Para cumprir o RPO de 1 hora, o banco passa a ser <b>replicado</b> continuamente para um segundo datacenter, a 400 km de distância. Para cumprir o RTO de 4 horas, esse local precisa ter servidores prontos para assumir.'
        ],
        tip: ['key', 'Atalho: <b>RTO</b> olha para a frente (quanto tempo até voltar); <b>RPO</b> olha para trás (até que ponto no passado os dados estão salvos).'],
        cap: 'O banco é copiado continuamente (violeta) para o site de contingência.',
        chg: [['+', 'RTO de 4 h e RPO de 1 h para vendas'], ['+', 'Réplica do banco em outro datacenter']],
        cmd: 'replicacao status',
        m: ['vendas online', '4 h / 1 h', '—', 'normal'],
        scene: {
          nodes: ['vendas', 'pag', 'folha', N('app', { bd: ['RTO 4 h', 'blue'] }), N('db', { bd: ['RPO 1 h', 'blue'] }), 'db2', 'gw', 'saas'],
          links: LINKS.concat([['db', 'db2', 'mgmt']]),
          packets: NORMAL.concat([REPL])
        },
        term: {
          chips: ['replicacao status', 'cat metas_continuidade.md'],
          cmds: [
            ['replicacao status', 'origem:   db01 (datacenter principal, São Paulo)\ndestino:  db02 (site de contingência, 400 km)\natraso:   [g]12 minutos[/] (meta: até 60)\núltimo snapshot completo: hoje 06:00'],
            ['cat metas_continuidade.md', '[b]PROCESSO       MTD     RTO     RPO[/]\nVendas online  8 h     [c]4 h[/]     [c]1 h[/]\nPagamentos     24 h    12 h    1 h\nFolha          3 dias  2 dias  24 h\n[d]Regra: RTO sempre menor que o MTD.[/]']
          ]
        }
      },

      /* 4 */ {
        k: 'imp', short: 'Desastre', t: 'O datacenter alagou',
        body: [
          'Uma tempestade alaga o subsolo do prédio do datacenter principal. Energia cortada, servidores desligados. Vendas e pagamentos param ao mesmo tempo.',
          'Não é um ataque, mas é um incidente de <b>disponibilidade</b>, e o relógio começou a contar: o RTO de vendas é 4 horas. O <b>plano de continuidade</b> (e o de recuperação de desastres, mais técnico) é acionado.'
        ],
        tip: ['warn', 'Desastres naturais, falta de energia, incêndio e erro humano derrubam mais operações do que hackers. O plano precisa cobrir todos.'],
        cap: 'O datacenter principal cai e leva junto vendas e pagamentos.',
        chg: [['!', 'Datacenter principal sem energia'], ['!', 'Vendas e pagamentos parados']],
        cmd: 'monitor status',
        m: ['vendas online', '4 h / 1 h', '1 h 20 min', 'FORA DO AR'],
        scene: {
          nodes: [N('vendas', { tag: ['fora do ar', 'red'] }), N('pag', { tag: ['parado', 'red'] }), 'folha', N('app', { st: 'locked', tag: ['datacenter alagado', 'red'] }), N('db', { st: 'locked' }), 'db2', 'gw', 'saas'],
          links: [['vendas', 'app', 'bad'], ['pag', 'app', 'bad'], ['folha', 'saas'], ['app', 'db'], ['app', 'gw'], ['db', 'db2', 'cut']],
          packets: [{ p: ['vendas', 'app'], k: 'bad', d: 1.6, blk: true }, { p: ['pag', 'app'], k: 'bad', d: 1.6, w: 0.8, blk: true }, { p: ['folha', 'saas'], d: 1.6, w: 1.4 }]
        },
        term: {
          chips: ['monitor status', 'replicacao status', 'energia status dc-principal'],
          cmds: [
            ['energia status dc-principal', '[b]ITEM                 ESTADO          OBS[/]\nEnergia da rua       [r]cortada 08:38[/]\nNobreak (UPS)        [r]caiu 08:40[/]      baterias no subsolo, atingidas pela água\nGerador              [r]não partiu[/]      também no subsolo alagado\nFontes redundantes   ok               mas sem energia de entrada\n[d]Lição: local do gerador é requisito ambiental, não detalhe.[/]'],
            ['monitor status', '[b]SISTEMA          ESTADO         DESDE[/]\napp01            [r]sem resposta[/]   08:40\ndb01             [r]sem resposta[/]   08:40\nfolha (SaaS)     [g]normal[/]\n[r]Plano de continuidade acionado às 08:55.[/]'],
            ['replicacao status', 'última transação replicada no db02: [g]08:28[/]\n[d]Perda estimada: 12 minutos de pedidos → dentro do RPO de 1 hora.[/]']
          ]
        }
      },

      /* 5 */ {
        k: 'def', short: 'Failover', t: 'Failover para o site de contingência',
        body: [
          'A Aurora Tech mantém um <b>site morno</b> a 400 km: servidores instalados e o banco replicado, mas sem a aplicação rodando o tempo todo. A equipe liga a aplicação de reserva, aponta o DNS e a loja volta em <b>3h10</b>, dentro do RTO.',
          'As opções: <b>site quente</b>, tudo rodando em paralelo e volta em minutos ou poucas horas, mas caro; <b>morno</b>, equipamento pronto e ligado sob demanda, volta em horas ou dias; <b>frio</b>, só espaço e energia, volta em dias ou semanas. A distância entre os locais é a <b>dispersão geográfica</b>.'
        ],
        tip: ['key', 'A escolha do site vem da BIA: com MTD de 8 horas, um site frio não serve; um quente talvez custe mais do que o prejuízo que evita.'],
        cap: 'Vendas e pagamentos passam a rodar no site de contingência (verde).',
        chg: [['+', 'Aplicação de reserva ligada'], ['+', 'DNS apontado para o site de contingência'], ['~', 'Volta em 3h10 (RTO: 4 h)']],
        cmd: 'dr failover vendas',
        m: ['vendas online', '4 h / 1 h', '3 h 10 (dentro do RTO)', 'RECUPERADO'],
        scene: {
          nodes: ['vendas', 'pag', 'folha', N('app', { st: 'locked' }), N('db', { st: 'locked' }), N('app2', { tag: ['site morno: no ar', 'green'] }), N('db2', { bd: ['ATIVO', 'green'] }), 'gw', 'saas'],
          links: [['vendas', 'app2'], ['pag', 'app2'], ['folha', 'saas'], ['app2', 'db2'], ['app2', 'gw'], ['app', 'db']],
          packets: [{ p: ['vendas', 'app2', 'db2'], k: 'rest', d: 2.4 }, { p: ['pag', 'app2', 'gw'], k: 'rest', d: 2.4, w: 1 }, { p: ['folha', 'saas'], d: 1.6, w: 1.8 }]
        },
        term: {
          chips: ['dr failover vendas', 'dr tipos-de-site'],
          cmds: [
            ['dr failover vendas', '09:02  [g]✓[/] db02 promovido a principal (última transação: 08:28)\n10:40  [g]✓[/] app02 iniciado com a versão de produção\n11:35  [g]✓[/] testes de compra e pagamento OK\n11:50  [g]✓[/] DNS loja.aurora-tech.com → site de contingência\nParado: 08:40 → 11:50 = [g]3h10[/] (RTO 4 h)'],
            ['dr tipos-de-site', '[b]TIPO     O QUE TEM                          VOLTA EM          CUSTO[/]\n[r]Quente[/]   tudo rodando e sincronizado        minutos           alto\n[y]Morno[/]    equipamento pronto, dados replicados horas             médio\n[c]Frio[/]     espaço, energia e rede             dias a semanas    baixo']
          ]
        }
      },

      /* 6 */ {
        k: 'con', short: 'MTBF / MTTR', t: 'MTBF, MTTR e testes do plano',
        body: [
          'Duas medidas ajudam a planejar. <b>MTBF</b> (tempo médio entre falhas) mostra a <b>confiabilidade</b> de um equipamento ou sistema. <b>MTTR</b> (tempo médio para reparar) mostra a <b>rapidez</b> da recuperação. Melhorar a disponibilidade é aumentar o MTBF ou diminuir o MTTR.',
          'E o plano só é confiável se for testado: <b>tabletop</b> (discussão em mesa), <b>simulação</b>, <b>teste de failover</b> de verdade e <b>processamento paralelo</b>, quando os dois sites rodam juntos para comparar os resultados. O failover de hoje levou 3h10 porque foi treinado duas vezes no ano.'
        ],
        tip: ['key', 'Disponibilidade aproximada = MTBF ÷ (MTBF + MTTR). Com MTBF de 2.000 h e MTTR de 2 h, dá cerca de 99,9%.'],
        cap: 'A operação segue no site de contingência; os números de confiabilidade guiam o próximo plano.',
        chg: [['+', 'MTBF e MTTR medidos por sistema'], ['+', 'Teste de failover duas vezes por ano']],
        cmd: 'confiabilidade app',
        m: ['vendas online', '4 h / 1 h', '—', 'RECUPERADO'],
        scene: {
          nodes: ['vendas', 'pag', 'folha', N('app', { st: 'locked' }), N('db', { st: 'locked' }), N('app2', { bd: ['MTTR 3h10', 'green'] }), 'db2', 'gw', 'saas'],
          links: [['vendas', 'app2'], ['pag', 'app2'], ['folha', 'saas'], ['app2', 'db2'], ['app2', 'gw'], ['app', 'db']],
          packets: [{ p: ['vendas', 'app2', 'db2'], k: 'rest', d: 2.4 }, { p: ['pag', 'app2', 'gw'], k: 'rest', d: 2.4, w: 1 }]
        },
        term: {
          chips: ['confiabilidade app', 'dr testes historico'],
          cmds: [
            ['confiabilidade app', 'MTBF (12 meses): [c]2.190 h[/] (4 falhas)\nMTTR (12 meses): [c]2,8 h[/]\nDisponibilidade ≈ 2.190 ÷ (2.190 + 2,8) = [g]99,87%[/]'],
            ['dr testes historico', '[b]DATA        TIPO                   RESULTADO[/]\n2026-03-14  tabletop               faltava contato do provedor de DNS\n2026-06-20  [c]teste de failover[/]      5h40 (acima do RTO) → automatizado\n2026-10-03  [c]teste de failover[/]      3h05 [g]✓[/]\n2026-11-28  processamento paralelo  resultados idênticos [g]✓[/]']
          ]
        }
      },

      /* 7 */ {
        k: 'atk', short: 'Fornecedor', t: 'O risco que vem do fornecedor',
        body: [
          'Dias depois, o problema é outro: o <b>gateway de pagamento</b>, um fornecedor, fica 5 horas fora do ar. A Aurora Tech não pode consertar nada, porque o sistema não é dela. Pagamentos param de novo.',
          'Risco de terceiros se gerencia <b>antes</b>: avaliação de segurança na contratação, contratos com <b>SLA</b> (disponibilidade e multas), <b>NDA</b>, <b>direito de auditoria</b>, prazo para avisar incidentes, e monitoramento contínuo. E, para processos críticos, um <b>segundo fornecedor</b> configurado.'
        ],
        tip: ['warn', 'Terceirizar a operação não terceiriza o risco. Se o fornecedor vaza dados dos seus clientes, quem responde perante eles e a ANPD é a sua empresa.'],
        cap: 'O fornecedor de pagamentos cai e leva junto o processo de pagamentos da empresa.',
        chg: [['!', 'Gateway de pagamento fora do ar por 5 h'], ['+', 'Revisão do contrato e segundo gateway planejado']],
        cmd: 'contrato mostrar gateway-pagamentos',
        m: ['pagamentos', '12 h / 1 h', '5 h (fornecedor)', 'FORA DO AR'],
        scene: {
          nodes: ['vendas', N('pag', { bd: ['PARADO', 'red'] }), 'folha', 'app', 'db', 'db2', N('gw', { st: 'infected', bd: ['FORA DO AR', 'red'] }), 'saas'],
          links: [['vendas', 'app'], ['pag', 'app'], ['folha', 'saas'], ['app', 'db'], ['app', 'gw', 'bad'], ['db', 'db2', 'mgmt']],
          packets: [{ p: ['pag', 'app', 'gw'], k: 'bad', d: 2.2, blk: true }, { p: ['vendas', 'app', 'db'], d: 2, w: 0.8 }, REPL]
        },
        term: {
          chips: ['fornecedor avaliar gateway-pagamentos', 'contrato mostrar gateway-pagamentos', 'fornecedor selecao segundo-gateway'],
          cmds: [
            ['fornecedor selecao segundo-gateway', '[b]ETAPA   O QUE ACONTECEU[/]\nRFI     6 empresas descrevem serviços e certificações\nRFP     3 enviam proposta técnica com SLA e plano de continuidade\nRFQ     2 finalistas enviam preço\nDue diligence: questionário de segurança + relatório de auditoria\nConflito de interesse: [y]diretor financeiro é sócio de uma finalista[/] → fora da decisão\nContrato: MSA + SOW + SLA 99,95% · saída sem multa (evita vendor lock-in)'],
            ['fornecedor avaliar gateway-pagamentos', '[b]ITEM                                  RESPOSTA[/]\nCertificação de segurança (ex.: PCI DSS) [g]sim[/]\nPlano de continuidade testado          [y]não apresentou[/]\nAviso de incidente em até 24 h         [g]sim[/]\nSubcontratados com acesso a dados      [y]2, não listados[/]\nResultado: [y]risco médio[/] → exigir plano de continuidade e lista de subcontratados'],
            ['contrato mostrar gateway-pagamentos', 'Tipo:              MSA (contrato-mestre) + SLA\nSLA:               99,9% ao mês · crédito de 10% por hora abaixo\nConfidencialidade: [g]NDA assinado[/]\nAuditoria:         [g]direito de auditoria anual[/]\nIncidentes:        aviso em até 24 h\n[d]Interrupção de hoje: 5 h → crédito previsto em contrato.[/]']
          ]
        }
      },

      /* 8 */ {
        k: 'def', short: 'Apetite', t: 'Apetite, tolerância e indicadores',
        body: [
          'O <b>comitê de riscos</b> define o <b>apetite</b> da empresa: quanto risco ela aceita para crescer. A Aurora Tech é <b>conservadora</b> com dados de clientes e mais <b>expansionista</b> com novos produtos. A <b>tolerância</b> é a margem aceita em volta disso, por exemplo, no máximo 8 horas de vendas paradas por ano.',
          'Cada risco do <b>registro</b> tem dono, nota, tratamento e <b>KRIs</b> (indicadores-chave de risco) que avisam quando o limite se aproxima: horas de indisponibilidade no ano, atraso da réplica, fornecedores críticos sem avaliação.'
        ],
        tip: ['key', 'KPI mede desempenho (“vendemos quanto?”); <b>KRI</b> mede exposição ao risco (“quão perto estamos do limite?”).'],
        cap: 'O comitê acompanha o registro de riscos e os indicadores, que voltam como decisões.',
        chg: [['+', 'Declaração de apetite aprovada'], ['+', 'Tolerâncias por processo'], ['+', 'KRIs no registro de riscos']],
        cmd: 'kri painel',
        m: ['todos', 'por processo', '—', 'CONTROLADO'],
        scene: {
          nodes: ['vendas', 'pag', 'folha', 'app', 'db', 'app2', 'db2', 'gw', 'saas', N('mgr', { tag: ['apetite conservador p/ dados', 'violet'] }), N('reg', { tag: ['KRIs no limite?', 'violet'] })],
          links: LINKS.concat(DR, [['mgr', 'reg', 'mgmt']]),
          packets: NORMAL.concat([REPL, { p: ['reg', 'mgr'], k: 'alert', d: 1.4, w: 1.2 }])
        },
        term: {
          chips: ['riscos registro --top 3', 'kri painel'],
          cmds: [
            ['riscos registro --top 3', '[b]ID     RISCO                          DONO         TRATAMENTO              STATUS[/]\nR-021  desastre no datacenter         Dir. TI      site morno + réplica    [g]dentro da tolerância[/]\nR-022  fornecedor de pagamento cair   Dir. financ. 2º gateway até 03/2027  [y]acima da tolerância[/]\nR-014  vazamento de dados de clientes Dir. comerc. patch + WAF + seguro    [g]dentro da tolerância[/]'],
            ['kri painel', '[b]INDICADOR                              VALOR    LIMITE   STATUS[/]\nHoras de vendas paradas no ano         3,2 h    8 h      [g]ok[/]\nAtraso médio da réplica                14 min   60 min   [g]ok[/]\nFornecedores críticos sem avaliação    1        0        [r]acima[/]\nFalhas críticas expostas (> 7 dias)    0        0        [g]ok[/]']
          ]
        }
      },

      /* 9 */ {
        k: 'sum', short: 'Resumo', t: 'Resumo: continuidade em números',
        body: [
          'A <b>BIA</b> mostra quais processos importam e quanto custa pará-los (<b>MTD</b>). Daí saem <b>RTO</b> e <b>RPO</b>, que definem réplica, backup e o tipo de <b>site de contingência</b>. <b>MTBF</b> e <b>MTTR</b> medem a confiabilidade, e testes regulares provam que o plano funciona.',
          'Fornecedores entram no mesmo jogo, com avaliação, contrato e alternativa. E tudo é governado por <b>apetite</b>, <b>tolerância</b>, <b>registro de riscos</b> e <b>KRIs</b>.'
        ],
        tip: ['key', 'Na prova: “quanto dado pode perder” → RPO; “em quanto tempo precisa voltar” → RTO; “tempo máximo que o negócio aguenta” → MTD; “pronto para assumir em minutos” → site quente.'],
        cap: 'Operação normal com réplica ativa, fornecedores avaliados e riscos acompanhados pelo comitê.',
        chg: [['+', 'Processos → BIA e MTD'], ['+', 'Metas → RTO e RPO'], ['+', 'Desastre → site morno + dispersão geográfica'], ['+', 'Fornecedores → contrato, SLA e alternativa'], ['+', 'Governança → apetite, tolerância e KRIs']],
        cmd: 'continuidade resumo',
        m: ['todos', 'por processo', '—', 'CONTROLADO'],
        scene: {
          nodes: ['vendas', 'pag', 'folha', 'app', N('db', { bd: ['RPO 1 h', 'blue'] }), 'app2', 'db2', 'gw', 'saas', 'mgr', 'reg'],
          links: LINKS.concat(DR, [['mgr', 'reg', 'mgmt']]),
          packets: NORMAL.concat([REPL])
        },
        term: {
          chips: ['continuidade resumo'],
          cmds: [
            ['continuidade resumo', '[b]CONCEITO              NA LIÇÃO[/]\n[c]BIA / MTD[/]             vendas: R$ 40 mil/h, aguenta 8 h\n[c]RTO / RPO[/]             vendas: volta em 4 h, perde no máximo 1 h de dados\n[c]Site de contingência[/]  morno, a 400 km · voltou em 3h10\n[c]MTBF / MTTR[/]           2.190 h / 2,8 h → 99,87%\n[c]Terceiros[/]             avaliação, MSA + SLA, NDA, direito de auditoria\n[c]Governança[/]            apetite, tolerância, registro de riscos e KRIs']
          ]
        }
      }
    ]
  };

  window.LESSONS[L.id] = L;
})();
