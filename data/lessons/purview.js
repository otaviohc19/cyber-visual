/* Cyber Visual — data/lessons/purview.js
   Lição: Microsoft Purview: conformidade e proteção de dados (SC-900, área 4).
   Service Trust Portal e princípios de privacidade → portal do Purview, Compliance Manager e pontuação
   de conformidade → classificação, Content explorer e Activity explorer → rótulos de confidencialidade
   → DLP → retenção e gerenciamento de registros → gerenciamento de risco interno → eDiscovery e
   auditoria → resumo.
   Nomes conforme o guia de estudo do SC-900 (habilidades de 21/10/2026). Saídas simuladas;
   pessoas, arquivos e números são fictícios.
   Formato da cena e marcações do console: ver data/lessons/ransomware.js. */
(function () {
  const N = (id, o) => Object.assign({ id }, o || {});
  const B = (sx, sy, w, d, h, c, ic, lb) => ({ cx: (sx + sy) / 2, cy: (sy - sx) / 2, w, d, h, c, ic, lb });

  const DATA = ['sp', 'mail', 'teams', 'pc'];
  const USE = [['vend', 'pc'], ['pc', 'sp'], ['pc', 'mail'], ['pc', 'teams']];
  const FLOW = [{ p: ['vend', 'pc', 'sp'], d: 2.2 }, { p: ['pc', 'mail'], d: 1.6, w: 1 }, { p: ['pc', 'teams'], d: 1.6, w: 1.6 }];
  const PV = [['pv', 'sp', 'mgmt'], ['pv', 'mail', 'mgmt'], ['pv', 'teams', 'mgmt'], ['pv', 'pc', 'mgmt']];

  const L = {
    id: 'purview',
    title: 'Microsoft Purview: conformidade e proteção de dados',
    lede: 'Os dados de clientes estão no SharePoint, no e-mail, no Teams e nos notebooks. Veja como o Microsoft Purview mostra onde eles estão, rotula, impede vazamentos, guarda pelo prazo certo, percebe riscos internos e responde ao jurídico.',
    min: 16, lvl: 'Iniciante',
    metrics: ['Dado em foco', 'Recurso do Purview', 'Risco', 'Situação'],
    legend: [['ok', 'uso normal'], ['bad', 'vazamento / risco'], ['alert', 'classificação e políticas'], ['rest', 'bloqueio / preservação']],

    pos: {
      stp:   B(-26, -10, 2.2, 2.2, 34, 'slate',  'globe',  'Service Trust Portal'),
      ext:   B(-24,  6,  2.2, 2.2, 32, 'red',    'mail',   'E-mail pessoal / externo'),
      vend:  B(-12, 14,  2.2, 2.2, 30, 'blue',   'user',   'Vendedor'),
      pc:    B(-6,   4,  2.2, 2.2, 30, 'slate',  'pc',     'Notebook'),
      sp:    B(2,   -6,  2.4, 2.4, 42, 'blue',   'doc',    'SharePoint e OneDrive'),
      mail:  B(-6, -12,  2.2, 2.2, 36, 'blue',   'mail',   'Exchange (e-mail)'),
      teams: B(8,    6,  2.2, 2.2, 34, 'blue',   'user',   'Teams'),
      pv:    B(14, -10,  2.6, 2.6, 46, 'violet', 'shield', 'Microsoft Purview'),
      cm:    B(9,  -22,  2,   2,   32, 'violet', 'doc',    'Compliance Manager'),
      leg:   B(21,  -2,  2.2, 2.2, 30, 'amber',  'user',   'Jurídico')
    },
    zones: [
      { id: 'fora', lb: 'FORA DA EMPRESA', c: 'red',    ids: ['stp', 'ext'] },
      { id: 'm365', lb: 'MICROSOFT 365',   c: 'blue',   ids: ['vend', 'pc', 'sp', 'mail', 'teams'], lx: 2.6 },
      { id: 'conf', lb: 'CONFORMIDADE',    c: 'violet', ids: ['pv', 'cm', 'leg'], lx: 2.4 }
    ],

    learn: [
      { t: 'Usar o Service Trust Portal e conhecer os princípios de privacidade', at: 0 },
      { t: 'Medir conformidade com Compliance Manager e pontuação', at: 1 },
      { t: 'Classificar dados e usar Content e Activity explorer', at: 2 },
      { t: 'Aplicar rótulos de confidencialidade e DLP', at: 3 },
      { t: 'Diferenciar políticas de retenção, rótulos de retenção e registros', at: 5 },
      { t: 'Detectar risco interno', at: 6 },
      { t: 'Atender o jurídico com eDiscovery e auditoria', at: 7 }
    ],

    exam: {
      items: [
        'O <b>Service Trust Portal</b> traz relatórios de auditoria, certificações e documentos de conformidade da própria Microsoft.',
        'Os <b>princípios de privacidade</b> da Microsoft, que caem no SC-900, são seis: <b>controle</b> (você decide sobre seus dados), <b>transparência</b> (a Microsoft explica como coleta e usa os dados), <b>segurança</b> (os dados são protegidos com criptografia forte), <b>fortes proteções legais</b> (respeito às leis de privacidade locais), <b>nenhum direcionamento por conteúdo</b> (seus e-mails, chats e arquivos não são usados para anúncios) e <b>benefícios para você</b> (quando a Microsoft coleta dados, é para melhorar o serviço que você usa).',
        'O <b>Compliance Manager</b>, no portal do Microsoft Purview, traz avaliações por regulamento e <b>ações de melhoria</b>. A <b>pontuação de conformidade</b> mede o seu progresso nessas ações, incluindo as que a Microsoft já cumpre.',
        'Para classificar dados, o Purview usa <b>tipos de informações confidenciais</b>, como CPF e cartão, e <b>classificadores treináveis</b>. O <b>Content explorer</b> mostra quais dados existem e onde estão, e o <b>Activity explorer</b> mostra o que as pessoas fizeram com eles.',
        'Os <b>rótulos de confidencialidade</b> marcam e protegem o arquivo, com criptografia ou marca d’água, e acompanham o arquivo aonde ele for. As <b>políticas de rótulo</b> definem quem pode usar quais rótulos, e o <b>DLP</b> (prevenção contra perda de dados) impede compartilhamentos indevidos.',
        'As <b>políticas de retenção</b> valem para locais inteiros, e os <b>rótulos de retenção</b> valem para itens específicos. Um item declarado como <b>registro</b> não pode ser alterado nem apagado.',
        'O <b>Gerenciamento de risco interno</b> percebe padrões como um funcionário de saída baixando dados, mostrando os nomes pseudonimizados. O <b>eDiscovery</b> busca, preserva e exporta conteúdo para processos judiciais, e a <b>Auditoria</b> registra quem fez o quê.'
      ],
      terms: ['Service Trust Portal', 'Princípios de privacidade', 'Portal do Microsoft Purview', 'Compliance Manager', 'Ação de melhoria', 'Pontuação de conformidade', 'Tipo de informação confidencial', 'Classificador treinável', 'Content explorer', 'Activity explorer', 'Rótulo de confidencialidade', 'Política de rótulo', 'DLP', 'Política de retenção', 'Rótulo de retenção', 'Gerenciamento de registros', 'Gerenciamento de risco interno', 'eDiscovery', 'Preservação (hold)', 'Auditoria']
    },

    termAll: [
      ['whoami', 'analista de conformidade — Aurora Tech'],
      ['date', 'seg 07 dez 2026 09:00:00 -03']
    ],

    steps: [
      /* 1 */ {
        k: 'con', short: 'Trust Portal', t: 'Confiar no provedor: Service Trust Portal',
        body: [
          'Antes de colocar dados de clientes no Microsoft 365, o comitê de segurança perguntou: como sei que a Microsoft protege a parte dela? O <b>Service Trust Portal</b> responde com documentos: relatórios de auditoria independentes, certificações (como ISO 27001 e SOC) e guias de conformidade da própria Microsoft.',
          'A Microsoft também publica seis <b>princípios de privacidade</b>: <b>controle</b> (você decide sobre seus dados), <b>transparência</b> (como os dados são coletados e usados), <b>segurança</b> (proteção com criptografia forte), <b>fortes proteções legais</b> (respeito às leis de privacidade de cada lugar), <b>nenhum direcionamento por conteúdo</b> (e-mails, chats e arquivos não viram anúncio) e <b>benefícios para você</b> (dados coletados servem para melhorar o serviço).'
        ],
        tip: ['key', 'É a responsabilidade compartilhada de novo: o Service Trust Portal prova a parte da Microsoft; o Purview ajuda você a cuidar da sua.'],
        cap: 'O comitê consulta no Service Trust Portal os relatórios de auditoria da Microsoft.',
        m: ['contratos e auditorias', 'Service Trust Portal', '—', 'normal'],
        scene: {
          nodes: [N('stp', { tag: ['relatórios de auditoria', 'violet'] }), 'vend', 'pc', 'sp', 'mail', 'teams', 'pv', 'leg'],
          links: USE.concat([['stp', 'leg', 'mgmt']]),
          packets: [{ p: ['stp', 'leg'], k: 'alert', d: 2.6 }].concat(FLOW)
        },
        term: {
          chips: ['trust-portal documentos'],
          cmds: [
            ['trust-portal documentos', '[b]CATEGORIA                     EXEMPLOS[/]\nRelatórios de auditoria       ISO/IEC 27001, SOC 2\nCertificações e atestações    por serviço e região\nGuias de conformidade         como o serviço ajuda em regulamentos\nPrivacidade                   tratamento de dados, subprocessadores\n[d]Lista ilustrativa; os documentos disponíveis mudam com o tempo.[/]']
          ]
        }
      },

      /* 2 */ {
        k: 'con', short: 'Compliance Manager', t: 'Compliance Manager e pontuação de conformidade',
        body: [
          'No <b>portal do Microsoft Purview</b>, o <b>Compliance Manager</b> transforma regulamentos em listas de tarefas. A Aurora Tech cria uma <b>avaliação</b> com o modelo de proteção de dados e recebe <b>ações de melhoria</b>: ativar MFA, criar política de DLP, definir retenção, treinar pessoas.',
          'A <b>pontuação de conformidade</b> mede o progresso nessas ações. Ela conta pontos das ações que a Microsoft já cumpre na parte dela e das que a empresa conclui. Começa em 48%: o mapa do que fazer no resto da lição.'
        ],
        tip: ['warn', 'Pontuação alta não é certificado de conformidade com a lei: é uma medida de progresso em controles. A palavra final é do jurídico e dos auditores.'],
        cap: 'O Compliance Manager lê a configuração do Microsoft 365 e aponta as ações de melhoria.',
        chg: [['+', 'Avaliação de proteção de dados criada'], ['+', '27 ações de melhoria atribuídas a responsáveis'], ['~', 'Pontuação de conformidade inicial: 48%']],
        cmd: 'purview compliance-manager acoes --top 4',
        m: ['configuração do Microsoft 365', 'Compliance Manager', 'médio', 'EM ANDAMENTO'],
        scene: {
          nodes: ['vend', 'pc', 'sp', 'mail', 'teams', 'pv', N('cm', { tag: ['pontuação 48%', 'amber'] }), 'leg'],
          links: USE.concat(PV, [['cm', 'pv', 'mgmt']]),
          packets: [{ p: ['pv', 'cm'], k: 'alert', d: 1.6 }].concat(FLOW)
        },
        term: {
          chips: ['purview compliance-manager acoes --top 4'],
          cmds: [
            ['purview compliance-manager acoes --top 4', '[b]AÇÃO DE MELHORIA                         PONTOS   RESPONSÁVEL   STATUS[/]\nCriar política de DLP para dados pessoais 27       segurança     [y]a fazer[/]\nPublicar rótulos de confidencialidade      27       segurança     [y]a fazer[/]\nDefinir políticas de retenção              9        jurídico      [y]a fazer[/]\nTreinar usuários em proteção de dados      9        RH            [y]a fazer[/]\nPontuação de conformidade: [y]48%[/]   [d](saída simulada)[/]']
          ]
        }
      },

      /* 3 */ {
        k: 'con', short: 'Classificação', t: 'Onde estão os dados sensíveis',
        body: [
          'Não dá para proteger o que não se encontra. O Purview varre SharePoint, OneDrive, e-mail e Teams com <b>tipos de informações confidenciais</b> (padrões como CPF e número de cartão, com validação) e <b>classificadores treináveis</b> (que aprendem a reconhecer documentos como contratos ou currículos).',
          'O <b>Content explorer</b> mostra <b>o que existe e onde</b>: 3.412 arquivos com CPF, 46 com cartão. O <b>Activity explorer</b> mostra <b>o que as pessoas fizeram</b> com eles: quem copiou, rotulou, compartilhou ou baixou.'
        ],
        tip: ['key', 'Content explorer = <b>fotografia</b> (onde está o dado). Activity explorer = <b>filme</b> (o que aconteceu com o dado).'],
        cap: 'O Purview classifica os dados em todos os serviços do Microsoft 365.',
        chg: [['+', '3.412 arquivos com CPF encontrados'], ['+', '46 arquivos com número de cartão'], ['+', 'Classificador de contratos ativado']],
        cmd: 'purview content-explorer --tipo CPF',
        m: ['CPF e cartão', 'classificação + explorers', 'médio', 'EM ANDAMENTO'],
        scene: {
          nodes: ['vend', 'pc', N('sp', { bd: ['3.412 COM CPF', 'amber'] }), 'mail', 'teams', N('pv', { tag: ['classificando', 'violet'] }), 'cm', 'leg'],
          links: USE.concat(PV),
          packets: [{ p: ['sp', 'pv'], k: 'alert', d: 1.6 }, { p: ['mail', 'pv'], k: 'alert', d: 1.6, w: 0.6 }, { p: ['teams', 'pv'], k: 'alert', d: 1.6, w: 1.2 }]
        },
        term: {
          chips: ['purview content-explorer --tipo CPF', 'purview activity-explorer --ultimos 7d'],
          cmds: [
            ['purview content-explorer --tipo CPF', '[b]LOCAL                    ARQUIVOS COM CPF[/]\nSharePoint · Vendas      2.104\nOneDrive (usuários)      891\nExchange (anexos)        417\n[d]Tipo de informação confidencial: CPF (com validação de dígitos).[/]'],
            ['purview activity-explorer --ultimos 7d', '[b]ATIVIDADE                    ITENS COM CPF[/]\nArquivo copiado para USB     12\nArquivo compartilhado fora   38\nRótulo aplicado              0\n[d]Ninguém rotula ainda: próximo passo.[/]']
          ]
        }
      },

      /* 4 */ {
        k: 'def', short: 'Rótulos', t: 'Rótulos de confidencialidade',
        body: [
          'A empresa publica <b>rótulos de confidencialidade</b>: Público, Interno, Confidencial e Altamente confidencial. O rótulo fica <b>gravado no arquivo</b> e viaja com ele: um documento “Confidencial” ganha marca d’água e cabeçalho; um “Altamente confidencial” é <b>criptografado</b> e só abre para quem tem permissão, mesmo se for parar fora da empresa.',
          'A <b>política de rótulo</b> define quem vê quais rótulos e o padrão de cada documento novo. E a <b>rotulagem automática</b> aplica “Confidencial” a qualquer arquivo em que o Purview encontrar CPF.'
        ],
        tip: ['key', 'Rótulo de <b>confidencialidade</b> protege o conteúdo (quem pode abrir); rótulo de <b>retenção</b> define quanto tempo guardar. São coisas diferentes.'],
        cap: 'Os arquivos com CPF recebem rótulo automaticamente e passam a ser protegidos.',
        chg: [['+', '4 rótulos publicados para todos'], ['+', 'Rotulagem automática: CPF → Confidencial'], ['+', 'Altamente confidencial: criptografia + só diretoria']],
        cmd: 'purview rotulos listar',
        m: ['arquivos com CPF', 'rótulos de confidencialidade', 'baixo', 'PROTEGIDA'],
        scene: {
          nodes: ['vend', 'pc', N('sp', { bd: ['ROTULADO', 'green'] }), N('mail', { bd: ['ROTULADO', 'green'] }), 'teams', N('pv', { tag: ['CPF → Confidencial', 'violet'] }), 'cm', 'leg'],
          links: USE.concat(PV),
          packets: [{ p: ['pv', 'sp'], k: 'rest', d: 1.6 }, { p: ['pv', 'mail'], k: 'rest', d: 1.6, w: 0.6 }].concat(FLOW)
        },
        term: {
          chips: ['purview rotulos listar'],
          cmds: [
            ['purview rotulos listar', '[b]RÓTULO                   PROTEÇÃO                         AUTOMÁTICO[/]\nPúblico                  nenhuma                          —\nInterno                  rodapé “Uso interno”             padrão em documentos novos\nConfidencial             marca d’água + cabeçalho         [g]sim, quando há CPF[/]\nAltamente confidencial   [g]criptografia[/] (só diretoria)       manual']
          ]
        }
      },

      /* 5 */ {
        k: 'atk', short: 'DLP', t: 'DLP: a planilha que não saiu',
        body: [
          'Um vendedor tenta compartilhar pelo OneDrive, com o e-mail pessoal, uma planilha “Confidencial” com 900 CPFs. A política de <b>prevenção contra perda de dados</b> (DLP) do Purview reconhece o conteúdo e o rótulo e <b>bloqueia</b> o compartilhamento externo.',
          'O vendedor vê uma <b>dica de política</b> explicando o motivo, e pode pedir exceção justificada. A mesma política vale no e-mail, no Teams e no notebook. O caso também aparece no Activity explorer.'
        ],
        tip: ['key', 'DLP bom educa além de bloquear: a dica de política explica a regra no momento em que a pessoa ia errar.'],
        cap: 'O compartilhamento externo da planilha é bloqueado pela política de DLP.',
        chg: [['!', 'Tentativa de compartilhar 900 CPFs com e-mail pessoal'], ['+', 'Bloqueado pela política DLP-01 com dica ao usuário']],
        cmd: 'purview dlp eventos --hoje',
        m: ['planilha com 900 CPFs', 'DLP', 'alto', 'BLOQUEADO'],
        scene: {
          nodes: [N('ext', { st: 'locked' }), 'vend', 'pc', N('sp', { tag: ['compartilhamento externo bloqueado', 'green'] }), 'mail', 'teams', 'pv', 'cm', 'leg'],
          links: USE.concat(PV, [['sp', 'ext', 'cut']]),
          packets: [{ p: ['vend', 'pc', 'sp', 'ext'], k: 'bad', d: 2.6, blk: true }]
        },
        term: {
          chips: ['purview dlp eventos --hoje', 'purview dlp politica DLP-01'],
          cmds: [
            ['purview dlp eventos --hoje', '[b]HORA    USUÁRIO     AÇÃO                          CONTEÚDO     RESULTADO[/]\n09:42   vend.paulo  compartilhar com @gmail.exemplo  [r]900 CPFs[/]  [g]bloqueado + dica[/]\n09:43   vend.paulo  pediu exceção                  “trabalhar em casa”  [y]negada pelo gestor[/]'],
            ['purview dlp politica DLP-01', 'Locais:     Exchange, SharePoint, OneDrive, Teams, dispositivos\nCondição:   mais de 10 CPFs ou rótulo Confidencial ou superior\nAção:       bloquear compartilhamento externo · dica ao usuário · alerta']
          ]
        }
      },

      /* 6 */ {
        k: 'def', short: 'Retenção', t: 'Guardar pelo tempo certo: retenção e registros',
        body: [
          'Guardar demais é risco; apagar cedo demais pode ser ilegal. Uma <b>política de retenção</b> vale para <b>locais inteiros</b>: “todo e-mail fica 5 anos e depois é apagado”. Um <b>rótulo de retenção</b> vale para <b>itens</b>: o contrato com um cliente fica 10 anos depois do fim.',
          'Uma <b>política de rótulo de retenção</b> publica ou aplica esses rótulos automaticamente. No <b>gerenciamento de registros</b>, alguns itens são declarados <b>registro</b>: depois disso, ficam bloqueados contra edição e exclusão até o fim do prazo, e um <b>registro regulatório</b> não pode ser destravado nem por administradores.'
        ],
        tip: ['key', 'Política de retenção = <b>regra geral por local</b>. Rótulo de retenção = <b>regra por item</b>. Registro = <b>item imutável</b> durante a retenção.'],
        cap: 'E-mails seguem a regra geral; contratos recebem rótulo e viram registro.',
        chg: [['+', 'Política: e-mail retido 5 anos, depois apagado'], ['+', 'Rótulo “Contrato de cliente”: 10 anos após o fim'], ['+', 'Contratos assinados declarados como registro']],
        cmd: 'purview retencao listar',
        m: ['e-mails e contratos', 'retenção + registros', 'baixo', 'CONTROLADO'],
        scene: {
          nodes: ['vend', 'pc', N('sp', { bd: ['REGISTRO: CONTRATOS', 'violet'] }), N('mail', { bd: ['5 ANOS', 'violet'] }), 'teams', 'pv', 'cm', 'leg'],
          links: USE.concat(PV),
          packets: [{ p: ['pv', 'sp'], k: 'rest', d: 1.6 }, { p: ['pv', 'mail'], k: 'rest', d: 1.6, w: 0.8 }].concat(FLOW)
        },
        term: {
          chips: ['purview retencao listar'],
          cmds: [
            ['purview retencao listar', '[b]TIPO                    NOME                    ESCOPO              PRAZO[/]\nPolítica de retenção    E-mail corporativo      Exchange inteiro    5 anos → apagar\nPolítica de retenção    Conversas do Teams      Teams inteiro       2 anos → apagar\nRótulo de retenção      Contrato de cliente     itens rotulados     10 anos após o fim · [c]registro[/]\n[d]Prazos de exemplo: os reais dependem da lei e do jurídico.[/]']
          ]
        }
      },

      /* 7 */ {
        k: 'imp', short: 'Risco interno', t: 'Risco interno: o vendedor de saída',
        body: [
          'Um vendedor pediu demissão. Na última semana, baixou 1.800 arquivos do SharePoint de Vendas, quase tudo de uma vez, e tentou copiar parte para um pendrive. Sozinho, cada ato parece normal; juntos, formam o padrão de <b>furto de dados por usuário de saída</b>.',
          'O <b>gerenciamento de risco interno</b> do Purview junta sinais do RH (data de saída) com atividades nos arquivos e gera um alerta. Por padrão, os nomes aparecem <b>pseudonimizados</b>: os analistas veem o comportamento, e só com a investigação aberta e autorizada sabem quem é.'
        ],
        tip: ['warn', 'Risco interno lida com pessoas da casa. Por isso a privacidade é parte da ferramenta: pseudonimização, acesso restrito e envolvimento do RH e do jurídico.'],
        cap: 'O padrão de downloads em massa antes da saída gera um alerta de risco interno.',
        chg: [['!', '1.800 arquivos baixados na semana de saída'], ['!', 'Tentativa de cópia para USB bloqueada pelo DLP'], ['+', 'Caso aberto com RH e jurídico']],
        cmd: 'purview risco-interno alertas',
        m: ['arquivos de vendas', 'risco interno', 'alto', 'DETECTADO'],
        scene: {
          nodes: [N('vend', { tag: ['saída em 5 dias', 'amber'] }), N('pc', { bd: ['1.800 DOWNLOADS', 'red'] }), 'sp', 'mail', 'teams', N('pv', { tag: ['furto de dados por usuário de saída', 'amber'] }), 'cm', 'leg'],
          links: [['vend', 'pc'], ['pc', 'sp', 'bad'], ['pc', 'mail'], ['pc', 'teams']].concat(PV, [['pv', 'leg', 'mgmt']]),
          packets: [{ p: ['sp', 'pc'], k: 'bad', d: 1.4, g: 0.3 }, { p: ['pc', 'pv'], k: 'alert', d: 1.8, w: 1 }, { p: ['pv', 'leg'], k: 'alert', d: 1.6, w: 2 }]
        },
        term: {
          chips: ['purview risco-interno alertas'],
          cmds: [
            ['purview risco-interno alertas', '[b]ALERTA                                   USUÁRIO        GRAVIDADE[/]\nFurto de dados por usuário de saída       [c]Usuário-7f3a[/]   [r]alta[/]\n  • data de saída informada pelo RH: 11/12\n  • 1.800 downloads do SharePoint de Vendas em 3 dias (normal: 20/semana)\n  • cópia para USB bloqueada pelo DLP\n[d]Nome pseudonimizado até a investigação ser aberta.[/]']
          ]
        }
      },

      /* 8 */ {
        k: 'def', short: 'eDiscovery e auditoria', t: 'eDiscovery e auditoria: provas para o jurídico',
        body: [
          'O jurídico abre um caso. No <b>eDiscovery</b> do Purview, define os responsáveis, aplica <b>preservação</b> (hold) nas caixas de e-mail, OneDrive e conversas do vendedor, para que nada seja apagado, nem pela política de retenção, e faz <b>buscas</b> por termos e datas.',
          'A <b>auditoria</b> do Purview mostra o rastro: quem acessou, baixou, compartilhou ou apagou cada arquivo, e quando. O jurídico <b>exporta</b> o resultado da busca e o relatório de auditoria como evidência.'
        ],
        tip: ['key', 'Preservação (hold) <b>vence</b> a retenção: enquanto o caso estiver aberto, o conteúdo fica guardado mesmo que a política mande apagar.'],
        cap: 'O jurídico preserva o conteúdo do vendedor e exporta as evidências.',
        chg: [['+', 'Caso EDC-2026-14 aberto pelo jurídico'], ['+', 'Preservação em e-mail, OneDrive e Teams do usuário'], ['+', 'Exportação: 2.340 itens + log de auditoria']],
        cmd: 'purview auditoria buscar --usuario Usuário-7f3a --acao baixar',
        m: ['conteúdo do vendedor', 'eDiscovery + auditoria', 'controlado', 'CONTROLADO'],
        scene: {
          nodes: ['vend', 'pc', N('sp', { bd: ['PRESERVADO', 'amber'] }), N('mail', { bd: ['PRESERVADO', 'amber'] }), N('teams', { bd: ['PRESERVADO', 'amber'] }), 'pv', 'cm', N('leg', { tag: ['caso EDC-2026-14', 'amber'] })],
          links: USE.concat(PV, [['pv', 'leg', 'mgmt']]),
          packets: [{ p: ['leg', 'pv'], k: 'rest', d: 1.6 }, { p: ['pv', 'sp'], k: 'rest', d: 1.6, w: 0.8 }, { p: ['pv', 'leg'], k: 'alert', d: 1.6, w: 2 }]
        },
        term: {
          chips: ['purview ediscovery caso EDC-2026-14', 'purview auditoria buscar --usuario Usuário-7f3a --acao baixar'],
          cmds: [
            ['purview ediscovery caso EDC-2026-14', 'Responsáveis: jurídico (2), conformidade (1)\nPreservação:  [g]ativa[/] em e-mail, OneDrive e chats do Teams do usuário\nBusca:        “proposta” OR “tabela de preços” · 01/11 a 11/12 → 2.340 itens\nExportação:   [g]concluída[/] (com relatório de auditoria)'],
            ['purview auditoria buscar --usuario Usuário-7f3a --acao baixar', '[b]DATA     ATIVIDADE          ITENS   LOCAL[/]\n07/12    Arquivo baixado    612     SharePoint · Vendas\n08/12    Arquivo baixado    701     SharePoint · Vendas\n09/12    Arquivo baixado    487     SharePoint · Vendas\n09/12    Cópia para USB     [g]bloqueada (DLP)[/]']
          ]
        }
      },

      /* 9 */ {
        k: 'sum', short: 'Resumo', t: 'Resumo: o Purview de ponta a ponta',
        body: [
          'O <b>Service Trust Portal</b> mostra a parte da Microsoft; o <b>Compliance Manager</b> e a <b>pontuação de conformidade</b> guiam a sua. A <b>classificação</b> acha os dados, os explorers mostram onde estão e o que se faz com eles, os <b>rótulos de confidencialidade</b> protegem e o <b>DLP</b> impede a saída.',
          '<b>Retenção</b> e <b>registros</b> guardam pelo tempo certo. O <b>risco interno</b> percebe padrões perigosos com privacidade, e <b>eDiscovery</b> e <b>auditoria</b> entregam as provas.'
        ],
        tip: ['key', 'Na prova: “documentos de auditoria da Microsoft” → Service Trust Portal; “ações para cumprir um regulamento” → Compliance Manager; “marca e criptografa o arquivo” → rótulo de confidencialidade; “item que não pode ser alterado” → registro; “preservar para processo” → eDiscovery.'],
        cap: 'Dados encontrados, rotulados, protegidos, guardados pelo prazo certo e auditáveis.',
        chg: [['+', 'Provedor → Service Trust Portal'], ['+', 'Programa → Compliance Manager'], ['+', 'Dados → classificação, rótulos, DLP'], ['+', 'Ciclo de vida → retenção e registros'], ['+', 'Pessoas e processos → risco interno, eDiscovery, auditoria']],
        cmd: 'purview resumo',
        m: ['todos', 'Purview completo', 'baixo', 'CONTROLADO'],
        scene: {
          nodes: ['stp', 'ext', 'vend', 'pc', 'sp', 'mail', 'teams', 'pv', N('cm', { bd: ['PONTUAÇÃO 86%', 'green'] }), 'leg'],
          links: USE.concat(PV, [['cm', 'pv', 'mgmt'], ['pv', 'leg', 'mgmt'], ['sp', 'ext', 'cut']]),
          packets: FLOW
        },
        term: {
          chips: ['purview resumo'],
          cmds: [
            ['purview resumo', '[b]NECESSIDADE                        RECURSO[/]\n[c]Provar a parte da Microsoft[/]         Service Trust Portal\n[c]Organizar a conformidade[/]          Compliance Manager + pontuação\n[c]Achar dados sensíveis[/]             classificação + Content/Activity explorer\n[c]Proteger o arquivo[/]                rótulos de confidencialidade\n[c]Impedir a saída[/]                   DLP\n[c]Guardar pelo prazo certo[/]          retenção + gerenciamento de registros\n[c]Perceber ameaça interna[/]           gerenciamento de risco interno\n[c]Provas para processos[/]             eDiscovery + auditoria']
          ]
        }
      }
    ]
  };

  window.LESSONS[L.id] = L;
})();
