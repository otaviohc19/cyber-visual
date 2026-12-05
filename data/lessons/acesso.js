/* Cyber Visual — data/lessons/acesso.js
   Lição: Controle de acesso e menor privilégio.
   Pastas da Aurora Tech: DAC (o dono compartilha demais) → RBAC → acúmulo de privilégios → revisão e
   ciclo de vida → ABAC e regras → MAC → menor privilégio e separação de funções.
   Formato da cena e marcações do console: ver data/lessons/ransomware.js. */
(function () {
  const N = (id, o) => Object.assign({ id }, o || {});
  const B = (sx, sy, w, d, h, c, ic, lb) => ({ cx: (sx + sy) / 2, cy: (sy - sx) / 2, w, d, h, c, ic, lb });

  const FOLDERS = ['fin', 'rh', 'ven', 'pub'];
  const BASE = ['ana', 'bruno', 'caio', 'iam'].concat(FOLDERS);
  const LINKS = [['ana', 'iam'], ['bruno', 'iam'], ['caio', 'iam'], ['iam', 'fin', 'mgmt'], ['iam', 'rh', 'mgmt'], ['iam', 'ven', 'mgmt'], ['iam', 'pub', 'mgmt']];
  const GO = (u, f, k, w, blk) => ({ p: [u, 'iam', f], k: k || 'ok', d: 2, w: w || 0, blk: !!blk });
  const ROLES = { ana: ['FINANCEIRO', 'blue'], bruno: ['VENDAS', 'amber'], caio: ['ESTAGIÁRIO', 'green'] };

  const L = {
    id: 'acesso',
    title: 'Controle de acesso e menor privilégio',
    lede: 'Quem decide quem pode abrir cada pasta? Compare DAC, RBAC, ABAC e MAC, veja privilégios se acumulando sem ninguém perceber e aprenda a cortar o excesso.',
    min: 14, lvl: 'Iniciante',
    metrics: ['Modelo', 'Quem decide', 'O Bruno acessa', 'Risco'],
    legend: [['ok', 'acesso permitido'], ['bad', 'acesso indevido'], ['alert', 'decisão / revisão']],

    pos: {
      ext:   B(-4,  -16, 2,   2,   32, 'red',    'user',   'Parceiro externo'),
      ana:   B(-14, -10, 2,   2,   30, 'slate',  'user',   'Ana'),
      bruno: B(-22,  -2, 2,   2,   30, 'slate',  'user',   'Bruno'),
      caio:  B(-24,   7, 2,   2,   30, 'slate',  'user',   'Caio (estagiário)'),
      svc:   B(-16,   6, 1.8, 1.8, 26, 'slate',  'key',    'Conta de serviço'),
      iam:   B(0,    -2, 2.6, 2.6, 48, 'violet', 'lock',   'Controle de acesso'),
      fin:   B(16,   -8, 2.2, 2.2, 38, 'blue',   'doc',    'Financeiro'),
      rh:    B(21,   -1, 2.2, 2.2, 38, 'blue',   'doc',    'RH'),
      ven:   B(14,    6, 2.2, 2.2, 38, 'blue',   'doc',    'Vendas'),
      pub:   B(21,    8, 2.2, 2.2, 38, 'blue',   'doc',    'Público')
    },
    zones: [
      { id: 'ext', lb: 'FORA DA EMPRESA', c: 'red',    ids: ['ext'] },
      { id: 'pes', lb: 'PESSOAS',         c: 'green',  ids: ['ana', 'bruno', 'caio', 'svc'] },
      { id: 'pst', lb: 'PASTAS',          c: 'blue',   ids: FOLDERS, lx: 4 }
    ],

    learn: [
      { t: 'Diferenciar sujeito, objeto e permissão', at: 0 },
      { t: 'Reconhecer o modelo DAC e seu risco', at: 1 },
      { t: 'Organizar permissões por cargo com RBAC', at: 2 },
      { t: 'Identificar acúmulo de privilégios', at: 3 },
      { t: 'Fazer revisão de acesso e desligamento', at: 4 },
      { t: 'Usar atributos, regras e horário (ABAC)', at: 5 },
      { t: 'Entender o modelo MAC com rótulos', at: 6 },
      { t: 'Aplicar menor privilégio e separação de funções', at: 7 }
    ],

    exam: {
      items: [
        'No <b>DAC</b> (controle de acesso discricionário), quem decide quem acessa é o <b>dono</b> do recurso, como acontece numa pasta compartilhada. No <b>MAC</b> (controle de acesso mandatório), quem decide é o <b>sistema</b>, com base em rótulos e níveis, e nenhum usuário consegue mudar isso sozinho.',
        'No <b>RBAC</b> (controle de acesso baseado em funções), as permissões vêm do <b>cargo</b> ou do grupo da pessoa. No <b>ABAC</b> (baseado em atributos), a decisão usa <b>atributos</b> como departamento, aparelho, local e horário. O controle <b>baseado em regras</b> aplica regras fixas, como uma restrição de horário ou uma ACL (lista de controle de acesso) de firewall.',
        'O princípio do <b>menor privilégio</b> diz que cada pessoa recebe só o acesso necessário, pelo tempo necessário. A <b>separação de funções</b> divide uma tarefa crítica entre pessoas diferentes, para que ninguém consiga concluí-la sozinho.',
        'O <b>acúmulo de privilégios</b> (<i>permission creep</i>) acontece quando a pessoa muda de função e continua com os acessos antigos. Você combate isso com <b>revisão periódica</b> dos acessos e com um processo claro de entrada, mudança de função e saída.',
        'Contas de serviço e <b>contas órfãs</b> (que pertenciam a quem já saiu da empresa) são alvos comuns de ataque. Desative as contas no desligamento e revise com frequência as que estão sem dono.',
        'O <b>acesso de emergência</b> (<i>break glass</i>) é uma conta privilegiada guardada em cofre, usada só quando o login normal falha. Cada uso gera um alerta, e a senha é trocada depois. No acesso <b>just-in-time</b>, o privilégio é concedido na hora em que é preciso e expira sozinho.'
      ],
      terms: ['Sujeito', 'Objeto', 'ACL', 'DAC', 'MAC', 'RBAC', 'ABAC', 'Baseado em regras', 'Restrição de horário', 'Menor privilégio', 'Separação de funções', 'Permission creep', 'Revisão de acesso', 'Conta órfã', 'Conta de serviço', 'Acesso de emergência', 'Break glass', 'Just-in-time']
    },

    termAll: [
      ['whoami', 'analista — identidade e acesso da Aurora Tech'],
      ['date', 'seg 07 dez 2026 14:30:22 -03']
    ],

    steps: [
      /* 1 */ {
        k: 'con', short: 'Quem pode o quê', t: 'Quem pode o quê',
        body: [
          'Todo controle de acesso responde à mesma pergunta: este <b>sujeito</b> (uma pessoa ou um programa) pode fazer esta <b>ação</b> (ler, escrever, apagar) neste <b>objeto</b> (um arquivo, pasta ou sistema)?',
          'Na Aurora Tech, cada pasta tem uma lista de quem pode o quê, a <b>ACL</b>. O ponto de controle confere a lista a cada pedido. A diferença entre os modelos está em <b>quem decide</b> o que vai nessa lista.'
        ],
        tip: ['key', 'Autenticação diz <b>quem</b> é a pessoa (lição anterior). Controle de acesso, ou autorização, decide <b>o que</b> ela pode fazer.'],
        cap: 'Cada pessoa acessa a sua pasta passando pelo controle de acesso.',
        m: ['—', '—', 'Vendas', 'Baixo'],
        scene: { nodes: BASE, links: LINKS, packets: [GO('ana', 'fin'), GO('bruno', 'ven', 'ok', 0.8), GO('caio', 'pub', 'ok', 1.6)] },
        term: {
          chips: ['acl mostrar /srv/financeiro'],
          cmds: [
            ['acl mostrar /srv/financeiro', '[b]SUJEITO          LER   ESCREVER   APAGAR[/]\ngrupo-financeiro  [g]sim[/]   [g]sim[/]        não\ndiretoria         [g]sim[/]   não        não\nauditoria         [g]sim[/]   não        não\n[d]Quem não está na lista não acessa (negar por padrão).[/]']
          ]
        }
      },

      /* 2 */ {
        k: 'con', short: 'DAC', t: 'DAC: o dono decide',
        body: [
          'O Bruno criou a planilha de preços de 2027 em Vendas. No modelo <b>DAC</b> (discricionário), quem cria o arquivo é o <b>dono</b> e decide quem pode abrir. É o jeito padrão de pastas compartilhadas e documentos na nuvem.',
          'Com pressa para mandar a planilha a um parceiro, o Bruno compartilha com <b>“Qualquer pessoa com o link”</b>. O link é repassado e a tabela de preços chega a quem não devia.'
        ],
        tip: ['warn', 'DAC é flexível, mas depende do bom senso de cada dono. Basta um clique errado para expor um arquivo inteiro.'],
        cap: 'O dono (Bruno) compartilha demais e um parceiro externo acessa a pasta de Vendas.',
        chg: [['!', 'Planilha compartilhada com qualquer pessoa']],
        cmd: 'acl mostrar /srv/vendas/precos_2027.xlsx',
        m: ['DAC', 'o dono do arquivo', 'Vendas', 'Alto'],
        scene: {
          nodes: ['ana', N('bruno', { bd: ['DONO', 'amber'] }), 'caio', 'iam', 'fin', 'rh', N('ven', { tag: ['qualquer um com o link', 'red'] }), 'pub', N('ext', { tag: ['abriu a planilha', 'red'] })],
          links: LINKS.concat([['ext', 'iam', 'bad']]),
          packets: [GO('bruno', 'ven'), { p: ['ext', 'iam', 'ven'], k: 'bad', d: 2.4, w: 1 }]
        },
        term: {
          chips: ['acl mostrar /srv/vendas/precos_2027.xlsx', 'auditoria precos_2027.xlsx'],
          cmds: [
            ['acl mostrar /srv/vendas/precos_2027.xlsx', 'dono: [c]bruno.lima[/]\nbruno.lima         ler, escrever, compartilhar\n[r]qualquer pessoa com o link   ler[/]   [y]← definido pelo dono[/]'],
            ['auditoria precos_2027.xlsx', '14:02  bruno.lima      criou\n14:05  bruno.lima      [y]compartilhou: qualquer pessoa com o link[/]\n16:40  [r]anônimo (ip 201.x.x.x)[/]  leu\n16:52  [r]anônimo (ip 45.x.x.x)[/]   leu']
          ]
        }
      },

      /* 3 */ {
        k: 'def', short: 'RBAC', t: 'RBAC: permissão vem do cargo',
        body: [
          'A empresa passa a usar <b>RBAC</b> (baseado em papéis). As permissões ficam nos <b>cargos</b>: o grupo Vendas lê e escreve em Vendas, o Financeiro no Financeiro, estagiários só em Público. As pessoas entram nos grupos, e não recebem permissões soltas.',
          'Compartilhar com qualquer um deixa de ser opção do dono. Quando alguém entra na empresa, basta colocá-lo no grupo certo; ao mudar de função, troca-se o grupo.'
        ],
        tip: ['key', 'RBAC é o modelo mais comum em empresas porque escala: cem pessoas, dez cargos, dez conjuntos de permissões para manter.'],
        cap: 'Cada pessoa herda as permissões do seu cargo; o link aberto para fora não funciona mais.',
        chg: [['+', 'Permissões por cargo (grupos)'], ['+', 'Compartilhamento externo bloqueado']],
        cmd: 'grupos listar',
        m: ['RBAC', 'o cargo (grupo)', 'Vendas', 'Baixo'],
        scene: {
          nodes: [N('ana', { bd: ROLES.ana }), N('bruno', { bd: ROLES.bruno }), N('caio', { bd: ROLES.caio }), N('iam', { tag: ['cargo → permissão', 'violet'] }), 'fin', 'rh', 'ven', 'pub', 'ext'],
          links: LINKS.concat([['ext', 'iam', 'bad']]),
          packets: [GO('ana', 'fin'), GO('bruno', 'ven', 'ok', 0.7), GO('caio', 'pub', 'ok', 1.4), { p: ['ext', 'iam'], k: 'bad', d: 1.8, w: 0.4, blk: true }]
        },
        term: {
          chips: ['grupos listar', 'id bruno.lima'],
          cmds: [
            ['grupos listar', '[b]CARGO (GRUPO)   PERMISSÕES[/]\nfinanceiro      /srv/financeiro (ler, escrever)\nvendas          /srv/vendas (ler, escrever)\nrh              /srv/rh (ler, escrever)\nestagiario      /srv/publico (ler)\ntodos           /srv/publico (ler)'],
            ['id bruno.lima', 'bruno.lima  grupos=[c]vendas[/], todos']
          ]
        }
      },

      /* 4 */ {
        k: 'atk', short: 'Acúmulo', t: 'Acúmulo de privilégios',
        body: [
          'O Bruno foi transferido de Vendas para o Financeiro. Ganhou o grupo novo, mas ninguém tirou o antigo. Antes disso, ele tinha entrado “temporariamente” no grupo do RH para um projeto de 2025, e também ficou.',
          'Hoje ele acessa três áreas, embora precise de uma. Isso é <b>acúmulo de privilégios</b> (<i>permission creep</i>). Quando um malware infecta o PC do Bruno, leva junto tudo o que ele pode abrir.'
        ],
        tip: ['warn', 'Ninguém dá acesso demais de uma vez: ele se acumula aos poucos, a cada mudança sem limpeza. Por isso precisa de revisão periódica.'],
        cap: 'Com acessos acumulados, o malware no PC do Bruno chega a três pastas diferentes.',
        chg: [['!', 'Bruno mudou de área e manteve o acesso antigo'], ['!', 'Grupo temporário do RH nunca removido'], ['!', 'Malware usa todos os acessos dele']],
        cmd: 'acessos-efetivos bruno.lima',
        m: ['RBAC', 'o cargo (grupo)', 'Vendas + Financeiro + RH', 'Alto'],
        scene: {
          nodes: ['ana', N('bruno', { st: 'infected', bd: ['3 GRUPOS', 'red'] }), 'caio', 'iam', N('fin', { tag: ['copiado', 'red'] }), N('rh', { tag: ['copiado', 'red'] }), N('ven', { tag: ['copiado', 'red'] }), 'pub'],
          links: LINKS,
          packets: [GO('bruno', 'fin', 'bad'), GO('bruno', 'rh', 'bad', 0.6), GO('bruno', 'ven', 'bad', 1.2)]
        },
        term: {
          chips: ['id bruno.lima', 'acessos-efetivos bruno.lima'],
          cmds: [
            ['id bruno.lima', 'bruno.lima  grupos=[c]financeiro[/], [r]vendas[/], [r]rh-projeto-2025[/], todos\n[y]Função atual: analista financeiro.[/]'],
            ['acessos-efetivos bruno.lima', '/srv/financeiro   ler, escrever   [g](precisa)[/]\n/srv/vendas       ler, escrever   [r](cargo antigo)[/]\n/srv/rh           ler             [r](projeto encerrado em 2025)[/]\n/srv/publico      ler             [g](todos)[/]']
          ]
        }
      },

      /* 5 */ {
        k: 'def', short: 'Revisão', t: 'Revisão de acesso: entrou, mudou, saiu',
        body: [
          'A cada trimestre, os gestores recebem a lista de quem acessa as suas pastas e confirmam ou removem cada linha: é a <b>revisão de acesso</b>. A do Bruno cai para um grupo só.',
          'E o processo de RH passa a avisar a TI em toda <b>entrada</b>, <b>mudança</b> e <b>saída</b>. O Caio terminou o estágio na sexta: a conta foi desativada às 17h do último dia, em vez de virar uma <b>conta órfã</b> esquecida.'
        ],
        tip: ['key', 'Conta de quem saiu e continua ativa é um presente para o atacante: ninguém percebe quando ela é usada.'],
        cap: 'O Bruno fica só com o Financeiro; a conta do Caio, que saiu, é bloqueada.',
        chg: [['+', 'Revisão trimestral pelos gestores'], ['-', 'Grupos antigos do Bruno removidos'], ['+', 'Conta do Caio desativada no desligamento']],
        cmd: 'revisao acesso --trimestre 4',
        m: ['RBAC + revisão', 'cargo, revisado pelo gestor', 'Financeiro', 'Baixo'],
        scene: {
          nodes: [N('ana', { bd: ROLES.ana }), N('bruno', { bd: ['FINANCEIRO', 'blue'] }), N('caio', { st: 'isolated', tag: ['saiu: conta desativada', 'amber'] }), N('iam', { tag: ['revisão trimestral', 'violet'] }), 'fin', 'rh', 'ven', 'pub'],
          links: LINKS,
          packets: [GO('bruno', 'fin', 'ok'), { p: ['caio', 'iam'], k: 'bad', d: 1.6, w: 0.6, blk: true }, GO('ana', 'fin', 'ok', 1.2)]
        },
        term: {
          chips: ['revisao acesso --trimestre 4', 'conta status caio.melo'],
          cmds: [
            ['revisao acesso --trimestre 4', '[b]PASTA        PESSOA        GESTOR       DECISÃO[/]\n/srv/vendas  bruno.lima    Paula (Vendas)  [r]remover[/] — não está mais na equipe\n/srv/rh      bruno.lima    Júlia (RH)      [r]remover[/] — projeto encerrado\n/srv/financeiro bruno.lima  Renata (Fin.)   [g]manter[/]'],
            ['conta status caio.melo', 'caio.melo   [y]DESATIVADA[/] em 04/12/2026 17:00 (desligamento)\nsessões ativas encerradas · acessos revogados · e-mail redirecionado ao gestor']
          ]
        }
      },

      /* 6 */ {
        k: 'con', short: 'ABAC e regras', t: 'ABAC e regras: o contexto também conta',
        body: [
          'Às vezes o cargo não basta. No <b>ABAC</b> (baseado em atributos), a decisão considera várias características: departamento da pessoa, aparelho, local, horário, classificação do arquivo.',
          'A regra do Financeiro vira: “departamento = financeiro <b>e</b> aparelho da empresa <b>e</b> entre 7h e 20h”. A Ana tenta abrir uma planilha às 22h, do notebook pessoal, e é negada. Regras fixas como essa restrição de horário são o modelo <b>baseado em regras</b>.'
        ],
        tip: ['key', 'RBAC pergunta “qual seu cargo?”. ABAC pergunta “quem é você, de onde, com o quê, quando, e o que está tentando abrir?”.'],
        cap: 'Mesma pessoa, contexto diferente: o acesso noturno de aparelho pessoal é negado.',
        chg: [['+', 'Política por atributos no Financeiro'], ['+', 'Restrição de horário (7h às 20h)']],
        cmd: 'tail -n 2 decisoes.log',
        m: ['ABAC / regras', 'atributos e contexto', 'Financeiro (horário comercial)', 'Baixo'],
        scene: {
          nodes: [N('ana', { tag: ['22h, notebook pessoal', 'amber'] }), N('bruno', { bd: ['FINANCEIRO', 'blue'] }), N('caio', { st: 'isolated' }), N('iam', { tag: ['depto + aparelho + horário', 'violet'] }), 'fin', 'rh', 'ven', 'pub'],
          links: LINKS,
          packets: [{ p: ['ana', 'iam'], k: 'bad', d: 1.6, blk: true }, GO('bruno', 'fin', 'ok', 0.8)]
        },
        term: {
          chips: ['politica abac financeiro', 'tail -n 2 decisoes.log'],
          cmds: [
            ['politica abac financeiro', 'PERMITIR leitura/escrita em /srv/financeiro SE\n  usuario.departamento == "financeiro"\n  E dispositivo.gerenciado == verdadeiro\n  E hora ENTRE 07:00 E 20:00'],
            ['tail -n 2 decisoes.log', '15:10  bruno.lima  /srv/financeiro  dept=financeiro  dispositivo=gerenciado  [g]PERMITIDO[/]\n22:14  ana.souza   /srv/financeiro  dept=financeiro  dispositivo=[r]pessoal[/]  hora=[r]22:14[/]  [r]NEGADO[/]']
          ]
        }
      },

      /* 7 */ {
        k: 'con', short: 'MAC', t: 'MAC: rótulos que ninguém muda',
        body: [
          'No <b>MAC</b> (mandatório), cada arquivo recebe um <b>rótulo</b> de classificação (Público, Interno, Confidencial, Restrito) e cada pessoa recebe um <b>nível de habilitação</b>. Quem decide é o sistema, comparando os dois.',
          'Nem o dono do arquivo pode abrir exceções. Com nível Interno, o Bruno não lê nada Confidencial, ponto. É o modelo de governos e áreas militares; nas empresas, os rótulos costumam aparecer combinados com RBAC ou ABAC.'
        ],
        tip: ['key', 'Diferença-chave para a prova: no <b>DAC</b> o dono decide; no <b>MAC</b>, o sistema decide por rótulos e o dono não pode mudar.'],
        cap: 'O sistema compara rótulo e habilitação: o Bruno, com nível Interno, não abre o que é Confidencial.',
        chg: [['+', 'Rótulos de classificação nas pastas'], ['+', 'Nível de habilitação por pessoa']],
        cmd: 'acesso testar bruno.lima /srv/financeiro',
        m: ['MAC', 'o sistema (rótulos)', 'até Interno', 'Baixo'],
        scene: {
          nodes: [N('ana', { bd: ['NÍVEL: CONFIDENCIAL', 'blue'] }), N('bruno', { bd: ['NÍVEL: INTERNO', 'amber'] }), N('caio', { st: 'isolated' }), 'iam',
            N('fin', { bd: ['CONFIDENCIAL', 'red'] }), N('rh', { bd: ['RESTRITO', 'red'] }), N('ven', { bd: ['INTERNO', 'amber'] }), N('pub', { bd: ['PÚBLICO', 'green'] })],
          links: LINKS,
          packets: [GO('bruno', 'fin', 'bad', 0, true), GO('bruno', 'ven', 'ok', 0.9), GO('ana', 'fin', 'ok', 1.6)]
        },
        term: {
          chips: ['rotulos listar', 'acesso testar bruno.lima /srv/financeiro'],
          cmds: [
            ['rotulos listar', '[b]PASTA              RÓTULO[/]\n/srv/publico       [g]Público[/]\n/srv/vendas        [y]Interno[/]\n/srv/financeiro    [r]Confidencial[/]\n/srv/rh            [r]Restrito[/]'],
            ['acesso testar bruno.lima /srv/financeiro', 'habilitação de bruno.lima: [y]Interno[/]\nrótulo de /srv/financeiro: [r]Confidencial[/]\nresultado: [r]NEGADO[/] — habilitação menor que o rótulo\n[d]Nenhum dono, gestor ou ACL pode abrir exceção aqui.[/]']
          ]
        }
      },

      /* 8 */ {
        k: 'def', short: 'Menor privilégio', t: 'Menor privilégio e separação de funções',
        body: [
          'O princípio que amarra tudo: <b>menor privilégio</b>. Cada pessoa ou programa recebe só o acesso que precisa para o trabalho, e só pelo tempo necessário. A conta de serviço que gera relatórios só <b>lê</b> Vendas: não escreve, não apaga, não vê o Financeiro.',
          'E tarefas críticas são divididas: quem <b>cadastra</b> um fornecedor (Ana) não é quem <b>aprova</b> o pagamento (Bruno). Isso é <b>separação de funções</b>: uma fraude passaria a exigir duas pessoas combinadas.'
        ],
        tip: ['key', 'Menor privilégio reduz o estrago de qualquer incidente: um malware, um erro ou um funcionário mal-intencionado só alcançam o que aquela conta alcança.'],
        cap: 'A conta de serviço só lê Vendas; o cadastro e a aprovação de pagamento ficam com pessoas diferentes.',
        chg: [['+', 'Conta de serviço só com leitura em Vendas'], ['+', 'Cadastro e aprovação com pessoas diferentes'], ['-', 'Nenhum administrador permanente nas pastas']],
        cmd: 'sod verificar pagamento 4471',
        m: ['menor privilégio', 'o mínimo necessário', 'Financeiro (só o que precisa)', 'Baixo'],
        scene: {
          nodes: [N('ana', { tag: ['cadastra fornecedor', 'green'] }), N('bruno', { tag: ['aprova pagamento', 'green'] }), N('caio', { st: 'isolated' }), N('svc', { bd: ['SÓ LEITURA', 'green'] }), 'iam', 'fin', 'rh', 'ven', 'pub'],
          links: LINKS.concat([['svc', 'iam']]),
          packets: [GO('svc', 'ven', 'ok'), GO('svc', 'fin', 'bad', 0.8, true), GO('ana', 'fin', 'ok', 1.4), GO('bruno', 'fin', 'ok', 2)]
        },
        term: {
          chips: ['conta-servico mostrar svc-relatorios', 'sod verificar pagamento 4471', 'conta emergencia mostrar'],
          cmds: [
            ['conta emergencia mostrar', 'Conta:     emergencia-admin (global)\nGuarda:    senha em envelope no cofre + cópia no cofre de senhas, dividida entre 2 diretores\nMFA:       chave física própria, guardada junto\nUso:       só se o provedor de identidade estiver fora do ar\nAlerta:    [y]qualquer login dispara aviso ao SOC e à diretoria[/]\nÚltimo uso: 14/03 (teste) · senha trocada no mesmo dia'],
            ['conta-servico mostrar svc-relatorios', 'svc-relatorios\n  /srv/vendas      [g]ler[/]\n  /srv/financeiro  [r]sem acesso[/]\n  login interativo [r]proibido[/] · senha [g]gerenciada e trocada a cada 30 dias[/]'],
            ['sod verificar pagamento 4471', 'cadastro do fornecedor: [c]ana.souza[/]\naprovação do pagamento: [c]bruno.lima[/]\n[g]OK: pessoas diferentes (separação de funções respeitada)[/]']
          ]
        }
      },

      /* 9 */ {
        k: 'sum', short: 'Resumo', t: 'Resumo: modelos e princípios',
        body: [
          'Os modelos diferem em <b>quem decide</b>: no <b>DAC</b>, o dono; no <b>RBAC</b>, o cargo; no <b>ABAC</b>, atributos e contexto; nas <b>regras</b>, condições fixas como horário; no <b>MAC</b>, o sistema, por rótulos.',
          'Os princípios valem para todos: <b>menor privilégio</b>, <b>separação de funções</b>, <b>revisão de acesso</b> periódica e um processo de entrada, mudança e saída que não deixa sobras.'
        ],
        tip: ['key', 'Na prova: “dono compartilha” → DAC; “rótulo e habilitação” → MAC; “cargo” → RBAC; “horário, local, aparelho” → ABAC ou baseado em regras.'],
        cap: 'Acessos por cargo, com contexto, rótulos, mínimo necessário e revisão.',
        chg: [['+', 'DAC → trocado por RBAC'], ['+', 'Acúmulo → revisão trimestral'], ['+', 'Saída → conta desativada no dia'], ['+', 'Contexto → ABAC e horário'], ['+', 'Fraude → separação de funções']],
        cmd: 'acesso resumo',
        m: ['RBAC + ABAC', 'cargo + contexto', 'só Financeiro', 'Baixo'],
        scene: {
          nodes: [N('ana', { bd: ROLES.ana }), N('bruno', { bd: ['FINANCEIRO', 'blue'] }), N('caio', { st: 'isolated' }), N('svc', { bd: ['SÓ LEITURA', 'green'] }), 'iam', 'fin', 'rh', 'ven', 'pub', 'ext'],
          links: LINKS.concat([['svc', 'iam'], ['ext', 'iam', 'bad']]),
          packets: [GO('ana', 'fin'), GO('bruno', 'fin', 'ok', 0.7), GO('svc', 'ven', 'ok', 1.4), { p: ['ext', 'iam'], k: 'bad', d: 1.8, w: 0.4, blk: true }]
        },
        term: {
          chips: ['acesso resumo'],
          cmds: [
            ['acesso resumo', '[b]MODELO            QUEM DECIDE              EXEMPLO[/]\n[c]DAC[/]               o dono do recurso        pasta compartilhada\n[c]RBAC[/]              o cargo / grupo          grupo financeiro\n[c]ABAC[/]              atributos e contexto     depto + aparelho + horário\n[c]Baseado em regras[/] regras fixas             só das 7h às 20h\n[c]MAC[/]               o sistema, por rótulos   Confidencial × Interno']
          ]
        }
      }
    ]
  };

  window.LESSONS[L.id] = L;
})();
