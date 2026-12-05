/* Cyber Visual — data/lessons/controles.js
   Lição: Tipos de controles de segurança.
   Um invasor tenta chegar à sala de servidores; cada passo mostra um TIPO de controle agindo
   (dissuasivo, preventivo, detectivo, corretivo, compensatório, diretivo), e os selos mostram a CATEGORIA
   (técnico, físico, operacional, gerencial).
   Formato da cena e marcações do console: ver data/lessons/ransomware.js. */
(function () {
  const N = (id, o) => Object.assign({ id }, o || {});
  const B = (sx, sy, w, d, h, c, ic, lb) => ({ cx: (sx + sy) / 2, cy: (sy - sx) / 2, w, d, h, c, ic, lb });

  /* Selos de categoria: a cor identifica a categoria em toda a lição. */
  const TEC = ['TÉCNICO', 'blue'], FIS = ['FÍSICO', 'amber'], OPE = ['OPERACIONAL', 'green'], GER = ['GERENCIAL', 'violet'];

  const BASE = ['intr', 'door', 'emp', 'guard', 'srv', 'bkp'];
  const LINKS = [['intr', 'door'], ['door', 'emp'], ['emp', 'srv'], ['guard', 'srv'], ['srv', 'bkp']];
  const MGMT = [['cam', 'guard', 'mgmt'], ['mon', 'srv', 'mgmt']];
  const WORK = { p: ['emp', 'srv'], d: 1.4 };

  const L = {
    id: 'controles',
    title: 'Tipos de controles de segurança',
    lede: 'Porta, câmera, vigilante, backup, política: veja cada tipo de controle agir contra um invasor e aprenda a classificá-los como a prova pede.',
    min: 12, lvl: 'Iniciante',
    metrics: ['Categoria', 'Tipo', 'Controle em foco', 'Invasor'],
    legend: [['ok', 'acesso legítimo'], ['bad', 'invasor'], ['alert', 'alerta'], ['rest', 'correção']],

    pos: {
      intr:  B(-30,  3,  2.2, 2.2, 34, 'red',    'hood',   'Invasor'),
      sign:  B(-24, -4,  1.8, 1.8, 30, 'amber',  'doc',    'Placa “monitorado”'),
      door:  B(-19,  0,  1.4, 2.8, 52, 'amber',  'lock',   'Porta com crachá'),
      cam:   B(-10, -6,  1.8, 1.8, 30, 'violet', 'eye',    'Câmera'),
      guard: B(-3,  -3,  2,   2,   32, 'slate',  'user',   'Vigilante'),
      emp:   B(-7,   4,  2,   2,   32, 'slate',  'user',   'Funcionária'),
      srv:   B(7,    0,  2.4, 2.4, 52, 'blue',   'server', 'Servidor'),
      mon:   B(12,  -6,  2.2, 2.2, 38, 'violet', 'eye',    'Monitoramento'),
      bkp:   B(13,   4,  2.2, 2.2, 40, 'blue',   'db',     'Backup'),
      pol:   B(-1,  12,  2,   2,   30, 'violet', 'doc',    'Política')
    },
    zones: [
      { id: 'rua',  lb: 'RUA',                c: 'red',    ids: ['intr', 'sign'] },
      { id: 'rec',  lb: 'RECEPÇÃO',           c: 'blue',   ids: ['cam', 'guard', 'emp'] },
      { id: 'sala', lb: 'SALA DE SERVIDORES', c: 'blue',   ids: ['srv', 'mon', 'bkp'] },
      { id: 'ger',  lb: 'DIRETORIA',          c: 'violet', ids: ['pol'] }
    ],

    learn: [
      { t: 'Classificar controles nas 4 categorias', at: 1 },
      { t: 'Diferenciar dissuasivo, preventivo e detectivo', at: 4 },
      { t: 'Reconhecer tailgating e como impedir', at: 4 },
      { t: 'Usar controles corretivos e compensatórios', at: 6 },
      { t: 'Entender o papel dos controles diretivos', at: 7 }
    ],

    exam: {
      items: [
        'Os controles se dividem em 4 <b>categorias</b>: técnico, gerencial (<i>managerial</i>), operacional e físico. A categoria responde à pergunta “<b>como</b> o controle é implementado?”.',
        'Os controles também têm 6 <b>tipos</b>: preventivo, dissuasivo (<i>deterrent</i>), detectivo, corretivo, compensatório e diretivo. O tipo responde à pergunta “<b>o que</b> o controle faz?”.',
        'Um mesmo controle pode ter mais de um tipo. Uma câmera <b>visível</b>, por exemplo, é dissuasiva, porque desencoraja o ataque, e detectiva, porque registra o que aconteceu.',
        'O controle <b>compensatório</b> entra quando o controle principal não é viável, como num sistema legado ou quando falta uma peça, e oferece uma proteção equivalente.',
        'No <b>tailgating</b>, o invasor entra colado em quem tem acesso, sem que a pessoa perceba. No <b>piggybacking</b>, a pessoa deixa o invasor entrar de propósito. O controle típico contra os dois é a antessala de acesso (<i>access control vestibule</i>), uma sala com duas portas que não abrem ao mesmo tempo.'
      ],
      terms: ['Técnico', 'Gerencial', 'Operacional', 'Físico', 'Preventivo', 'Dissuasivo', 'Detectivo', 'Corretivo', 'Compensatório', 'Diretivo', 'Tailgating', 'Access control vestibule', 'Crachá']
    },

    termAll: [
      ['whoami', 'analista — segurança corporativa da Aurora Tech'],
      ['date', 'qui 03 dez 2026 06:20:11 -03']
    ],

    steps: [
      /* 1 */ {
        k: 'con', short: 'Controle', t: 'O que é um controle de segurança',
        body: [
          'Qualquer medida que reduz um risco é um <b>controle</b>: uma porta, uma senha, um backup, uma regra escrita. A Aurora Tech guarda os servidores numa sala no fundo do escritório.',
          'A prova classifica todo controle de duas formas: pela <b>categoria</b> (como ele é implementado) e pelo <b>tipo</b> (o que ele faz contra a ameaça). Vamos montar as duas listas.'
        ],
        tip: ['key', 'Duas perguntas resolvem quase toda questão: <b>quem ou o que executa</b> o controle? E <b>quando ele age</b>: antes, durante ou depois do incidente?'],
        cap: 'Um escritório comum: a funcionária usa o servidor e o backup roda à noite. Lá fora, alguém observa.',
        m: ['—', '—', '—', 'LÁ FORA'],
        scene: { nodes: BASE, links: LINKS, packets: [WORK, { p: ['srv', 'bkp'], d: 1.4, w: 1 }] },
        term: {
          chips: ['controles --ajuda'],
          cmds: [
            ['controles --ajuda', 'Todo controle tem [c]uma categoria[/] e [y]um ou mais tipos[/].\n\n[c]CATEGORIA[/] (como é feito)     [y]TIPO[/] (o que faz)\ntécnico                     preventivo   → impede\ngerencial                   dissuasivo   → desencoraja\noperacional                 detectivo    → percebe\nfísico                      corretivo    → conserta\n                            compensatório → substitui\n                            diretivo     → orienta']
          ]
        }
      },

      /* 2 */ {
        k: 'con', short: 'Categorias', t: 'Categorias: como o controle é feito',
        body: [
          '<b>Técnicos</b> são executados por tecnologia: MFA, firewall, criptografia, monitoramento. <b>Físicos</b> protegem o espaço: porta, fechadura, câmera, cerca. <b>Operacionais</b> são executados por pessoas no dia a dia: ronda do vigilante, rotina de backup, treinamento.',
          '<b>Gerenciais</b> são decisões e documentos da gestão: política, análise de risco, plano de segurança. Repare nos selos: o mesmo objetivo, proteger a sala, usa as quatro categorias.'
        ],
        tip: ['key', 'Dica para a categoria: se uma <b>máquina</b> executa, é técnico; se uma <b>pessoa</b> executa um procedimento, é operacional; se é um <b>papel</b> aprovado pela gestão, é gerencial; se é algo que você pode <b>tocar</b> no prédio, é físico.'],
        cap: 'Cada controle ganhou um selo com a sua categoria: técnico, físico, operacional ou gerencial.',
        chg: [['+', 'Técnico: MFA e monitoramento'], ['+', 'Físico: porta e câmera'], ['+', 'Operacional: vigilante e backup'], ['+', 'Gerencial: política']],
        cmd: 'controles listar --por categoria',
        m: ['4 categorias', '—', 'todos', 'LÁ FORA'],
        scene: {
          nodes: ['intr', N('door', { bd: FIS }), N('cam', { bd: FIS }), N('guard', { bd: OPE }), 'emp', N('srv', { bd: TEC }), N('mon', { bd: TEC }), N('bkp', { bd: OPE }), N('pol', { bd: GER })],
          links: LINKS.concat(MGMT, [['pol', 'guard', 'mgmt']]),
          packets: [WORK]
        },
        term: {
          chips: ['controles listar --por categoria'],
          cmds: [
            ['controles listar --por categoria', '[b]CATEGORIA     CONTROLES NESTA EMPRESA[/]\n[c]Técnico[/]       MFA nos servidores, monitoramento (SIEM), criptografia\n[y]Físico[/]        porta com crachá, câmera, fechadura do rack\n[g]Operacional[/]   ronda do vigilante, rotina de backup, treinamento\n[v]Gerencial[/]     política de acesso, análise de risco anual']
          ]
        }
      },

      /* 3 */ {
        k: 'def', short: 'Dissuasivo', t: 'Dissuasivo: fazer desistir',
        body: [
          'De madrugada, o invasor ronda o prédio querendo chegar aos servidores. Na entrada, uma placa avisa <i>“Área monitorada 24h”</i> e a câmera está bem à vista.',
          'São controles <b>dissuasivos</b>: não impedem nada, mas fazem o invasor pensar duas vezes. Iluminação forte, cerca alta e avisos de login (“acesso monitorado”) também entram aqui.'
        ],
        tip: ['key', 'Uma câmera <b>visível</b> é dissuasiva e detectiva ao mesmo tempo. Um controle pode ter mais de um tipo.'],
        cap: 'A placa e a câmera à vista fazem o invasor hesitar antes de tentar entrar.',
        chg: [['+', 'Placa “área monitorada”'], ['~', 'Câmera instalada à vista']],
        cmd: 'cat placa.txt',
        m: ['Físico', 'Dissuasivo', 'Placa + câmera visível', 'HESITANDO'],
        scene: {
          nodes: [N('intr', { tag: ['vale a pena?', 'amber'] }), N('sign', { tag: ['dissuasivo', 'amber'] }), 'door', N('cam', { bd: FIS }), 'guard', 'emp', 'srv', 'bkp'],
          links: LINKS.concat([['intr', 'sign', 'cut']]),
          packets: [{ p: ['intr', 'sign'], k: 'bad', d: 1.6, blk: true }]
        },
        term: {
          chips: ['cat placa.txt'],
          cmds: [
            ['cat placa.txt', '┌───────────────────────────────┐\n│   [y]ÁREA MONITORADA 24 HORAS[/]   │\n│  Imagens gravadas e enviadas  │\n│     à central de segurança    │\n└───────────────────────────────┘\n[d]Não tranca nada. Só faz o invasor achar que não compensa.[/]']
          ]
        }
      },

      /* 4 */ {
        k: 'def', short: 'Preventivo', t: 'Preventivo: impedir a entrada',
        body: [
          'Ele tenta assim mesmo. A porta só abre com <b>crachá</b> e, na sala, os servidores pedem <b>MFA</b>. Controles <b>preventivos</b> agem <b>antes</b>: impedem que o incidente aconteça.',
          'Outros exemplos: firewall bloqueando uma porta de rede, cadeado no rack, antessala com duas portas (<i>access control vestibule</i>) e permissões mínimas de acesso.'
        ],
        tip: ['key', 'Preventivo costuma ser o mais barato: evitar sai mais em conta do que detectar e remediar.'],
        cap: 'Sem crachá válido, a porta não abre. O invasor é barrado do lado de fora.',
        chg: [['+', 'Porta com leitor de crachá'], ['+', 'MFA para entrar nos servidores']],
        cmd: 'grep NEGADO porta.log',
        m: ['Físico + técnico', 'Preventivo', 'Crachá + MFA', 'BARRADO'],
        scene: {
          nodes: ['intr', 'sign', N('door', { tag: ['preventivo', 'green'], bd: FIS }), 'cam', 'guard', 'emp', N('srv', { bd: ['MFA', 'blue'] }), 'bkp'],
          links: LINKS,
          packets: [{ p: ['intr', 'door'], k: 'bad', d: 1.6, blk: true }, WORK]
        },
        term: {
          chips: ['grep NEGADO porta.log'],
          cmds: [
            ['grep negado porta.log', '02:41:07  PORTA-01  [r]NEGADO[/]  sem crachá (botão de saída forçado)\n02:41:19  PORTA-01  [r]NEGADO[/]  crachá desconhecido (ID 0000)\n[g]A porta continuou fechada.[/]']
          ]
        }
      },

      /* 5 */ {
        k: 'def', short: 'Detectivo', t: 'Detectivo: perceber o que passou',
        body: [
          'Às 6h, uma funcionária abre a porta com o próprio crachá e o invasor entra <b>colado nela</b>. Isso é <b>tailgating</b> (se ela segurasse a porta para ele de propósito, seria <i>piggybacking</i>): o controle preventivo foi contornado.',
          'A câmera registra duas pessoas para um crachá e avisa o vigilante. Controles <b>detectivos</b> não impedem: eles mostram que algo aconteceu ou está acontecendo. Logs, alarmes, IDS e auditorias também são detectivos.'
        ],
        tip: ['warn', 'Contra tailgating, o preventivo certo é a <b>antessala</b> com duas portas ou a catraca de uma pessoa por vez, mais o treinamento de não segurar a porta.'],
        cap: 'O invasor entra junto com a funcionária. A câmera percebe e alerta o vigilante (violeta).',
        chg: [['!', 'Invasor entrou de carona (tailgating)'], ['+', 'Câmera alerta: 2 pessoas, 1 crachá']],
        cmd: 'cam eventos --hoje',
        m: ['Físico + operacional', 'Detectivo', 'Câmera + vigilante', 'ENTROU'],
        scene: {
          nodes: [N('intr', { st: 'infected' }), 'sign', N('door', { tag: ['carona!', 'red'] }), N('cam', { tag: ['detectivo', 'violet'], bd: FIS }), N('guard', { bd: OPE }), 'emp', 'srv', 'bkp'],
          links: LINKS.concat([['cam', 'guard', 'mgmt']]),
          packets: [{ p: ['intr', 'door', 'emp'], k: 'bad', d: 2.2 }, { p: ['cam', 'guard'], k: 'alert', d: 1.2, w: 1.4 }]
        },
        term: {
          chips: ['cam eventos --hoje', 'grep 06:12 porta.log'],
          cmds: [
            ['cam eventos --hoje', '06:12:04  CAM-02  entrada · crachá=bia.lima · pessoas=[r]2[/]  → [y]ALERTA tailgating[/]\n06:12:05  CAM-02  alerta enviado ao rádio do vigilante'],
            ['grep 06:12 porta.log', '06:12:03  PORTA-01  [g]LIBERADO[/]  crachá=bia.lima\n[d]Para a porta, foi um acesso normal. Só a câmera percebeu a segunda pessoa.[/]']
          ]
        }
      },

      /* 6 */ {
        k: 'def', short: 'Corretivo', t: 'Corretivo: consertar o estrago',
        body: [
          'Antes de o vigilante chegar, o invasor espeta um pendrive num servidor e instala um malware. O vigilante o tira do prédio, mas o estrago já foi feito.',
          'Controles <b>corretivos</b> agem <b>depois</b>: devolvem o ambiente ao normal. O servidor é reinstalado do zero e os dados voltam do <b>backup</b>. Aplicar um patch e trocar senhas expostas também são corretivos.'
        ],
        tip: ['key', 'Ordem mental: <b>preventivo</b> (antes) → <b>detectivo</b> (durante) → <b>corretivo</b> (depois).'],
        cap: 'O vigilante conteve o invasor; o servidor é reinstalado e os dados voltam do backup (verde).',
        chg: [['!', 'Malware instalado via pendrive'], ['+', 'Servidor reinstalado'], ['+', 'Dados restaurados do backup']],
        cmd: 'backup restore srv01 --snapshot 05h00',
        m: ['Técnico + operacional', 'Corretivo', 'Reinstalar + restaurar', 'CONTIDO'],
        scene: {
          nodes: ['intr', 'sign', 'door', 'cam', N('guard', { tag: ['invasor retirado', 'green'] }), 'emp', N('srv', { st: 'restoring', tag: ['corretivo', 'green'] }), N('bkp', { bd: OPE })],
          links: LINKS,
          packets: [{ p: ['bkp', 'srv'], k: 'rest', d: 1.3 }, { p: ['bkp', 'srv'], k: 'rest', d: 1.3, w: 0.7 }]
        },
        term: {
          chips: ['usb-log srv01', 'backup restore srv01 --snapshot 05h00'],
          cmds: [
            ['usb-log srv01', '06:15:48  srv01  [r]dispositivo USB conectado[/]  (SanFlash 32 GB)\n06:15:52  srv01  [r]executado: E:\\setup.exe[/]\n[d]Mais um motivo para bloquear portas USB nos servidores (preventivo técnico).[/]'],
            ['backup restore srv01 --snapshot 05h00', 'Reinstalando srv01 a partir da imagem padrão…  [g]ok[/]\nRestaurando dados do snapshot 05h00…           [g]ok[/]\n[g]srv01 de volta ao normal em 1h40.[/]']
          ]
        }
      },

      /* 7 */ {
        k: 'def', short: 'Compensatório', t: 'Compensatório: o plano B',
        body: [
          'Na semana seguinte, o leitor de crachá queima e a peça só chega em três dias. Deixar a porta destrancada não é opção.',
          'Até lá, um vigilante fica fixo na entrada, confere documento e anota cada acesso num livro. É um controle <b>compensatório</b>: substitui o controle ideal quando ele não é viável, com proteção parecida.'
        ],
        tip: ['key', 'Outro exemplo clássico: um sistema antigo que não recebe mais atualização é isolado numa rede separada e monitorado de perto.'],
        cap: 'Com o leitor quebrado, o vigilante na porta faz o papel dele e barra quem não se identifica.',
        chg: [['!', 'Leitor de crachá quebrado'], ['+', 'Vigilante fixo na porta'], ['+', 'Livro de registro de acessos']],
        cmd: 'cat livro_acessos.txt',
        m: ['Operacional', 'Compensatório', 'Vigilante na porta', 'BARRADO'],
        scene: {
          nodes: ['intr', 'sign', N('door', { st: 'isolated', tag: ['leitor quebrado', 'amber'] }), 'cam', N('guard', { tag: ['compensatório', 'green'], bd: OPE }), 'emp', 'srv', 'bkp'],
          links: LINKS.concat([['guard', 'door', 'mgmt']]),
          packets: [{ p: ['intr', 'door'], k: 'bad', d: 1.6, blk: true }, { p: ['guard', 'door'], k: 'alert', d: 1.2, w: 0.6 }, WORK]
        },
        term: {
          chips: ['cat livro_acessos.txt'],
          cmds: [
            ['cat livro_acessos.txt', '[b]HORA   NOME            DOCUMENTO   CONFERIDO POR[/]\n07:58  Bia Lima        crachá+RG   vigilante Rui\n08:03  Caio Souza      crachá+RG   vigilante Rui\n08:10  [r]desconhecido[/]    —           [r]entrada recusada[/]\n[d]Mais lento que o leitor, mas a porta continua protegida.[/]']
          ]
        }
      },

      /* 8 */ {
        k: 'con', short: 'Diretivo', t: 'Diretivo: dizer o que deve ser feito',
        body: [
          'O incidente mostrou uma falha humana: a funcionária segurou a porta por gentileza. A diretoria aprova uma <b>política de acesso físico</b> e todos passam por um treinamento curto.',
          'Controles <b>diretivos</b> dizem às pessoas o que fazer: políticas, normas, procedimentos, placas de instrução (“não segure a porta para desconhecidos”). Eles só funcionam se as pessoas seguirem, por isso andam junto com treinamento e fiscalização.'
        ],
        tip: ['warn', 'Diretivo não força nada sozinho. “Proibido entrar sem crachá” só vale com porta, câmera e alguém conferindo.'],
        cap: 'A política aprovada pela diretoria orienta a funcionária e o vigilante (violeta).',
        chg: [['+', 'Política de acesso físico'], ['+', 'Treinamento contra tailgating'], ['+', 'Placa “não segure a porta”']],
        cmd: 'cat politica_acesso_fisico.md',
        m: ['Gerencial', 'Diretivo', 'Política + treinamento', 'BARRADO'],
        scene: {
          nodes: ['intr', 'sign', N('door', { bd: FIS }), 'cam', N('guard', { bd: OPE }), N('emp', { tag: ['treinada', 'green'] }), 'srv', 'bkp', N('pol', { tag: ['diretivo', 'violet'], bd: GER })],
          links: LINKS.concat([['pol', 'emp', 'mgmt'], ['pol', 'guard', 'mgmt']]),
          packets: [{ p: ['pol', 'emp'], k: 'alert', d: 1.4 }, { p: ['pol', 'guard'], k: 'alert', d: 1.6, w: 0.5 }, WORK]
        },
        term: {
          chips: ['cat politica_acesso_fisico.md'],
          cmds: [
            ['cat politica_acesso_fisico.md', '[b]POL-07 · Acesso físico[/]   aprovada pela diretoria em 10/12/2026\n1. Cada pessoa passa o [c]próprio[/] crachá. Não segure a porta para ninguém.\n2. Visitantes só entram acompanhados e com crachá de visitante.\n3. Pendrives são proibidos na sala de servidores.\n4. Viu alguém sem crachá? Avise a segurança (ramal 2020).']
          ]
        }
      },

      /* 9 */ {
        k: 'sum', short: 'Resumo', t: 'Resumo: categoria × tipo',
        body: [
          'A <b>categoria</b> diz <b>como</b> o controle é feito: técnico, físico, operacional ou gerencial. O <b>tipo</b> diz <b>o que</b> ele faz: dissuadir, prevenir, detectar, corrigir, compensar ou orientar.',
          'Segurança boa combina vários: o invasor hesitou com a placa, foi barrado pela porta, entrou de carona, foi detectado pela câmera, o estrago foi corrigido com o backup e a política fecha a brecha humana.'
        ],
        tip: ['key', 'Na prova, sublinhe o verbo do enunciado: “impedir” → preventivo; “desencorajar” → dissuasivo; “identificar” → detectivo; “restaurar” → corretivo; “alternativa” → compensatório; “orientar” → diretivo.'],
        cap: 'Todos os controles juntos, cada um com a sua categoria.',
        chg: [['+', 'Dissuasivo → placa, câmera visível'], ['+', 'Preventivo → crachá, MFA'], ['+', 'Detectivo → câmera, monitoramento'], ['+', 'Corretivo → backup'], ['+', 'Compensatório → vigilante fixo'], ['+', 'Diretivo → política']],
        cmd: 'controles matriz',
        m: ['4 categorias', '6 tipos', 'defesa em camadas', 'BARRADO'],
        scene: {
          nodes: ['intr', N('sign', { bd: FIS }), N('door', { bd: FIS }), N('cam', { bd: FIS }), N('guard', { bd: OPE }), 'emp', N('srv', { bd: TEC }), N('mon', { bd: TEC }), N('bkp', { bd: OPE }), N('pol', { bd: GER })],
          links: LINKS.concat(MGMT, [['pol', 'emp', 'mgmt']]),
          packets: [{ p: ['intr', 'door'], k: 'bad', d: 1.6, blk: true }, WORK]
        },
        term: {
          chips: ['controles matriz'],
          cmds: [
            ['controles matriz', '[b]TIPO            EXEMPLO NESTA LIÇÃO         CATEGORIA[/]\n[y]Dissuasivo[/]      placa, câmera visível       físico\n[g]Preventivo[/]      porta com crachá · MFA      físico · técnico\n[v]Detectivo[/]       câmera · monitoramento      físico · técnico\n[c]Corretivo[/]       reinstalar + backup         técnico · operacional\n[g]Compensatório[/]   vigilante fixo na porta     operacional\n[v]Diretivo[/]        política de acesso          gerencial']
          ]
        }
      }
    ]
  };

  window.LESSONS[L.id] = L;
})();
