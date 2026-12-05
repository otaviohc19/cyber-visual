/* Cyber Visual — data/lessons/entra.js
   Lição: Microsoft Entra: identidade na nuvem (SC-900, área 2 e conceitos de identidade da área 1).
   Entra ID e tipos de identidade → identidade híbrida → métodos de autenticação, MFA e proteção de senha
   → ID Protection (risco) → Acesso Condicional → funções do Entra e RBAC → PIM
   → ID Governance e revisões de acesso → resumo.
   Nomes de produtos e recursos conforme o guia de estudo do SC-900 (habilidades de 21/10/2026).
   As saídas do console imitam o portal e são simuladas; usuários, IPs e números são fictícios.
   Formato da cena e marcações do console: ver data/lessons/ransomware.js. */
(function () {
  const N = (id, o) => Object.assign({ id }, o || {});
  const B = (sx, sy, w, d, h, c, ic, lb) => ({ cx: (sx + sy) / 2, cy: (sy - sx) / 2, w, d, h, c, ic, lb });

  const BASE = ['ana', 'gst', 'ad', 'sync', 'eid', 'm365', 'az'];
  const LINKS = [['ana', 'eid'], ['gst', 'eid'], ['ad', 'sync'], ['sync', 'eid', 'mgmt'], ['eid', 'm365'], ['eid', 'az']];
  const LOGIN = [{ p: ['ana', 'eid', 'm365'], d: 2.4 }, { p: ['gst', 'eid', 'az'], d: 2.4, w: 1.2 }];

  const L = {
    id: 'entra',
    title: 'Microsoft Entra: identidade na nuvem',
    lede: 'Na nuvem, quem entra é decidido pela identidade, não pelo cabo de rede. Conheça o Microsoft Entra ID: tipos de identidade, identidade híbrida, MFA, Acesso Condicional, PIM e revisões de acesso.',
    min: 16, lvl: 'Iniciante',
    metrics: ['Identidade', 'Recurso do Entra', 'Risco', 'Situação'],
    legend: [['ok', 'acesso permitido'], ['bad', 'tentativa maliciosa'], ['alert', 'sincronização / política'], ['rest', 'bloqueio / correção']],

    pos: {
      ana:  B(-26, -9,  2.2, 2.2, 30, 'blue',   'user',   'Ana (funcionária)'),
      gst:  B(-24,  2,  2.2, 2.2, 30, 'slate',  'user',   'Parceiro (convidado)'),
      atk:  B(-25, 13,  2.2, 2.2, 34, 'red',    'hood',   'Atacante'),
      ad:   B(-8,  14,  2.4, 2.4, 40, 'slate',  'server', 'AD local'),
      sync: B(-2,   8,  2,   2,   30, 'slate',  'switch', 'Entra Connect'),
      eid:  B(-4,  -4,  2.6, 2.6, 48, 'violet', 'key',    'Microsoft Entra ID'),
      ca:   B(-12, -4,  1.6, 2.6, 42, 'amber',  'filter', 'Acesso Condicional'),
      idp:  B(0,  -15,  2,   2,   32, 'violet', 'eye',    'ID Protection'),
      pim:  B(6,  -12,  2,   2,   32, 'violet', 'lock',   'PIM'),
      gov:  B(10, -20,  2,   2,   30, 'violet', 'doc',    'ID Governance'),
      m365: B(12,   0,  2.4, 2.4, 40, 'blue',   'cloud',  'Microsoft 365'),
      az:   B(16,   9,  2.4, 2.4, 44, 'blue',   'server', 'Azure (assinatura)'),
      app:  B(20,  -4,  2,   2,   34, 'green',  'server', 'App de RH')
    },
    zones: [
      { id: 'usr', lb: 'USUÁRIOS',          c: 'red',    ids: ['ana', 'gst', 'atk'] },
      { id: 'onp', lb: 'ON-PREMISES',       c: 'blue',   ids: ['ad', 'sync'] },
      { id: 'ent', lb: 'MICROSOFT ENTRA',   c: 'violet', ids: ['eid', 'ca', 'idp', 'pim', 'gov'], lx: 2.4 },
      { id: 'app', lb: 'APLICAÇÕES',        c: 'green',  ids: ['m365', 'az', 'app'], lx: 2.4 }
    ],

    learn: [
      { t: 'Entender identidade como perímetro e os tipos de identidade', at: 0 },
      { t: 'Explicar identidade híbrida e federação', at: 1 },
      { t: 'Comparar métodos de autenticação e a proteção de senha', at: 2 },
      { t: 'Usar sinais de risco do ID Protection', at: 3 },
      { t: 'Montar uma política de Acesso Condicional', at: 4 },
      { t: 'Diferenciar funções do Entra, RBAC do Azure e PIM', at: 5 },
      { t: 'Governar acessos com revisões e ciclo de vida', at: 7 }
    ],

    exam: {
      items: [
        'O <b>Microsoft Entra ID</b> é o provedor de identidade na nuvem da Microsoft. Ele trabalha com <b>usuários</b> (internos e <b>convidados</b> externos), <b>dispositivos</b> e <b>identidades de carga de trabalho</b>, que são usadas por aplicativos, como as entidades de serviço e as <b>identidades gerenciadas</b>.',
        'Na <b>identidade híbrida</b>, o Active Directory (AD) local sincroniza com o Entra ID pelo Entra Connect Sync ou pelo Cloud Sync. O login pode usar <b>sincronização de hash de senha</b>, <b>autenticação de passagem</b> ou <b>federação</b>, que significa confiar na autenticação feita por outro provedor.',
        'Os métodos de autenticação são senha, <b>Microsoft Authenticator</b>, <b>Windows Hello for Business</b>, chaves <b>FIDO2</b> e passkeys, além de SMS e voz, que são os mais fracos. A <b>proteção de senha</b> bloqueia senhas banidas, e o <b>SSPR</b> (redefinição de senha por autoatendimento) deixa o próprio usuário redefinir a senha.',
        'O <b>Acesso Condicional</b> usa sinais como usuário, local, dispositivo, aplicativo e risco para decidir se vai bloquear, permitir, exigir MFA (autenticação multifator) ou exigir um dispositivo em conformidade. O <b>ID Protection</b> calcula o <b>risco de entrada</b> e o <b>risco de usuário</b>, como acontece quando uma credencial vaza.',
        'As <b>funções do Entra</b>, como a de Administrador Global, administram o diretório, enquanto o <b>RBAC do Azure</b> (controle de acesso baseado em funções) controla os recursos, com funções como Proprietário, Colaborador e Leitor. O <b>PIM</b> (Privileged Identity Management) dá acesso privilegiado <b>just-in-time</b>, só quando é preciso e com prazo para acabar.',
        'O <b>ID Governance</b> cuida do ciclo de vida dos acessos, com revisões de acesso, pacotes de acesso e fluxos de ciclo de vida.'
      ],
      terms: ['Microsoft Entra ID', 'Provedor de identidade', 'Serviço de diretório', 'Active Directory', 'Federação', 'Convidado (B2B)', 'Identidade de carga de trabalho', 'Identidade gerenciada', 'Entidade de serviço', 'Identidade híbrida', 'Sincronização de hash de senha', 'Autenticação de passagem', 'Microsoft Authenticator', 'Windows Hello for Business', 'FIDO2', 'Proteção de senha', 'SSPR', 'Acesso Condicional', 'ID Protection', 'Risco de entrada', 'Risco de usuário', 'Funções do Entra', 'RBAC do Azure', 'PIM', 'ID Governance', 'Revisão de acesso']
    },

    termAll: [
      ['whoami', 'administrador de identidade — locatário aurora-tech.onmicrosoft.com (fictício)'],
      ['date', 'qui 03 dez 2026 10:00:00 -03']
    ],

    steps: [
      /* 1 */ {
        k: 'con', short: 'Entra ID', t: 'A identidade é o novo perímetro',
        body: [
          'A Aurora Tech usa Microsoft 365 e Azure. As pessoas trabalham de casa, do celular, do cliente: não existe mais um “dentro da rede” para proteger. Quem decide o acesso é a <b>identidade</b>. O <b>Microsoft Entra ID</b> é o <b>provedor de identidade</b> da empresa na nuvem: autentica (quem é você?) e autoriza (o que pode fazer?).',
          'No Entra ID há vários tipos de identidade: <b>usuários</b> internos, como a Ana; <b>convidados</b>, como o parceiro externo; <b>dispositivos</b>; e <b>identidades de carga de trabalho</b>, usadas por aplicativos e serviços, como o app de RH, que tem uma <b>identidade gerenciada</b> em vez de senha guardada no código.'
        ],
        tip: ['key', '<b>Autenticação</b> prova quem você é; <b>autorização</b> define o que você pode fazer. O Entra ID faz as duas para todos os apps conectados a ele.'],
        cap: 'Funcionária e convidado entram pelo Entra ID, que libera Microsoft 365 e Azure.',
        m: ['usuários e convidados', 'Entra ID', '—', 'normal'],
        scene: {
          nodes: ['ana', 'gst', 'eid', 'm365', 'az', N('app', { tag: ['identidade gerenciada', 'green'] })],
          links: [['ana', 'eid'], ['gst', 'eid'], ['eid', 'm365'], ['eid', 'az'], ['app', 'eid', 'mgmt']],
          packets: LOGIN.concat([{ p: ['app', 'eid'], k: 'alert', d: 1.6, w: 2 }])
        },
        term: {
          chips: ['entra identidades resumo'],
          cmds: [
            ['entra identidades resumo', '[b]TIPO                              QUANTIDADE   EXEMPLO[/]\nUsuários (membros)                412          ana.souza@aurora-tech.com\nUsuários convidados (B2B)         37           carlos@parceiro.exemplo\nDispositivos registrados          389          NB-ANA-01\n[c]Identidades de carga de trabalho[/]  24           app-rh (identidade gerenciada)\n[d]Locatário fictício, saída simulada.[/]']
          ]
        }
      },

      /* 2 */ {
        k: 'con', short: 'Híbrida', t: 'Identidade híbrida: o AD local e a nuvem',
        body: [
          'A Aurora Tech ainda tem um <b>Active Directory</b> local, o <b>serviço de diretório</b> que guarda contas e grupos no escritório. Para não manter duas senhas, o <b>Entra Connect</b> sincroniza essas contas com o Entra ID: é a <b>identidade híbrida</b>.',
          'O login na nuvem pode funcionar de três jeitos: <b>sincronização de hash de senha</b> (o Entra ID valida um hash do hash da senha), <b>autenticação de passagem</b> (um agente pergunta ao AD local) ou <b>federação</b> (outro provedor autentica e o Entra ID confia nele).'
        ],
        tip: ['key', '<b>Federação</b> é uma relação de confiança: “se o provedor X disse que é a Ana, eu acredito”. É o mesmo princípio do login com outra conta em muitos sites.'],
        cap: 'Contas do AD local sobem para o Entra ID pela sincronização.',
        chg: [['+', '412 contas sincronizadas do AD local'], ['+', 'Login por sincronização de hash de senha'], ['~', 'Grupos de segurança mantidos no AD local']],
        cmd: 'entra connect status',
        m: ['contas do AD local', 'Entra Connect', '—', 'normal'],
        scene: {
          nodes: ['ana', 'gst', N('ad', { tag: ['412 contas', 'blue'] }), N('sync', { bd: ['SINCRONIZANDO', 'violet'] }), 'eid', 'm365', 'az'],
          links: LINKS,
          packets: [{ p: ['ad', 'sync', 'eid'], k: 'alert', d: 2.4 }].concat(LOGIN)
        },
        term: {
          chips: ['entra connect status', 'entra autenticacao hibrida'],
          cmds: [
            ['entra connect status', 'Origem:          AD local (aurora.local)\nÚltima sincronização: [g]há 12 min[/] (ciclo de 30 min)\nObjetos:        412 usuários · 58 grupos · 389 dispositivos\nMétodo de login: [c]sincronização de hash de senha[/]'],
            ['entra autenticacao hibrida', '[b]MÉTODO                              QUEM VALIDA A SENHA[/]\nSincronização de hash de senha      Entra ID (com o hash sincronizado)\nAutenticação de passagem            agente que consulta o AD local\nFederação                           outro provedor de identidade (confiança)']
          ]
        }
      },

      /* 3 */ {
        k: 'def', short: 'Autenticação', t: 'Métodos de autenticação e senhas melhores',
        body: [
          'O Entra ID aceita vários <b>métodos de autenticação</b>. Os fortes e sem senha: <b>Windows Hello for Business</b> (biometria ou PIN ligado ao aparelho), chaves <b>FIDO2</b> e passkeys, e o <b>Microsoft Authenticator</b> com confirmação de número. SMS e ligação existem, mas são os mais fracos.',
          'Com <b>MFA</b>, a senha sozinha não basta. E a própria senha fica melhor com a <b>proteção de senha</b>, que recusa senhas fáceis e da lista de banidas, e com a <b>redefinição de senha por autoatendimento</b> (SSPR), que tira a carga do suporte sem enfraquecer o processo.'
        ],
        tip: ['key', 'Na prova, “sem senha e resistente a phishing” aponta para <b>Windows Hello for Business</b> ou <b>FIDO2/passkeys</b>.'],
        cap: 'A Ana entra com MFA; senhas fracas são recusadas na hora da troca.',
        chg: [['+', 'MFA obrigatório para todos'], ['+', 'Windows Hello for Business nos notebooks'], ['+', 'Lista de senhas banidas com termos da empresa'], ['+', 'SSPR com dois métodos']],
        cmd: 'entra metodos registrados',
        m: ['Ana', 'métodos + MFA', 'baixo', 'PROTEGIDA'],
        scene: {
          nodes: [N('ana', { bd: ['WINDOWS HELLO', 'green'] }), 'gst', 'ad', 'sync', N('eid', { tag: ['MFA + senhas banidas', 'violet'] }), 'm365', 'az'],
          links: LINKS, packets: LOGIN
        },
        term: {
          chips: ['entra metodos registrados', 'entra senha testar "Aurora2026!"'],
          cmds: [
            ['entra metodos registrados', '[b]MÉTODO                        USUÁRIOS   FORÇA[/]\nWindows Hello for Business    301        [g]alta, sem senha[/]\nMicrosoft Authenticator       398        [g]alta (com número)[/]\nChave FIDO2 / passkey         22         [g]alta, sem senha[/]\nSMS                           14         [y]fraca (troca de chip)[/]'],
            ['entra senha testar "Aurora2026!"', '[r]Recusada[/]: contém termo banido (“aurora”) + ano\n[d]Proteção de senha: lista global da Microsoft + lista personalizada da empresa.[/]']
          ]
        }
      },

      /* 4 */ {
        k: 'atk', short: 'Risco', t: 'ID Protection: o login que não parecia da Ana',
        body: [
          'A senha da Ana apareceu num vazamento de outro site. O <b>ID Protection</b> percebe isso e marca <b>risco de usuário</b> alto (credencial vazada). Minutos depois, alguém tenta entrar com essa senha a partir de outro país, num navegador nunca visto: <b>risco de entrada</b> alto.',
          'O ID Protection usa sinais que a Microsoft vê em bilhões de logins: IP anônimo, viagem impossível, propriedades estranhas do acesso. Ele não bloqueia sozinho: entrega o risco para quem decide, o <b>Acesso Condicional</b>.'
        ],
        tip: ['key', '<b>Risco de entrada</b> = este login parece estranho. <b>Risco de usuário</b> = esta conta provavelmente está comprometida (ex.: senha vazada).'],
        cap: 'O atacante tenta usar a senha vazada; o ID Protection marca risco alto.',
        chg: [['!', 'Credencial vazada detectada'], ['!', 'Tentativa de login de outro país, navegador desconhecido']],
        cmd: 'entra id-protection riscos --usuario ana.souza',
        m: ['Ana', 'ID Protection', 'alto', 'EM RISCO'],
        scene: {
          nodes: ['ana', 'gst', N('atk', { tag: ['senha vazada da Ana', 'red'] }), 'ad', 'sync', 'eid', N('idp', { bd: ['RISCO ALTO', 'red'] }), 'm365', 'az'],
          links: LINKS.concat([['atk', 'eid', 'bad'], ['eid', 'idp', 'mgmt']]),
          packets: [{ p: ['atk', 'eid'], k: 'bad', d: 1.8 }, { p: ['eid', 'idp'], k: 'alert', d: 1.4, w: 1 }]
        },
        term: {
          chips: ['entra id-protection riscos --usuario ana.souza'],
          cmds: [
            ['entra id-protection riscos --usuario ana.souza', '[b]TIPO                 NÍVEL   DETECÇÃO[/]\nRisco de usuário     [r]alto[/]    credenciais vazadas\nRisco de entrada     [r]alto[/]    IP anônimo · propriedades de acesso incomuns\nOrigem do login:     203.0.113.91 (fora do país) · 03:12\n[d]Saída simulada.[/]']
          ]
        }
      },

      /* 5 */ {
        k: 'def', short: 'Acesso Condicional', t: 'Acesso Condicional: se isso, então aquilo',
        body: [
          'O <b>Acesso Condicional</b> é o motor de decisão do Entra ID. Cada política junta <b>sinais</b> (quem, de onde, de qual dispositivo, para qual app, com qual risco) e toma uma <b>decisão</b>: bloquear, permitir, ou permitir exigindo algo, como MFA, dispositivo em conformidade ou troca de senha.',
          'A política CA-03 diz: “risco de entrada alto → bloquear; risco de usuário alto → exigir MFA e troca segura de senha”. O atacante é barrado. Na manhã seguinte, a Ana entra com Windows Hello, troca a senha e o risco é resolvido.'
        ],
        tip: ['key', 'Acesso Condicional é o “ponto de decisão” do zero trust da Microsoft: verificar sempre, usando todos os sinais disponíveis.'],
        cap: 'O Acesso Condicional bloqueia o atacante e deixa a Ana entrar com MFA.',
        chg: [['+', 'Política CA-03: risco alto → bloquear'], ['+', 'Risco de usuário → MFA + troca de senha'], ['-', 'Risco da Ana resolvido após a troca']],
        cmd: 'entra acesso-condicional mostrar CA-03',
        m: ['Ana e atacante', 'Acesso Condicional', 'resolvido', 'BLOQUEADO'],
        scene: {
          nodes: ['ana', 'gst', 'atk', 'ad', 'sync', N('ca', { tag: ['risco alto → bloquear', 'amber'] }), 'eid', 'idp', 'm365', 'az'],
          links: [['ana', 'ca'], ['gst', 'ca'], ['atk', 'ca', 'bad'], ['ca', 'eid'], ['ad', 'sync'], ['sync', 'eid', 'mgmt'], ['eid', 'm365'], ['eid', 'az'], ['idp', 'ca', 'mgmt']],
          packets: [{ p: ['atk', 'ca'], k: 'bad', d: 1.8, blk: true }, { p: ['ana', 'ca', 'eid', 'm365'], d: 2.8, w: 1 }, { p: ['idp', 'ca'], k: 'alert', d: 1.4, w: 0.4 }]
        },
        term: {
          chips: ['entra acesso-condicional mostrar CA-03', 'entra logins --usuario ana.souza --ultimos 2'],
          cmds: [
            ['entra acesso-condicional mostrar CA-03', 'Atribuições:  todos os usuários (exceto contas de emergência)\nApps:         todos os aplicativos de nuvem\nCondições:    risco de entrada [r]alto[/] · risco de usuário [r]alto[/]\nConcessão:    entrada alta → [r]bloquear[/]\n              usuário alto → [g]exigir MFA + alteração de senha[/]\nEstado:       [g]ativada[/]'],
            ['entra logins --usuario ana.souza --ultimos 2', '[b]HORA    ORIGEM            RESULTADO[/]\n03:12   203.0.113.91      [r]bloqueado pela CA-03[/] (risco de entrada alto)\n08:41   escritório (SP)   [g]sucesso[/] · Windows Hello · senha trocada · risco resolvido']
          ]
        }
      },

      /* 6 */ {
        k: 'con', short: 'Funções e RBAC', t: 'Quem administra o quê',
        body: [
          'Há dois sistemas de permissão. As <b>funções do Microsoft Entra</b> administram o diretório: criar usuários, redefinir senhas, configurar políticas. O <b>Administrador Global</b> pode tudo e deve ser raríssimo; para tarefas comuns existem funções menores, como Administrador de Usuários ou de Helpdesk.',
          'O <b>RBAC do Azure</b> controla os <b>recursos</b> na nuvem (máquinas, bancos, redes), com funções como <b>Proprietário</b>, <b>Colaborador</b> e <b>Leitor</b>, atribuídas num escopo: assinatura, grupo de recursos ou recurso. Nos dois, vale o <b>menor privilégio</b>.'
        ],
        tip: ['warn', 'Erro comum: dar Administrador Global “para resolver rápido”. Uma conta dessas comprometida entrega o locatário inteiro.'],
        cap: 'Funções do Entra valem no diretório; RBAC do Azure vale nos recursos.',
        chg: [['-', 'Administradores Globais: 9 → 2'], ['+', 'Helpdesk com função de Administrador de Senhas'], ['+', 'Equipe de dev como Colaborador só no grupo de recursos dela']],
        cmd: 'entra funcoes atribuidas',
        m: ['administradores', 'funções + RBAC', 'médio → baixo', 'MITIGADO'],
        scene: {
          nodes: ['ana', 'gst', 'ad', 'sync', N('eid', { bd: ['FUNÇÕES DO ENTRA', 'violet'] }), 'm365', N('az', { bd: ['RBAC DO AZURE', 'blue'] })],
          links: LINKS, packets: LOGIN
        },
        term: {
          chips: ['entra funcoes atribuidas', 'az rbac listar --escopo rg-loja'],
          cmds: [
            ['entra funcoes atribuidas', '[b]FUNÇÃO DO ENTRA               MEMBROS   ANTES[/]\nAdministrador Global           [g]2[/]         [r]9[/]\nAdministrador de Usuários      3         3\nAdministrador de Senhas        5         0\nLeitor Global (auditoria)      2         0'],
            ['az rbac listar --escopo rg-loja', '[b]PRINCIPAL          FUNÇÃO DO AZURE   ESCOPO[/]\ngrupo-dev-loja     Colaborador       grupo de recursos rg-loja\ngrupo-auditoria    Leitor            assinatura inteira\napp-rh (gerenciada) Leitor           cofre kv-rh']
          ]
        }
      },

      /* 7 */ {
        k: 'def', short: 'PIM', t: 'PIM: privilégio só na hora e por pouco tempo',
        body: [
          'Mesmo os dois Administradores Globais não precisam do poder o tempo todo. Com o <b>Privileged Identity Management</b> (PIM), eles ficam <b>elegíveis</b>: a função não está ativa. Quando precisam, pedem a ativação com justificativa, passam por MFA e, se configurado, por aprovação.',
          'A função fica ativa por um <b>tempo limitado</b> (aqui, 2 horas) e depois some sozinha. Tudo é registrado e há alertas para ativações fora do padrão. É o <b>just-in-time</b> na prática: menos tempo com poder é menos tempo de exposição.'
        ],
        tip: ['key', 'PIM transforma acesso privilegiado <b>permanente</b> em <b>elegível</b>: o poder existe, mas só “acende” quando pedido, justificado e aprovado.'],
        cap: 'O administrador ativa a função pelo PIM por 2 horas, com aprovação.',
        chg: [['+', 'Funções privilegiadas como elegíveis'], ['+', 'Ativação: MFA + justificativa + aprovação'], ['+', 'Duração máxima: 2 h']],
        cmd: 'entra pim ativar "Administrador Global" --duracao 2h',
        m: ['administradores', 'PIM', 'baixo', 'CONTROLADO'],
        scene: {
          nodes: ['ana', 'gst', 'ad', 'sync', 'eid', N('pim', { tag: ['ativa por 2 h', 'violet'] }), 'm365', 'az'],
          links: LINKS.concat([['pim', 'eid', 'mgmt']]),
          packets: [{ p: ['pim', 'eid'], k: 'rest', d: 1.6 }].concat(LOGIN)
        },
        term: {
          chips: ['entra pim ativar "Administrador Global" --duracao 2h'],
          cmds: [
            ['entra pim ativar "Administrador Global" --duracao 2h', 'Solicitante:  rafael.ti (elegível)\nJustificativa: chamado CHG-2310 — configurar novo domínio\nMFA:          [g]ok[/]\nAprovação:    [g]aprovada por lucia.seg às 10:04[/]\nAtiva até:    [y]12:04[/] (expira sozinha)']
          ]
        }
      },

      /* 8 */ {
        k: 'def', short: 'Governança', t: 'ID Governance: o acesso certo, revisado',
        body: [
          'O parceiro externo ganhou acesso ao portal de vendas para um projeto que acabou há meses. O <b>Microsoft Entra ID Governance</b> evita esse acúmulo: <b>revisões de acesso</b> pedem, a cada trimestre, que o dono do recurso confirme quem ainda precisa. Quem não é confirmado perde o acesso.',
          'Além disso, <b>pacotes de acesso</b> juntam grupos, apps e sites num pedido só, com prazo de validade, e <b>fluxos de ciclo de vida</b> automatizam entrada, mudança de cargo e saída de funcionários.'
        ],
        tip: ['key', 'Revisão de acesso é o remédio do <b>acúmulo de privilégios</b>: ninguém lembra de pedir para perder um acesso, então o sistema pergunta.'],
        cap: 'A revisão trimestral remove o acesso do convidado que não precisa mais.',
        chg: [['-', '11 convidados removidos na revisão'], ['+', 'Pacote de acesso “Projeto Parceiro” com validade de 90 dias'], ['+', 'Fluxo de saída: conta desativada no último dia']],
        cmd: 'entra revisao-acesso resultado AR-Q4',
        m: ['convidados', 'ID Governance', 'baixo', 'CONTROLADO'],
        scene: {
          nodes: ['ana', N('gst', { st: 'locked', tag: ['acesso removido', 'green'] }), 'ad', 'sync', 'eid', N('gov', { bd: ['REVISÃO Q4', 'violet'] }), 'm365', 'az'],
          links: [['ana', 'eid'], ['gst', 'eid', 'cut'], ['ad', 'sync'], ['sync', 'eid', 'mgmt'], ['eid', 'm365'], ['eid', 'az'], ['gov', 'eid', 'mgmt']],
          packets: [{ p: ['gov', 'eid'], k: 'rest', d: 1.6 }, { p: ['ana', 'eid', 'm365'], d: 2.4, w: 1 }]
        },
        term: {
          chips: ['entra revisao-acesso resultado AR-Q4'],
          cmds: [
            ['entra revisao-acesso resultado AR-Q4', 'Escopo:     convidados com acesso ao portal de vendas\nRevisores:  donos do recurso\n[b]RESULTADO[/]\nAprovados:  26\n[g]Negados:    11 → acesso removido automaticamente[/]\nSem resposta: 0 (regra: sem resposta = remover)']
          ]
        }
      },

      /* 9 */ {
        k: 'sum', short: 'Resumo', t: 'Resumo: o Entra de ponta a ponta',
        body: [
          'O <b>Entra ID</b> é o provedor de identidade de usuários, convidados, dispositivos e cargas de trabalho, ligado ao AD local pela <b>identidade híbrida</b>. Métodos fortes e <b>MFA</b> protegem o login; o <b>ID Protection</b> mede o risco e o <b>Acesso Condicional</b> decide.',
          'Para administrar, <b>funções do Entra</b> e <b>RBAC do Azure</b> com menor privilégio, <b>PIM</b> para o acesso privilegiado só na hora e <b>ID Governance</b> com revisões de acesso para não acumular permissões.'
        ],
        tip: ['key', 'Na prova: “bloquear login de alto risco” → Acesso Condicional + ID Protection; “admin só quando precisar” → PIM; “confirmar periodicamente quem ainda precisa” → revisão de acesso; “app sem senha no código” → identidade gerenciada.'],
        cap: 'Identidades sincronizadas, login forte, decisões por risco e privilégios sob controle.',
        chg: [['+', 'Identidades → Entra ID + híbrida'], ['+', 'Login → métodos fortes + MFA'], ['+', 'Risco → ID Protection + Acesso Condicional'], ['+', 'Privilégio → funções, RBAC e PIM'], ['+', 'Governança → revisões e ciclo de vida']],
        cmd: 'entra resumo',
        m: ['todas', 'Entra completo', 'baixo', 'CONTROLADO'],
        scene: {
          nodes: ['ana', 'gst', 'atk', 'ad', 'sync', 'ca', 'eid', 'idp', 'pim', 'gov', 'm365', 'az', 'app'],
          links: [['ana', 'ca'], ['gst', 'ca'], ['atk', 'ca', 'bad'], ['ca', 'eid'], ['ad', 'sync'], ['sync', 'eid', 'mgmt'], ['eid', 'm365'], ['eid', 'az'], ['app', 'eid', 'mgmt'], ['idp', 'ca', 'mgmt']],
          packets: [{ p: ['atk', 'ca'], k: 'bad', d: 1.8, blk: true }, { p: ['ana', 'ca', 'eid', 'm365'], d: 2.8, w: 0.8 }]
        },
        term: {
          chips: ['entra resumo'],
          cmds: [
            ['entra resumo', '[b]NECESSIDADE                       RECURSO DO MICROSOFT ENTRA[/]\n[c]Diretório e login na nuvem[/]        Entra ID\n[c]Usar contas do AD local[/]           Entra Connect (identidade híbrida)\n[c]Login forte, sem senha[/]            Windows Hello, FIDO2, Authenticator + MFA\n[c]Detectar conta comprometida[/]       ID Protection\n[c]Decidir com base em sinais[/]        Acesso Condicional\n[c]Admin só quando preciso[/]           Privileged Identity Management\n[c]Revisar quem tem acesso[/]           ID Governance (revisões de acesso)']
          ]
        }
      }
    ]
  };

  window.LESSONS[L.id] = L;
})();
