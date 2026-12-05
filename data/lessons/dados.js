/* Cyber Visual — data/lessons/dados.js
   Lição: Proteção de dados, endpoints e mudanças (Security+ SY0-801: 3.3, 4.1, 1.2, 4.2 e partes de 5.1).
   Tipos, estados e classificação dos dados → mascaramento e tokenização → DLP → localização,
   soberania e geofencing → BYOD e MDM → segurança do endpoint (EDR/XDR, postura, hardening)
   → gestão de mudanças (CAB, backout, janela) → ciclo de vida e descarte → resumo.
   Empresa, números e incidentes são fictícios.
   Formato da cena e marcações do console: ver data/lessons/ransomware.js. */
(function () {
  const N = (id, o) => Object.assign({ id }, o || {});
  const B = (sx, sy, w, d, h, c, ic, lb) => ({ cx: (sx + sy) / 2, cy: (sy - sx) / 2, w, d, h, c, ic, lb });

  const BASE = ['web', 'gw', 'nb', 'cel', 'app', 'db', 'tok', 'fs'];
  const LINKS = [['web', 'gw'], ['gw', 'nb'], ['gw', 'cel'], ['nb', 'app'], ['cel', 'app'], ['app', 'db'], ['app', 'tok'], ['nb', 'fs']];
  const FLOW = [{ p: ['nb', 'app', 'db'], d: 2.2 }, { p: ['cel', 'app'], d: 1.6, w: 0.8 }, { p: ['nb', 'fs'], d: 1.6, w: 1.4 }];

  const L = {
    id: 'dados',
    title: 'Proteção de dados, endpoints e mudanças',
    lede: 'Os dados de clientes estão no banco, na pasta da equipe, no notebook e no celular de cada vendedor. Veja como classificar, mascarar, tokenizar e vigiar esses dados, proteger os aparelhos e mudar tudo isso sem derrubar a operação.',
    min: 16, lvl: 'Iniciante',
    metrics: ['Dado em foco', 'Onde está', 'Controle', 'Situação'],
    legend: [['ok', 'uso autorizado'], ['bad', 'vazamento / risco'], ['alert', 'gestão / política'], ['rest', 'bloqueado ou corrigido']],

    pos: {
      web:  B(-26, -6,  2.2, 2.2, 32, 'red',    'globe',  'Internet (e-mail pessoal)'),
      gw:   B(-14,  0,  1.6, 2.8, 50, 'amber',  'filter', 'DLP + proxy'),
      old:  B(-9,   9,  2,   2,   24, 'slate',  'pc',     'Notebook aposentado'),
      nb:   B(-4,  -2,  2.2, 2.2, 30, 'slate',  'pc',     'Notebook do vendedor'),
      cel:  B(0,  -11,  1.6, 1.6, 26, 'slate',  'phone',  'Celular pessoal (BYOD)'),
      app:  B(9,   -5,  2.4, 2.4, 44, 'blue',   'server', 'Sistema de vendas'),
      db:   B(15,   5,  2.4, 2.4, 48, 'blue',   'db',     'Banco de clientes'),
      tok:  B(21,  -8,  2,   2,   36, 'violet', 'key',    'Cofre de tokens'),
      fs:   B(8,    8,  2.2, 2.2, 34, 'blue',   'doc',    'Pasta da equipe'),
      mdm:  B(6,  -26,  2,   2,   32, 'green',  'phone',  'MDM'),
      edr:  B(12, -24,  2,   2,   34, 'green',  'shield', 'EDR / XDR'),
      cab:  B(19, -21,  2,   2,   30, 'violet', 'user',   'Comitê de mudanças (CAB)')
    },
    zones: [
      { id: 'net', lb: 'INTERNET',       c: 'red',    ids: ['web'], pad: 2 },
      { id: 'end', lb: 'ENDPOINTS',      c: 'blue',   ids: ['old', 'nb', 'cel'] },
      { id: 'dc',  lb: 'DATACENTER',     c: 'blue',   ids: ['app', 'db', 'tok', 'fs'] },
      { id: 'ges', lb: 'SEGURANÇA E GESTÃO', c: 'green', ids: ['mdm', 'edr', 'cab'] }
    ],

    learn: [
      { t: 'Classificar dados e reconhecer seus três estados', at: 0 },
      { t: 'Diferenciar criptografia, hash, mascaramento e tokenização', at: 1 },
      { t: 'Usar DLP para impedir vazamentos', at: 2 },
      { t: 'Considerar localização, soberania e geofencing', at: 3 },
      { t: 'Proteger aparelhos pessoais com MDM', at: 4 },
      { t: 'Proteger endpoints com EDR/XDR, postura e hardening', at: 5 },
      { t: 'Conduzir uma mudança segura e descartar ativos', at: 6 }
    ],

    exam: {
      items: [
        'O dado tem três estados: <b>em repouso</b> (guardado em disco ou banco), <b>em trânsito</b> (passando pela rede) e <b>em uso</b> (na memória, sendo processado). Quanto ao formato, ele pode ser <b>estruturado</b>, como tabelas, ou <b>não estruturado</b>, como documentos e e-mails.',
        'As classificações de dados mais comuns são pública, sensível, confidencial, restrita, crítica, secreta e ultrassecreta.',
        'O <b>mascaramento</b> esconde parte do dado na exibição, como em ***.***.123-45. A <b>tokenização</b> troca o dado por um token sem relação matemática com ele, e o original fica guardado num cofre. A <b>criptografia</b> pode ser revertida com a chave, enquanto o <b>hash</b> só vai em um sentido.',
        'A <b>desidentificação</b> e a <b>ofuscação</b> também reduzem a exposição dos dados.',
        'O <b>DLP</b> (prevenção contra perda de dados) reconhece dados sensíveis e bloqueia a saída deles, usando um <b>agente</b> instalado no endpoint ou um <b>proxy centralizado</b>. O <b>geofencing</b> aplica regras com base na localização, e a <b>soberania de dados</b> diz que os dados seguem as leis do país onde estão.',
        'O <b>MDM</b> (gerenciamento de dispositivos móveis) aplica regras ao celular, como exigir senha e criptografia, separar um contêiner corporativo e permitir o apagamento remoto.',
        'Para proteger o endpoint, você conta com <b>EDR</b> e <b>XDR</b> (detecção e resposta no endpoint e estendida), antivírus, <b>HIDS</b> e <b>HIPS</b> (detecção e prevenção de intrusão no host) e <b>802.1X</b> com checagem de <b>postura</b> do aparelho. O hardening (endurecimento da configuração) é feito por <b>Group Policy</b> ou <b>SELinux</b>.',
        'Na gestão de mudanças, cada mudança tem um dono e partes interessadas, passa por <b>análise de impacto</b>, é aprovada pelo <b>CAB</b> (comitê de aprovação de mudanças) e é testada. Ela também precisa de um <b>plano de volta</b> (<i>backout</i>) ou da decisão de corrigir seguindo em frente (<b>fail forward</b>), de uma <b>janela de manutenção</b> e de um <b>SOP</b> (procedimento operacional padrão).',
        'Durante a mudança, fique atento a reinício de serviços, aplicações legadas e dependências. Depois dela, atualize diagramas, políticas e o <b>controle de versão</b>.'
      ],
      terms: ['Dado em repouso', 'Dado em trânsito', 'Dado em uso', 'Estruturado', 'Não estruturado', 'Classificação', 'Mascaramento', 'Tokenização', 'Desidentificação', 'DLP', 'Geofencing', 'Soberania de dados', 'BYOD', 'MDM', 'Apagamento seletivo', 'EDR', 'XDR', 'HIPS', 'Postura do endpoint', 'Group Policy', 'SELinux', 'CAB', 'Análise de impacto', 'Plano de volta', 'Fail forward', 'Janela de manutenção', 'SOP', 'Controle de versão', 'Sanitização', 'Certificado de destruição']
    },

    termAll: [
      ['whoami', 'analista — segurança de dados da Aurora Tech'],
      ['date', 'seg 07 dez 2026 10:00:00 -03']
    ],

    steps: [
      /* 1 */ {
        k: 'con', short: 'Dados', t: 'Que dados são, onde estão e em que estado',
        body: [
          'Os dados de clientes da Aurora Tech aparecem em vários lugares: <b>estruturados</b> no banco (tabelas com nome, CPF e cartão) e <b>não estruturados</b> na pasta da equipe (planilhas, PDFs, e-mails). Cada conjunto recebe uma <b>classificação</b>, que define quem acessa e como proteger.',
          'O mesmo dado passa por três <b>estados</b>: <b>em repouso</b>, gravado no banco ou no disco do notebook; <b>em trânsito</b>, viajando pela rede; e <b>em uso</b>, aberto na memória do sistema de vendas. Cada estado pede um controle diferente.'
        ],
        tip: ['key', 'Repouso → criptografia de disco e banco. Trânsito → TLS e VPN. Uso → controle de acesso, e em alguns casos memória protegida pelo hardware.'],
        cap: 'O mesmo dado de cliente no banco, na pasta da equipe, no notebook e no celular.',
        m: ['cadastro de clientes', 'banco, pasta, notebook, celular', '—', 'normal'],
        scene: { nodes: BASE, links: LINKS, packets: FLOW },
        term: {
          chips: ['dados mapa'],
          cmds: [
            ['dados mapa', '[b]DADO                  TIPO             CLASSE        ONDE ESTÁ[/]\nCadastro de clientes  estruturado      [y]confidencial[/]  banco, sistema de vendas\nNúmero de cartão      estruturado      [r]restrito[/]      cofre de tokens\nPropostas comerciais  não estruturado  confidencial  pasta da equipe, notebooks\nCatálogo de produtos  não estruturado  [g]público[/]       site\n[d]Estados: repouso (banco, disco) · trânsito (rede) · uso (memória do sistema).[/]']
          ]
        }
      },

      /* 2 */ {
        k: 'def', short: 'Mascarar e tokenizar', t: 'Mostrar menos e guardar menos',
        body: [
          'O vendedor precisa confirmar o cliente, não ver o CPF inteiro. O sistema passa a exibir <b>***.***.123-45</b>: é <b>mascaramento</b>, que esconde parte do dado na tela sem mudar o que está guardado.',
          'O número do cartão vai além: no momento da compra é trocado por um <b>token</b> (tok_9f3a…), e só o <b>cofre de tokens</b> sabe o número real. O token não tem relação matemática com o cartão, então roubá-lo não adianta. Diferente da <b>criptografia</b>, que volta ao original com a chave, e do <b>hash</b>, que não volta nunca.'
        ],
        tip: ['key', 'Menos dado exposto é menos dado para vazar. Mascaramento protege a <b>tela</b>; tokenização tira o dado real do <b>sistema</b>.'],
        cap: 'O sistema de vendas guarda tokens; o número real do cartão fica só no cofre.',
        chg: [['+', 'CPF mascarado nas telas de venda'], ['+', 'Cartão tokenizado na compra'], ['-', 'Número de cartão removido do banco de vendas']],
        cmd: 'cliente mostrar 40117 --como vendedor',
        m: ['CPF e cartão', 'banco + cofre', 'mascaramento + tokenização', 'PROTEGIDA'],
        scene: {
          nodes: ['web', 'gw', N('nb', { bd: ['***.***.123-45', 'green'] }), 'cel', 'app', N('db', { bd: ['SÓ TOKENS', 'green'] }), N('tok', { tag: ['cartão real só aqui', 'violet'] }), 'fs'],
          links: LINKS,
          packets: [{ p: ['nb', 'app', 'tok'], k: 'alert', d: 2.2 }, { p: ['app', 'db'], d: 1.6, w: 1 }, { p: ['cel', 'app'], d: 1.6, w: 0.6 }]
        },
        term: {
          chips: ['cliente mostrar 40117 --como vendedor', 'select cartao from pedidos where id=88123'],
          cmds: [
            ['cliente mostrar 40117 --como vendedor', 'Nome:   Marina Lopes\nCPF:    [g]***.***.123-45[/]   (mascarado para o perfil vendedor)\nCartão: [g]**** **** **** 4821[/]\nE-mail: m***@exemplo.com'],
            ['select cartao from pedidos where id=88123', 'cartao\n--------------------------\n[g]tok_9f3a51c07e2b[/]\n[d]Um token: sem o cofre, não vale nada para quem roubar o banco.[/]']
          ]
        }
      },

      /* 3 */ {
        k: 'atk', short: 'DLP', t: 'A planilha que tentou sair',
        body: [
          'Um vendedor exporta 3 mil clientes para uma planilha e tenta mandá-la para o próprio e-mail pessoal “para trabalhar em casa”. Sem má intenção, mas os dados sairiam do controle da empresa.',
          'O <b>DLP</b> (prevenção de perda de dados) reconhece padrões como CPF e cartão e aplica a regra: <b>bloquear</b> e avisar. Ele pode rodar como <b>agente</b> no notebook (pega até pendrive e impressão) ou num <b>proxy centralizado</b>, por onde passa o tráfego para a internet.'
        ],
        tip: ['warn', 'DLP em modo “só registrar” é útil para ajustar regras, mas não impede nada. Defina quando ele passa a bloquear.'],
        cap: 'A planilha sai do notebook rumo ao e-mail pessoal e é barrada pelo DLP.',
        chg: [['!', 'Tentativa de envio de 3 mil CPFs para e-mail pessoal'], ['+', 'Envio bloqueado e usuário avisado']],
        cmd: 'dlp eventos --hoje',
        m: ['planilha de clientes', 'notebook → internet', 'DLP (agente + proxy)', 'BLOQUEADO'],
        scene: {
          nodes: ['web', N('gw', { tag: ['3 mil CPFs: bloqueado', 'green'] }), N('nb', { bd: ['AGENTE DLP', 'green'] }), 'cel', 'app', 'db', 'tok', 'fs'],
          links: [['web', 'gw', 'cut'], ['gw', 'nb', 'bad'], ['gw', 'cel'], ['nb', 'app'], ['cel', 'app'], ['app', 'db'], ['app', 'tok'], ['nb', 'fs']],
          packets: [{ p: ['fs', 'nb', 'gw'], k: 'bad', d: 2.2, blk: true }, { p: ['nb', 'app', 'db'], d: 2.2, w: 1 }]
        },
        term: {
          chips: ['dlp eventos --hoje', 'dlp regra mostrar dados-pessoais'],
          cmds: [
            ['dlp eventos --hoje', '[b]HORA   USUÁRIO       DESTINO               CONTEÚDO           AÇÃO[/]\n09:41  vend.paulo    webmail pessoal       [r]3.012 CPFs[/]          [g]bloqueado + aviso[/]\n09:43  vend.paulo    pendrive E:\\          [r]3.012 CPFs[/]          [g]bloqueado[/]\n10:05  fin.ana       banco.exemplo         1 CPF (boleto)     permitido'],
            ['dlp regra mostrar dados-pessoais', 'Detecta:   CPF válido, número de cartão (Luhn), rótulo “confidencial”\nLimite:    mais de 20 ocorrências no mesmo arquivo\nCanais:    e-mail, web, pendrive, impressão, nuvem pessoal\nAção:      bloquear + avisar usuário + alerta ao SOC']
          ]
        }
      },

      /* 4 */ {
        k: 'con', short: 'Localização', t: 'Onde o dado mora importa',
        body: [
          'A empresa quer guardar backups numa nuvem barata em outro país. Mas dados pessoais de brasileiros seguem a LGPD, e o país de destino tem suas próprias leis: é a questão da <b>soberania de dados</b>. A decisão: manter os dados de clientes em <b>região do Brasil</b>, com cópia de backup também no país.',
          'Para acesso, entra o <b>geofencing</b>: o sistema de vendas só aceita login de aparelhos localizados no Brasil, salvo exceção aprovada para viagens. E cada arquivo exportado recebe <b>marcação e rótulo</b> (“Confidencial — uso interno”), que o DLP também lê.'
        ],
        tip: ['key', '<b>Localização</b> e <b>soberania</b> são decisões de negócio e jurídicas antes de serem técnicas. Pergunte ao jurídico antes de escolher a região da nuvem.'],
        cap: 'Acessos de fora do país são barrados pelo geofencing; os dados ficam em região nacional.',
        chg: [['+', 'Dados e backups em região do Brasil'], ['+', 'Geofencing no login do sistema de vendas'], ['+', 'Rótulo automático em arquivos exportados']],
        cmd: 'acesso log --negados-por-local',
        m: ['cadastro de clientes', 'região Brasil', 'geofencing + rótulos', 'PROTEGIDA'],
        scene: {
          nodes: [N('web', { tag: ['login de fora do país', 'red'] }), 'gw', 'nb', 'cel', N('app', { bd: ['GEOFENCING', 'green'] }), N('db', { bd: ['REGIÃO BR', 'blue'] }), 'tok', N('fs', { bd: ['ROTULADO', 'blue'] })],
          links: [['web', 'gw', 'bad'], ['gw', 'nb'], ['gw', 'cel'], ['nb', 'app'], ['cel', 'app'], ['app', 'db'], ['app', 'tok'], ['nb', 'fs']],
          packets: [{ p: ['web', 'gw', 'nb', 'app'], k: 'bad', d: 2.6, blk: true }].concat(FLOW)
        },
        term: {
          chips: ['acesso log --negados-por-local'],
          cmds: [
            ['acesso log --negados-por-local', '[b]HORA   USUÁRIO      LOCAL DO APARELHO   RESULTADO[/]\n03:12  vend.paulo   fora do Brasil      [g]negado (geofencing)[/]  · senha certa, MFA não aprovado\n14:30  vend.rita    Lisboa              [g]permitido[/]            exceção de viagem até 12/12\n[d]Senha certa vinda de fora do país, de madrugada: também vale investigar.[/]']
          ]
        }
      },

      /* 5 */ {
        k: 'imp', short: 'BYOD', t: 'O celular pessoal que ficou no táxi',
        body: [
          'Os vendedores usam o próprio celular para o trabalho: é <b>BYOD</b> (traga seu próprio aparelho). Um deles esquece o celular num táxi, com e-mail corporativo e o app de vendas instalados.',
          'Como o aparelho está no <b>MDM</b>, o problema é pequeno: o MDM exigia senha e criptografia, e os apps da empresa ficam num <b>contêiner</b> separado. A TI faz um <b>apagamento seletivo</b>: some só o que é da empresa, e as fotos do vendedor continuam lá se o celular aparecer.'
        ],
        tip: ['key', 'Em BYOD, o acordo com o funcionário precisa dizer o que a empresa pode ver e apagar no aparelho. Sem isso, o MDM vira problema trabalhista.'],
        cap: 'O celular perdido recebe do MDM a ordem de apagar só o contêiner corporativo.',
        chg: [['!', 'Celular BYOD perdido'], ['+', 'Apagamento seletivo do contêiner corporativo'], ['+', 'Sessões do app de vendas revogadas']],
        cmd: 'mdm dispositivo CEL-PAULO',
        m: ['e-mail e app de vendas', 'celular pessoal', 'MDM (contêiner + apagamento)', 'CONTIDO'],
        scene: {
          nodes: ['web', 'gw', 'nb', N('cel', { st: 'isolated', tag: ['perdido no táxi', 'amber'] }), 'app', 'db', 'tok', 'fs', N('mdm', { tag: ['apagar só o contêiner', 'green'] })],
          links: [['web', 'gw'], ['gw', 'nb'], ['gw', 'cel', 'cut'], ['nb', 'app'], ['cel', 'app', 'cut'], ['app', 'db'], ['app', 'tok'], ['nb', 'fs'], ['mdm', 'cel', 'mgmt']],
          packets: [{ p: ['mdm', 'cel'], k: 'rest', d: 2 }, { p: ['nb', 'app', 'db'], d: 2.2, w: 0.8 }]
        },
        term: {
          chips: ['mdm dispositivo CEL-PAULO', 'mdm apagar CEL-PAULO --seletivo'],
          cmds: [
            ['mdm dispositivo CEL-PAULO', 'Modelo:        BYOD (aparelho do funcionário)\nSenha:         [g]exigida (6 dígitos + biometria)[/]\nCriptografia:  [g]ativa[/]\nContêiner:     e-mail, app de vendas, arquivos da empresa\nÚltimo contato: hoje 08:51 · localização desativada (política BYOD)'],
            ['mdm apagar CEL-PAULO --seletivo', '[g]✓[/] contêiner corporativo apagado\n[g]✓[/] tokens de sessão do app de vendas revogados\n[g]✓[/] conta de e-mail desconectada\n[d]Fotos e apps pessoais não foram tocados.[/]']
          ]
        }
      },

      /* 6 */ {
        k: 'def', short: 'Endpoint', t: 'O notebook como linha de frente',
        body: [
          'No notebook, as camadas são: <b>EDR</b> (detecta e responde a comportamento suspeito), com o <b>XDR</b> juntando sinais de e-mail, rede e identidade; antivírus para o que é conhecido; e <b>HIPS</b> para bloquear ações perigosas no próprio host.',
          'Antes de entrar na rede, o notebook passa pela checagem de <b>postura</b> do NAC, que trabalha junto com o <b>802.1X</b>: disco cifrado, EDR ativo, patches em dia. Quem falha vai para uma rede de quarentena. A configuração segura (<b>hardening</b>) chega por <b>Group Policy</b> nos Windows e por <b>SELinux</b> nos servidores Linux. E a política de <b>mesa limpa</b> vale para o papel também.'
        ],
        tip: ['key', 'Postura é perguntar “este aparelho está saudável?” <b>antes</b> de dar acesso, não depois do incidente.'],
        cap: 'O notebook só entra na rede depois de provar que está cifrado, atualizado e com EDR ativo.',
        chg: [['+', 'Checagem de postura no 802.1X'], ['+', 'Hardening por Group Policy e SELinux'], ['+', 'EDR com resposta automática']],
        cmd: 'nac postura NB-VEND-12',
        m: ['notebooks', 'endpoint', 'EDR/XDR + postura', 'PROTEGIDA'],
        scene: {
          nodes: ['web', 'gw', N('nb', { tag: ['postura: ok', 'green'] }), 'cel', 'app', 'db', 'tok', 'fs', N('edr', { bd: ['XDR', 'green'] })],
          links: LINKS.concat([['edr', 'nb', 'mgmt']]),
          packets: [{ p: ['nb', 'edr'], k: 'alert', d: 2 }].concat(FLOW)
        },
        term: {
          chips: ['nac postura NB-VEND-12', 'gpo listar --computadores'],
          cmds: [
            ['nac postura NB-VEND-12', '[b]CHECAGEM            RESULTADO[/]\nDisco cifrado       [g]sim[/]\nEDR ativo           [g]sim (versão atual)[/]\nPatches             [g]em dia[/]\nFirewall local      [g]ligado[/]\nDecisão: [g]VLAN de vendas[/]   (se falhar: VLAN de quarentena)'],
            ['gpo listar --computadores', '[b]GPO                          EFEITO[/]\nCriptografia de disco         obrigatória\nBloqueio de tela              5 minutos\nPowerShell                    modo restrito para usuários\nMídia removível               somente pendrives da empresa\n[d]Servidores Linux: SELinux em modo enforcing.[/]']
          ]
        }
      },

      /* 7 */ {
        k: 'def', short: 'Mudança', t: 'Mudar sem derrubar: gestão de mudanças',
        body: [
          'A TI quer ativar o agente DLP em <b>modo de bloqueio</b> em todos os 300 notebooks. Antes, o pedido vai ao <b>CAB</b> (comitê de mudanças): tem <b>dono</b>, <b>partes interessadas</b> (vendas, financeiro), <b>análise de impacto</b>, resultado dos <b>testes</b> num grupo piloto e um <b>plano de volta</b> (backout).',
          'A análise mostra impactos técnicos: o agente exige <b>reiniciar o serviço</b>, um sistema <b>legado</b> do financeiro não funciona com ele e há <b>dependências</b> com o proxy. Decisão: aplicar na <b>janela de manutenção</b> de sábado, seguir o <b>SOP</b>, deixar o legado como exceção e, depois, atualizar <b>diagramas</b>, <b>políticas</b> e o <b>controle de versão</b> da configuração.'
        ],
        tip: ['key', '<b>Plano de volta</b> desfaz a mudança se der errado. <b>Fail forward</b> é o contrário: corrigir para a frente quando voltar é mais arriscado. Os dois precisam estar decididos <b>antes</b> da janela.'],
        cap: 'A mudança passa pelo comitê antes de chegar aos notebooks.',
        chg: [['+', 'Pedido CHG-2291 aprovado pelo CAB'], ['+', 'Piloto em 20 notebooks sem falhas'], ['~', 'Sistema legado do financeiro como exceção'], ['+', 'Janela: sábado 22h–2h']],
        cmd: 'mudanca mostrar CHG-2291',
        m: ['configuração do DLP', '300 notebooks', 'CAB + janela + backout', 'APROVADA'],
        scene: {
          nodes: ['web', 'gw', N('nb', { bd: ['PILOTO OK', 'green'] }), 'cel', 'app', 'db', 'tok', 'fs', 'edr', N('cab', { tag: ['CHG-2291 aprovada', 'violet'] })],
          links: LINKS.concat([['cab', 'edr', 'mgmt'], ['edr', 'nb', 'mgmt']]),
          packets: [{ p: ['cab', 'edr', 'nb'], k: 'alert', d: 2.6 }].concat(FLOW)
        },
        term: {
          chips: ['mudanca mostrar CHG-2291', 'git log --oneline dlp-config'],
          cmds: [
            ['mudanca mostrar CHG-2291', 'Título:      DLP em modo de bloqueio em todos os notebooks\nDono:        equipe de segurança · Partes: vendas, financeiro, TI\nImpacto:     reinício do serviço do agente; [y]app legado FIN-OLD incompatível[/]\nTestes:      piloto com 20 notebooks por 2 semanas, 0 falhas\nBackout:     reverter política para “só registrar” (5 min)\nJanela:      sáb 12/12, 22h–2h · SOP-DLP-03\nCAB:         [g]aprovada[/] em 08/12'],
            ['git log --oneline dlp-config', 'b7e21c0  modo bloqueio para grupo Notebooks (CHG-2291)\n4a9f0d3  exceção para FIN-OLD (CHG-2291)\n91c3e7a  piloto: 20 notebooks\n[d]Toda mudança de configuração tem histórico e pode ser revertida.[/]']
          ]
        }
      },

      /* 8 */ {
        k: 'def', short: 'Descarte', t: 'O fim da vida de um ativo',
        body: [
          'Todo ativo tem <b>ciclo de vida</b>: planejamento, compra, atribuição a alguém, acompanhamento no inventário e, um dia, <b>descarte</b>. Um lote de notebooks velhos vai ser vendido, e cada um passou anos com dados de clientes.',
          'Antes de sair, cada disco é <b>sanitizado</b>: apagamento seguro ou destruição física para os que falharem. O fornecedor entrega um <b>certificado de destruição</b>, e o inventário registra a baixa. Os dados também têm ciclo: criação, uso, distribuição, <b>retenção</b> pelo prazo definido e descarte.'
        ],
        tip: ['warn', 'Formatação rápida não apaga. Um disco “formatado” assim devolve arquivos com ferramentas gratuitas. Use métodos de sanitização reconhecidos (como os do guia NIST SP 800-88) e guarde a evidência.'],
        cap: 'O notebook aposentado tem o disco sanitizado antes de sair da empresa.',
        chg: [['+', '42 discos sanitizados'], ['+', '3 discos com falha destruídos fisicamente'], ['+', 'Certificado de destruição arquivado'], ['-', '45 ativos baixados do inventário']],
        cmd: 'ativos descarte lote 2026-12',
        m: ['discos antigos', 'notebooks aposentados', 'sanitização + certificado', 'DESCARTADO'],
        scene: {
          nodes: ['web', 'gw', N('old', { st: 'locked', tag: ['disco sanitizado', 'green'] }), 'nb', 'cel', 'app', 'db', 'tok', 'fs'],
          links: LINKS,
          packets: FLOW
        },
        term: {
          chips: ['ativos descarte lote 2026-12'],
          cmds: [
            ['ativos descarte lote 2026-12', '[b]ETAPA                          RESULTADO[/]\nAtivos no lote                 45 notebooks\nApagamento seguro verificado   [g]42[/]\nFalha no apagamento            [y]3 → destruição física[/]\nCertificado de destruição      [g]CERT-7731 arquivado[/]\nInventário                     45 ativos baixados em 07/12']
          ]
        }
      },

      /* 9 */ {
        k: 'sum', short: 'Resumo', t: 'Resumo: o dado, o aparelho e a mudança',
        body: [
          'Proteger dados começa por saber <b>quais são</b>, <b>onde estão</b> e <b>em que estado</b>. Depois, mostrar menos (<b>mascaramento</b>), guardar menos (<b>tokenização</b>), vigiar a saída (<b>DLP</b>) e respeitar a <b>localização</b> e a <b>soberania</b>.',
          'Os aparelhos ganham <b>MDM</b>, <b>EDR/XDR</b>, checagem de <b>postura</b> e hardening. Tudo isso muda com processo: <b>CAB</b>, teste, plano de volta e janela. E, no fim, o ativo é <b>sanitizado</b> com evidência.'
        ],
        tip: ['key', 'Na prova: “esconder parte do dado na tela” → mascaramento; “trocar por valor sem relação, original num cofre” → tokenização; “regra por localização” → geofencing; “apagar só os dados da empresa no celular” → MDM com apagamento seletivo; “desfazer a mudança” → plano de volta.'],
        cap: 'Dados classificados e reduzidos, aparelhos sob gestão e mudanças com processo.',
        chg: [['+', 'Dados → classificação, mascaramento, tokenização'], ['+', 'Saída → DLP e rótulos'], ['+', 'Local → região Brasil e geofencing'], ['+', 'Aparelhos → MDM, EDR/XDR, postura'], ['+', 'Processo → CAB, backout e descarte com certificado']],
        cmd: 'dados resumo',
        m: ['todos', 'mapeados', 'em camadas', 'CONTROLADO'],
        scene: {
          nodes: ['web', N('gw', { bd: ['DLP', 'green'] }), 'old', 'nb', 'cel', 'app', 'db', 'tok', 'fs', 'mdm', 'edr', 'cab'],
          links: LINKS.concat([['mdm', 'cel', 'mgmt'], ['edr', 'nb', 'mgmt'], ['cab', 'edr', 'mgmt']]),
          packets: FLOW
        },
        term: {
          chips: ['dados resumo'],
          cmds: [
            ['dados resumo', '[b]PROBLEMA                        CONTROLE NA LIÇÃO[/]\n[c]CPF visível demais[/]              mascaramento por perfil\n[c]Cartão no banco de vendas[/]       tokenização + cofre\n[c]Planilha para e-mail pessoal[/]    DLP (agente + proxy)\n[c]Dados e acessos de fora[/]         região Brasil + geofencing\n[c]Celular pessoal perdido[/]         MDM: apagamento seletivo\n[c]Notebook inseguro na rede[/]       postura 802.1X + EDR/XDR\n[c]Mudança arriscada[/]               CAB, piloto, backout, janela\n[c]Notebook vendido[/]                sanitização + certificado']
          ]
        }
      }
    ]
  };

  window.LESSONS[L.id] = L;
})();
