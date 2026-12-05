/* Cyber Visual — data/lessons/ir.js
   Lição: Resposta a incidentes na prática.
   Um vazamento de dados por servidor web comprometido, fase por fase:
   preparação → detecção → análise → contenção → forense → erradicação → recuperação → comunicação → lições.
   Formato da cena e marcações do console: ver data/lessons/ransomware.js. */
(function () {
  const N = (id, o) => Object.assign({ id }, o || {});
  const B = (sx, sy, w, d, h, c, ic, lb) => ({ cx: (sx + sy) / 2, cy: (sy - sx) / 2, w, d, h, c, ic, lb });

  const CORE = ['web', 'db', 'siem', 'csirt', 'plan'];
  const LINKS = [['web', 'db'], ['siem', 'web', 'mgmt'], ['csirt', 'siem'], ['plan', 'csirt', 'mgmt']];
  const ATK = [['atk', 'web', 'bad']];
  const USE = { p: ['web', 'db'], d: 1.4 };
  const VAZ = '50 mil clientes';

  const L = {
    id: 'ir',
    title: 'Resposta a incidentes na prática',
    lede: 'Um servidor invadido e dados de clientes vazando. Acompanhe a equipe de resposta fase por fase, da preparação às lições aprendidas, com forense, cadeia de custódia e comunicação à ANPD.',
    min: 16, lvl: 'Iniciante',
    metrics: ['Fase', 'Hosts afetados', 'Dados expostos', 'Situação'],
    legend: [['ok', 'operação normal'], ['bad', 'ataque / vazamento'], ['alert', 'ação da equipe / evidência'], ['rest', 'restauração']],

    pos: {
      atk:   B(-24,  2,  2.2, 2.2, 36, 'red',    'hood',   'Atacante'),
      web:   B(-16,  4,  2.4, 2.4, 46, 'blue',   'server', 'Servidor web'),
      db:    B(-10, 10,  2.4, 2.4, 48, 'blue',   'db',     'Banco de clientes'),
      plan:  B(-14, -14, 2,   2,   30, 'violet', 'doc',    'Plano de resposta'),
      siem:  B(-8,  -8,  2.2, 2.2, 40, 'violet', 'eye',    'SIEM'),
      csirt: B(2,   -6,  2.2, 2.2, 32, 'slate',  'user',   'Equipe de resposta'),
      fx:    B(12,  -6,  2.2, 2.2, 34, 'slate',  'pc',     'Estação forense'),
      evid:  B(18, -10,  2,   2,   32, 'amber',  'lock',   'Cofre de evidências'),
      bkp:   B(8,   10,  2.2, 2.2, 40, 'green',  'db',     'Backup limpo'),
      dpo:   B(21,   0,  2,   2,   30, 'violet', 'user',   'Jurídico / DPO'),
      anpd:  B(24,  -6,  2.2, 2.2, 34, 'amber',  'bank',   'ANPD e titulares')
    },
    zones: [
      { id: 'inet', lb: 'INTERNET',     c: 'red',    ids: ['atk'] },
      { id: 'prod', lb: 'PRODUÇÃO',     c: 'blue',   ids: ['web', 'db'] },
      { id: 'resp', lb: 'RESPOSTA',     c: 'violet', ids: ['plan', 'siem', 'csirt'] },
      { id: 'fx',   lb: 'FORENSE',      c: 'amber',  ids: ['fx', 'evid'] },
      { id: 'rec',  lb: 'RECUPERAÇÃO',  c: 'green',  ids: ['bkp'] },
      { id: 'com',  lb: 'COMUNICAÇÃO',  c: 'violet', ids: ['dpo', 'anpd'] }
    ],

    learn: [
      { t: 'Preparar plano, equipe e exercícios', at: 0 },
      { t: 'Detectar e classificar a gravidade', at: 1 },
      { t: 'Definir escopo, linha do tempo e IoCs', at: 2 },
      { t: 'Conter sem destruir evidências', at: 3 },
      { t: 'Seguir a ordem de volatilidade e a cadeia de custódia', at: 4 },
      { t: 'Erradicar e recuperar com segurança', at: 6 },
      { t: 'Comunicar de acordo com o plano e a LGPD', at: 7 },
      { t: 'Fechar com lições aprendidas e causa raiz', at: 8 }
    ],

    exam: {
      items: [
        'A CompTIA usa esta ordem para a resposta a incidentes: <b>preparação, detecção, análise, contenção, erradicação, recuperação e lições aprendidas</b>.',
        'A <b>ordem de volatilidade</b> vai do mais volátil ao menos volátil: cache e registradores, memória RAM, arquivos temporários, disco, logs remotos e backups. Colete as evidências nessa ordem.',
        'A <b>cadeia de custódia</b> registra quem pegou cada evidência, quando, onde e o que fez com ela. O <b>hash</b> prova que a cópia não mudou. O <b>legal hold</b> é a obrigação de preservar dados por causa de um processo judicial.',
        'O plano de resposta é testado com <b>tabletop</b> (discussão em mesa), simulação e exercício completo. Depois do incidente, faça a <b>análise de causa raiz</b>. Durante o incidente, use o <b>threat hunting</b> (caça a ameaças) para procurar o mesmo ataque em outros lugares.',
        'Contenha o incidente <b>antes</b> de apagar qualquer coisa: isole, preserve as evidências e só depois erradique. A comunicação segue o plano e a lei, que no Brasil inclui a LGPD (Lei Geral de Proteção de Dados) e as regras da ANPD (Autoridade Nacional de Proteção de Dados).',
        'Há três modelos para analisar um ataque. A <b>Cyber Kill Chain</b> tem sete etapas, do reconhecimento às ações no objetivo. O <b>Diamond Model</b> liga adversário, capacidade, infraestrutura e vítima, e o <b>MITRE ATT&CK</b> é um catálogo de táticas e técnicas.',
        'No ransomware pode haver <b>negociação</b> com o criminoso, mas essa decisão é da direção, junto com o jurídico, a seguradora e a polícia, e pagar não garante a chave. No fim de tudo vem o <b>relatório pós-incidente</b> (PIR).'
      ],
      terms: ['CSIRT', 'Plano de resposta', 'Tabletop', 'IoC', 'Linha do tempo', 'Threat hunting', 'Contenção', 'Ordem de volatilidade', 'Imagem forense', 'Cadeia de custódia', 'Legal hold', 'Erradicação', 'Recuperação', 'Causa raiz', 'Lições aprendidas', 'ANPD / LGPD', 'Cyber Kill Chain', 'Diamond Model', 'MITRE ATT&CK', 'Negociação', 'E-discovery', 'Relatório pós-incidente (PIR)']
    },

    termAll: [
      ['whoami', 'analista — equipe de resposta (CSIRT) da Aurora Tech'],
      ['date', 'qui 10 dez 2026 03:55:12 -03']
    ],

    steps: [
      /* 1 */ {
        k: 'con', short: 'Preparação', t: 'Fase 1: preparação',
        body: [
          'A resposta começa <b>antes</b> do incidente. A Aurora Tech tem um <b>plano de resposta</b>: quem é a equipe (<b>CSIRT</b>), quem decide, os telefones de plantão, do jurídico e do provedor, as ferramentas prontas e os critérios de gravidade.',
          'O plano é testado: a cada semestre, a equipe faz um <b>tabletop</b>, uma simulação em mesa em que se discute “e se o site vazasse dados?”. Foi num desses que descobriram que ninguém sabia a senha do cofre de evidências.'
        ],
        tip: ['key', 'No meio de um incidente não é hora de descobrir quem tem acesso a quê. Plano que nunca foi testado é só um documento.'],
        cap: 'Tudo funcionando; a equipe tem plano, ferramentas e um backup limpo à mão.',
        m: ['Preparação', '0', '—', 'normal'],
        scene: {
          nodes: CORE.map(id => id === 'plan' ? N('plan', { tag: ['plano + contatos + tabletop', 'violet'] }) : id === 'csirt' ? N('csirt', { bd: ['CSIRT', 'violet'] }) : id).concat(['bkp']),
          links: LINKS.concat([['bkp', 'db']]),
          packets: [USE, { p: ['plan', 'csirt'], k: 'alert', d: 1.4, w: 0.6 }]
        },
        term: {
          chips: ['cat plano_ir.md', 'ir exercicios'],
          cmds: [
            ['cat plano_ir.md', '[b]PLANO DE RESPOSTA A INCIDENTES · v3[/]\n1. Equipe e papéis (líder, técnico, comunicação, jurídico)\n2. Plantão 24h e contatos externos (provedor, perito, seguradora)\n3. Gravidade: baixa / média / alta / crítica\n4. Playbooks: ransomware, vazamento de dados, conta comprometida\n5. Comunicação interna, ANPD, titulares e imprensa'],
            ['ir exercicios', '[b]DATA        TIPO       CENÁRIO                  ACHADO PRINCIPAL[/]\n2026-06-12  tabletop   ransomware               backup offline demorava 2 dias\n2026-11-20  tabletop   vazamento pelo site      [y]ninguém tinha a senha do cofre de evidências[/] → corrigido']
          ]
        }
      },

      /* 2 */ {
        k: 'atk', short: 'Detecção', t: 'Fase 2: detecção',
        body: [
          'Às 3h40, o SIEM dispara: o servidor web, que normalmente envia poucos megabytes por noite, mandou <b>18 GB</b> para um IP desconhecido. O plantonista confirma que não é um falso positivo e abre o incidente.',
          'Primeira decisão: a <b>gravidade</b>. Envolve dados pessoais de clientes e possível vazamento em andamento: <b>crítica</b>. Pelo plano, isso aciona o líder da resposta e o jurídico imediatamente, mesmo de madrugada.'
        ],
        tip: ['key', 'Detecção pode vir de muitos lugares: SIEM, EDR, um funcionário, um cliente, um pesquisador, a imprensa. O plano precisa dizer como cada um chega à equipe.'],
        cap: 'Os dados saem do banco pelo servidor web (vermelho); o SIEM percebe o volume e avisa a equipe.',
        chg: [['!', '18 GB enviados pelo servidor web às 3h'], ['+', 'Incidente INC-3107 aberto como crítico']],
        cmd: 'siem alertas --abertos',
        m: ['Detecção', '1 ou mais', 'em apuração', 'EM ANDAMENTO'],
        scene: {
          nodes: ['atk', N('web', { st: 'infected' }), 'db', N('siem', { tag: ['18 GB saindo às 3h', 'red'] }), 'csirt', 'plan'],
          links: LINKS.concat(ATK),
          packets: [{ p: ['db', 'web', 'atk'], k: 'bad', d: 2.4 }, { p: ['web', 'siem'], k: 'alert', d: 1.6, w: 1 }, { p: ['siem', 'csirt'], k: 'alert', d: 1.2, w: 2 }]
        },
        term: {
          chips: ['siem alertas --abertos', 'netflow host web01 --ultimas 24h'],
          cmds: [
            ['siem alertas --abertos', '03:40:12  [r]CRÍTICO[/]  volume de saída anormal  web01 → 198.51.100.107  18,2 GB (média: 40 MB)\n03:41:00  incidente [y]INC-3107[/] aberto · gravidade: crítica · plantão acionado'],
            ['netflow host web01 --ultimas 24h', '[b]DESTINO            PORTA  BYTES     INÍCIO[/]\n[r]198.51.100.107[/]      443    [r]18,2 GB[/]   03:12\nclientes (vários)  443    1,1 GB    o dia todo']
          ]
        }
      },

      /* 3 */ {
        k: 'con', short: 'Análise', t: 'Fase 3: análise',
        body: [
          'A equipe responde três perguntas: <b>o quê</b> (o que foi acessado), <b>desde quando</b> (linha do tempo) e <b>até onde</b> (escopo). Os logs mostram que o atacante entrou há 12 dias por um plugin desatualizado, deixou um <b>webshell</b> e só agora começou a copiar a tabela de clientes.',
          'Com os <b>indicadores de comprometimento</b> (IoCs) em mãos, como IPs, nomes de arquivo e hashes, a equipe faz <b>threat hunting</b>: procura os mesmos sinais em todos os outros servidores. Só o web01 e o banco foram afetados.'
        ],
        tip: ['warn', 'A pressa leva a erros: desligar o servidor antes de entender o escopo pode apagar a memória e deixar outra porta dos fundos aberta em outro lugar.'],
        cap: 'A equipe monta a linha do tempo e caça os mesmos indicadores no resto da empresa.',
        chg: [['!', 'Entrada há 12 dias por plugin desatualizado'], ['!', 'Webshell no servidor web'], ['+', 'Threat hunting: só 2 hosts afetados']],
        cmd: 'ir linha-do-tempo INC-3107',
        m: ['Análise', '2', VAZ, 'EM ANDAMENTO'],
        scene: {
          nodes: ['atk', N('web', { st: 'infected', tag: ['plugin 2.1 + webshell', 'red'] }), N('db', { st: 'infected', tag: ['tabela de clientes lida', 'red'] }), 'siem', N('csirt', { tag: ['escopo + linha do tempo + IoCs', 'violet'] }), 'plan'],
          links: LINKS.concat(ATK),
          packets: [{ p: ['csirt', 'siem'], k: 'alert', d: 1.2 }, { p: ['siem', 'web'], k: 'alert', d: 1.4, w: 1 }, { p: ['db', 'web', 'atk'], k: 'bad', d: 2.4, w: 0.6 }]
        },
        term: {
          chips: ['ir linha-do-tempo INC-3107', 'ioc listar INC-3107', 'hunt ioc --todos-os-hosts', 'ir killchain INC-3107'],
          cmds: [
            ['ir killchain INC-3107', '[b]ETAPA (KILL CHAIN)        NO INC-3107[/]\nReconhecimento            varredura do site com scan-pro/2.1\nArmamento                 exploit pronto para o plugin 2.1\nEntrega                   requisição HTTP para o plugin\nExploração                [r]falha do plugin-pagamentos 2.1[/]\nInstalação                [r]webshell img_0412.php[/]\nComando e controle        acesso ao webshell pela web\nAções no objetivo         [r]cópia da tabela de clientes[/]\n[d]Diamond Model: adversário desconhecido · capacidade: exploit + webshell · infraestrutura: 198.51.100.107 · vítima: loja online.[/]'],
            ['ir linha-do-tempo inc-3107', '[b]QUANDO          O QUE[/]\n28/11 22:04     exploração do plugin-pagamentos 2.1 (web01)\n28/11 22:06     [r]webshell[/] gravado em /var/www/uploads/img_0412.php\n02/12 a 09/12   consultas de reconhecimento ao banco\n10/12 03:12     início da cópia da tabela clientes → 198.51.100.107\n10/12 03:40     alerta do SIEM · 03:41 incidente aberto'],
            ['ioc listar inc-3107', 'IP       198.51.100.107\nArquivo  /var/www/uploads/img_0412.php\nSHA-256  3f9a1c…e07b (webshell)\nUser-Agent "Mozilla/5.0 (compatible; scan-pro/2.1)"'],
            ['hunt ioc --todos-os-hosts', 'Procurando 4 indicadores em 214 hosts…\n[r]web01[/]  3 indicadores encontrados\n[r]db01[/]   1 indicador (conexões do web01 fora do padrão)\n[g]212 hosts sem nenhum indicador[/]']
          ]
        }
      },

      /* 4 */ {
        k: 'def', short: 'Contenção', t: 'Fase 4: contenção',
        body: [
          'Objetivo: <b>parar o estrago sem destruir a prova</b>. O servidor web é <b>isolado</b> da rede (não desligado: a memória dele guarda pistas), o IP do atacante é bloqueado e as senhas que o servidor usava para falar com o banco são trocadas.',
          'O site sai do ar e entra uma página de manutenção. É a contenção de <b>curto prazo</b>. Se a investigação demorar, entra a de <b>longo prazo</b>, como um servidor temporário limpo para manter a loja funcionando.'
        ],
        tip: ['key', 'Isolar é melhor que desligar: desligar apaga a memória RAM, onde costumam estar as chaves, comandos e conexões do atacante.'],
        cap: 'O servidor é isolado e o atacante perde o acesso; nada foi apagado ainda.',
        chg: [['+', 'Servidor web isolado (sem desligar)'], ['+', 'IP do atacante bloqueado'], ['+', 'Senha do banco trocada']],
        cmd: 'ir contencao INC-3107',
        m: ['Contenção', '2 (isolados)', VAZ, 'CONTIDO'],
        scene: {
          nodes: ['atk', N('web', { st: 'isolated', tag: ['isolado, ainda ligado', 'amber'] }), N('db', { bd: ['SENHA TROCADA', 'green'] }), 'siem', 'csirt', 'plan'],
          links: [['web', 'db', 'cut'], ['siem', 'web', 'mgmt'], ['csirt', 'siem'], ['plan', 'csirt', 'mgmt']].concat(ATK),
          packets: [{ p: ['atk', 'web'], k: 'bad', d: 1.8, blk: true }, { p: ['csirt', 'siem', 'web'], k: 'alert', d: 2 }]
        },
        term: {
          chips: ['ir contencao INC-3107'],
          cmds: [
            ['ir contencao inc-3107', '04:02  [g]✓[/] web01 movido para VLAN de quarentena (continua ligado)\n04:03  [g]✓[/] 198.51.100.107 bloqueado no firewall e no proxy reverso\n04:05  [g]✓[/] senha do usuário do banco usado pelo web01 trocada\n04:06  [g]✓[/] site em página de manutenção\n04:06  saída de dados do web01: [g]0 bytes desde 04:02[/]']
          ]
        }
      },

      /* 5 */ {
        k: 'con', short: 'Forense', t: 'Forense: do mais volátil ao menos',
        body: [
          'Antes de limpar qualquer coisa, a equipe preserva as evidências na <b>ordem de volatilidade</b>: primeiro o que some mais rápido, a <b>memória RAM</b> (processos, conexões, chaves); depois o <b>disco</b>, copiado bit a bit numa <b>imagem forense</b>; por fim, logs e backups.',
          'Cada evidência recebe um <b>hash</b> e entra na <b>cadeia de custódia</b>: quem coletou, quando, como, onde está guardada e quem a manuseou depois. O jurídico também emite um <b>legal hold</b>: nada relacionado ao caso pode ser apagado.'
        ],
        tip: ['warn', 'Evidência sem cadeia de custódia pode ser contestada num processo. Se não dá para provar que ninguém mexeu, ela perde valor.'],
        cap: 'Memória e disco do servidor viram imagens com hash (violeta) e vão para o cofre de evidências.',
        chg: [['+', 'Captura da memória RAM'], ['+', 'Imagem forense do disco com hash'], ['+', 'Cadeia de custódia e legal hold']],
        cmd: 'cat cadeia_custodia_INC-3107.txt',
        m: ['Forense', '2 (isolados)', VAZ, 'CONTIDO'],
        scene: {
          nodes: [N('web', { st: 'isolated' }), 'db', 'siem', 'csirt', 'plan', N('fx', { tag: ['1º memória, 2º disco', 'amber'] }), N('evid', { tag: ['cadeia de custódia', 'amber'] })],
          links: [['web', 'db', 'cut'], ['siem', 'web', 'mgmt'], ['csirt', 'siem'], ['plan', 'csirt', 'mgmt'], ['web', 'fx', 'mgmt'], ['csirt', 'fx'], ['fx', 'evid']],
          packets: [{ p: ['web', 'fx'], k: 'alert', d: 2 }, { p: ['fx', 'evid'], k: 'alert', d: 1.4, w: 1.4 }]
        },
        term: {
          chips: ['forense ordem-de-volatilidade', 'forense coletar web01', 'cat cadeia_custodia_INC-3107.txt'],
          cmds: [
            ['forense ordem-de-volatilidade', '[b]ORDEM  O QUE                              DURA[/]\n1      registradores e cache da CPU        nanossegundos\n2      [c]memória RAM[/] (processos, conexões)   até desligar\n3      arquivos temporários, swap          minutos a horas\n4      [c]disco[/]                               até sobrescrever\n5      logs remotos e monitoramento        dias a meses\n6      backups e mídias de arquivo         meses a anos'],
            ['forense coletar web01', '04:20  memória:  web01-ram.lime   16 GB   sha256=9c41…a7e2\n04:58  disco:    web01-disk.E01   120 GB  sha256=5d07…3b19\n[g]Hashes conferidos na origem e na cópia.[/]'],
            ['cat cadeia_custodia_inc-3107.txt', '[b]ITEM              DATA/HORA         RESPONSÁVEL     AÇÃO                       HASH[/]\nweb01-ram.lime    10/12 04:20       Rita (CSIRT)    coletado na VLAN quarentena 9c41…a7e2\nweb01-disk.E01    10/12 04:58       Rita (CSIRT)    imagem bit a bit             5d07…3b19\nweb01-disk.E01    10/12 07:30       Paulo (perito)  retirado do cofre p/ análise 5d07…3b19 [g]✓[/]']
          ]
        }
      },

      /* 6 */ {
        k: 'def', short: 'Erradicação', t: 'Fase 5: erradicação',
        body: [
          'Com as provas guardadas, é hora de <b>remover o atacante de vez</b>. O servidor não é “limpo”: é <b>reconstruído do zero</b> a partir da imagem padrão, com o plugin atualizado para 2.4. Confiar num sistema invadido é arriscado: pode haver outras portas dos fundos.',
          'A equipe também procura <b>persistência</b> (tarefas agendadas, usuários novos, chaves SSH), troca todas as credenciais que passaram pelo servidor e corrige a <b>causa</b> da entrada em todos os sites que usam o mesmo plugin.'
        ],
        tip: ['key', 'Erradicar é tirar o atacante e fechar a porta por onde ele entrou. Se só tirar e não fechar, ele volta pelo mesmo caminho.'],
        cap: 'O servidor é reconstruído do zero e corrigido; credenciais trocadas no banco.',
        chg: [['+', 'Servidor reconstruído da imagem padrão'], ['+', 'Plugin atualizado para 2.4'], ['+', 'Todas as credenciais rotacionadas'], ['-', 'Webshell e persistências']],
        cmd: 'ir erradicacao INC-3107',
        m: ['Erradicação', '0', VAZ, 'ERRADICADO'],
        scene: {
          nodes: [N('web', { st: 'restoring', tag: ['reconstruído do zero', 'green'], bd: ['PATCH 2.4', 'green'] }), N('db', { bd: ['CREDENCIAIS NOVAS', 'green'] }), 'siem', 'csirt', 'plan', 'fx', 'evid'],
          links: [['web', 'db', 'cut'], ['siem', 'web', 'mgmt'], ['csirt', 'siem'], ['plan', 'csirt', 'mgmt'], ['csirt', 'fx'], ['fx', 'evid']],
          packets: [{ p: ['csirt', 'siem', 'web'], k: 'alert', d: 2 }]
        },
        term: {
          chips: ['ir erradicacao INC-3107'],
          cmds: [
            ['ir erradicacao inc-3107', '[g]✓[/] web01 reconstruído a partir da imagem padrão v2026.12\n[g]✓[/] plugin-pagamentos 2.1 → [g]2.4[/] (e nos outros 3 sites que o usavam)\n[g]✓[/] persistência verificada: cron, usuários, chaves SSH, serviços — nada além do webshell\n[g]✓[/] 14 credenciais rotacionadas (banco, APIs, painel)\n[g]✓[/] varredura de vulnerabilidades: nenhuma crítica']
          ]
        }
      },

      /* 7 */ {
        k: 'def', short: 'Recuperação', t: 'Fase 6: recuperação',
        body: [
          'O banco é conferido contra o <b>backup limpo</b> de antes da invasão, para garantir que nada foi alterado. O site volta aos poucos: primeiro para a equipe interna, depois para todos os clientes.',
          'Nos 30 dias seguintes, a <b>monitoração é reforçada</b>: regras extras no SIEM para os IoCs do caso e alerta para qualquer acesso estranho ao banco. Recuperar não é só “voltar ao ar”: é voltar e <b>confirmar</b> que o atacante não voltou junto.'
        ],
        tip: ['key', 'Antes de restaurar, confirme que o backup é anterior à invasão. Restaurar um backup já comprometido traz o atacante de volta.'],
        cap: 'Dados conferidos com o backup limpo (verde) e site de volta, com monitoração reforçada.',
        chg: [['+', 'Dados conferidos com backup anterior à invasão'], ['+', 'Retorno gradual do site'], ['+', 'Monitoração reforçada por 30 dias']],
        cmd: 'backup verificar db01 --contra 2026-11-27',
        m: ['Recuperação', '0', VAZ, 'RECUPERADO'],
        scene: {
          nodes: [N('web', { bd: ['PATCH 2.4', 'green'] }), 'db', N('siem', { tag: ['monitoração reforçada 30 dias', 'violet'] }), 'csirt', 'plan', 'bkp'],
          links: LINKS.concat([['bkp', 'db']]),
          packets: [{ p: ['bkp', 'db'], k: 'rest', d: 1.6 }, { p: ['web', 'db'], d: 1.4, w: 1.4 }, { p: ['web', 'siem'], k: 'alert', d: 1.6, w: 2 }]
        },
        term: {
          chips: ['backup verificar db01 --contra 2026-11-27', 'siem regras --caso INC-3107'],
          cmds: [
            ['backup verificar db01 --contra 2026-11-27', 'Snapshot 2026-11-27 (antes da invasão em 28/11): [g]íntegro[/]\nComparando tabelas…\nclientes:  [g]sem alterações indevidas[/] (só leitura pelo atacante)\npedidos:   1.320 registros novos legítimos desde 27/11 [g]preservados[/]'],
            ['siem regras --caso inc-3107', 'Ativas até 09/01/2027:\n- qualquer conexão com 198.51.100.96/27\n- arquivo .php gravado em /uploads\n- consulta “SELECT * FROM clientes” fora do app']
          ]
        }
      },

      /* 8 */ {
        k: 'con', short: 'Comunicação', t: 'Comunicação: dentro, fora e para a lei',
        body: [
          'Desde a detecção, a comunicação segue o plano: diretoria informada, um porta-voz único, nada de comentários soltos. Como houve vazamento de dados pessoais com risco para os titulares, a <b>LGPD</b> exige comunicar a <b>ANPD</b> e os próprios clientes afetados.',
          'O <b>DPO</b> (encarregado de dados) prepara a comunicação: o que aconteceu, quais dados, quantas pessoas, o que foi feito e o que os clientes devem fazer. Pelo regulamento da ANPD, o prazo é de <b>3 dias úteis</b> a partir do conhecimento do incidente.'
        ],
        tip: ['warn', 'Comunicação mal feita vira um segundo incidente: informação desencontrada, pânico ou a sensação de que a empresa escondeu algo.'],
        cap: 'A equipe passa os fatos ao jurídico/DPO, que comunica a ANPD e os clientes afetados.',
        chg: [['+', 'Diretoria e porta-voz definidos'], ['+', 'Comunicação à ANPD dentro do prazo'], ['+', 'Aviso aos clientes afetados']],
        cmd: 'cat comunicacao_anpd_INC-3107.md',
        m: ['Comunicação', '0', VAZ, 'RECUPERADO'],
        scene: {
          nodes: ['web', 'db', 'siem', 'csirt', 'plan', 'bkp', N('dpo', { tag: ['DPO', 'violet'] }), N('anpd', { tag: ['comunicado em 3 dias úteis', 'amber'] })],
          links: LINKS.concat([['bkp', 'db'], ['csirt', 'dpo'], ['dpo', 'anpd']]),
          packets: [{ p: ['csirt', 'dpo'], k: 'alert', d: 2 }, { p: ['dpo', 'anpd'], k: 'alert', d: 1.6, w: 1.6 }, USE]
        },
        term: {
          chips: ['cat comunicacao_anpd_INC-3107.md', 'ir contatos'],
          cmds: [
            ['cat comunicacao_anpd_inc-3107.md', '[b]Comunicação de incidente de segurança — Aurora Tech[/]\nNatureza:   acesso não autorizado ao servidor web, cópia de dados\nDados:      nome, e-mail, telefone, endereço (sem senhas e sem cartões)\nTitulares:  [y]~50 mil clientes[/]\nMedidas:    servidor isolado e reconstruído, falha corrigida, monitoração reforçada\nAos titulares: atenção a golpes usando seus dados; canal de dúvidas: dpo@aurora-tech.com'],
            ['ir contatos', '[b]QUEM                 QUANDO ACIONAR[/]\nLíder do CSIRT       sempre (gravidade alta ou crítica)\nDiretoria            crítica · na primeira hora\nJurídico / DPO       qualquer dado pessoal envolvido\nComunicação          antes de qualquer declaração pública\nSeguradora           conforme apólice\nPerito externo       se houver processo ou disputa']
          ]
        }
      },

      /* 9 */ {
        k: 'sum', short: 'Lições', t: 'Fase 7: lições aprendidas',
        body: [
          'Duas semanas depois, reunião <b>sem culpados</b>: o que funcionou, o que falhou e por quê. A <b>causa raiz</b> não foi “o plugin”: foi não haver inventário de componentes nem rotina de atualização para eles. O alerta funcionou, mas só no 12º dia.',
          'Saem ações com dono e prazo, e o plano é atualizado. O ciclo recomeça na <b>preparação</b>, um pouco mais forte: preparar, detectar, analisar, conter, erradicar, recuperar e aprender.'
        ],
        tip: ['key', 'Na prova, a ordem é sempre esta: <b>Preparação → Detecção → Análise → Contenção → Erradicação → Recuperação → Lições aprendidas</b>. E a coleta forense segue a <b>ordem de volatilidade</b>.'],
        cap: 'As lições voltam para o plano (violeta): o ciclo recomeça na preparação.',
        chg: [['+', 'Causa raiz: falta de inventário de componentes'], ['+', 'Ações com dono e prazo'], ['+', 'Plano de resposta atualizado (v4)']],
        cmd: 'ir licoes INC-3107',
        m: ['Lições aprendidas', '0', VAZ, 'ENCERRADO'],
        scene: {
          nodes: [N('web', { bd: ['PATCH 2.4', 'green'] }), 'db', 'siem', N('csirt', { tag: ['reunião sem culpados', 'violet'] }), N('plan', { tag: ['plano v4', 'green'] }), 'fx', 'evid', 'bkp', 'dpo', 'anpd'],
          links: LINKS.concat([['bkp', 'db'], ['csirt', 'fx'], ['fx', 'evid'], ['csirt', 'dpo'], ['dpo', 'anpd']]),
          packets: [{ p: ['csirt', 'plan'], k: 'alert', d: 1.6 }, USE]
        },
        term: {
          chips: ['ir licoes INC-3107', 'ir resumo'],
          cmds: [
            ['ir licoes inc-3107', '[b]O QUE FUNCIONOU[/]  alerta de volume, isolamento sem desligar, forense dentro do prazo\n[b]O QUE FALHOU[/]    plugin desatualizado por 5 meses; webshell não detectado por 12 dias\n[b]CAUSA RAIZ[/]      sem inventário de componentes de terceiros nem rotina de patch\n[b]AÇÕES[/]\n  1. inventário de dependências (SCA) em todos os sites — dono: Dev — 31/01\n  2. regra de “arquivo .php em /uploads” em todos os servidores — dono: SOC — 20/12\n  3. novo tabletop com este cenário — dono: CSIRT — 15/03'],
            ['ir resumo', '[b]FASE            NESTE CASO[/]\n[c]Preparação[/]      plano, plantão, tabletop, backup limpo\n[c]Detecção[/]        SIEM: 18 GB saindo às 3h · gravidade crítica\n[c]Análise[/]         linha do tempo, IoCs, threat hunting (2 hosts)\n[c]Contenção[/]       isolar sem desligar, bloquear IP, trocar senha\n[c]Erradicação[/]     reconstruir, corrigir, rotacionar credenciais\n[c]Recuperação[/]     conferir com backup, voltar aos poucos, monitorar\n[c]Lições[/]          causa raiz, ações, plano v4']
          ]
        }
      }
    ]
  };

  window.LESSONS[L.id] = L;
})();
