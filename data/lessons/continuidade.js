/* Cyber Visual — data/lessons/continuidade.js
   Lição: Continuidade e recuperação (BCP, DRP, métricas, backups, alta disponibilidade, sites e testes).
   BCP x DRP → RPO, RTO, MTD e WRT no relógio → completo, incremental e diferencial → 3-2-1 com cópia
   imutável e offline → alta disponibilidade (MTBF/MTTR) → ransomware: a réplica copia o estrago
   → recuperação no site morno, na ordem certa → testes do plano.
   Complementa a lição "grc" (BIA, MTD, sites de contingência e fornecedores), que vem antes.
   Formato da cena e marcações do console: ver data/lessons/ransomware.js. */
(function () {
  const N = (id, o) => Object.assign({ id }, o || {});
  const B = (sx, sy, w, d, h, c, ic, lb) => ({ cx: (sx + sy) / 2, cy: (sy - sx) / 2, w, d, h, c, ic, lb });

  const DC = ['erp1', 'erp2', 'ad', 'fs', 'fs2'];
  const USE = [['users', 'erp1'], ['users', 'fs'], ['erp1', 'ad'], ['fs', 'ad']];
  const HA = [['erp1', 'erp2', 'mgmt'], ['fs', 'fs2', 'mgmt']];
  const BKP = [['erp1', 'bks'], ['fs', 'bks'], ['bks', 'nas']];
  const OFF = [['nas', 'imm', 'mgmt'], ['bks', 'tape', 'mgmt']];
  const WORK = [{ p: ['users', 'erp1', 'ad'], d: 2.2 }, { p: ['users', 'fs'], d: 1.8, w: 1 }];
  const NIGHT = [{ p: ['fs', 'bks', 'nas'], k: 'alert', d: 2.2, w: 0.4 }, { p: ['erp1', 'bks'], k: 'alert', d: 1.8, w: 1.4 }];

  const L = {
    id: 'continuidade',
    title: 'Continuidade e recuperação: backups, RTO, RPO e testes',
    lede: 'Um ransomware cifra os servidores numa sexta-feira à tarde. Veja por que a réplica não salva, quais cópias sobrevivem, em que ordem a empresa volta e como testar o plano antes que seja de verdade.',
    min: 16, lvl: 'Intermediário',
    metrics: ['Sistema em foco', 'RTO / RPO', 'Parado / perdido', 'Situação'],
    legend: [['ok', 'uso normal'], ['bad', 'ataque / falha'], ['alert', 'cópia de backup / réplica'], ['rest', 'restauração']],

    pos: {
      users: B(-31, -14,  2.2, 2.2, 30, 'slate',  'user',   'Usuários'),
      crise: B(-33, -2,  2.2, 2.2, 30, 'violet', 'user',   'Comitê de crise'),
      erp1:  B(-15, -10, 2.4, 2.4, 46, 'blue',   'server', 'ERP (nó A)'),
      erp2:  B(-8,  -17, 2.4, 2.4, 46, 'blue',   'server', 'ERP (nó B)'),
      ad:    B(-15,  2,  2.2, 2.2, 42, 'violet', 'key',    'AD (identidade)'),
      fs:    B(-6,  -3,  2.4, 2.4, 46, 'blue',   'server', 'Arquivos'),
      fs2:   B(1,  -10,  2.4, 2.4, 46, 'blue',   'server', 'Réplica de arquivos'),
      bks:   B(4,    6,  2.2, 2.2, 40, 'slate',  'server', 'Servidor de backup'),
      nas:   B(11,   0,  2.4, 2.4, 40, 'blue',   'db',     'Repositório em disco'),
      imm:   B(21,   7,  2.4, 2.4, 38, 'green',  'cloud',  'Cópia imutável (nuvem)'),
      tape:  B(13,  15,  2.2, 2.2, 32, 'amber',  'lock',   'Fita offline'),
      dr:    B(23, -11,  2.4, 2.4, 46, 'green',  'server', 'Site morno'),
      atk:   B(-24, 16,  2.2, 2.2, 36, 'red',    'hood',   'Ransomware')
    },
    zones: [
      { id: 'neg', lb: 'NEGÓCIO',               c: 'violet', ids: ['users', 'crise'] },
      { id: 'dc',  lb: 'DATACENTER PRINCIPAL',  c: 'blue',   ids: DC, lx: 2.5 },
      { id: 'bkp', lb: 'BACKUP',                c: 'amber',  ids: ['bks', 'nas'], pad: 1.6, lx: 4 },
      { id: 'off', lb: 'FORA DO SITE',          c: 'green',  ids: ['imm', 'tape'] },
      { id: 'dr',  lb: 'RECUPERAÇÃO',           c: 'green',  ids: ['dr'], pad: 1.5 }
    ],

    learn: [
      { t: 'Diferenciar BCP e DRP', at: 0 },
      { t: 'Medir RPO, RTO, MTD e WRT numa linha do tempo', at: 1 },
      { t: 'Escolher entre backup completo, incremental e diferencial', at: 2 },
      { t: 'Aplicar a regra 3-2-1 com cópia imutável e offline', at: 3 },
      { t: 'Separar alta disponibilidade de recuperação', at: 4 },
      { t: 'Restaurar na ordem certa, a partir de um ponto limpo', at: 6 },
      { t: 'Escolher o tipo de teste do plano', at: 7 }
    ],

    exam: {
      items: [
        'O <b>BCP</b> (plano de continuidade de negócios) mantém o negócio funcionando durante uma interrupção, com pessoas, processos alternativos e comunicação. O <b>DRP</b> (plano de recuperação de desastres) é a parte técnica que traz de volta a TI, ou seja, sistemas, dados e infraestrutura. Os dois partem da <b>BIA</b> (análise de impacto no negócio).',
        'O <b>RPO</b> (objetivo de ponto de recuperação) é quanto dado, medido em tempo, a empresa aceita perder, e define a frequência dos backups. O <b>RTO</b> (objetivo de tempo de recuperação) é o prazo para o sistema voltar. O <b>MTD</b> (tempo máximo tolerável de parada) é o limite do negócio e precisa ser maior ou igual à soma do RTO com o <b>WRT</b> (tempo de recuperação do trabalho), que é o tempo para conferir os dados e pôr o serviço em dia.',
        'O backup <b>completo</b> copia tudo. O <b>incremental</b> copia só o que mudou desde o último backup de qualquer tipo, por isso é rápido de fazer, mas a restauração precisa do completo e de todos os incrementais seguintes. O <b>diferencial</b> copia o que mudou desde o último completo, cresce a cada dia, e a restauração precisa só do completo e do último diferencial.',
        'A regra <b>3-2-1</b> pede três cópias dos dados, em dois tipos de mídia diferentes, com uma delas fora do site. Contra ransomware, pelo menos uma cópia deve ser <b>imutável</b> ou <b>offline</b>, e as restaurações precisam ser testadas. Snapshots e réplicas ajudam na rapidez, mas não substituem o backup, porque ficam ao alcance do atacante e copiam a corrupção.',
        'A <b>alta disponibilidade</b>, feita com cluster, RAID, fontes e links redundantes, evita a parada quando um componente falha, com failover automático. A <b>recuperação</b> trata da perda de um site inteiro ou dos dados. O <b>MTBF</b> (tempo médio entre falhas) mede a confiabilidade e o <b>MTTR</b> (tempo médio para reparar) mede a rapidez do conserto. A disponibilidade é igual a MTBF dividido pela soma de MTBF e MTTR.',
        'O site <b>quente</b> está pronto e volta em minutos ou horas. O <b>morno</b> tem equipamento, mas precisa receber dados e ser ligado, e volta em horas ou dias. O <b>frio</b> tem só espaço, energia e rede, e volta em dias ou semanas. Quanto mais pronto o site, menor o RTO e maior o custo.',
        'Na restauração, a ordem segue as dependências: primeiro a identidade e a rede, depois os bancos de dados e as aplicações, e por fim os arquivos. Depois de um ataque, o ponto de restauração precisa ser anterior ao comprometimento e verificado, para não trazer o invasor de volta.',
        'Os testes do plano vão do menos ao mais disruptivo: a <b>revisão</b> do documento, o <b>tabletop</b> (discussão de um cenário em mesa), a <b>simulação</b>, o <b>teste paralelo</b>, em que o site de recuperação processa junto com o principal, e a <b>interrupção completa</b>, em que o principal é desligado de verdade.'
      ],
      terms: ['BCP', 'DRP', 'COOP', 'WRT', 'Backup completo', 'Backup incremental', 'Backup diferencial', 'Bit de arquivo', 'Snapshot', 'Replicação síncrona', 'Replicação assíncrona', 'Regra 3-2-1-1-0', 'Bloqueio de objeto (WORM)', 'Backup offline', 'Teste de restauração', 'Ponto de restauração limpo', 'Ordem de restauração', 'Cluster ativo-passivo', 'Ativo-ativo', 'Ponto único de falha', 'RAID', 'Failback', 'Revisão do plano', 'Simulação', 'Interrupção completa']
    },

    termAll: [
      ['whoami', 'analista — continuidade e recuperação da Aurora Tech'],
      ['date', 'sex 18 dez 2026 14:05:00 -03']
    ],

    steps: [
      /* 1 */ {
        k: 'con', short: 'BCP e DRP', t: 'BCP e DRP: o plano do negócio e o plano da TI',
        body: [
          'A BIA da Aurora Tech (lição anterior) já disse o que importa: o <b>ERP</b>, com pedidos e faturamento, e o <b>servidor de arquivos</b>, com projetos e contratos. Com esses números, a empresa escreve dois planos que andam juntos.',
          'O <b>BCP</b> (plano de continuidade de negócios) responde “como a empresa continua funcionando?”: quem forma o <b>comitê de crise</b>, como avisar clientes e funcionários, e como trabalhar sem sistema (pedidos em formulário, pagamentos urgentes por outro canal). O <b>DRP</b> (plano de recuperação de desastres) é a parte técnica: como trazer de volta servidores, dados e rede, em que ordem e a partir de qual cópia.'
        ],
        tip: ['key', 'O BCP é mais amplo e o DRP fica dentro dele. O plano de resposta a incidentes cuida de conter o ataque; o DRP cuida de voltar a operar. Num ransomware, os três são acionados ao mesmo tempo.'],
        cap: 'Usuários usam o ERP e os arquivos; o comitê de crise é dono do plano de continuidade.',
        m: ['ERP e arquivos', 'definidos na BIA', '—', 'ok'],
        scene: {
          nodes: ['users', N('crise', { tag: ['BCP: pessoas e processos', 'violet'] }), N('erp1', { bd: ['DRP', 'blue'] }), 'ad', N('fs', { bd: ['DRP', 'blue'] })],
          links: USE, packets: WORK
        },
        term: {
          chips: ['plano continuidade'],
          cmds: [
            ['plano continuidade', '[b]PLANO                QUEM É DONO           RESPONDE A[/]\n[c]BCP[/] (continuidade)   comitê de crise       como o negócio segue funcionando\n  · trabalho manual  vendas, financeiro    pedidos em formulário, pagamentos priorizados\n  · comunicação      diretoria, jurídico   clientes, funcionários, imprensa, autoridades\n[c]DRP[/] (recuperação)   TI e segurança        como sistemas e dados voltam, em que ordem\n[c]Resposta a incidentes[/] SOC / CSIRT          conter, investigar e erradicar o ataque']
          ]
        }
      },

      /* 2 */ {
        k: 'con', short: 'Métricas', t: 'RPO, RTO, MTD e WRT no relógio',
        body: [
          'Coloque o incidente no meio de uma linha do tempo. Olhando <b>para trás</b>, o <b>RPO</b> diz até onde no passado os dados precisam estar salvos: o ERP aceita perder no máximo 15 minutos de pedidos, então o banco grava backup do log de transações a cada 15 minutos. Os arquivos aceitam 24 horas, e um backup por noite basta.',
          'Olhando <b>para a frente</b>, o <b>RTO</b> é o prazo para o sistema voltar: 4 horas para o ERP, 24 horas para os arquivos. Mas sistema no ar não é negócio funcionando: alguém precisa conferir os dados e lançar o que foi feito no papel. Esse é o <b>WRT</b> (tempo de recuperação do trabalho). O <b>MTD</b> do ERP é 12 horas, e a conta precisa fechar: RTO de 4 horas mais WRT de 4 horas cabem nas 12.'
        ],
        tip: ['key', 'O RPO define <b>de quanto em quanto tempo</b> copiar; o RTO define <b>quão rápido</b> restaurar e que tipo de site manter. RPO perto de zero pede replicação; RTO perto de zero pede alta disponibilidade ou site quente.'],
        cap: 'Backups do ERP a cada 15 minutos e dos arquivos todas as noites cumprem os RPOs definidos.',
        chg: [['+', 'ERP: RPO 15 min, RTO 4 h, WRT 4 h, MTD 12 h'], ['+', 'Arquivos: RPO 24 h, RTO 24 h, MTD 72 h']],
        cmd: 'metricas linha-do-tempo',
        m: ['ERP', '4 h / 15 min', '—', 'ok'],
        scene: {
          nodes: ['users', 'crise', N('erp1', { tag: ['RPO 15 min · RTO 4 h', 'blue'] }), 'ad', N('fs', { tag: ['RPO 24 h · RTO 24 h', 'blue'] }), 'bks', 'nas'],
          links: USE.concat(BKP), packets: WORK.concat(NIGHT)
        },
        term: {
          chips: ['metricas linha-do-tempo'],
          cmds: [
            ['metricas linha-do-tempo', '[d]ERP (pedidos e faturamento)[/]\n\n  último backup        INCIDENTE         sistema no ar      negócio em dia\n  13:45 ──── [c]RPO[/] ──── 14:00 ──── [c]RTO[/] ──── 18:00 ──── [c]WRT[/] ──── 22:00\n  (no máximo 15 min de    (meta: 4 h)        (conferir dados,\n   pedidos perdidos)                           lançar o papel)\n  └─────────────────── [y]MTD: 12 h, até 02:00[/] ───────────────────┘\n\n[g]RTO + WRT = 8 h, dentro do MTD de 12 h.[/]']
          ]
        }
      },

      /* 3 */ {
        k: 'con', short: 'Tipos de backup', t: 'Completo, incremental e diferencial',
        body: [
          'O servidor de arquivos tem 2 TB e muda uns 40 GB por dia. Copiar tudo todo dia (<b>completo</b>) seria lento e caro. A Aurora Tech faz um completo no domingo e, de segunda a sábado, um <b>incremental</b>: só o que mudou desde o backup anterior, seja ele qual for. Cada noite copia uns 40 GB.',
          'A conta aparece na restauração. Para voltar ao estado de quinta-feira, é preciso o completo de domingo <b>e todos</b> os incrementais de segunda a quinta, na ordem; se um falhar, os seguintes não bastam. Com <b>diferencial</b> (tudo o que mudou desde o último completo), cada noite copia mais (40, 80, 120 GB…), mas a restauração usa só o completo e o último diferencial.'
        ],
        tip: ['key', 'No Windows, o <b>bit de arquivo</b> marca o que mudou. O completo e o incremental limpam a marca; o diferencial não limpa, por isso continua copiando tudo desde o último completo. Um <b>snapshot</b> é uma foto instantânea do volume, ótima para voltar rápido, mas fica no mesmo equipamento.'],
        cap: 'Toda noite o servidor de backup copia as mudanças dos arquivos e do ERP para o repositório em disco.',
        chg: [['+', 'Completo aos domingos'], ['+', 'Incremental de segunda a sábado'], ['+', 'Backup do log do ERP a cada 15 min']],
        cmd: 'backup cadeia --ate quinta',
        m: ['arquivos', '24 h / 24 h', '—', 'ok'],
        scene: {
          nodes: ['users', 'erp1', 'ad', N('fs', { tag: ['2 TB · muda 40 GB/dia', 'blue'] }), N('bks', { bd: ['completo + incrementais', 'amber'] }), 'nas'],
          links: USE.concat(BKP), packets: NIGHT
        },
        term: {
          chips: ['backup agenda', 'backup cadeia --ate quinta'],
          cmds: [
            ['backup agenda', '[b]DIA       INCREMENTAL               DIFERENCIAL (comparação)[/]\ndomingo   [c]COMPLETO  2.000 GB[/]       [c]COMPLETO  2.000 GB[/]\nsegunda   incr.        40 GB        dif.        40 GB\nterça     incr.        40 GB        dif.        80 GB\nquarta    incr.        40 GB        dif.       120 GB\nquinta    incr.        40 GB        dif.       160 GB\n[d]Incremental: backup menor e mais rápido. Diferencial: backup que cresce, restauração mais simples.[/]'],
            ['backup cadeia --ate quinta', '[b]Para restaurar o estado de quinta 23:00:[/]\n  incremental:  completo (dom) + incr. seg + ter + qua + qui   [y]5 conjuntos, todos íntegros[/]\n  diferencial:  completo (dom) + dif. qui                      [g]2 conjuntos[/]\n[d]Uma fita ou arquivo de incremental corrompido na terça quebra a cadeia daí em diante.[/]']
          ]
        }
      },

      /* 4 */ {
        k: 'def', short: '3-2-1', t: '3-2-1 com uma cópia que ninguém apaga',
        body: [
          'Todos os backups no mesmo repositório, no mesmo prédio, ligado ao domínio, seriam um alvo fácil. A Aurora Tech aplica a regra <b>3-2-1</b>: três cópias dos dados (a produção e mais duas), em dois tipos de mídia, com uma fora do site. A versão moderna, <b>3-2-1-1-0</b>, acrescenta uma cópia <b>imutável ou offline</b> e zero erros nos testes de restauração.',
          'O repositório em disco envia uma cópia para um armazenamento na nuvem com <b>bloqueio de objeto</b> (WORM: grava uma vez, lê muitas) em modo de conformidade, com retenção de 30 dias: nem o administrador consegue apagar antes do prazo. Uma vez por semana, uma fita vai para um cofre fora da empresa, <b>offline</b>. E o servidor de backup sai do domínio, com contas próprias e MFA.'
        ],
        tip: ['warn', 'Backups também devem ser cifrados, com a chave guardada longe deles. E um backup só existe de verdade depois que alguém <b>restaurou</b> a partir dele: teste de restauração é parte da regra, não um extra.'],
        cap: 'O repositório replica para a nuvem com bloqueio de objeto, e a fita semanal sai para um cofre, sem conexão com a rede.',
        chg: [['+', 'Cópia imutável na nuvem (retenção de 30 dias)'], ['+', 'Fita semanal offline, fora do site'], ['~', 'Servidor de backup fora do domínio, com MFA']],
        cmd: 'backup copias',
        m: ['backups', '24 h / 24 h', '—', 'protegida'],
        scene: {
          nodes: ['users', 'erp1', 'ad', 'fs', N('bks', { bd: ['fora do domínio + MFA', 'green'] }), 'nas', N('imm', { bd: ['WORM · 30 dias', 'green'] }), N('tape', { bd: ['offline', 'amber'] })],
          links: USE.concat(BKP, OFF),
          packets: NIGHT.concat([{ p: ['nas', 'imm'], k: 'alert', d: 2, w: 2 }, { p: ['bks', 'tape'], k: 'alert', d: 1.8, w: 2.6 }])
        },
        term: {
          chips: ['backup copias', 'imutavel tentar-apagar backup-quinta'],
          cmds: [
            ['backup copias', '[b]CÓPIA                      MÍDIA        LOCAL               PROTEÇÃO[/]\n1. produção                discos       datacenter          —\n2. repositório de backup   discos       datacenter          contas separadas, MFA\n3. cópia na nuvem          objeto       provedor (fora)     [g]imutável por 30 dias[/]\n4. fita semanal            fita         cofre (fora)        [g]offline[/]\n[g]3 cópias ✔  2 mídias ✔  1 fora do site ✔  1 imutável/offline ✔  0 erros no último teste ✔[/]'],
            ['imutavel tentar-apagar backup-quinta', '[r]AccessDenied: objeto sob retenção em modo de conformidade até 2027-01-14.[/]\n[d]Em modo de conformidade, nem a conta raiz encurta a retenção.[/]']
          ]
        }
      },

      /* 5 */ {
        k: 'con', short: 'Alta disponibilidade', t: 'Alta disponibilidade não é recuperação',
        body: [
          'O ERP roda num <b>cluster ativo-passivo</b>: o nó A atende e o nó B recebe cada gravação do banco por <b>replicação síncrona</b> e fica pronto. Numa terça, a placa-mãe do nó A queima. Em 40 segundos, o cluster percebe e faz o <b>failover</b> automático para o nó B. Os usuários mal notam. Os discos em <b>RAID</b> e as fontes duplicadas fazem o mesmo dentro de cada servidor.',
          'Isso é <b>alta disponibilidade</b>: tirar os pontos únicos de falha para que um componente quebrado não pare o serviço. Ela é medida pelo <b>MTBF</b> (tempo médio entre falhas) e pelo <b>MTTR</b> (tempo médio para reparar). Mas ela não traz de volta um dado apagado ou cifrado, nem um prédio perdido: para isso existem backup, site de recuperação e o DRP.'
        ],
        tip: ['key', 'Disponibilidade = MTBF ÷ (MTBF + MTTR). Com MTBF de 2.000 horas e MTTR de 4 horas, dá 99,8%. Para referência, 99,9% ao ano permite cerca de 8 horas e 45 minutos de parada; 99,99%, uns 53 minutos.'],
        cap: 'O nó A falha; o cluster passa o ERP para o nó B sozinho, e os usuários continuam trabalhando.',
        chg: [['!', 'Nó A do ERP com falha de hardware'], ['+', 'Failover automático para o nó B em 40 s']],
        cmd: 'cluster status',
        m: ['ERP', '4 h / 15 min', '40 s / 0', 'ok'],
        scene: {
          nodes: ['users', N('erp1', { st: 'isolated', tag: ['falha de hardware', 'red'] }), N('erp2', { bd: ['ativo agora', 'green'] }), 'ad', 'fs', 'fs2'],
          links: [['users', 'erp2'], ['users', 'fs'], ['erp2', 'ad'], ['fs', 'ad']].concat(HA),
          packets: [{ p: ['users', 'erp2'], d: 2 }, { p: ['users', 'fs'], d: 1.8, w: 1 }, { p: ['fs', 'fs2'], k: 'alert', d: 1.4, w: 1.6 }]
        },
        term: {
          chips: ['cluster status', 'disponibilidade calcular'],
          cmds: [
            ['cluster status', '[b]NÓ        PAPEL        ESTADO[/]\nerp-a     ativo        [r]sem resposta desde 10:14:02[/]\nerp-b     passivo      [g]promovido a ativo 10:14:42[/] (replicação síncrona: 0 transações perdidas)\n[d]Depois do conserto, o retorno ao nó A (failback) é planejado, fora do horário de pico.[/]'],
            ['disponibilidade calcular', 'MTBF = 2.000 h   MTTR = 4 h\ndisponibilidade = 2.000 ÷ (2.000 + 4) = [g]99,80%[/]\n[d]Melhorar a disponibilidade = falhar menos (MTBF maior) ou consertar mais rápido (MTTR menor).[/]']
          ]
        }
      },

      /* 6 */ {
        k: 'imp', short: 'Ransomware', t: 'Sexta, 14h: a réplica copia o estrago',
        body: [
          'Um invasor que entrou na quarta-feira, com uma senha de administrador do domínio, dispara o ransomware na sexta às 14h. Os arquivos são cifrados, e a <b>réplica</b> faz exatamente o que deve: copia cada mudança em segundos. Agora as duas cópias estão cifradas. O banco do ERP é corrompido e a corrupção vai junto para o nó B.',
          'Antes de cifrar, o invasor apagou os snapshots e entrou no repositório de backup em disco, que antes usava as contas do domínio: tudo apagado. Ele tenta a cópia na nuvem: recusado, está sob <b>bloqueio de objeto</b>. A fita da semana está num cofre, sem cabo nenhum. Sobraram exatamente as duas cópias que ninguém conseguia alcançar.'
        ],
        tip: ['warn', 'Cluster, réplica e snapshot protegem contra <b>falha</b>, não contra <b>destruição intencional</b>. Para o ransomware, eles são só mais lugares para cifrar ou apagar.'],
        cap: 'O ransomware cifra os arquivos, a réplica copia a cifragem e o repositório em disco é apagado; a cópia imutável recusa e a fita está offline.',
        chg: [['!', 'Arquivos e réplica cifrados'], ['!', 'Banco do ERP corrompido nos dois nós'], ['!', 'Snapshots e repositório em disco apagados'], ['+', 'Cópia imutável e fita intactas']],
        cmd: 'backup estado',
        m: ['tudo', '4 h / 15 min', 'desde 14:00', 'crítico'],
        scene: {
          nodes: ['users', 'crise', N('erp1', { st: 'locked' }), N('erp2', { st: 'locked' }), N('ad', { st: 'infected' }), N('fs', { st: 'locked' }), N('fs2', { st: 'locked', tag: ['replicou a cifragem', 'red'] }), 'bks', N('nas', { st: 'infected', tag: ['backups apagados', 'red'] }), N('imm', { bd: ['recusou: WORM', 'green'] }), N('tape', { bd: ['offline', 'amber'] }), 'atk'],
          links: HA.concat(BKP, OFF, [['atk', 'ad', 'bad'], ['atk', 'fs', 'bad'], ['atk', 'nas', 'bad']]),
          packets: [{ p: ['atk', 'fs'], k: 'bad', d: 2 }, { p: ['fs', 'fs2'], k: 'bad', d: 1.4, w: 1.6 }, { p: ['atk', 'nas'], k: 'bad', d: 2.4, w: 0.6 }, { p: ['nas', 'imm'], k: 'bad', d: 1.8, w: 2.4, blk: true }]
        },
        term: {
          chips: ['backup estado'],
          cmds: [
            ['backup estado', '[b]CÓPIA                    ESTADO[/]\nprodução                 [r]cifrada[/]\nréplica de arquivos      [r]cifrada (replicou às 14:00:07)[/]\nsnapshots                [r]apagados às 13:52[/]\nrepositório em disco     [r]apagado às 13:55[/]\ncópia imutável (nuvem)   [g]intacta[/]: tentativa de exclusão negada às 13:57\nfita semanal (cofre)     [g]intacta[/]: última gravada domingo\n[y]Restam duas cópias. A mais recente é a imutável, de quinta 23:00.[/]']
          ]
        }
      },

      /* 7 */ {
        k: 'def', short: 'Recuperação', t: 'Recuperar: onde, a partir de quê e em que ordem',
        body: [
          'O comitê de crise aciona o <b>BCP</b> (pedidos em formulário, aviso aos clientes) e o <b>DRP</b>. O datacenter principal é cena do crime e precisa ser investigado, então a restauração vai para o <b>site morno</b>: servidores instalados, sem dados. Um site quente voltaria em minutos, mas custa o dobro; um frio levaria dias só para montar.',
          'Duas decisões mudam o resultado. O <b>ponto de restauração</b>: o invasor estava lá desde quarta, então cada cópia é verificada contra os indicadores do incidente antes de voltar. E a <b>ordem</b>: primeiro o AD reconstruído com senhas novas, depois o banco e o ERP, por fim os arquivos. O ERP voltou em 5h30, acima do RTO de 4 horas: baixar 2 TB da nuvem demorou mais que o previsto. Os arquivos voltaram em 20 horas, perdendo o trabalho de sexta até as 14h, dentro do RPO de 24 horas.'
        ],
        tip: ['key', 'Na prova, depois de ransomware a sequência é: conter, erradicar, restaurar de uma cópia limpa e verificada, em ordem de dependência, e trocar todas as credenciais. Restaurar o servidor sem tirar o invasor traz o ataque de volta.'],
        cap: 'A cópia imutável é restaurada no site morno, na ordem: identidade, banco e ERP, e por fim os arquivos.',
        chg: [['+', 'BCP acionado: pedidos em formulário'], ['+', 'Restauração no site morno a partir da cópia imutável'], ['~', 'Ponto de restauração verificado contra os IoCs'], ['!', 'ERP voltou em 5h30 (RTO de 4 h estourado)']],
        cmd: 'drp ordem',
        m: ['ERP', '4 h / 15 min', '5h30 / 15 min', 'recuperado'],
        scene: {
          nodes: ['users', N('crise', { tag: ['BCP + DRP acionados', 'violet'] }), N('erp1', { st: 'isolated' }), N('erp2', { st: 'isolated' }), N('ad', { st: 'isolated' }), N('fs', { st: 'isolated' }), N('fs2', { st: 'isolated' }), 'imm', 'tape', N('dr', { st: 'restoring', tag: ['1º AD · 2º ERP · 3º arquivos', 'green'] })],
          links: [['imm', 'dr', 'mgmt'], ['users', 'dr'], ['crise', 'users']],
          packets: [{ p: ['imm', 'dr'], k: 'rest', d: 2.4 }, { p: ['users', 'dr'], d: 2.8, w: 2.2 }]
        },
        term: {
          chips: ['drp ordem', 'drp resultado'],
          cmds: [
            ['drp ordem', '[b]ORDEM  SISTEMA            DEPENDE DE        CÓPIA USADA[/]\n1      AD (identidade)    rede, DNS         reconstruído; [y]todas as senhas trocadas[/]\n2      banco do ERP       AD                imutável: completo + logs até qui 23:45\n3      ERP                banco             imagem limpa + configuração versionada\n4      arquivos           AD                imutável: completo (dom) + incr. seg a qui\n[d]Cada cópia é verificada contra os IoCs do incidente antes de voltar ao ar.[/]'],
            ['drp resultado', '[b]SISTEMA    RTO     ALCANÇADO   RPO      DADOS PERDIDOS[/]\nERP        4 h     [r]5h30[/]        15 min   [y]sexta 00:00–14:00, relançados do papel[/]\narquivos   24 h    [g]20 h[/]        24 h     [g]sexta até 14:00[/]\n[d]O ERP perdeu mais que o RPO: o backup de log de sexta ficou no repositório apagado. Vai para as lições aprendidas.[/]']
          ]
        }
      },

      /* 8 */ {
        k: 'def', short: 'Testes', t: 'Testar o plano antes que seja de verdade',
        body: [
          'A falha no RTO tinha como ser descoberta antes. Os testes vão do mais leve ao mais disruptivo: a <b>revisão do plano</b> (cada dono lê a sua parte), o <b>tabletop</b> (a equipe discute um cenário em mesa: “sexta, 14h, ransomware; o que cada um faz?”), a <b>simulação</b> (executar os passos num ambiente de teste, restaurando de verdade), o <b>teste paralelo</b> (o site de recuperação processa junto com o principal) e a <b>interrupção completa</b> (desligar o principal e operar só pelo site de recuperação).',
          'Agora a Aurora Tech faz tabletop a cada semestre, restaura um sistema por mês e faz uma simulação por ano. A primeira simulação mostraria que baixar 2 TB da nuvem leva 4 horas. A correção: manter no site morno uma cópia do ERP atualizada toda noite e enviar o backup de log também para a cópia imutável.'
        ],
        tip: ['warn', 'A interrupção completa é o teste mais realista e o mais arriscado: se der errado, a parada é real. Por isso ela é rara e só vem depois que os testes mais leves deram certo.'],
        cap: 'A simulação restaura o ERP no site morno a partir da cópia imutável e mede o tempo real, sem tocar na produção.',
        chg: [['+', 'Tabletop semestral e restauração mensal'], ['+', 'Simulação anual no site morno'], ['~', 'Log do ERP enviado também à cópia imutável'], ['~', 'Cópia do ERP atualizada toda noite no site morno']],
        cmd: 'testes plano',
        m: ['plano de recuperação', '4 h / 15 min', 'medido: 3h40', 'aprovada'],
        scene: {
          nodes: ['users', N('crise', { tag: ['tabletop: sexta, 14h…', 'violet'] }), 'erp1', 'erp2', 'ad', 'fs', 'fs2', 'bks', 'nas', 'imm', 'tape', N('dr', { st: 'restoring', bd: ['simulação', 'green'] })],
          links: USE.concat(HA, BKP, OFF, [['imm', 'dr', 'mgmt']]),
          packets: WORK.concat([{ p: ['imm', 'dr'], k: 'rest', d: 2.4, w: 1 }])
        },
        term: {
          chips: ['testes plano'],
          cmds: [
            ['testes plano', '[b]TESTE                 O QUE ACONTECE                         RISCO     FREQUÊNCIA[/]\nrevisão do plano      cada dono lê e corrige a sua parte     nenhum    trimestral\n[c]tabletop[/]              discussão de um cenário em mesa        nenhum    semestral\nrestauração           restaurar um sistema e conferir        baixo     mensal\n[c]simulação[/]             executar o DRP num ambiente de teste   baixo     anual\n[c]paralelo[/]              site de recuperação processa junto     médio     quando houver site quente\n[c]interrupção completa[/]  desligar o principal de verdade        [r]alto[/]      raro, com aprovação\n[g]Última simulação: ERP restaurado no site morno em 3h40 (meta: 4 h).[/]']
          ]
        }
      },

      /* 9 */ {
        k: 'sum', short: 'Resumo', t: 'Resumo: continuar, recuperar e provar que funciona',
        body: [
          'O <b>BCP</b> mantém o negócio de pé e o <b>DRP</b> traz a TI de volta, os dois guiados pela BIA: <b>RPO</b> para trás, <b>RTO</b> para a frente, <b>WRT</b> para pôr o trabalho em dia e o <b>MTD</b> como limite. Backups completos, incrementais e diferenciais equilibram tempo de cópia e de restauração.',
          'A regra <b>3-2-1</b>, com uma cópia imutável ou offline, foi o que salvou a Aurora Tech, porque cluster, réplica e snapshot copiaram ou perderam o estrago. A recuperação vai para o site certo, a partir de um ponto limpo e na ordem das dependências. E só um plano testado, do tabletop à simulação, cumpre o que promete.'
        ],
        tip: ['key', 'Na prova, se a pergunta fala em quanto dado se pode perder, é RPO; em quanto tempo voltar, é RTO; em restauração mais rápida com menos conjuntos, é backup diferencial; em proteção de backup contra ransomware, é cópia imutável ou offline; e em teste sem impacto na operação, é tabletop.'],
        cap: 'Produção no ar, backups em três lugares (um imutável e um offline), site morno pronto e plano testado.',
        chg: [['+', 'Planos: BCP e DRP'], ['+', 'Métricas: RPO, RTO, WRT e MTD'], ['+', 'Cópias: 3-2-1-1-0'], ['+', 'Disponibilidade: cluster e RAID'], ['+', 'Recuperação: site morno e ordem de restauração'], ['+', 'Testes: do tabletop à interrupção completa']],
        cmd: 'continuidade resumo',
        m: ['tudo', 'cumpridos no teste', '—', 'protegida'],
        scene: {
          nodes: ['users', 'crise', 'erp1', 'erp2', 'ad', 'fs', 'fs2', 'bks', 'nas', N('imm', { bd: ['imutável', 'green'] }), N('tape', { bd: ['offline', 'amber'] }), N('dr', { bd: ['pronto', 'green'] })],
          links: USE.concat(HA, BKP, OFF, [['imm', 'dr', 'mgmt']]),
          packets: WORK.concat(NIGHT, [{ p: ['nas', 'imm'], k: 'alert', d: 2, w: 2.2 }])
        },
        term: {
          chips: ['continuidade resumo'],
          cmds: [
            ['continuidade resumo', '[b]PERGUNTA                              RESPOSTA[/]\ncomo o negócio continua?              [c]BCP[/] (pessoas, processos, comunicação)\ncomo a TI volta?                      [c]DRP[/] (sistemas, dados, ordem)\nquanto dado posso perder?             [c]RPO[/]\nem quanto tempo volta?                [c]RTO[/] (+ WRT, dentro do MTD)\nbackup rápido de fazer?               [c]incremental[/]\nrestauração com menos conjuntos?      [c]diferencial[/]\nbackup que o ransomware não apaga?    [c]imutável ou offline[/] (3-2-1-1-0)\ncomponente quebrou?                   [c]alta disponibilidade[/] (cluster, RAID)\nsite perdido?                         [c]site quente, morno ou frio[/]\nplano funciona?                       [c]tabletop, simulação, paralelo, interrupção completa[/]']
          ]
        }
      }
    ]
  };

  window.LESSONS[L.id] = L;
})();
