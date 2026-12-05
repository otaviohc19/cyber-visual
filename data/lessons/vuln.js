/* Cyber Visual — data/lessons/vuln.js
   Lição: Gestão de vulnerabilidades.
   Inventário → varredura (com e sem credencial) → CVE e CVSS → priorização por contexto
   → falsos positivos/negativos, pentest e bug bounty → patch → compensatório e exceção → revalidação e relatório.
   As falhas citadas são fictícias (marcadas assim no console).
   Formato da cena e marcações do console: ver data/lessons/ransomware.js. */
(function () {
  const N = (id, o) => Object.assign({ id }, o || {});
  const B = (sx, sy, w, d, h, c, ic, lb) => ({ cx: (sx + sy) / 2, cy: (sy - sx) / 2, w, d, h, c, ic, lb });

  const ASSETS = ['vpn', 'web', 'erp', 'pcs', 'leg', 'lab'];
  const BIZ = [['vpn', 'erp'], ['web', 'erp'], ['pcs', 'erp'], ['leg', 'erp']];
  const SCAN = ASSETS.map(a => ['scan', a, 'mgmt']);
  const BASE = ['inv', 'scan'].concat(ASSETS);
  const SWEEP = ASSETS.map((a, i) => ({ p: ['scan', a], k: 'alert', d: 1.6, w: i * 0.3 }));
  const CVSS = { vpn: ['CVSS 7,5', 'amber'], web: ['CVSS 6,1', 'amber'], leg: ['CVSS 8,8', 'red'], lab: ['CVSS 9,8', 'red'] };
  const SCORED = id => CVSS[id] ? N(id, { bd: CVSS[id] }) : id;

  const L = {
    id: 'vuln',
    title: 'Gestão de vulnerabilidades',
    lede: 'Milhares de falhas, tempo para corrigir poucas. Veja como encontrar, dar nota, priorizar pelo contexto, corrigir, compensar o que não tem correção e provar que funcionou.',
    min: 15, lvl: 'Iniciante',
    metrics: ['Falhas abertas', 'Críticas expostas', 'Corrigidas no prazo', 'Situação'],
    legend: [['ok', 'uso normal'], ['alert', 'varredura / informação'], ['rest', 'correção'], ['bad', 'achado de ataque']],

    pos: {
      inv:  B(-24, -6,  2,   2,   30, 'violet', 'doc',    'Inventário (CMDB)'),
      scan: B(-20,  2,  2.4, 2.4, 42, 'violet', 'eye',    'Scanner'),
      mgr:  B(-14, 10,  2,   2,   30, 'slate',  'user',   'Gestão'),
      feed: B(-10, -12, 2,   2,   30, 'slate',  'globe',  'Feed de ameaças'),
      pt:   B(-3,  -16, 2,   2,   32, 'amber',  'hood',   'Pentest / bug bounty'),
      vpn:  B(4,  -10,  2.2, 2.2, 38, 'blue',   'lock',   'VPN'),
      web:  B(9,  -15, 2.2, 2.2, 42, 'blue',   'server', 'Site'),
      erp:  B(13.5, -0.5,  2.2, 2.2, 42, 'blue',   'server', 'ERP'),
      pcs:  B(8,   10,  2.2, 2.2, 30, 'slate',  'pc',     'PCs (180)'),
      leg:  B(18,   4,  2.2, 2.2, 40, 'slate',  'server', 'Sistema legado'),
      lab:  B(24,  -8,  2,   2,   34, 'slate',  'server', 'Servidor de testes'),
      stg:  B(19,  18,  2,   2,   34, 'green',  'server', 'Homologação')
    },
    zones: [
      { id: 'seg',  lb: 'SEGURANÇA',    c: 'violet', ids: ['inv', 'scan', 'mgr'] },
      { id: 'ext',  lb: 'FONTES EXTERNAS', c: 'amber', ids: ['feed', 'pt'] },
      { id: 'bord', lb: 'EXPOSTO NA INTERNET', c: 'red', ids: ['vpn', 'web'], lx: 0.6 },
      { id: 'int',  lb: 'REDE INTERNA', c: 'blue',   ids: ['erp', 'pcs', 'leg'] },
      { id: 'lab',  lb: 'LAB ISOLADO',  c: 'green',  ids: ['lab'], pad: 1.7 },
      { id: 'hml',  lb: 'HOMOLOGAÇÃO',  c: 'green',  ids: ['stg'] }
    ],

    learn: [
      { t: 'Começar pelo inventário de ativos', at: 0 },
      { t: 'Diferenciar varredura com e sem credencial', at: 1 },
      { t: 'Ler um CVE e uma nota CVSS', at: 2 },
      { t: 'Priorizar por exposição e exploração ativa', at: 3 },
      { t: 'Tratar falsos positivos e negativos', at: 4 },
      { t: 'Aplicar patch com teste e janela', at: 5 },
      { t: 'Usar controle compensatório e exceção', at: 6 },
      { t: 'Validar e reportar', at: 7 }
    ],

    exam: {
      items: [
        'O ciclo de gestão de vulnerabilidades começa por <b>identificar</b> as falhas (com varredura, pentest, feeds e bug bounty) e depois <b>analisar</b>, confirmando e priorizando. Em seguida você <b>responde</b> (com patch, controle compensatório, exceção ou seguro), <b>valida</b> (com nova varredura ou auditoria) e, por fim, <b>reporta</b>.',
        'A varredura <b>com credencial</b> enxerga o sistema por dentro e encontra mais falhas, enquanto a varredura <b>sem credencial</b> mostra o que um atacante de fora vê. A varredura não explora as falhas, mas o <b>pentest</b> (teste de invasão) explora.',
        'O <b>CVE</b> é o identificador da falha, e o <b>CVSS</b> é a nota de gravidade de 0 a 10, considerada crítica a partir de 9,0. A prioridade real também leva em conta a exposição, se a falha está sendo explorada ativamente e o valor do ativo.',
        'O <b>falso positivo</b> acontece quando o scanner acusa algo que não existe. O <b>falso negativo</b> acontece quando ele deixa passar algo que existe. Confirme sempre antes de agir.',
        'Quando não há correção possível, use <b>controles compensatórios</b>, como segmentar a rede ou usar o IPS (sistema de prevenção de intrusão) como “patch virtual”. Outra saída é uma <b>exceção</b> documentada, com prazo e um dono do risco.',
        'Os tipos de pentest são em ambiente <b>conhecido</b>, em que o testador recebe todas as informações (a antiga caixa branca), <b>desconhecido</b> (caixa preta) e <b>parcialmente conhecido</b> (caixa cinza). As equipes podem ser <b>ofensiva</b>, <b>defensiva</b> ou <b>integrada</b>.',
        'O reconhecimento <b>passivo</b> não toca o alvo, e o <b>ativo</b> toca. A <b>gap analysis</b> (análise de lacunas) compara o estado atual com o que uma norma exige.'
      ],
      terms: ['Inventário de ativos', 'Varredura credenciada', 'Varredura não credenciada', 'CVE', 'CVSS', 'NVD', 'KEV', 'Falso positivo', 'Falso negativo', 'Pentest', 'Bug bounty', 'Divulgação responsável', 'Patch', 'Janela de manutenção', 'Patch virtual', 'Exceção', 'Revalidação', 'Ambiente conhecido', 'Ambiente desconhecido', 'Parcialmente conhecido', 'Reconhecimento passivo', 'Reconhecimento ativo', 'Regras de engajamento', 'Gap analysis']
    },

    termAll: [
      ['whoami', 'analista — gestão de vulnerabilidades da Aurora Tech'],
      ['date', 'sex 11 dez 2026 09:30:10 -03']
    ],

    steps: [
      /* 1 */ {
        k: 'con', short: 'Inventário', t: 'Primeiro: saber o que existe',
        body: [
          'Não dá para proteger o que você não sabe que tem. A gestão de vulnerabilidades começa no <b>inventário de ativos</b> (CMDB): cada servidor, PC, sistema e serviço de nuvem, com versão, dono e importância.',
          'Ao cruzar o inventário com a rede, a equipe acha 7 equipamentos sem dono: servidores esquecidos, um roteador antigo, um teste que virou produção. Coisas sem dono não recebem patch e são as favoritas dos atacantes.'
        ],
        tip: ['key', 'O ciclo inteiro é: <b>identificar → analisar → responder → validar → reportar</b>. Mas ele só funciona sobre um inventário confiável.'],
        cap: 'O inventário (violeta) informa ao scanner o que existe e quem é o dono de cada ativo.',
        m: ['?', '?', '—', '—'],
        scene: {
          nodes: [N('inv', { tag: ['212 ativos, 7 sem dono', 'amber'] })].concat(['scan'], ASSETS),
          links: BIZ.concat([['inv', 'scan', 'mgmt']]),
          packets: [{ p: ['inv', 'scan'], k: 'alert', d: 1.4 }, { p: ['pcs', 'erp'], d: 1.4, w: 0.8 }, { p: ['vpn', 'erp'], d: 1.6, w: 1.6 }]
        },
        term: {
          chips: ['cmdb resumo', 'cmdb sem-dono'],
          cmds: [
            ['cmdb resumo', '[b]TIPO                  QTD   COM DONO[/]\nservidores            28    25\nPCs e notebooks       180   180\nserviços de nuvem     4     4\n[r]sem dono definido[/]     7     —'],
            ['cmdb sem-dono', '10.0.30.77   servidor “teste-financeiro” (Windows 2012)  [r]sem patch desde 2023[/]\n10.0.40.2    roteador do galpão                          [r]firmware de 2019[/]\n10.0.30.91   “nao-desligar” (Linux)                      [y]ninguém sabe o que roda[/]\n[d]… e mais 4. Primeira ação: achar o dono ou desligar.[/]']
          ]
        }
      },

      /* 2 */ {
        k: 'con', short: 'Varredura', t: 'Identificar: varredura com e sem credencial',
        body: [
          'O <b>scanner de vulnerabilidades</b> visita cada ativo e compara versões e configurações com uma base de falhas conhecidas. Sem credencial, vê só o que está exposto, como um atacante de fora veria.',
          'Com <b>credencial</b> (um usuário só de leitura), entra no sistema e confere programas instalados, patches e configurações. O resultado salta de 640 para <b>3.412 falhas</b>. Assustador, e é aí que começa o trabalho de verdade.'
        ],
        tip: ['warn', 'Varredura <b>não</b> explora a falha: só aponta que ela provavelmente existe. Quem tenta explorar de fato é o <b>pentest</b>, com autorização por escrito.'],
        cap: 'O scanner varre cada ativo (violeta), por fora e com credencial.',
        chg: [['+', 'Varredura semanal sem credencial (visão do atacante)'], ['+', 'Varredura com credencial de leitura']],
        cmd: 'scan comparar --com-e-sem-credencial',
        m: ['3.412', '?', '—', 'EM ANDAMENTO'],
        scene: {
          nodes: ['inv', N('scan', { bd: ['COM CREDENCIAL', 'violet'] })].concat(ASSETS),
          links: BIZ.concat(SCAN, [['inv', 'scan', 'mgmt']]),
          packets: SWEEP
        },
        term: {
          chips: ['scan comparar --com-e-sem-credencial'],
          cmds: [
            ['scan comparar --com-e-sem-credencial', '[b]VARREDURA          ATIVOS  FALHAS  CRÍTICAS[/]\nsem credencial     212     640     9\n[c]com credencial[/]     212     [y]3.412[/]   [r]212[/]\n[d]A diferença está em bibliotecas e programas que não aparecem de fora.[/]']
          ]
        }
      },

      /* 3 */ {
        k: 'con', short: 'CVE e CVSS', t: 'CVE e CVSS: nome e nota',
        body: [
          'Cada falha pública recebe um identificador <b>CVE</b> (por exemplo, CVE-2026-0001) e uma nota <b>CVSS</b> de 0 a 10, calculada a partir de perguntas como: dá para explorar pela rede? precisa de login? precisa que alguém clique? qual o impacto em confidencialidade, integridade e disponibilidade?',
          'As notas na cena: 9,8 no servidor de testes, 8,8 no sistema legado, 7,5 na VPN, 6,1 no site. Pela nota pura, o servidor de testes seria o primeiro da fila. Mas será mesmo?'
        ],
        tip: ['key', 'Faixas do CVSS: <b>0,1–3,9</b> baixa · <b>4,0–6,9</b> média · <b>7,0–8,9</b> alta · <b>9,0–10</b> crítica.'],
        cap: 'Cada ativo ganha a nota CVSS da sua pior falha.',
        chg: [['~', '212 falhas com nota CVSS 9 ou mais']],
        cmd: 'cve mostrar CVE-2026-0001',
        m: ['3.412', '212 com nota ≥ 9', '—', 'EM ANDAMENTO'],
        scene: {
          nodes: ['inv', 'scan'].concat(ASSETS.map(SCORED)),
          links: BIZ.concat(SCAN),
          packets: SWEEP.slice(0, 3)
        },
        term: {
          chips: ['cve mostrar CVE-2026-0001', 'cvss faixas'],
          cmds: [
            ['cve mostrar cve-2026-0001', 'CVE-2026-0001  [d](fictício, para estudo)[/]\nProduto:  servidor de aplicação X 4.2\nProblema: execução remota de código sem autenticação\nCVSS 3.1: [r]9,8 CRÍTICA[/]\nVetor:    AV:N / AC:L / PR:N / UI:N / S:U / C:H / I:H / A:H\n          [d]rede · fácil · sem login · sem clique · impacto alto em C, I e A[/]'],
            ['cvss faixas', '[g]0,1 – 3,9[/]   baixa\n[y]4,0 – 6,9[/]   média\n[r]7,0 – 8,9[/]   alta\n[r]9,0 – 10[/]    crítica']
          ]
        }
      },

      /* 4 */ {
        k: 'con', short: 'Priorizar', t: 'Priorizar pelo contexto, não só pela nota',
        body: [
          'A nota CVSS descreve a falha no geral, não no <b>seu</b> ambiente. O servidor de testes (9,8) fica num laboratório isolado, sem dados reais. A VPN (7,5) está <b>exposta na internet</b> e o <b>feed de ameaças</b> avisa que essa falha está sendo <b>explorada agora</b> (consta no catálogo KEV).',
          'A fila fica: VPN primeiro, depois o sistema legado com dados de clientes, por último o laboratório. Das 212 “críticas”, só 4 são realmente urgentes. Exposição, exploração ativa e valor do ativo pesam mais que o número sozinho.'
        ],
        tip: ['key', 'Perguntas para priorizar: está exposto? já está sendo explorado? que dado ou processo ele afeta? existe outro controle protegendo?'],
        cap: 'O feed (violeta) avisa que a falha da VPN está sendo explorada: ela vai para o topo da fila.',
        chg: [['+', 'Feed de ameaças e catálogo KEV no scanner'], ['+', 'Prioridade = nota + exposição + exploração + valor']],
        cmd: 'priorizar --contexto',
        m: ['3.412', '4 realmente urgentes', '—', 'EM ANDAMENTO'],
        scene: {
          nodes: ['inv', 'scan', 'feed', N('vpn', { bd: CVSS.vpn, tag: ['1º: exposta + explorada', 'red'] }), SCORED('web'), 'erp', 'pcs', SCORED('leg'), N('lab', { bd: CVSS.lab, tag: ['isolado: depois', 'green'] })],
          links: BIZ.concat(SCAN, [['feed', 'scan', 'mgmt']]),
          packets: [{ p: ['feed', 'scan'], k: 'alert', d: 1.6 }, { p: ['scan', 'vpn'], k: 'alert', d: 1.6, w: 1.2 }]
        },
        term: {
          chips: ['priorizar --contexto'],
          cmds: [
            ['priorizar --contexto', '[b]ATIVO           CVSS  EXPOSTO  EXPLORADA (KEV)  DADOS        PRIORIDADE[/]\nVPN             7,5   [r]internet[/] [r]sim[/]              acesso total  [r]1 · 7 dias[/]\nSistema legado  8,8   interno  não              clientes     [y]2 · 30 dias[/]\nSite            6,1   [r]internet[/] não              catálogo     [y]3 · 30 dias[/]\nServ. de testes 9,8   lab      não              nenhum       [g]4 · 90 dias[/]']
          ]
        }
      },

      /* 5 */ {
        k: 'con', short: 'Confirmar', t: 'Confirmar: falsos positivos e negativos',
        body: [
          'Antes de agir, confirmar. O scanner acusa uma falha no ERP, mas a distribuição Linux aplicou a correção sem mudar o número da versão: é um <b>falso positivo</b>. Marcado com justificativa, sai da fila.',
          'O contrário é pior: o <b>pentest</b> anual encontra no site um painel de administração esquecido, que nenhuma varredura apontou: um <b>falso negativo</b>. Programas de <b>bug bounty</b> e canais de <b>divulgação responsável</b> trazem achados de pesquisadores de fora.'
        ],
        tip: ['warn', 'Pentest e bug bounty só com <b>autorização por escrito</b>, escopo definido e regras de engajamento. Sem isso, é ataque.'],
        cap: 'O pentest (âmbar) acha no site o que a varredura não viu; no ERP, o alerta era falso positivo.',
        chg: [['-', 'Falso positivo no ERP (correção já aplicada)'], ['+', 'Achado do pentest no site'], ['+', 'Canal de divulgação responsável publicado']],
        cmd: 'cat relatorio_pentest_2026.md',
        m: ['3.390', '5', '—', 'EM ANDAMENTO'],
        scene: {
          nodes: ['inv', 'scan', 'feed', N('pt', { tag: ['autorizado, com escopo', 'amber'] }), SCORED('vpn'), N('web', { bd: CVSS.web, tag: ['painel admin exposto', 'red'] }), N('erp', { tag: ['falso positivo', 'green'] }), 'pcs', SCORED('leg'), SCORED('lab')],
          links: BIZ.concat(SCAN, [['feed', 'scan', 'mgmt'], ['pt', 'web', 'mgmt']]),
          packets: [{ p: ['pt', 'web'], k: 'bad', d: 1.6 }, { p: ['scan', 'erp'], k: 'alert', d: 1.6, w: 1 }]
        },
        term: {
          chips: ['scan detalhe erp01 CVE-2026-0042', 'cat relatorio_pentest_2026.md', 'pentest escopo'],
          cmds: [
            ['pentest escopo', '[b]CONTRATO DE PENTEST 2026[/]\nAmbiente:     [c]parcialmente conhecido[/] (lista de domínios, sem código-fonte)\nAlvos:        loja.aurora-tech.com, vpn.aurora-tech.com\nFora:         ERP, rede de produção, engenharia social\nJanela:       01 a 12/12, das 20h às 6h\nFases:        reconhecimento passivo (DNS, buscadores) → ativo (varredura) → exploração\nRegras:       parar e avisar ao achar dado pessoal real · contato 24 h: rita.sec\n[d]Assinado pela diretoria: sem autorização por escrito, seria ataque.[/]'],
            ['scan detalhe erp01 cve-2026-0042', 'Detectado por: versão do pacote libexemplo = 1.8.2\nPacote instalado: libexemplo 1.8.2-[g]4ubuntu0.3[/] (correção retroportada em 02/11)\nConclusão: [g]FALSO POSITIVO[/] · marcado por rita.sec com evidência\n[d](CVE fictício, para estudo)[/]'],
            ['cat relatorio_pentest_2026.md', '[b]Achado P-03 · ALTA[/]\nhttps://loja.aurora-tech.com/[r]admin-old/[/] responde sem bloqueio\nLogin padrão aceito no painel antigo de 2022\n[y]Não aparecia na varredura: o scanner não conhecia esse caminho.[/]\nRecomendação: remover o painel e revisar rotas expostas']
          ]
        }
      },

      /* 6 */ {
        k: 'def', short: 'Patch', t: 'Corrigir: patch com teste e janela',
        body: [
          'A correção da VPN segue o processo de <b>gestão de patches</b>: aplicada primeiro na <b>homologação</b>, testada por um dia, e depois em produção numa <b>janela de manutenção</b> combinada, com plano de volta (<i>rollback</i>) se algo quebrar.',
          'Cada severidade tem um prazo (<b>SLA</b>) definido pela empresa: crítica exposta em 7 dias, alta em 30, média em 90. A VPN foi corrigida em 3 dias. O painel esquecido do site foi simplesmente removido.'
        ],
        tip: ['key', 'Patch sem teste pode derrubar o sistema; patch sem prazo vira “depois”. O processo existe para equilibrar segurança e disponibilidade.'],
        cap: 'O patch é testado na homologação e só então aplicado na VPN (verde).',
        chg: [['+', 'Patch da VPN testado e aplicado'], ['-', 'Painel antigo removido do site'], ['+', 'Prazos por severidade (SLA)']],
        cmd: 'patch plano vpn01',
        m: ['2.950', '1', '92%', 'EM ANDAMENTO'],
        scene: {
          nodes: ['inv', 'scan', 'feed', 'pt', N('vpn', { st: 'restoring', tag: ['corrigida em 3 dias', 'green'] }), N('web', { bd: ['PAINEL REMOVIDO', 'green'] }), 'erp', 'pcs', SCORED('leg'), SCORED('lab'), N('stg', { tag: ['testado aqui primeiro', 'green'] })],
          links: BIZ.concat(SCAN, [['stg', 'vpn', 'mgmt']]),
          packets: [{ p: ['stg', 'vpn'], k: 'rest', d: 2 }, { p: ['vpn', 'erp'], d: 1.6, w: 1.6 }]
        },
        term: {
          chips: ['patch plano vpn01', 'cat sla_correcao.md'],
          cmds: [
            ['patch plano vpn01', '1. Homologação:  aplicado em vpn-hml em 11/12 · testes de login OK  [g]✓[/]\n2. Janela:       sábado 13/12, 22h–23h · usuários avisados           [g]✓[/]\n3. Rollback:     snapshot antes do patch · retorno em 10 min        [g]✓[/]\n4. Produção:     aplicado 13/12 22:14 · VPN de volta 22:31          [g]✓[/]'],
            ['cat sla_correcao.md', '[b]SEVERIDADE (após contexto)   PRAZO[/]\n[r]crítica e exposta[/]            7 dias\n[r]alta[/]                         30 dias\n[y]média[/]                        90 dias\n[g]baixa[/]                        180 dias ou aceitar\n[d]Prazos definidos pela política da empresa.[/]']
          ]
        }
      },

      /* 7 */ {
        k: 'def', short: 'Compensar', t: 'Quando não dá para corrigir',
        body: [
          'O sistema legado roda num Windows sem suporte; o fornecedor quebrou e não existe correção. Trocar o sistema leva um ano. Enquanto isso, entram <b>controles compensatórios</b>: ele vai para uma VLAN isolada, só o ERP fala com ele, e um IPS bloqueia a exploração conhecida (o chamado <b>patch virtual</b>).',
          'O risco restante é registrado como <b>exceção</b>: justificativa, controles, dono do risco e <b>data de validade</b>. Exceção sem prazo vira esquecimento; com prazo, volta para a mesa.'
        ],
        tip: ['key', 'Outras respostas possíveis: transferir o risco (seguro) ou aceitá-lo formalmente. Ignorar nunca é uma delas.'],
        cap: 'Sem correção possível, o legado é isolado e protegido por IPS, com exceção registrada.',
        chg: [['+', 'Legado em VLAN isolada'], ['+', 'IPS como patch virtual'], ['+', 'Exceção EXC-014 até junho de 2027']],
        cmd: 'excecao mostrar EXC-014',
        m: ['2.950', '0 sem proteção', '92%', 'MITIGADO'],
        scene: {
          nodes: ['inv', 'scan', 'vpn', 'web', 'erp', 'pcs', N('leg', { st: 'isolated', tag: ['isolado + IPS', 'amber'], bd: ['EXCEÇÃO ATÉ 06/2027', 'violet'] }), SCORED('lab')],
          links: [['vpn', 'erp'], ['web', 'erp'], ['pcs', 'erp'], ['leg', 'erp']].concat(SCAN),
          packets: [{ p: ['erp', 'leg'], d: 1.4 }, { p: ['pcs', 'erp'], d: 1.4, w: 0.8 }]
        },
        term: {
          chips: ['excecao mostrar EXC-014'],
          cmds: [
            ['excecao mostrar exc-014', '[b]EXC-014 · Sistema legado de pedidos[/]\nFalha:        execução remota (CVSS 8,8) · sem correção do fabricante\nCompensação:  VLAN isolada (só ERP → legado:1433) · IPS com assinatura da falha\n              monitoração dedicada no SIEM\nDono do risco: diretoria de operações · aprovado em 11/12/2026\n[y]Válida até:  30/06/2027[/] (troca do sistema prevista)']
          ]
        }
      },

      /* 8 */ {
        k: 'def', short: 'Validar', t: 'Validar e reportar',
        body: [
          'Corrigido só conta depois de <b>confirmado</b>: o scanner faz uma <b>nova varredura</b> nos ativos tratados. A VPN aparece limpa; dois PCs ainda mostram a falha, porque o patch não instalou. Voltam para a fila.',
          'Todo mês, a <b>gestão</b> recebe um relatório: falhas abertas por severidade, percentual corrigido dentro do prazo, exceções vencendo, ativos sem dono. O que é medido melhora; o que não é medido fica para depois.'
        ],
        tip: ['key', 'Validação também vem de auditorias e de pentests seguintes: o achado do ano anterior não pode reaparecer.'],
        cap: 'A nova varredura confirma as correções e o resultado vira relatório para a gestão.',
        chg: [['+', 'Revalidação após cada correção'], ['+', 'Relatório mensal para a diretoria']],
        cmd: 'relatorio vulnerabilidades --mes',
        m: ['2.310', '0', '96%', 'CONTROLADO'],
        scene: {
          nodes: ['inv', 'scan', N('mgr', { tag: ['relatório mensal', 'violet'] }), N('vpn', { bd: ['LIMPA', 'green'] }), 'web', 'erp', N('pcs', { tag: ['2 PCs falharam: refazer', 'amber'] }), N('leg', { st: 'isolated' }), 'lab'],
          links: BIZ.concat(SCAN, [['scan', 'mgr']]),
          packets: SWEEP.concat([{ p: ['scan', 'mgr'], k: 'alert', d: 1.4, w: 2 }])
        },
        term: {
          chips: ['scan revalidar --corrigidos', 'relatorio vulnerabilidades --mes'],
          cmds: [
            ['scan revalidar --corrigidos', 'vpn01      CVE-2026-0007  [g]corrigida[/]\nweb01      painel admin   [g]removido[/]\nPC-0412    CVE-2026-0031  [r]ainda presente[/] → patch falhou, reaberto\nPC-0577    CVE-2026-0031  [r]ainda presente[/] → patch falhou, reaberto\n[d](CVEs fictícios, para estudo)[/]'],
            ['relatorio vulnerabilidades --mes', 'Falhas abertas:            3.412 → [g]2.310[/]\nCríticas expostas:         9 → [g]0[/]\nCorrigidas dentro do SLA:  [g]96%[/]\nExceções ativas:           3 (1 vence em 60 dias)\nAtivos sem dono:           7 → [y]2[/]']
          ]
        }
      },

      /* 9 */ {
        k: 'sum', short: 'Resumo', t: 'Resumo: o ciclo que não termina',
        body: [
          '<b>Identificar</b> com inventário, varredura com credencial, feeds, pentest e bug bounty. <b>Analisar</b>: confirmar e priorizar por contexto, não só pelo CVSS. <b>Responder</b> com patch testado, compensatórios ou exceção com prazo. <b>Validar</b> com nova varredura. <b>Reportar</b> para quem decide.',
          'Toda semana surgem falhas novas, então o ciclo recomeça. O objetivo não é zerar a lista; é garantir que o que realmente importa seja corrigido primeiro e dentro do prazo.'
        ],
        tip: ['key', 'Na prova: “nota de 0 a 10” → CVSS; “identificador da falha” → CVE; “sem correção disponível” → controle compensatório; “confirmar que funcionou” → revalidação.'],
        cap: 'Inventário, varredura, priorização, correção, exceção controlada e relatório: o ciclo completo.',
        chg: [['+', 'Identificar → inventário + varredura + pentest'], ['+', 'Analisar → contexto acima da nota'], ['+', 'Responder → patch, compensação ou exceção'], ['+', 'Validar e reportar → revarredura + relatório']],
        cmd: 'vuln resumo',
        m: ['2.310', '0', '96%', 'CONTROLADO'],
        scene: {
          nodes: ['inv', 'scan', 'mgr', 'feed', 'pt', N('vpn', { bd: ['LIMPA', 'green'] }), 'web', 'erp', 'pcs', N('leg', { st: 'isolated' }), 'lab', 'stg'],
          links: BIZ.concat(SCAN, [['inv', 'scan', 'mgmt'], ['feed', 'scan', 'mgmt'], ['scan', 'mgr'], ['stg', 'vpn', 'mgmt']]),
          packets: SWEEP.concat([{ p: ['feed', 'scan'], k: 'alert', d: 1.6, w: 1 }, { p: ['scan', 'mgr'], k: 'alert', d: 1.4, w: 2.2 }])
        },
        term: {
          chips: ['vuln resumo'],
          cmds: [
            ['vuln resumo', '[b]ETAPA        NA LIÇÃO[/]\n[c]Identificar[/]  CMDB (212 ativos), varredura com credencial, feed KEV, pentest\n[c]Analisar[/]     CVE + CVSS, contexto (exposição, exploração, dados), falsos positivos\n[c]Responder[/]    patch com homologação e janela · IPS e VLAN · exceção com prazo\n[c]Validar[/]      nova varredura: 2 PCs reabertos\n[c]Reportar[/]     relatório mensal: 96% no prazo, 0 críticas expostas']
          ]
        }
      }
    ]
  };

  window.LESSONS[L.id] = L;
})();
