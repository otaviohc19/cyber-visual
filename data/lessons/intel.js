/* Cyber Visual — data/lessons/intel.js
   Lição: Inteligência, caça a ameaças e relatórios (CySA+ V4: operações e relatórios/comunicação;
   Security+ 2.1 e 4.x; ISC2 CC 5.2).
   Tipos e fontes de inteligência → IoC × TTP e Pirâmide da Dor → compartilhamento (STIX/TAXII,
   confiabilidade) → caça guiada por hipótese → o achado → da caça à detecção (ajuste de alertas)
   → IA no SOC → relatórios, métricas e inibidores de correção → resumo.
   Grupo, IPs (faixas de documentação), domínios e números são fictícios; técnicas do MITRE ATT&CK
   e a Pirâmide da Dor (David Bianco) são reais.
   Formato da cena e marcações do console: ver data/lessons/ransomware.js. */
(function () {
  const N = (id, o) => Object.assign({ id }, o || {});
  const B = (sx, sy, w, d, h, c, ic, lb) => ({ cx: (sx + sy) / 2, cy: (sy - sx) / 2, w, d, h, c, ic, lb });

  const SRC = [['feed', 'tip', 'mgmt'], ['isac', 'tip', 'mgmt'], ['osint', 'tip', 'mgmt']];
  const SOC = [['tip', 'siem', 'mgmt'], ['siem', 'hunt', 'mgmt'], ['edr', 'hunt', 'mgmt']];
  const ENV = [['pcs', 'siem', 'mgmt'], ['srv', 'siem', 'mgmt'], ['pcs', 'edr', 'mgmt']];
  const INTEL = [{ p: ['feed', 'tip'], k: 'alert', d: 1.8 }, { p: ['isac', 'tip'], k: 'alert', d: 1.8, w: 0.6 }, { p: ['osint', 'tip'], k: 'alert', d: 1.8, w: 1.2 }, { p: ['tip', 'siem'], k: 'alert', d: 1.6, w: 2 }];
  const BASE = ['feed', 'isac', 'osint', 'tip', 'siem', 'edr', 'hunt', 'pcs', 'srv'];

  const L = {
    id: 'intel',
    title: 'Inteligência, caça a ameaças e relatórios',
    lede: 'Um grupo criminoso começou a atacar empresas do seu setor. Transforme esse aviso em inteligência útil, saia à caça antes de qualquer alerta e termine com um relatório que a diretoria entende e usa.',
    min: 16, lvl: 'Intermediário',
    metrics: ['Etapa', 'Fonte', 'Nível do indicador', 'Situação'],
    legend: [['ok', 'uso normal'], ['bad', 'atividade maliciosa'], ['alert', 'inteligência / consulta'], ['rest', 'detecção / resposta']],

    pos: {
      feed:  B(-27, -9,  2,   2,   32, 'slate',  'doc',    'Feed comercial'),
      isac:  B(-25,  1,  2,   2,   32, 'slate',  'globe',  'ISAC do setor'),
      osint: B(-22, 11,  2,   2,   32, 'slate',  'eye',    'Fontes abertas (OSINT)'),
      c2:    B(-14, 16,  2,   2,   34, 'red',    'hood',   'C2 do grupo'),
      tip:   B(-11, -4,  2.4, 2.4, 40, 'violet', 'db',     'Plataforma de inteligência'),
      siem:  B(-2,  -8,  2.4, 2.4, 44, 'violet', 'eye',    'SIEM'),
      edr:   B(-4,   6,  2.2, 2.2, 36, 'green',  'shield', 'EDR'),
      hunt:  B(5,   -1,  2.2, 2.2, 30, 'green',  'user',   'Caçador de ameaças'),
      pcs:   B(14,   7,  2.4, 2.4, 30, 'slate',  'pc',     'Estações (400)'),
      srv:   B(18,  -3,  2.4, 2.4, 44, 'blue',   'server', 'Servidor de testes antigo'),
      dir:   B(11, -20,  2,   2,   30, 'amber',  'user',   'Diretoria'),
      rep:   B(18, -17,  2,   2,   30, 'amber',  'doc',    'Relatório')
    },
    zones: [
      { id: 'ext', lb: 'FONTES EXTERNAS', c: 'red',    ids: ['feed', 'isac', 'osint'] },
      { id: 'soc', lb: 'SOC',             c: 'violet', ids: ['tip', 'siem', 'edr', 'hunt'], lx: 2.4 },
      { id: 'amb', lb: 'AMBIENTE',        c: 'blue',   ids: ['pcs', 'srv'], lx: 2.4 },
      { id: 'ges', lb: 'GESTÃO',          c: 'amber',  ids: ['dir', 'rep'] }
    ],

    learn: [
      { t: 'Diferenciar os níveis e as fontes de inteligência', at: 0 },
      { t: 'Usar a Pirâmide da Dor para priorizar indicadores', at: 1 },
      { t: 'Avaliar e compartilhar inteligência (STIX/TAXII)', at: 2 },
      { t: 'Caçar ameaças a partir de uma hipótese', at: 3 },
      { t: 'Transformar caça em detecção e ajustar alertas', at: 5 },
      { t: 'Usar IA no SOC com supervisão', at: 6 },
      { t: 'Escrever relatórios e lidar com inibidores de correção', at: 7 }
    ],

    exam: {
      items: [
        'A inteligência de ameaças tem quatro níveis: <b>estratégica</b> (tendências, para a diretoria), <b>operacional</b> (campanhas e grupos), <b>tática</b> (TTPs, ou seja, táticas, técnicas e procedimentos, para os defensores) e <b>técnica</b> (indicadores como IP e hash).',
        'As fontes de inteligência podem ser <b>abertas</b> (OSINT, inteligência de fontes abertas), <b>comerciais</b>, <b>comunidades</b> como os ISACs (centros de compartilhamento de informações de cada setor) e o governo.',
        'A <b>Pirâmide da Dor</b> ordena os indicadores do mais fácil ao mais difícil de o atacante trocar: hash, IP, domínio, artefatos de rede e de host, ferramentas e, no topo, <b>TTPs</b> (táticas, técnicas e procedimentos). Por isso, detectar o comportamento do atacante dói mais nele do que bloquear um hash.',
        'Uma inteligência boa é <b>oportuna</b>, <b>relevante</b> e <b>precisa</b>, e declara o seu nível de <b>confiança</b>. O <b>STIX</b> é o formato usado para descrever ameaças, e o <b>TAXII</b> é o meio de transporte usado para trocá-las.',
        'O <b>threat hunting</b> (caça a ameaças) é uma busca proativa, guiada por uma <b>hipótese</b>, como uma técnica do <b>MITRE ATT&CK</b>, sem esperar por um alerta. O que a caça encontra vira <b>regra de detecção</b>, e as regras que geram alertas demais passam por <b>ajuste</b> (<i>tuning</i>).',
        'O relatório <b>executivo</b> fala de risco, impacto e decisão, enquanto o relatório <b>técnico</b> traz evidências e passos. As métricas mais comuns são o <b>MTTD</b> (tempo médio para detectar) e o <b>MTTR</b> (tempo médio para responder).',
        'Os <b>inibidores de correção</b> são o que atrasa um conserto: sistemas legados, risco de interromper o negócio, contratos e SLAs (acordos de nível de serviço) e falta de dono ou de orçamento.'
      ],
      terms: ['Inteligência estratégica', 'Inteligência operacional', 'Inteligência tática', 'Inteligência técnica', 'OSINT', 'ISAC', 'TTP', 'IoC', 'Pirâmide da Dor', 'STIX', 'TAXII', 'Confiança', 'Threat hunting', 'Hipótese', 'MITRE ATT&CK', 'Ajuste de alertas', 'Linha de base', 'MTTD', 'MTTR', 'Relatório executivo', 'Inibidores de correção']
    },

    termAll: [
      ['whoami', 'caçador de ameaças — SOC da Aurora Tech'],
      ['date', 'seg 21 dez 2026 09:00:00 -03']
    ],

    steps: [
      /* 1 */ {
        k: 'con', short: 'Inteligência', t: 'De aviso solto a inteligência',
        body: [
          'Chega um alerta do <b>ISAC</b> do setor (a comunidade em que empresas parecidas trocam informações): o grupo “Coruja Cinza” está invadindo varejistas. Um feed comercial manda 312 IPs e dezenas de hashes; um blog de pesquisa (<b>OSINT</b>) descreve como o grupo opera.',
          'Isso ainda é <b>dado</b>. Vira <b>inteligência</b> quando alguém responde: isso importa para nós? O que fazer? A plataforma de inteligência junta as fontes e separa por nível: <b>estratégica</b> (para a diretoria), <b>operacional</b> (a campanha), <b>tática</b> (como o grupo age) e <b>técnica</b> (IPs e hashes).'
        ],
        tip: ['key', 'Inteligência é dado com <b>contexto</b> e <b>ação</b>. Trezentos IPs sem explicação são só uma lista; “o grupo entra por VPN sem MFA, e nós temos duas” é inteligência.'],
        cap: 'Feed, ISAC e fontes abertas alimentam a plataforma de inteligência, que abastece o SIEM.',
        m: ['coleta', 'ISAC, feed, OSINT', 'técnico + tático', 'EM ANDAMENTO'],
        scene: { nodes: BASE, links: SRC.concat(SOC, ENV), packets: INTEL },
        term: {
          chips: ['tip campanha coruja-cinza'],
          cmds: [
            ['tip campanha coruja-cinza', '[b]NÍVEL         O QUE DIZ[/]\nEstratégica   varejo é o alvo da vez; foco em dados de clientes (para a diretoria)\nOperacional   campanha ativa desde 11/2026, 7 empresas do setor atingidas\nTática        entra por VPN sem MFA; persiste com [c]tarefa agendada (T1053.005)[/];\n              sai com dados por [c]DNS (T1071.004)[/]\nTécnica       312 IPs, 40 domínios, 18 hashes\n[d]Grupo e números fictícios; técnicas do MITRE ATT&CK reais.[/]']
          ]
        }
      },

      /* 2 */ {
        k: 'con', short: 'Pirâmide', t: 'A Pirâmide da Dor',
        body: [
          'Bloquear os 312 IPs é fácil, e ajuda por pouco tempo: o grupo troca de IP em minutos. A <b>Pirâmide da Dor</b> ordena os indicadores pelo trabalho que dá ao atacante mudar: <b>hash</b> (trivial), <b>IP</b>, <b>domínio</b>, <b>artefatos</b> de rede e de host, <b>ferramentas</b> e, no topo, <b>TTPs</b>, o jeito de agir.',
          'Detectar “tarefa agendada criada por PowerShell oculto” pega o grupo mesmo com IPs e hashes novos. Então o SOC faz as duas coisas: bloqueia os indicadores técnicos (barato) e investe em detectar os <b>TTPs</b> (duradouro).'
        ],
        tip: ['key', 'Na base da pirâmide você bloqueia uma vez; no topo você obriga o atacante a mudar de comportamento, o que custa caro a ele.'],
        cap: 'Indicadores técnicos vão para bloqueio; os TTPs viram hipóteses de caça.',
        chg: [['+', '312 IPs e 40 domínios bloqueados (base da pirâmide)'], ['+', '2 TTPs escolhidos para caçar (topo)']],
        cmd: 'piramide da dor',
        m: ['priorização', 'Pirâmide da Dor', 'TTP (topo)', 'EM ANDAMENTO'],
        scene: {
          nodes: ['feed', 'isac', 'osint', N('tip', { tag: ['IP/hash → bloqueio · TTP → caça', 'violet'] }), 'siem', 'edr', 'hunt', 'pcs', 'srv'],
          links: SRC.concat(SOC, ENV),
          packets: [{ p: ['tip', 'siem'], k: 'alert', d: 1.6 }, { p: ['siem', 'hunt'], k: 'alert', d: 1.6, w: 0.8 }]
        },
        term: {
          chips: ['piramide da dor'],
          cmds: [
            ['piramide da dor', '[b]NÍVEL (de baixo para cima)        TROCAR CUSTA AO ATACANTE[/]\nHash                              [g]trivial[/]\nEndereço IP                       fácil\nNome de domínio                   simples\nArtefatos de rede e de host       irritante\nFerramentas                       desafiador\n[c]TTPs (táticas, técnicas e procedimentos)[/]   [r]difícil[/]\n[d]Modelo de David Bianco.[/]']
          ]
        }
      },

      /* 3 */ {
        k: 'con', short: 'Qualidade', t: 'Inteligência boa e inteligência que só faz barulho',
        body: [
          'Nem toda fonte merece a mesma confiança. Inteligência útil é <b>oportuna</b> (chega a tempo), <b>relevante</b> (fala do seu setor e da sua tecnologia) e <b>precisa</b> (não acusa o Google como C2). Cada item ganha um nível de <b>confiança</b>.',
          'Para trocar informação entre empresas e ferramentas sem copiar e colar, o setor usa <b>STIX</b>, um formato padrão para descrever ameaças, e <b>TAXII</b>, o protocolo que transporta esse conteúdo. A Aurora Tech também devolve ao ISAC o que descobrir.'
        ],
        tip: ['warn', 'Feed ruim gera falso positivo em massa. Antes de bloquear, confira: este IP é de um serviço legítimo compartilhado? Quando foi visto pela última vez?'],
        cap: 'Cada fonte recebe uma nota de confiança antes de virar regra.',
        chg: [['-', '41 IPs descartados (serviços legítimos de nuvem)'], ['+', 'Confiança definida por fonte'], ['+', 'Troca automática com o ISAC por TAXII']],
        cmd: 'tip fontes --qualidade',
        m: ['avaliação', 'STIX / TAXII', 'técnico', 'EM ANDAMENTO'],
        scene: {
          nodes: [N('feed', { bd: ['CONFIANÇA MÉDIA', 'amber'] }), N('isac', { bd: ['ALTA', 'green'] }), N('osint', { bd: ['VARIA', 'amber'] }), 'tip', 'siem', 'edr', 'hunt', 'pcs', 'srv'],
          links: SRC.concat(SOC, ENV),
          packets: INTEL.concat([{ p: ['tip', 'isac'], k: 'rest', d: 1.8, w: 2.6 }])
        },
        term: {
          chips: ['tip fontes --qualidade', 'cat indicador.stix.json'],
          cmds: [
            ['tip fontes --qualidade', '[b]FONTE            OPORTUNA   RELEVANTE   PRECISA       CONFIANÇA[/]\nISAC do setor    sim        [g]alta[/]        [g]alta[/]          [g]alta[/]\nFeed comercial   sim        média       [y]13% falsos[/]    [y]média[/]\nBlog de pesquisa às vezes   alta        boa           [y]varia[/]'],
            ['cat indicador.stix.json', '{\n  "type": "indicator",\n  "spec_version": "2.1",\n  "name": "Domínio de exfiltração da Coruja Cinza",\n  "pattern": "[domain-name:value = \'sync-cdn.exemplo\']",\n  "confidence": 85,\n  "valid_from": "2026-12-18T00:00:00Z"\n}\n[d]STIX descreve; TAXII transporta.[/]']
          ]
        }
      },

      /* 4 */ {
        k: 'def', short: 'Caça', t: 'Caçar sem esperar o alerta',
        body: [
          'Nenhum alerta disparou. Mesmo assim, o caçador parte de uma <b>hipótese</b> tirada da inteligência: “se a Coruja Cinza está aqui, existe tarefa agendada criada por PowerShell oculto (<b>ATT&CK T1053.005</b>) em alguma máquina”. Isso é <b>threat hunting</b>: proativo, guiado por hipótese.',
          'Ele consulta o EDR em todas as 400 estações e nos servidores, compara com a <b>linha de base</b> (o que é normal no ambiente) e separa o que foge do padrão. Das 2.118 tarefas agendadas, 2.116 são conhecidas.'
        ],
        tip: ['key', 'Caça boa termina de dois jeitos úteis: achou algo (vira incidente) ou não achou (a hipótese vira regra e a confiança no ambiente aumenta).'],
        cap: 'O caçador consulta EDR e SIEM em todo o ambiente a partir da hipótese.',
        chg: [['+', 'Hipótese H-07 registrada (T1053.005)'], ['+', 'Consulta em 400 estações e 36 servidores'], ['!', '2 tarefas fora da linha de base']],
        cmd: 'edr consultar tarefas --criadas-por powershell --fora-da-linha-de-base',
        m: ['caça', 'EDR + SIEM', 'TTP (T1053.005)', 'EM ANDAMENTO'],
        scene: {
          nodes: ['feed', 'isac', 'osint', 'tip', 'siem', 'edr', N('hunt', { tag: ['hipótese H-07', 'green'] }), 'pcs', N('srv', { bd: ['FORA DO PADRÃO', 'amber'] })],
          links: SRC.concat(SOC, ENV, [['edr', 'srv', 'mgmt']]),
          packets: [{ p: ['hunt', 'edr', 'pcs'], k: 'alert', d: 2.2 }, { p: ['hunt', 'siem', 'srv'], k: 'alert', d: 2.2, w: 1 }]
        },
        term: {
          chips: ['edr consultar tarefas --criadas-por powershell --fora-da-linha-de-base'],
          cmds: [
            ['edr consultar tarefas --criadas-por powershell --fora-da-linha-de-base', 'Tarefas agendadas no ambiente: 2.118 · conhecidas: 2.116\n[b]HOST        TAREFA            AÇÃO[/]\n[y]SRV-TESTE-02[/]  OneDriveSyncAux   [r]powershell -w hidden -enc …[/]   criada em 03/12\n[y]SRV-TESTE-02[/]  CacheCleaner      [r]powershell -nop -c iex(…)[/]       criada em 03/12']
          ]
        }
      },

      /* 5 */ {
        k: 'imp', short: 'Achado', t: 'O servidor que ninguém olhava',
        body: [
          'As duas tarefas estão no <b>SRV-TESTE-02</b>, um servidor de testes antigo, sem dono definido e fora da rotina de patches. Ele fala com um domínio da lista da Coruja Cinza por DNS, em intervalos regulares, desde 03/12.',
          'A caça virou incidente, mas cedo: o grupo estava no estágio de reconhecimento, sem tocar dados de clientes. O servidor é isolado, as credenciais usadas nele são trocadas e o caso segue o processo de resposta a incidentes.'
        ],
        tip: ['warn', 'Ativos esquecidos são o lugar favorito de quem quer ficar escondido. Inventário e dono para cada servidor são controles de segurança, não burocracia.'],
        cap: 'O servidor de testes conversava com o C2 do grupo; agora está isolado.',
        chg: [['!', 'SRV-TESTE-02 comprometido desde 03/12'], ['+', 'Servidor isolado e credenciais trocadas'], ['+', 'Indicadores novos enviados ao ISAC']],
        cmd: 'siem buscar host=SRV-TESTE-02 dns=*.sync-cdn.exemplo',
        m: ['incidente', 'caça + SIEM', '18 dias antes do dano', 'CONTIDO'],
        scene: {
          nodes: ['feed', 'isac', 'osint', N('c2', { st: 'locked' }), 'tip', 'siem', 'edr', 'hunt', 'pcs', N('srv', { st: 'isolated', tag: ['comprometido desde 03/12', 'red'] })],
          links: SRC.concat(SOC, ENV, [['srv', 'c2', 'cut']]),
          packets: [{ p: ['srv', 'c2'], k: 'bad', d: 2.4, blk: true }, { p: ['tip', 'isac'], k: 'rest', d: 1.8, w: 1 }]
        },
        term: {
          chips: ['siem buscar host=SRV-TESTE-02 dns=*.sync-cdn.exemplo'],
          cmds: [
            ['siem buscar host=SRV-TESTE-02 dns=*.sync-cdn.exemplo', 'Primeira consulta: [r]03/12 02:14[/] · última: hoje 08:58\nConsultas: 25.920 (uma a cada ~60 s)\nDados enviados estimados: 1,2 MB (inventário de rede, nada de clientes)\n[d]Dono do servidor: não cadastrado. Último patch: 2025.[/]']
          ]
        }
      },

      /* 6 */ {
        k: 'def', short: 'Detecção', t: 'Da caça à detecção, sem afogar o SOC',
        body: [
          'O que a caça achou à mão vira <b>regra</b> no SIEM: tarefa agendada com PowerShell codificado; DNS com subdomínios aleatórios em intervalo regular. Na primeira semana, a regra de DNS dispara 140 vezes por dia, quase tudo por causa de um antivírus legítimo que faz consultas parecidas.',
          'Entra o <b>ajuste de alertas</b> (tuning): exceção documentada para o antivírus, limite por host e enriquecimento com a inteligência. Os alertas caem para 3 por dia, todos relevantes. Alerta demais é tão perigoso quanto alerta nenhum: cansa e esconde o que importa.'
        ],
        tip: ['key', 'Cada exceção num alerta precisa de motivo, dono e data de revisão. Exceção sem revisão vira ponto cego.'],
        cap: 'As regras novas saem da caça e voltam para o SIEM, já ajustadas.',
        chg: [['+', 'Regra R-311 (tarefa + PowerShell codificado)'], ['+', 'Regra R-312 (beacon por DNS)'], ['~', 'R-312 ajustada: 140 → 3 alertas por dia']],
        cmd: 'siem regras --novas --ultima-semana',
        m: ['detecção', 'SIEM', 'TTP vira regra', 'MITIGADO'],
        scene: {
          nodes: ['feed', 'isac', 'osint', 'tip', N('siem', { tag: ['R-311 · R-312', 'violet'] }), 'edr', N('hunt', { bd: ['140 → 3/dia', 'green'] }), 'pcs', N('srv', { st: 'restoring' })],
          links: SRC.concat(SOC, ENV),
          packets: [{ p: ['hunt', 'siem'], k: 'rest', d: 1.8 }, { p: ['pcs', 'siem'], k: 'alert', d: 2, w: 0.8 }]
        },
        term: {
          chips: ['siem regras --novas --ultima-semana'],
          cmds: [
            ['siem regras --novas --ultima-semana', '[b]REGRA   DESCRIÇÃO                                ALERTAS/DIA   VERDADEIROS[/]\nR-311   tarefa agendada com PowerShell codificado  1            1\nR-312   beacon DNS (subdomínios aleatórios)        [r]140[/] → [g]3[/]       [g]3[/]\n        exceção: antivírus corporativo (revisar em 03/2027)']
          ]
        }
      },

      /* 7 */ {
        k: 'con', short: 'IA no SOC', t: 'IA no SOC: rápida, mas supervisionada',
        body: [
          'A IA entra em várias partes do trabalho: resumir um caso com 300 eventos em um parágrafo, sugerir a técnica do ATT&CK que combina com um comportamento, traduzir uma pergunta em linguagem natural para a consulta do SIEM e montar o primeiro rascunho do relatório.',
          'Ganha-se tempo, mas a IA pode <b>alucinar</b> uma técnica, expor dados sensíveis se for um serviço externo, e ser enganada por texto plantado nos logs. Por isso: ferramenta aprovada, dados do caso sem sair da empresa, e <b>analista revisando</b> tudo o que vira decisão.'
        ],
        tip: ['key', 'Use IA para <b>acelerar</b> a análise e o rascunho; mantenha com pessoas a <b>conclusão</b> e a <b>decisão</b>.'],
        cap: 'A IA resume e sugere; o caçador confere antes de usar.',
        chg: [['+', 'Resumo do caso gerado em 30 s'], ['~', '1 técnica sugerida estava errada e foi corrigida pelo analista']],
        cmd: 'ia resumir INC-6020',
        m: ['análise assistida', 'IA aprovada', '—', 'CONTROLADO'],
        scene: {
          nodes: ['feed', 'isac', 'osint', 'tip', N('siem', { bd: ['IA APROVADA', 'violet'] }), 'edr', N('hunt', { tag: ['revisa a resposta', 'green'] }), 'pcs', 'srv'],
          links: SRC.concat(SOC, ENV),
          packets: [{ p: ['siem', 'hunt'], k: 'alert', d: 1.8 }, { p: ['hunt', 'siem'], k: 'rest', d: 1.8, w: 1.4 }]
        },
        term: {
          chips: ['ia resumir INC-6020'],
          cmds: [
            ['ia resumir INC-6020', '[b]RESUMO (rascunho gerado por IA)[/]\nServidor de testes SRV-TESTE-02 comprometido em 03/12, persistência por tarefa agendada\n(T1053.005) e comunicação com C2 por DNS (T1071.004). [y]Movimento lateral por RDP (T1021.001).[/]\n[r]Revisão do analista:[/] não há evidência de RDP; trecho removido.\n[d]A IA acelera, mas a conclusão é de quem conferiu a evidência.[/]']
          ]
        }
      },

      /* 8 */ {
        k: 'def', short: 'Relatório', t: 'Relatório que a diretoria lê e usa',
        body: [
          'O mesmo caso gera dois relatórios. O <b>técnico</b> traz linha do tempo, evidências, indicadores e regras criadas, para a equipe. O <b>executivo</b> cabe numa página: o que aconteceu, qual o risco, quanto custou evitar e que <b>decisão</b> a diretoria precisa tomar.',
          'Métricas mostram a evolução: <b>MTTD</b> (tempo médio para detectar) e <b>MTTR</b> (tempo médio para responder). E o relatório nomeia os <b>inibidores de correção</b>: o servidor antigo não recebia patch porque um sistema <b>legado</b> dependia dele, ninguém era <b>dono</b> e parar para atualizar <b>interromperia o negócio</b>.'
        ],
        tip: ['key', 'Para a diretoria, troque “T1053.005 em SRV-TESTE-02” por “um servidor esquecido deu acesso a um grupo criminoso; detectamos antes de qualquer dado de cliente sair”.'],
        cap: 'O relatório executivo chega à diretoria com risco, custo e decisões pedidas.',
        chg: [['+', 'Relatório técnico (14 páginas) para o SOC'], ['+', 'Relatório executivo (1 página) para a diretoria'], ['+', 'Decisão: inventário com dono para todo servidor até 03/2027']],
        cmd: 'cat relatorio_executivo_INC-6020.md',
        m: ['comunicação', 'relatórios + métricas', '—', 'CONTROLADO'],
        scene: {
          nodes: ['feed', 'isac', 'osint', 'tip', 'siem', 'edr', 'hunt', 'pcs', 'srv', N('rep', { tag: ['1 página', 'amber'] }), N('dir', { bd: ['DECIDIU', 'green'] })],
          links: SRC.concat(SOC, ENV, [['hunt', 'rep', 'mgmt'], ['rep', 'dir', 'mgmt']]),
          packets: [{ p: ['hunt', 'rep', 'dir'], k: 'rest', d: 2.6 }]
        },
        term: {
          chips: ['cat relatorio_executivo_INC-6020.md', 'soc metricas --trimestre'],
          cmds: [
            ['cat relatorio_executivo_INC-6020.md', '[b]O QUE ACONTECEU[/]  Um grupo criminoso que ataca o varejo entrou num servidor de testes esquecido.\n[b]IMPACTO[/]          Nenhum dado de cliente saiu. Detectado 18 dias após a entrada, por caça proativa.\n[b]POR QUE ACONTECEU[/] O servidor não tinha dono e não recebia atualização (sistema legado dependia dele).\n[b]DECISÕES PEDIDAS[/]  1. Dono e inventário para todo servidor até 03/2027.\n                  2. Orçamento para migrar o sistema legado (R$ 80 mil).'],
            ['soc metricas --trimestre', '[b]MÉTRICA                                T3       T4[/]\nMTTD (tempo médio para detectar)       21 dias  [g]6 dias[/]\nMTTR (tempo médio para responder)      9 h      [g]4 h[/]\nCaças realizadas                       2        [g]9[/]\nAlertas por analista por dia           310      [g]85[/]']
          ]
        }
      },

      /* 9 */ {
        k: 'sum', short: 'Resumo', t: 'Resumo: do aviso à decisão',
        body: [
          'Um aviso do <b>ISAC</b> virou <b>inteligência</b> em quatro níveis. A <b>Pirâmide da Dor</b> mostrou que bloquear IPs ajuda pouco e que detectar <b>TTPs</b> dói no atacante. Fontes avaliadas e trocadas por <b>STIX/TAXII</b> alimentaram uma <b>caça</b> guiada por hipótese, que achou um servidor esquecido antes do dano.',
          'A caça virou <b>regra ajustada</b>, a <b>IA</b> acelerou o resumo sob revisão humana, e o <b>relatório executivo</b>, com métricas e inibidores de correção, levou a uma decisão da diretoria.'
        ],
        tip: ['key', 'Na prova: “busca proativa sem alerta” → threat hunting; “formato para descrever ameaças” → STIX; “transporte” → TAXII; “mais difícil para o atacante trocar” → TTPs; “tempo médio para detectar” → MTTD.'],
        cap: 'Inteligência alimentando a caça, regras ajustadas e a diretoria decidindo com base no relatório.',
        chg: [['+', 'Fontes → níveis e confiança'], ['+', 'Indicadores → Pirâmide da Dor'], ['+', 'Caça → hipótese + linha de base'], ['+', 'Detecção → regras e ajuste'], ['+', 'Comunicação → relatório executivo e métricas']],
        cmd: 'intel resumo',
        m: ['ciclo completo', 'todas', 'TTP', 'CONTROLADO'],
        scene: {
          nodes: ['feed', 'isac', 'osint', 'tip', 'siem', 'edr', 'hunt', 'pcs', 'srv', 'rep', 'dir'],
          links: SRC.concat(SOC, ENV, [['hunt', 'rep', 'mgmt'], ['rep', 'dir', 'mgmt']]),
          packets: INTEL
        },
        term: {
          chips: ['intel resumo'],
          cmds: [
            ['intel resumo', '[b]ETAPA            NA LIÇÃO[/]\n[c]Coleta[/]           ISAC, feed comercial, OSINT → 4 níveis de inteligência\n[c]Priorização[/]      Pirâmide da Dor: bloquear IP/hash, caçar TTP\n[c]Qualidade[/]        oportuna, relevante, precisa · STIX/TAXII\n[c]Caça[/]             hipótese T1053.005 → servidor esquecido\n[c]Detecção[/]         R-311 e R-312, ajuste 140 → 3 alertas/dia\n[c]Comunicação[/]      relatório executivo, MTTD 21 → 6 dias']
          ]
        }
      }
    ]
  };

  window.LESSONS[L.id] = L;
})();
