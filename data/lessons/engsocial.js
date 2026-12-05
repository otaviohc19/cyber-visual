/* Cyber Visual — data/lessons/engsocial.js
   Lição: Engenharia social além do phishing.
   Fraude do "falso CEO": OSINT → e-mail com pretexto (BEC + typosquatting) → voz clonada e SMS → transferência.
   Depois as defesas: confirmar por outro canal, dupla aprovação, filtro de e-mail e treinamento.
   Formato da cena e marcações do console: ver data/lessons/ransomware.js. */
(function () {
  const N = (id, o) => Object.assign({ id }, o || {});
  const B = (sx, sy, w, d, h, c, ic, lb) => ({ cx: (sx + sy) / 2, cy: (sy - sx) / 2, w, d, h, c, ic, lb });

  const BASE = ['osint', 'mail', 'carla', 'ceo', 'bank'];
  const LINKS = [['mail', 'carla'], ['carla', 'bank']];
  const ATK = [['osint', 'atk', 'mgmt'], ['atk', 'mail', 'bad']];
  const TEL = [['atk', 'tel', 'bad'], ['tel', 'carla', 'bad']];
  const NORMAL = { p: ['mail', 'carla'], d: 1.6 };
  const PRE = ['e-mail do “CEO”', 'red'];

  const L = {
    id: 'engsocial',
    title: 'Engenharia social além do phishing',
    lede: 'Sem malware, sem invasão: só e-mail, telefone e pressão psicológica. Veja um golpe do falso CEO do começo ao fim e as defesas que o quebram.',
    min: 13, lvl: 'Iniciante',
    metrics: ['Técnica', 'Gatilho', 'Canal', 'Prejuízo'],
    legend: [['ok', 'rotina'], ['bad', 'golpe'], ['alert', 'informação / verificação']],

    pos: {
      atk:   B(-24, -4,  2.2, 2.2, 38, 'red',    'hood',  'Golpista'),
      osint: B(-20, -10, 2.2, 2.2, 30, 'slate',  'user',  'Redes sociais'),
      tel:   B(-20,  2,  2,   2,   28, 'red',    'phone', 'Telefone / SMS'),
      mail:  B(-2,  -7,  2.4, 2.4, 44, 'blue',   'mail',  'E-mail da empresa'),
      ceo:   B(8,  -10,  2.2, 2.2, 32, 'violet', 'user',  'Marcos (CEO)'),
      carla: B(4,    5,  2.2, 2.2, 32, 'slate',  'pc',    'Carla (financeiro)'),
      dir:   B(10,   8,  2.2, 2.2, 32, 'violet', 'user',  'Diretora financeira'),
      bank:  B(18,  10,  2.4, 2.4, 44, 'amber',  'bank',  'Banco')
    },
    zones: [
      { id: 'inet', lb: 'INTERNET',    c: 'red',   ids: ['atk', 'osint', 'tel'] },
      { id: 'aur',  lb: 'AURORA TECH', c: 'blue',  ids: ['mail', 'ceo', 'carla', 'dir'] },
      { id: 'bco',  lb: 'BANCO',       c: 'green', ids: ['bank'] }
    ],

    learn: [
      { t: 'Reconhecer o OSINT como primeira etapa do golpe', at: 1 },
      { t: 'Identificar pretexting, BEC e typosquatting', at: 2 },
      { t: 'Diferenciar vishing e smishing', at: 3 },
      { t: 'Nomear os gatilhos de influência', at: 3 },
      { t: 'Quebrar o golpe com outro canal e dupla aprovação', at: 6 }
    ],

    exam: {
      items: [
        'Os golpes mudam de nome conforme o canal. O <b>phishing</b> é o e-mail em massa, o <b>spear phishing</b> mira um alvo escolhido e o <b>whaling</b> mira executivos. O <b>vishing</b> usa ligações de voz, e o <b>smishing</b> usa SMS.',
        'O <b>pretexting</b> é inventar um cenário crível para justificar o pedido, e a <b>impersonation</b> é se passar por outra pessoa. O <b>BEC</b> (comprometimento de e-mail corporativo) é um e-mail corporativo falso ou invadido que pede um pagamento.',
        'No <b>watering hole</b>, o atacante contamina um site que as vítimas costumam visitar. No <b>typosquatting</b>, ele registra um domínio com erro de digitação, e na <b>brand impersonation</b> ele imita uma marca conhecida.',
        'Os gatilhos de influência que o golpista usa são <b>autoridade</b>, <b>urgência</b>, <b>intimidação</b>, <b>escassez</b>, <b>prova social</b> (também chamada de consenso), <b>familiaridade</b> e <b>confiança</b>.',
        'As defesas que mais caem são verificar o pedido por <b>outro canal</b>, exigir <b>dupla aprovação</b> e aplicar <b>separação de funções</b>, para que quem pede o pagamento não seja quem aprova. Treinamento com simulações e um jeito fácil de <b>reportar</b> suspeitas completam a lista.'
      ],
      terms: ['OSINT', 'Pretexting', 'Impersonation', 'BEC', 'Whaling', 'Vishing', 'Smishing', 'Deepfake', 'Typosquatting', 'Watering hole', 'Autoridade', 'Urgência', 'Verificação fora de banda', 'Separação de funções']
    },

    termAll: [
      ['whoami', 'analista — segurança da Aurora Tech'],
      ['date', 'qui 03 dez 2026 14:40:52 -03']
    ],

    steps: [
      /* 1 */ {
        k: 'con', short: 'O alvo', t: 'O alvo é a pessoa',
        body: [
          'Firewall, EDR e criptografia protegem máquinas. A <b>engenharia social</b> pula tudo isso e ataca quem tem acesso: convence uma pessoa a fazer o que o atacante quer.',
          'Na Aurora Tech, a Carla, do financeiro, pode fazer transferências. O CEO, Marcos, está viajando. É o cenário perfeito para um golpe que não usa nenhuma linha de código.'
        ],
        tip: ['key', 'Funciona porque explora reações humanas normais: querer ajudar, obedecer ao chefe, resolver rápido. Ninguém “cai” por ser burro.'],
        cap: 'Um dia normal: a Carla recebe e-mails e faz os pagamentos da empresa.',
        m: ['—', '—', '—', 'R$ 0'],
        scene: { nodes: BASE, links: LINKS, packets: [NORMAL, { p: ['carla', 'bank'], d: 1.8, w: 1 }] },
        term: {
          chips: ['cat organograma.txt'],
          cmds: [
            ['cat organograma.txt', 'Marcos Prado ........ CEO          [d](em viagem a Lisboa)[/]\nRenata Alves ........ Diretora financeira\nCarla Nunes ......... Analista financeira  [y]← pode fazer transferências[/]']
          ]
        }
      },

      /* 2 */ {
        k: 'atk', short: 'OSINT', t: 'Reconhecimento: tudo está público',
        body: [
          'O golpista começa pesquisando, sem tocar na empresa. No LinkedIn descobre quem é do financeiro; no Instagram do CEO, vê que ele está em Lisboa “fechando parceria”; no site, o padrão de e-mail.',
          'Isso é <b>OSINT</b> (inteligência de fontes abertas): juntar informação pública para montar um golpe convincente. Quanto mais detalhes reais, mais crível fica a história.'
        ],
        tip: ['warn', 'Viagens, organograma e nomes de fornecedores parecem inofensivos, mas são a matéria-prima do golpe. Cuidado com o que a empresa e os executivos publicam.'],
        cap: 'O golpista coleta nomes, cargos e a viagem do CEO nas redes sociais (violeta).',
        chg: [['+', 'Golpista mapeando a empresa'], ['!', 'Viagem do CEO divulgada publicamente']],
        cmd: 'osint aurora-tech.com',
        m: ['OSINT', '—', 'redes sociais', 'R$ 0'],
        scene: {
          nodes: ['atk', N('osint', { tag: ['CEO “em Lisboa!”', 'amber'] }), 'mail', 'carla', 'ceo', 'bank'],
          links: LINKS.concat([['osint', 'atk', 'mgmt']]),
          packets: [{ p: ['osint', 'atk'], k: 'alert', d: 1.6 }, { p: ['osint', 'atk'], k: 'alert', d: 1.6, w: 0.8 }, NORMAL]
        },
        term: {
          chips: ['osint aurora-tech.com', 'whois aurora-tecn.com'],
          cmds: [
            ['osint aurora-tech.com', '[b]Fonte       Achado[/]\nLinkedIn    Carla Nunes · Analista financeira · Aurora Tech\nLinkedIn    Marcos Prado · CEO\nInstagram   @marcos.prado: “Lisboa para fechar parceria!” [d](há 2 h)[/]\nSite        padrão de e-mail: [y]nome.sobrenome@aurora-tech.com[/]\n[d]Nada disso exigiu invasão: estava tudo à mostra.[/]'],
            ['whois aurora-tecn.com', 'Domain Name: [r]AURORA-TECN.COM[/]\nCreation Date: [r]2026-12-02[/] [d](ontem)[/]\nRegistrar: registrador-barato.example\n[d]Um “h” virou “n”: domínio quase idêntico, registrado pelo golpista (typosquatting).[/]']
          ]
        }
      },

      /* 3 */ {
        k: 'atk', short: 'Pretexto', t: 'O e-mail do “CEO”: pretexto e BEC',
        body: [
          'A Carla recebe um e-mail do “Marcos”: ele está em Lisboa fechando uma aquisição, precisa de uma transferência de <b>R$ 350 mil até as 15h</b> e o assunto é <b>sigiloso</b>.',
          'A história inventada é o <b>pretexto</b> (<i>pretexting</i>). Se passar pelo CEO é <b>impersonation</b>. Um e-mail corporativo falso pedindo pagamento é <b>BEC</b>. E o remetente usa <code>aurora-tecn.com</code>, um domínio de <b>typosquatting</b>.'
        ],
        tip: ['warn', 'Os gatilhos estão todos aqui: <b>autoridade</b> (é o CEO), <b>urgência</b> (até as 15h) e <b>sigilo</b> (não fale com ninguém, ou seja, não confira).'],
        cap: 'O golpista envia o e-mail falso, que passa pelo servidor e chega à Carla.',
        chg: [['!', 'E-mail falso do “CEO”'], ['!', 'Domínio aurora-tecn.com']],
        cmd: 'cat email_ceo.eml',
        m: ['Pretexto + BEC', 'autoridade, urgência', 'e-mail', 'R$ 0'],
        scene: {
          nodes: ['atk', 'osint', 'mail', N('carla', { tag: PRE }), 'ceo', 'bank'],
          links: LINKS.concat(ATK),
          packets: [{ p: ['atk', 'mail', 'carla'], k: 'bad', d: 2.6 }]
        },
        term: {
          chips: ['cat email_ceo.eml', 'gatilhos email_ceo.eml'],
          cmds: [
            ['cat email_ceo.eml', 'From: "Marcos Prado" <marcos.prado@[r]aurora-tecn.com[/]>\nTo: carla.nunes@aurora-tech.com\nSubject: [y]CONFIDENCIAL[/] - aquisição\n\nCarla, estou em Lisboa fechando uma aquisição. Preciso de uma\ntransferência de [r]R$ 350.000 hoje até 15h[/] para a conta abaixo.\n[y]Assunto sigiloso: não comente com ninguém.[/] Te ligo em seguida.\nMarcos'],
            ['gatilhos email_ceo.eml', '[b]TRECHO                          GATILHO[/]\n“Marcos Prado, CEO”             [r]autoridade[/]\n“hoje até 15h”                  [r]urgência[/]\n“não comente com ninguém”       [y]sigilo: impede a conferência[/]\n“fechando uma aquisição”        [c]pretexto crível (bate com o Instagram)[/]']
          ]
        }
      },

      /* 4 */ {
        k: 'atk', short: 'Voz e SMS', t: 'A ligação com a voz do chefe',
        body: [
          'A Carla hesita. Dez minutos depois, o telefone toca: é a voz do Marcos, impaciente, cobrando a transferência. A voz foi <b>clonada</b> com IA a partir de vídeos públicos dele. Golpe por voz é <b>vishing</b>.',
          'Logo em seguida chega um SMS “do Marcos” confirmando a conta: golpe por mensagem de texto é <b>smishing</b>. Usar vários canais ao mesmo tempo deixa a história mais convincente.'
        ],
        tip: ['warn', 'O tom irritado é proposital: <b>intimidação</b> faz a vítima agir sem pensar para evitar um problema com o chefe.'],
        cap: 'Pelo telefone (vermelho), a voz clonada e o SMS reforçam o pedido do e-mail.',
        chg: [['!', 'Ligação com voz clonada (deepfake)'], ['!', 'SMS de reforço']],
        cmd: 'cat sms.txt',
        m: ['Vishing + smishing', 'intimidação', 'telefone, SMS', 'R$ 0'],
        scene: {
          nodes: ['atk', 'osint', N('tel', { tag: ['voz clonada', 'red'] }), 'mail', N('carla', { tag: PRE }), 'ceo', 'bank'],
          links: LINKS.concat(ATK, TEL),
          packets: [{ p: ['atk', 'tel', 'carla'], k: 'bad', d: 2.2 }, { p: ['atk', 'tel', 'carla'], k: 'bad', d: 2.2, w: 1.2 }]
        },
        term: {
          chips: ['chamadas --hoje', 'cat sms.txt'],
          cmds: [
            ['chamadas --hoje', '14:02  recebida  [r]+351 9xx xxx 214[/]  3 min  [d]“Marcos” — número fora da agenda[/]'],
            ['cat sms.txt', 'De: [r]+351 9xx xxx 214[/]\nCarla, é o Marcos. Te liguei agora. Confirma a TED até 15h,\na diretoria está esperando. Obrigado!']
          ]
        }
      },

      /* 5 */ {
        k: 'imp', short: 'Transferência', t: 'O dinheiro sai',
        body: [
          'Pressionada, a Carla faz a transferência às 14h21. Ninguém invadiu sistema nenhum: ela usou o próprio acesso, como faz todo dia.',
          'O dinheiro cai numa conta de laranja e é pulverizado em minutos para outras contas. Esse tipo de fraude causa prejuízos bilionários no mundo todo, e muitas vezes não aparece em nenhum alerta técnico.'
        ],
        tip: ['warn', 'Do ponto de vista técnico, tudo foi “legítimo”: usuário certo, senha certa, MFA certo. É por isso que a defesa precisa ser de <b>processo</b>.'],
        cap: 'A transferência sai do banco da empresa direto para o golpista.',
        chg: [['!', 'TED de R$ 350 mil para conta de terceiros']],
        cmd: 'extrato --hoje',
        m: ['BEC', 'autoridade, urgência', 'transferência', 'R$ 350 mil'],
        scene: {
          nodes: ['atk', 'osint', 'tel', 'mail', N('carla', { st: 'infected', tag: ['transferiu', 'red'] }), 'ceo', N('bank', { tag: ['R$ 350 mil', 'red'] })],
          links: LINKS.concat(ATK, TEL, [['bank', 'atk', 'bad']]),
          packets: [{ p: ['carla', 'bank', 'atk'], k: 'bad', d: 2.8 }]
        },
        term: {
          chips: ['extrato --hoje'],
          cmds: [
            ['extrato --hoje', '14:21  TED enviada  [r]− R$ 350.000,00[/]  → Consultoria Atlântica Ltda (banco 999)\n[d]Empresa aberta há 3 semanas, conta usada só para receber e repassar.[/]']
          ]
        }
      },

      /* 6 */ {
        k: 'def', short: 'Outro canal', t: 'Defesa 1: confirmar por outro canal',
        body: [
          'Volte no tempo. Desta vez a Carla segue a regra: pedido de dinheiro fora do normal é <b>confirmado por outro canal</b>, usando um contato que ela já tinha, e não o que veio na mensagem.',
          'Ela liga para o celular corporativo do Marcos, da agenda da empresa. Ele atende de uma reunião: “Não mandei nada”. Em um minuto o golpe inteiro cai, não importa quão boa fosse a voz clonada.'
        ],
        tip: ['key', 'Nunca confirme pelo número ou e-mail que veio no próprio pedido: o golpista atende. Use sempre um contato que você já conhecia (<b>verificação fora de banda</b>).'],
        cap: 'A Carla liga para o número oficial do CEO (violeta) e descobre que o pedido é falso.',
        chg: [['+', 'Confirmação pelo número da agenda'], ['~', 'Golpe identificado antes do pagamento']],
        cmd: 'agenda marcos',
        m: ['Verificação fora de banda', '—', 'telefone conhecido', 'R$ 0'],
        scene: {
          nodes: ['atk', 'osint', 'tel', 'mail', N('carla', { tag: ['ligou para a agenda', 'green'] }), N('ceo', { tag: ['“não fui eu!”', 'green'] }), 'bank'],
          links: LINKS.concat(ATK, TEL, [['carla', 'ceo', 'mgmt']]),
          packets: [{ p: ['carla', 'ceo'], k: 'alert', d: 1.6 }, { p: ['atk', 'tel', 'carla'], k: 'bad', d: 2.2, w: 0.8, blk: true }]
        },
        term: {
          chips: ['agenda marcos', 'ligar marcos'],
          cmds: [
            ['agenda marcos', 'Marcos Prado · CEO\nCelular corporativo: [g]+55 11 9xxxx-1234[/]\n[d]Repare: não é o número +351 que ligou.[/]'],
            ['ligar marcos', 'Chamando +55 11 9xxxx-1234…\nMarcos: [g]“Carla? Não pedi transferência nenhuma. Não pague e avise a segurança.”[/]']
          ]
        }
      },

      /* 7 */ {
        k: 'def', short: 'Dupla aprovação', t: 'Defesa 2: ninguém paga sozinho',
        body: [
          'E se a Carla estivesse sob pressão demais para lembrar da regra? O processo resolve: pagamentos acima de R$ 50 mil precisam de <b>duas aprovações</b>, a dela e a da diretora financeira.',
          'Isso é <b>separação de funções</b>: quem pede não é quem aprova. O golpista agora teria de enganar duas pessoas ao mesmo tempo, e o banco ainda segura transferências para contas novas.'
        ],
        tip: ['key', 'Mudança de dados bancários de fornecedor é o golpe irmão do falso CEO. A mesma regra vale: confirmar por telefone conhecido e com segunda aprovação.'],
        cap: 'O pagamento fica parado até a diretora aprovar, e ela não aprova um pedido “sigiloso” fora do padrão.',
        chg: [['+', 'Duas aprovações acima de R$ 50 mil'], ['+', 'Banco segura TED para conta nova']],
        cmd: 'cat politica_pagamentos.md',
        m: ['Dupla aprovação', '—', 'processo', 'R$ 0'],
        scene: {
          nodes: ['atk', 'osint', 'tel', 'mail', N('carla', { tag: PRE }), 'ceo', N('dir', { tag: ['não aprovado', 'green'] }), N('bank', { bd: ['2 APROVAÇÕES', 'green'] })],
          links: LINKS.concat(ATK, [['carla', 'dir', 'mgmt']]),
          packets: [{ p: ['carla', 'dir'], k: 'alert', d: 1.6 }, { p: ['carla', 'bank'], k: 'bad', d: 1.8, w: 0.8, blk: true }]
        },
        term: {
          chips: ['cat politica_pagamentos.md', 'pagamentos pendentes'],
          cmds: [
            ['cat politica_pagamentos.md', '[b]POL-11 · Pagamentos[/]\n1. Acima de R$ 50.000: [g]2 aprovações[/] (financeiro + diretoria).\n2. Conta nova ou dados bancários alterados: [g]confirmar por telefone da agenda oficial[/].\n3. Pedido “urgente e sigiloso” fora do processo: [y]avisar a segurança[/].'],
            ['pagamentos pendentes', '#4471  R$ 350.000,00  → Consultoria Atlântica  [y]aguardando 2ª aprovação[/]\n       Renata Alves: [r]REJEITADO[/] — “CEO não pede pagamento por e-mail. Golpe.”']
          ]
        }
      },

      /* 8 */ {
        k: 'def', short: 'Filtro + treino', t: 'Defesa 3: filtro de e-mail e treinamento',
        body: [
          'A tecnologia ajuda a enxergar: o gateway marca todo e-mail de fora com <b>[EXTERNO]</b> e avisa quando o domínio é <b>parecido</b> com o da empresa, como <code>aurora-tecn.com</code>.',
          'E as pessoas são treinadas com <b>simulações</b> periódicas e têm um botão “reportar suspeita”. Um e-mail reportado pela Carla vira alerta para todo mundo que recebeu a mesma mensagem.'
        ],
        tip: ['key', 'Treinamento bom não é palestra anual: são simulações curtas e frequentes, sem punição para quem erra, e um jeito fácil de reportar.'],
        cap: 'O e-mail chega marcado como externo e suspeito; a Carla reporta (violeta) em vez de agir.',
        chg: [['+', 'Etiqueta [EXTERNO] e alerta de domínio parecido'], ['+', 'Botão “reportar suspeita”'], ['+', 'Simulações mensais']],
        cmd: 'tail -n 2 gateway.log',
        m: ['Filtro + treinamento', '—', 'e-mail', 'R$ 0'],
        scene: {
          nodes: ['atk', 'osint', N('mail', { bd: ['EXTERNO', 'amber'] }), N('carla', { tag: ['reportou', 'green'], bd: ['TREINADA', 'green'] }), 'ceo', 'bank'],
          links: LINKS.concat(ATK),
          packets: [{ p: ['atk', 'mail', 'carla'], k: 'bad', d: 2.4 }, { p: ['carla', 'mail'], k: 'alert', d: 1.4, w: 1.2 }]
        },
        term: {
          chips: ['tail -n 2 gateway.log', 'reportes --hoje'],
          cmds: [
            ['tail -n 2 gateway.log', '13:58:10  ENTREGUE  de=marcos.prado@aurora-tecn.com  [y]assunto prefixado: [EXTERNO][/]\n13:58:10  ALERTA    [y]domínio parecido com aurora-tech.com (1 letra de diferença)[/]'],
            ['reportes --hoje', '14:01  carla.nunes reportou “CONFIDENCIAL - aquisição”\n       → mesma mensagem enviada para 3 pessoas · [g]removida de todas as caixas[/]']
          ]
        }
      },

      /* 9 */ {
        k: 'sum', short: 'Resumo', t: 'Resumo: o golpe e as defesas',
        body: [
          'O golpe teve etapas: <b>OSINT</b> para pesquisar, <b>pretexto</b> e <b>impersonation</b> por e-mail (<b>BEC</b> com <b>typosquatting</b>), reforço por <b>vishing</b> e <b>smishing</b>, tudo empurrado por autoridade, urgência e intimidação.',
          'A defesa mistura processo e tecnologia: confirmar por outro canal, dupla aprovação, alerta de e-mail externo e pessoas treinadas que reportam. Na prova também aparecem <b>watering hole</b>, <b>brand impersonation</b> e <b>desinformação</b>.'
        ],
        tip: ['key', 'Se o pedido mexe com dinheiro, senha ou dados e vem com pressa e segredo, a resposta certa é sempre: <b>pare e confirme por outro canal</b>.'],
        cap: 'Golpe barrado: o e-mail é marcado e reportado, e nenhum pagamento sai sem confirmação.',
        chg: [['+', 'OSINT → cuidado com o que se publica'], ['+', 'BEC → outro canal + 2 aprovações'], ['+', 'Vishing / smishing → número da agenda'], ['+', 'Typosquatting → alerta de domínio']],
        cmd: 'engsocial resumo',
        m: ['várias', 'autoridade, urgência', 'e-mail, voz, SMS', 'R$ 0'],
        scene: {
          nodes: ['atk', 'osint', 'tel', N('mail', { bd: ['EXTERNO', 'amber'] }), N('carla', { bd: ['TREINADA', 'green'] }), 'ceo', 'dir', N('bank', { bd: ['2 APROVAÇÕES', 'green'] })],
          links: LINKS.concat(ATK, TEL, [['carla', 'ceo', 'mgmt'], ['carla', 'dir', 'mgmt']]),
          packets: [{ p: ['atk', 'tel', 'carla'], k: 'bad', d: 2.2, blk: true }, { p: ['carla', 'ceo'], k: 'alert', d: 1.6, w: 1 }, { p: ['carla', 'dir'], k: 'alert', d: 1.6, w: 1.8 }]
        },
        term: {
          chips: ['engsocial resumo'],
          cmds: [
            ['engsocial resumo', '[b]TÉCNICA             O QUE É                               DEFESA[/]\n[c]OSINT[/]               pesquisa em fontes públicas           publicar menos\n[c]Pretexting[/]          história inventada e crível           desconfiar de exceções\n[c]BEC / whaling[/]       e-mail falso de executivo             outro canal + 2 aprovações\n[c]Vishing[/]             golpe por voz (até clonada)           ligar para a agenda\n[c]Smishing[/]            golpe por SMS                         não usar o contato recebido\n[c]Typosquatting[/]       domínio com erro de digitação         alerta de domínio parecido\n[c]Watering hole[/]       site frequentado pelas vítimas        navegador e EDR atualizados\n[c]Desinformação[/]       notícia falsa para manipular          checar a fonte oficial']
          ]
        }
      }
    ]
  };

  window.LESSONS[L.id] = L;
})();
