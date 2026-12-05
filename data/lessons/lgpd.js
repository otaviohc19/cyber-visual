/* Cyber Visual — data/lessons/lgpd.js
   Lição: Políticas, auditoria e LGPD (governança, conformidade e privacidade).
   Políticas → papéis (controlador, operador, encarregado) → inventário e bases legais
   → pedido de um titular → vazamento num operador → comunicação à ANPD e sanções
   → auditoria interna e externa → conscientização e monitoramento contínuo.
   Base legal citada: Lei 13.709/2018 (LGPD) e Resolução CD/ANPD nº 15/2024 (comunicação de incidentes).
   Empresa, números e o incidente são fictícios.
   Formato da cena e marcações do console: ver data/lessons/ransomware.js. */
(function () {
  const N = (id, o) => Object.assign({ id }, o || {});
  const B = (sx, sy, w, d, h, c, ic, lb) => ({ cx: (sx + sy) / 2, cy: (sy - sx) / 2, w, d, h, c, ic, lb });

  const CORE = ['cliente', 'colab', 'crm', 'rh', 'mkt', 'host'];
  const LINKS = [['cliente', 'crm'], ['colab', 'rh'], ['crm', 'mkt'], ['crm', 'host'], ['rh', 'host']];
  const FLOW = [{ p: ['cliente', 'crm', 'host'], d: 2.2 }, { p: ['colab', 'rh', 'host'], d: 2.2, w: 1 }, { p: ['crm', 'mkt'], d: 1.6, w: 1.6 }];
  const GOV = [['dir', 'pol', 'mgmt']];

  const L = {
    id: 'lgpd',
    title: 'Políticas, auditoria e LGPD',
    lede: 'Quem decide o que fazer com os dados, quem só executa e quem responde quando algo vaza? Escreva as políticas, atenda um titular, enfrente um vazamento num fornecedor e passe por uma auditoria.',
    min: 15, lvl: 'Iniciante',
    metrics: ['Dados em foco', 'Titulares afetados', 'Prazo', 'Situação'],
    legend: [['ok', 'tratamento autorizado'], ['bad', 'exposição / violação'], ['alert', 'governança / comunicação'], ['rest', 'atendimento ao titular']],

    pos: {
      cliente: B(-24, -6,  2.2, 2.2, 30, 'blue',   'phone',  'Cliente (titular)'),
      colab:   B(-20,  2,  2.2, 2.2, 30, 'blue',   'user',   'Colaborador (titular)'),
      crm:     B(-6,  -6,  2.4, 2.4, 50, 'slate',  'db',     'Cadastro de clientes'),
      rh:      B(-2, -12,   2.4, 2.4, 50, 'slate',  'db',     'Dados de RH'),
      dpo:     B(8,   -2,  2.2, 2.2, 38, 'green',  'shield', 'Encarregado (DPO)'),
      aud:     B(12,  -8,  2.2, 2.2, 38, 'green',  'eye',    'Auditoria'),
      mkt:     B(10,  14,  2.2, 2.2, 34, 'amber',  'cloud',  'Agência de marketing'),
      host:    B(16,  16,  2.2, 2.2, 36, 'amber',  'server', 'Nuvem (hospedagem)'),
      dir:     B(12, -22,  2,   2,   30, 'violet', 'user',   'Diretoria'),
      pol:     B(18, -20,  2,   2,   30, 'violet', 'doc',    'Políticas'),
      anpd:    B(-10, -24, 2.2, 2.2, 40, 'red',    'bank',   'ANPD')
    },
    zones: [
      { id: 'tit',  lb: 'TITULARES',                 c: 'blue',   ids: ['cliente', 'colab'] },
      { id: 'dad',  lb: 'DADOS DA AURORA',          c: 'blue',   ids: ['crm', 'rh'], lx: 5.2 },
      { id: 'ops',  lb: 'OPERADORES',                c: 'amber',  ids: ['mkt', 'host'], lx: 3.4 },
      { id: 'conf', lb: 'PRIVACIDADE',               c: 'green',  ids: ['dpo', 'aud'], lx: 3.4 },
      { id: 'gov',  lb: 'GOVERNANÇA',                c: 'violet', ids: ['dir', 'pol'] },
      { id: 'aut',  lb: 'AUTORIDADE',                c: 'red',    ids: ['anpd'] }
    ],

    learn: [
      { t: 'Separar política, padrão, procedimento e diretriz', at: 0 },
      { t: 'Identificar controlador, operador e encarregado', at: 1 },
      { t: 'Classificar dados e escolher a base legal', at: 2 },
      { t: 'Atender os direitos do titular', at: 3 },
      { t: 'Comunicar um incidente à ANPD e aos titulares', at: 5 },
      { t: 'Diferenciar auditoria interna, externa e atestação', at: 6 },
      { t: 'Manter a conformidade com conscientização e monitoramento', at: 7 }
    ],

    exam: {
      items: [
        'A <b>política</b> diz o que fazer e por quê, é aprovada pela direção e é obrigatória. O <b>padrão</b> é um requisito específico, também obrigatório. O <b>procedimento</b> é o passo a passo, e a <b>diretriz</b> é uma recomendação, que não é obrigatória.',
        'Os papéis em relação aos dados são o <b>dono</b> (o executivo responsável), o <b>controlador</b> (quem decide a finalidade e os meios do tratamento), o <b>operador</b> (<i>processor</i>, que trata os dados em nome do controlador), o <b>custodiante</b> (quem guarda e protege, geralmente a TI) e o <b>steward</b> (quem cuida da qualidade e do uso correto).',
        'Na privacidade, o <b>titular</b> tem direito de acessar, corrigir e eliminar seus dados (o <b>direito ao esquecimento</b>), de levá-los para outro serviço (portabilidade) e de revogar o consentimento. Todo tratamento precisa de uma <b>base legal</b> e deve usar só o mínimo de dados necessário.',
        'A falta de conformidade traz <b>multas</b>, <b>sanções</b>, dano à <b>reputação</b>, perda de licença e impactos em contratos.',
        'A auditoria <b>interna</b> é independente da área avaliada e reporta ao comitê, enquanto a auditoria <b>externa</b> é feita por reguladores ou certificadoras. A <b>atestação</b> é uma declaração formal de que os controles existem e funcionam.',
        'No <b>opt-in</b>, o titular autoriza antes, marcando uma caixa que vem desmarcada. No <b>opt-out</b>, o tratamento acontece até ele recusar. O titular também pode pedir <b>correção</b> e <b>restrição</b> do tratamento, ou se opor a ele.',
        'Os treinamentos de conformidade incluem manuseio de dados, prevenção à <b>lavagem de dinheiro</b> e ao financiamento do terrorismo (AML/CTF) e <b>anticorrupção</b>. Ordens judiciais e o <b>legal hold</b> podem obrigar a empresa a guardar dados.',
        'O <b>Código de Ética da ISC2</b> tem quatro cânones obrigatórios. O primeiro é proteger a sociedade, o bem comum, a confiança pública necessária e a infraestrutura. O segundo é agir com honra, honestidade, justiça, responsabilidade e dentro da lei.',
        'O terceiro cânone da ISC2 é prestar serviço diligente e competente a quem você atende, e o quarto é promover e proteger a profissão.'
      ],
      terms: ['Política', 'Padrão', 'Procedimento', 'Diretriz', 'AUP', 'Titular', 'Controlador', 'Operador', 'Encarregado (DPO)', 'Dono dos dados', 'Custodiante', 'Steward', 'Dado sensível', 'Base legal', 'Minimização', 'Retenção', 'Direito ao esquecimento', 'Due diligence', 'Due care', 'Auditoria interna', 'Auditoria externa', 'Atestação', 'Conscientização', 'Opt-in', 'Opt-out', 'Restrição do tratamento', 'AML/CTF', 'Anticorrupção', 'Legal hold', 'Código de Ética da ISC2']
    },

    termAll: [
      ['whoami', 'analista — governança e privacidade da Aurora Tech'],
      ['date', 'qua 16 dez 2026 09:00:00 -03']
    ],

    steps: [
      /* 1 */ {
        k: 'con', short: 'Políticas', t: 'Governança começa no papel',
        body: [
          'Antes de qualquer ferramenta, a diretoria decide <b>o que</b> a empresa exige e <b>por quê</b>. Isso vira <b>política</b>: curta, aprovada pela direção e obrigatória para todos. Exemplos: política de segurança da informação, de uso aceitável (<b>AUP</b>), de privacidade, de resposta a incidentes e de gestão de mudanças.',
          'Abaixo dela vêm os <b>padrões</b> (requisitos específicos e obrigatórios, como “senhas com 14 caracteres”), os <b>procedimentos</b> (o passo a passo para cumprir) e as <b>diretrizes</b> (recomendações, que ajudam mas não obrigam).'
        ],
        tip: ['key', 'Política diz <b>o quê</b>; padrão diz <b>quanto</b>; procedimento diz <b>como</b>; diretriz <b>sugere</b>. Na prova, a palavra “obrigatório” elimina a diretriz.'],
        cap: 'A diretoria aprova as políticas que valem para os dados de clientes e de colaboradores.',
        m: ['todos', '—', '—', 'normal'],
        scene: {
          nodes: CORE.concat(['dir', N('pol', { tag: ['aprovadas pela diretoria', 'violet'] })]),
          links: LINKS.concat(GOV),
          packets: FLOW.concat([{ p: ['dir', 'pol'], k: 'alert', d: 1.4, w: 0.6 }])
        },
        term: {
          chips: ['politicas listar', 'cat padrao-senhas.md', 'cat codigo_etica_isc2.md'],
          cmds: [
            ['cat codigo_etica_isc2.md', '[b]CÓDIGO DE ÉTICA DA ISC2 · os quatro cânones[/]\n1. Proteger a sociedade, o bem comum, a confiança pública necessária e a infraestrutura.\n2. Agir com honra, honestidade, justiça, responsabilidade e dentro da lei.\n3. Prestar serviço diligente e competente a quem você atende.\n4. Promover e proteger a profissão.\n[d]Quem tem certificação da ISC2 se compromete com ele. O código é curto de propósito: não substitui o julgamento ético do profissional.[/]'],
            ['politicas listar', '[b]DOCUMENTO                        TIPO          OBRIGA?  REVISÃO[/]\nSegurança da informação          [v]política[/]      sim      anual\nUso aceitável (AUP)              [v]política[/]      sim      anual\nPrivacidade e proteção de dados  [v]política[/]      sim      anual\nSenhas e autenticação            [c]padrão[/]        sim      anual\nResetar senha de colaborador     [g]procedimento[/]  sim      quando mudar\nBoas práticas em viagens         [y]diretriz[/]      não      anual'],
            ['cat padrao-senhas.md', '[b]PADRÃO: senhas e autenticação[/]  (deriva da política de segurança)\n• mínimo de 14 caracteres, sem troca periódica forçada\n• MFA obrigatório para acesso remoto e sistemas com dados pessoais\n• bloqueio após 10 tentativas\n[d]Aprovado pelo comitê de segurança · revisão em 12/2027[/]']
          ]
        }
      },

      /* 2 */ {
        k: 'con', short: 'Papéis', t: 'Quem decide, quem executa, quem responde',
        body: [
          'A <b>LGPD</b> (Lei 13.709/2018) define os papéis. O <b>titular</b> é a pessoa a quem os dados se referem: clientes e colaboradores. O <b>controlador</b> decide para que e como os dados são usados: aqui, a Aurora Tech. O <b>operador</b> trata dados em nome do controlador: a agência de marketing e o provedor de nuvem.',
          'O <b>encarregado</b> (DPO) é o canal entre a empresa, os titulares e a <b>ANPD</b>, a autoridade nacional. O Security+ acrescenta papéis internos: <b>dono dos dados</b> (o executivo responsável), <b>custodiante</b> (quem guarda e protege, geralmente a TI) e <b>steward</b> (quem cuida da qualidade e do uso correto).'
        ],
        tip: ['key', 'Controlador <b>decide</b>; operador <b>executa</b> seguindo instruções. Contratar um operador não transfere a responsabilidade do controlador.'],
        cap: 'Cada caixa ganha o seu papel: titulares, controladora, operadores, encarregado e autoridade.',
        chg: [['+', 'Encarregado nomeado e publicado no site'], ['+', 'Operadores identificados']],
        cmd: 'lgpd papeis',
        m: ['todos', '—', '—', 'normal'],
        scene: {
          nodes: ['cliente', 'colab', 'crm', N('rh', { bd: ['CONTROLADOR', 'blue'] }), N('mkt', { bd: ['OPERADOR', 'amber'] }), N('host', { bd: ['OPERADOR', 'amber'] }), N('dpo', { tag: ['encarregado', 'green'] }), 'anpd'],
          links: LINKS.concat([['dpo', 'anpd', 'mgmt'], ['dpo', 'crm', 'mgmt']]),
          packets: FLOW.concat([{ p: ['dpo', 'anpd'], k: 'alert', d: 1.6, w: 1 }])
        },
        term: {
          chips: ['lgpd papeis'],
          cmds: [
            ['lgpd papeis', '[b]QUEM                    PAPEL NA LGPD   PAPEL NO SECURITY+[/]\nClientes, colaboradores [c]titular[/]         data subject\nAurora Tech             [c]controlador[/]     controller\nDiretor comercial       —               data owner (cadastro)\nEquipe de TI            —               custodian\nAgência de marketing    [y]operador[/]        processor\nProvedor de nuvem       [y]operador[/]        processor\nM. Souza                [g]encarregado[/]     DPO\n[d]Contato do encarregado publicado em aurora-tech.com/privacidade (fictício).[/]']
          ]
        }
      },

      /* 3 */ {
        k: 'con', short: 'Classificação', t: 'Inventário, classificação e base legal',
        body: [
          'Não dá para proteger o que não se conhece. O <b>inventário de dados</b> lista o que a empresa guarda, para que, onde e por quanto tempo. Cada conjunto ganha uma <b>classificação</b> (público, interno, confidencial, restrito) que define os controles.',
          'A LGPD separa <b>dados pessoais</b> de <b>dados sensíveis</b> (saúde, biometria, origem racial, religião, opinião política, vida sexual, dado genético, filiação a sindicato ou a organização religiosa, filosófica ou política), que exigem mais cuidado. E todo tratamento precisa de uma <b>base legal</b>: execução de contrato, obrigação legal, consentimento, legítimo interesse, entre outras. Usar só o necessário é o princípio da <b>necessidade</b> (minimização).'
        ],
        tip: ['key', 'Cada dado precisa de uma resposta para “por que guardo isto?” e “até quando?”. Sem resposta, ele é só risco: <b>minimize</b> e defina a <b>retenção</b>.'],
        cap: 'Cada base de dados recebe classificação, base legal e prazo de retenção.',
        chg: [['+', 'Inventário de dados pessoais'], ['+', 'Classificação e retenção por conjunto'], ['-', 'CPF removido da lista enviada à agência']],
        cmd: 'dados inventario',
        m: ['cadastro e RH', '—', '—', 'normal'],
        scene: {
          nodes: ['cliente', 'colab', N('crm', { tag: ['confidencial · contrato', 'blue'] }), N('rh', { tag: ['restrito · dado sensível', 'red'] }), N('mkt', { bd: ['MINIMIZADO', 'amber'] }), 'host'],
          links: LINKS, packets: FLOW
        },
        term: {
          chips: ['dados inventario'],
          cmds: [
            ['dados inventario', '[b]CONJUNTO              CLASSE        BASE LEGAL              RETENÇÃO[/]\nCadastro de clientes  [y]confidencial[/]  execução de contrato    5 anos após o fim\nNewsletter            interno       [c]consentimento[/]           até revogar\nFolha e contratos     [r]restrito[/]      obrigação legal         prazo legal\nAtestados médicos     [r]restrito[/] (sensível) obrigação legal     prazo legal\n[d]Para a agência: só nome e e-mail de quem consentiu (minimização).[/]']
          ]
        }
      },

      /* 4 */ {
        k: 'def', short: 'Titular', t: 'Um cliente quer saber o que vocês têm dele',
        body: [
          'Uma cliente escreve para o canal do encarregado: quer <b>confirmar</b> se a empresa tem dados dela, receber uma <b>cópia</b> e, depois, que os dados de marketing sejam <b>eliminados</b>. São direitos do titular na LGPD, ao lado de correção, portabilidade e revogação do consentimento.',
          'O encarregado confirma a identidade, busca os dados, responde e elimina o que dependia de consentimento. As notas fiscais ficam: a lei obriga a guardá-las, e essa é uma das exceções à eliminação. A declaração completa deve sair em até <b>15 dias</b>.'
        ],
        tip: ['key', 'No Security+ isso aparece como <b>direito ao esquecimento</b> (<i>right to be forgotten</i>). Ele tem limites: o que a lei manda guardar continua guardado.'],
        cap: 'O pedido passa pelo encarregado, que consulta o cadastro e devolve a resposta à titular.',
        chg: [['+', 'Pedido registrado e identidade confirmada'], ['-', 'Dados de marketing eliminados'], ['~', 'Notas fiscais mantidas (obrigação legal)']],
        cmd: 'titular pedido 4821',
        m: ['cadastro de clientes', '1', '15 dias', 'ATENDIDO'],
        scene: {
          nodes: [N('cliente', { tag: ['acesso + eliminação', 'blue'] }), 'colab', 'crm', 'rh', 'mkt', 'host', N('dpo', { bd: ['PEDIDO 4821', 'green'] })],
          links: LINKS.concat([['cliente', 'dpo', 'mgmt'], ['dpo', 'crm', 'mgmt']]),
          packets: [{ p: ['cliente', 'dpo', 'crm'], k: 'rest', d: 2.4 }, { p: ['crm', 'dpo', 'cliente'], k: 'rest', d: 2.4, w: 1.4 }, { p: ['colab', 'rh', 'host'], d: 2.2, w: 0.6 }]
        },
        term: {
          chips: ['titular pedido 4821', 'titular eliminar 4821 --escopo marketing', 'newsletter consentimento'],
          cmds: [
            ['newsletter consentimento', '[b]CADASTRO DA NEWSLETTER[/]\n[ ] Quero receber ofertas por e-mail   [g]caixa desmarcada: opt-in[/]\nRegistro: data, hora, IP e texto aceito pela titular\nDescadastro: link em todo e-mail (revogação a qualquer momento)\n[d]Caixa já marcada ou “se não quiser, responda” seria opt-out: não serve como consentimento na LGPD.[/]'],
            ['titular pedido 4821', 'Recebido:   02/12 · canal do encarregado\nIdentidade: [g]confirmada[/] (código enviado ao e-mail cadastrado)\nEncontrado: cadastro, 14 pedidos, notas fiscais, newsletter (consentimento)\nResposta:   cópia dos dados enviada em 05/12 [g]✓[/] (prazo: até 17/12)'],
            ['titular eliminar 4821 --escopo marketing', '[g]✓[/] newsletter: consentimento revogado e e-mail removido\n[g]✓[/] agência de marketing notificada para eliminar a cópia\n[y]mantido[/] notas fiscais (obrigação legal de guarda)\n[d]Titular informada do que foi eliminado e do que ficou, com o motivo.[/]']
          ]
        }
      },

      /* 5 */ {
        k: 'atk', short: 'Vazamento', t: 'O vazamento veio do operador',
        body: [
          'Um pesquisador avisa o encarregado: uma planilha com nome, e-mail e telefone de <b>18 mil clientes</b> está num link público. Quem publicou foi a <b>agência de marketing</b>, que montou uma campanha e deixou o arquivo aberto no armazenamento em nuvem dela.',
          'O dado vazou fora da empresa, mas a Aurora Tech é a <b>controladora</b>: continua responsável perante os titulares e a ANPD. A agência também pode responder, porque descumpriu o contrato. A primeira tarefa é conter: o link é removido no mesmo dia.'
        ],
        tip: ['warn', 'Terceirizar o tratamento não terceiriza a responsabilidade. Por isso a escolha do operador exige <b>due diligence</b> e contrato com cláusulas de proteção de dados.'],
        cap: 'A cópia do cadastro que estava com a agência fica exposta na internet.',
        chg: [['!', 'Planilha de 18 mil clientes exposta pela agência'], ['+', 'Link removido e acesso revogado']],
        cmd: 'incidente abrir INC-0712',
        m: ['nome, e-mail, telefone', '18 mil', 'em avaliação', 'EXPOSTO'],
        scene: {
          nodes: ['cliente', 'colab', 'crm', 'rh', N('mkt', { st: 'infected', tag: ['link público', 'red'] }), 'host', N('dpo', { bd: ['ALERTA', 'red'] })],
          links: [['cliente', 'crm'], ['colab', 'rh'], ['crm', 'mkt', 'bad'], ['crm', 'host'], ['rh', 'host'], ['mkt', 'dpo', 'bad']],
          packets: [{ p: ['crm', 'mkt'], k: 'bad', d: 1.6 }, { p: ['mkt', 'dpo'], k: 'bad', d: 1.8, w: 0.8 }, { p: ['colab', 'rh', 'host'], d: 2.2, w: 0.4 }]
        },
        term: {
          chips: ['incidente abrir INC-0712', 'contrato mostrar agencia-marketing'],
          cmds: [
            ['incidente abrir INC-0712', 'Ciência:   16/12 09:10 (aviso de pesquisador)\nOrigem:    armazenamento em nuvem da agência (operador)\nDados:     nome, e-mail, telefone · [r]18.240 titulares[/] · sem dado sensível\nExposição: desde 02/12 · 31 downloads no log do provedor\n[g]✓[/] link removido às 11:40'],
            ['contrato mostrar agencia-marketing', 'Objeto:     campanhas por e-mail\nDados:      nome e e-mail de quem consentiu\nCláusulas:  confidencialidade [g]sim[/] · aviso de incidente [g]24 h[/]\n            proibição de compartilhar [g]sim[/] · direito de auditoria [r]não[/]\n[y]A planilha tinha telefone: a agência recebeu mais do que o contrato previa.[/]']
          ]
        }
      },

      /* 6 */ {
        k: 'imp', short: 'Comunicação', t: 'Comunicar a ANPD e os titulares',
        body: [
          'A equipe avalia o risco: dados de contato de muita gente, baixados por desconhecidos, servem para golpes de phishing e falsas centrais. É <b>risco relevante</b>, então a LGPD exige comunicar a <b>ANPD</b> e os <b>titulares</b>. A regra da ANPD dá <b>3 dias úteis</b> a partir de quando a empresa soube.',
          'A comunicação diz que dados vazaram, quantos titulares, os riscos, as medidas tomadas e o contato do encarregado. Se a ANPD concluir que houve infração, as <b>sanções</b> vão de advertência a multa de até 2% do faturamento no Brasil (limitada a R$ 50 milhões por infração), publicização da infração e bloqueio ou eliminação dos dados.'
        ],
        tip: ['warn', 'Esconder o incidente quase sempre sai mais caro do que comunicar. Além das multas, pesam a <b>reputação</b>, os contratos com clientes e, em alguns setores, a licença para operar.'],
        cap: 'O encarregado comunica a ANPD e avisa os titulares afetados dentro do prazo.',
        chg: [['+', 'Comunicação enviada à ANPD em 2 dias úteis'], ['+', 'E-mail aos titulares com alerta de golpes'], ['~', 'Processo registrado para eventual fiscalização']],
        cmd: 'anpd comunicar INC-0712',
        m: ['nome, e-mail, telefone', '18 mil', '3 dias úteis', 'COMUNICADO'],
        scene: {
          nodes: [N('cliente', { tag: ['avisado sobre golpes', 'amber'] }), 'colab', 'crm', 'rh', N('mkt', { st: 'isolated' }), 'host', N('dpo', { bd: ['INC-0712', 'amber'] }), N('anpd', { tag: ['comunicação recebida', 'red'] })],
          links: [['cliente', 'crm'], ['colab', 'rh'], ['crm', 'mkt', 'cut'], ['crm', 'host'], ['rh', 'host'], ['dpo', 'anpd', 'mgmt'], ['dpo', 'cliente', 'mgmt']],
          packets: [{ p: ['dpo', 'anpd'], k: 'alert', d: 1.8 }, { p: ['dpo', 'cliente'], k: 'alert', d: 2, w: 0.8 }, { p: ['colab', 'rh', 'host'], d: 2.2, w: 0.4 }]
        },
        term: {
          chips: ['anpd comunicar INC-0712', 'lgpd sancoes'],
          cmds: [
            ['anpd comunicar INC-0712', 'Ciência:      16/12 (qua)\nPrazo:        3 dias úteis → 21/12 (seg)\n[g]✓[/] Comunicação à ANPD enviada em 18/12\n[g]✓[/] 18.240 titulares avisados por e-mail (como identificar golpes)\nConteúdo: natureza dos dados, titulares, riscos, medidas, contato do encarregado'],
            ['lgpd sancoes', '[b]SANÇÕES ADMINISTRATIVAS (art. 52 da LGPD)[/]\n• advertência, com prazo para corrigir\n• [r]multa simples[/]: até 2% do faturamento no Brasil, limitada a R$ 50 milhões por infração\n• multa diária\n• publicização da infração\n• bloqueio ou eliminação dos dados envolvidos\n• suspensão ou proibição do tratamento']
          ]
        }
      },

      /* 7 */ {
        k: 'def', short: 'Auditoria', t: 'Auditoria: provar que o controle existe',
        body: [
          'Depois do incidente, a diretoria pede uma auditoria. A <b>auditoria interna</b> é feita por uma equipe independente da área avaliada, que reporta ao comitê de auditoria. A <b>externa</b> vem de fora: uma certificadora (como na ISO 27001), um regulador ou o auditor de um cliente grande.',
          'Auditor não aceita “a gente faz”: pede <b>evidências</b>, como contratos, registros e configurações. O resultado vira um relatório com achados e prazos. Quando a empresa declara formalmente que os controles existem e funcionam, isso é uma <b>atestação</b>.'
        ],
        tip: ['key', '<b>Due diligence</b> é verificar: avaliar o fornecedor antes de contratar e seguir revisando e auditando depois. <b>Due care</b> é agir: implantar e manter os controles que se espera de uma empresa responsável.'],
        cap: 'A auditoria percorre cadastro, operadores e governança atrás de evidências.',
        chg: [['!', '3 achados de auditoria'], ['+', 'Plano de ação com donos e prazos']],
        cmd: 'auditoria relatorio 2026-Q4',
        m: ['todos', '—', '90 dias', 'NÃO CONFORME'],
        scene: {
          nodes: ['cliente', 'colab', 'crm', 'rh', N('mkt', { bd: ['ACHADO', 'red'] }), N('host', { bd: ['OK', 'green'] }), 'dpo', N('aud', { bd: ['3 ACHADOS', 'amber'] }), 'dir', N('pol', { bd: ['ACHADO', 'red'] })],
          links: LINKS.concat(GOV, [['aud', 'crm', 'mgmt'], ['aud', 'dir', 'mgmt']]),
          packets: [{ p: ['aud', 'crm', 'mkt'], k: 'alert', d: 2.4 }, { p: ['aud', 'dir'], k: 'alert', d: 1.8, w: 1 }, { p: ['cliente', 'crm', 'host'], d: 2.2, w: 0.6 }]
        },
        term: {
          chips: ['auditoria relatorio 2026-Q4', 'auditoria evidencias A-02'],
          cmds: [
            ['auditoria relatorio 2026-Q4', '[b]ACHADO  DESCRIÇÃO                                       RISCO   PRAZO[/]\nA-01    Agência recebeu telefone sem necessidade          [r]alto[/]    imediato\nA-02    Contrato sem direito de auditoria do operador     [y]médio[/]   60 dias\nA-03    Política de privacidade sem revisão desde 2024    [y]médio[/]   90 dias\nNuvem (hospedagem): contrato e relatórios de controle    [g]conforme[/]'],
            ['auditoria evidencias A-02', 'Pedido:   contrato com a agência e avaliação de segurança na contratação\nRecebido: contrato (sem cláusula de auditoria) · [r]avaliação inexistente[/]\nAção:     aditivo contratual + questionário de segurança para todo operador\nDono:     Dir. jurídico · prazo 15/02/2027']
          ]
        }
      },

      /* 8 */ {
        k: 'def', short: 'Conscientização', t: 'Conformidade é rotina, não evento',
        body: [
          'Os achados viram ações: aditivo no contrato com direito de auditoria, operadores avaliados antes de receber dados, política de privacidade revisada. E as pessoas entram no plano: <b>treinamento de conscientização</b> por função, com foco em dados pessoais para quem lida com clientes, e <b>phishing simulado</b>.',
          'A <b>conformidade</b> passa a ser acompanhada: indicadores mensais, relatórios internos para a diretoria e externos para clientes e reguladores, e revisões automáticas, como varreduras que avisam quando um arquivo com CPF aparece num lugar público.'
        ],
        tip: ['key', 'Um programa de conscientização bom é <b>contínuo</b>, adaptado à função e medido: taxa de cliques no phishing simulado, de reportes e de conclusão dos treinamentos.'],
        cap: 'Políticas revisadas, operadores avaliados e treinamento contínuo fecham o ciclo.',
        chg: [['+', 'Aditivo com direito de auditoria'], ['+', 'Treinamento anual por função'], ['+', 'Varredura automática de dados pessoais expostos']],
        cmd: 'conformidade painel',
        m: ['todos', '—', 'mensal', 'CONFORME'],
        scene: {
          nodes: ['cliente', N('colab', { tag: ['treinamento por função', 'green'] }), 'crm', 'rh', N('mkt', { bd: ['AVALIADO', 'green'] }), 'host', 'dpo', 'aud', 'dir', N('pol', { bd: ['REVISADA', 'green'] })],
          links: LINKS.concat(GOV, [['pol', 'colab', 'mgmt'], ['aud', 'dir', 'mgmt']]),
          packets: FLOW.concat([{ p: ['pol', 'colab'], k: 'alert', d: 2.4, w: 0.8 }, { p: ['aud', 'dir'], k: 'alert', d: 1.8, w: 1.4 }])
        },
        term: {
          chips: ['conformidade painel', 'conscientizacao resultados', 'treinamentos obrigatorios'],
          cmds: [
            ['treinamentos obrigatorios', '[b]TREINAMENTO                         PÚBLICO               CONCLUSÃO[/]\nPrivacidade e manuseio de dados     todos                 [g]96%[/]\nPrevenção à lavagem de dinheiro     financeiro            [g]100%[/]\nAnticorrupção (Lei 12.846/2013)     compras e comercial   [y]88%[/]\nConfirmação anual das políticas     todos                 [g]97%[/]'],
            ['conformidade painel', '[b]INDICADOR                              ATUAL   META[/]\nOperadores com avaliação de segurança  [g]100%[/]    100%\nPedidos de titulares no prazo          [g]100%[/]    100%\nPolíticas revisadas no último ano      [g]6/6[/]     6/6\nAchados de auditoria em aberto         [y]1[/]       0\nArquivos com dados pessoais públicos   [g]0[/]       0'],
            ['conscientizacao resultados', '[b]CAMPANHA DE PHISHING SIMULADO   CLIQUES   REPORTES[/]\nmarço                           [r]18%[/]       9%\njunho                           [y]11%[/]       22%\nnovembro                        [g]4%[/]        41%\nTreinamento de privacidade: [g]96%[/] concluído']
          ]
        }
      },

      /* 9 */ {
        k: 'sum', short: 'Resumo', t: 'Resumo: governança, privacidade e auditoria',
        body: [
          '<b>Políticas</b> dizem o que é obrigatório; padrões, procedimentos e diretrizes descem ao detalhe. A LGPD define <b>titular</b>, <b>controlador</b>, <b>operador</b> e <b>encarregado</b>, e exige <b>base legal</b>, minimização e respeito aos <b>direitos do titular</b>.',
          'Quando algo vaza, mesmo num operador, o controlador responde, contém e <b>comunica</b> a ANPD e os titulares. <b>Auditorias</b> pedem evidências, e <b>conscientização</b> e monitoramento mantêm a conformidade viva.'
        ],
        tip: ['key', 'Na prova: “quem decide a finalidade” → controlador; “trata em nome de outro” → operador/processor; “guarda e protege” → custodiante; “recomendação opcional” → diretriz; “declaração formal de conformidade” → atestação.'],
        cap: 'Titulares atendidos, operadores sob contrato, governança ativa e autoridade informada.',
        chg: [['+', 'Políticas → padrões, procedimentos, diretrizes'], ['+', 'Papéis → controlador, operador, encarregado'], ['+', 'Dados → classificação, base legal, retenção'], ['+', 'Incidente → contenção e comunicação à ANPD'], ['+', 'Conformidade → auditoria e conscientização']],
        cmd: 'governanca resumo',
        m: ['todos', '—', '—', 'CONFORME'],
        scene: {
          nodes: ['cliente', 'colab', 'crm', 'rh', 'mkt', 'host', 'dpo', 'aud', 'dir', 'pol', 'anpd'],
          links: LINKS.concat(GOV, [['dpo', 'anpd', 'mgmt'], ['aud', 'dir', 'mgmt']]),
          packets: FLOW
        },
        term: {
          chips: ['governanca resumo'],
          cmds: [
            ['governanca resumo', '[b]CONCEITO              NA LIÇÃO[/]\n[c]Políticas[/]             6 documentos, aprovados e revisados todo ano\n[c]Papéis[/]                Aurora = controladora · agência e nuvem = operadoras\n[c]Classificação[/]         cadastro confidencial · RH restrito (sensível)\n[c]Direitos do titular[/]   pedido 4821 atendido em 3 dias\n[c]Incidente[/]             18 mil titulares · ANPD comunicada em 2 dias úteis\n[c]Auditoria[/]             3 achados → plano de ação\n[c]Conscientização[/]       cliques no phishing: 18% → 4%']
          ]
        }
      }
    ]
  };

  window.LESSONS[L.id] = L;
})();
