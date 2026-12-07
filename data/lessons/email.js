/* Cyber Visual — data/lessons/email.js
   Lição: Segurança de e-mail (SMTP, MX, SPF, DKIM, DMARC, cabeçalhos, BEC, gateway, TLS e S/MIME).
   Caminho do e-mail → remetente falsificado → SPF → DKIM → DMARC → BEC com domínio parecido
   (lendo o cabeçalho) → gateway e sandbox → TLS no transporte e S/MIME.
   Fica no módulo 02: o e-mail é o vetor de entrada mais comum, e esta lição é o lado técnico
   do que "engsocial" mostra do lado humano. A lição "analise" usa os cabeçalhos numa investigação.
   Domínios de terceiros terminam em .example (RFC 2606); IPs externos são de documentação (RFC 5737).
   Formato da cena e marcações do console: ver data/lessons/ransomware.js. */
(function () {
  const N = (id, o) => Object.assign({ id }, o || {});
  const B = (sx, sy, w, d, h, c, ic, lb) => ({ cx: (sx + sy) / 2, cy: (sy - sx) / 2, w, d, h, c, ic, lb });

  const LEGIT = [['forn', 'fmta'], ['fmta', 'gw'], ['gw', 'mbx'], ['mbx', 'ana']];
  const DNSQ = [['fmta', 'dns', 'mgmt'], ['gw', 'dns', 'mgmt']];
  const EVIL = [['atk', 'amta'], ['amta', 'gw', 'bad']];
  const OK_MAIL = { p: ['forn', 'fmta', 'gw', 'mbx', 'ana'], d: 3.2 };
  const Q = { p: ['gw', 'dns'], k: 'alert', d: 1.4, w: 0.9 };

  const L = {
    id: 'email',
    title: 'Segurança de e-mail: SPF, DKIM, DMARC e cabeçalhos',
    lede: 'O e-mail foi criado sem conferir quem envia. Veja como um remetente é falsificado, como SPF, DKIM e DMARC fecham essa porta, por que um domínio parecido passa por todos eles e o que o cabeçalho conta a quem sabe ler.',
    min: 16, lvl: 'Iniciante',
    metrics: ['Mensagem', 'SPF / DKIM / DMARC', 'Gateway', 'Situação'],
    legend: [['ok', 'e-mail legítimo'], ['bad', 'e-mail falso'], ['alert', 'consulta DNS / análise'], ['rest', 'cópia cifrada']],

    pos: {
      forn: B(-27, -11, 2.2, 2.2, 30, 'slate',  'user',   'Fornecedor (Transvale)'),
      fmta: B(-17, -14, 2.4, 2.4, 44, 'blue',   'mail',   'Servidor da Transvale'),
      dns:  B(-6,  -22, 2.2, 2.2, 34, 'slate',  'globe',  'DNS público'),
      atk:  B(-27,  7,  2.2, 2.2, 36, 'red',    'hood',   'Atacante'),
      amta: B(-17, 10,  2.4, 2.4, 44, 'red',    'server', 'Servidor do atacante'),
      gw:   B(-5,  -1,  2.4, 2.4, 44, 'green',  'filter', 'Gateway de e-mail (MX)'),
      sbx:  B(-1,  11,  2.2, 2.2, 36, 'violet', 'eye',    'Sandbox'),
      mbx:  B(6,   -8,  2.4, 2.4, 44, 'blue',   'mail',   'Caixa postal'),
      ana:  B(16,  -2,  2.2, 2.2, 30, 'slate',  'pc',     'PC Ana (financeiro)')
    },
    zones: [
      { id: 'forn', lb: 'TRANSVALE',      c: 'blue',   ids: ['forn', 'fmta'] },
      { id: 'inet', lb: 'INTERNET',       c: 'red',    ids: ['atk', 'amta'] },
      { id: 'aur',  lb: 'AURORA TECH',    c: 'green',  ids: ['gw', 'sbx', 'mbx', 'ana'], lx: 9 }
    ],

    learn: [
      { t: 'Seguir o caminho do e-mail: SMTP, MX, envelope e cabeçalho', at: 0 },
      { t: 'Entender como o remetente é falsificado', at: 1 },
      { t: 'Ler registros SPF e DKIM', at: 3 },
      { t: 'Aplicar DMARC: alinhamento e políticas', at: 4 },
      { t: 'Ler Received, Return-Path e Authentication-Results', at: 5 },
      { t: 'Usar gateway, sandbox e verificação fora de banda contra BEC', at: 6 },
      { t: 'Diferenciar TLS no transporte de S/MIME', at: 7 }
    ],

    exam: {
      items: [
        'O <b>SMTP</b> (protocolo simples de transferência de correio) leva o e-mail de servidor para servidor, na porta 25, e o servidor que envia descobre o destino pelo registro <b>MX</b> (servidor de correio) no DNS. O protocolo não confere quem é o remetente, por isso é fácil falsificar o endereço.',
        'Cada mensagem tem um <b>envelope</b>, usado pelos servidores, e um <b>cabeçalho</b>, que a pessoa vê. O endereço do envelope (<code>MAIL FROM</code>) aparece no campo <b>Return-Path</b>, enquanto o <b>From</b> é o remetente mostrado na tela, e os dois podem ser diferentes.',
        'O <b>SPF</b> (estrutura de política do remetente) é um registro TXT no DNS que lista os servidores autorizados a enviar pelo domínio, e é conferido contra o domínio do envelope. O <code>-all</code> no fim pede para recusar quem não está na lista, e o <code>~all</code> pede só para marcar como suspeito.',
        'O <b>DKIM</b> (correio identificado por chaves de domínio) assina o cabeçalho e o corpo da mensagem com a chave privada do domínio. O destinatário busca a chave pública no DNS, usando o seletor (<code>s=</code>) e o domínio (<code>d=</code>) da assinatura, e confirma que a mensagem não foi alterada no caminho.',
        'O <b>DMARC</b> (autenticação, relatório e conformidade de mensagens baseados em domínio) exige que o SPF ou o DKIM passem com um domínio <b>alinhado</b> ao domínio do From. A política pode ser <code>p=none</code>, que só monitora, <code>p=quarantine</code>, que manda para a quarentena, ou <code>p=reject</code>, que recusa a mensagem. Os relatórios enviados ao endereço de <code>rua=</code> mostram quem está enviando em nome do domínio.',
        'Para ler um cabeçalho, comece pelas linhas <b>Received</b> de baixo para cima: a mais antiga mostra o servidor e o IP de origem. Depois compare o From com o Return-Path e com o Reply-To, e confira o resultado do SPF, do DKIM e do DMARC no campo <b>Authentication-Results</b>.',
        'No <b>BEC</b> (comprometimento de e-mail corporativo), o golpista se passa por um fornecedor ou por um executivo para desviar um pagamento, muitas vezes usando um domínio parecido, que passa em SPF, DKIM e DMARC porque é dele de verdade. A defesa mais forte é um processo: confirmar qualquer troca de dados bancários por outro canal, num contato já conhecido.',
        'O <b>gateway de e-mail seguro</b> filtra spam, phishing e malware, reescreve links para conferi-los no momento do clique e executa anexos numa <b>sandbox</b> antes de entregar. O <b>STARTTLS</b> cifra o e-mail entre servidores, mas é oportunista, e o <b>MTA-STS</b> obriga o uso de TLS. O <b>S/MIME</b> assina e cifra a mensagem de ponta a ponta, com certificados.'
      ],
      terms: ['SMTP', 'Registro MX', 'MTA', 'Envelope', 'Cabeçalho From', 'Reply-To', 'Falsificação de remetente', 'Registro SPF', '-all / ~all', 'Assinatura DKIM', 'Seletor DKIM', 'Política DMARC', 'Alinhamento', 'Relatório DMARC (rua)', 'Domínio parecido', 'Nome de exibição', 'Gateway de e-mail seguro', 'Reescrita de URL', 'Banner de e-mail externo', 'Botão de reportar phishing', 'STARTTLS', 'MTA-STS', 'S/MIME']
    },

    termAll: [
      ['whoami', 'analista — segurança de e-mail da Aurora Tech'],
      ['date', 'qui 17 dez 2026 10:05:00 -03']
    ],

    steps: [
      /* 1 */ {
        k: 'con', short: 'O caminho', t: 'Como o e-mail viaja: SMTP, MX, envelope e cabeçalho',
        body: [
          'A Transvale, transportadora que atende a Aurora Tech, manda a fatura do mês. O programa de e-mail entrega a mensagem ao servidor da Transvale (um <b>MTA</b>, agente de transferência de correio). Esse servidor pergunta ao DNS: qual é o <b>MX</b> de <code>aurora-tech.com</code>? A resposta aponta para o gateway da Aurora Tech, e a mensagem segue por <b>SMTP</b>, na porta 25.',
          'Numa conversa SMTP vão duas coisas. O <b>envelope</b> (<code>MAIL FROM</code> e <code>RCPT TO</code>) serve aos servidores, como o endereço escrito no envelope de uma carta. O <b>cabeçalho</b> (From, To, Subject) vai dentro, como o papel timbrado. Cada servidor do caminho acrescenta uma linha <b>Received</b> no topo do cabeçalho.'
        ],
        tip: ['key', 'O <code>MAIL FROM</code> do envelope vira o campo <b>Return-Path</b>, para onde voltam os avisos de erro. O <b>From</b> é o que a Ana vê na tela. Nada no SMTP obriga os dois a serem iguais.'],
        cap: 'A fatura sai da Transvale, o servidor dela consulta o MX no DNS e entrega ao gateway da Aurora Tech, que leva até a caixa da Ana.',
        m: ['fatura da Transvale', 'não verificado', 'entrega', 'ok'],
        scene: {
          nodes: ['forn', 'fmta', N('dns', { tag: ['MX aurora-tech.com?', 'violet'] }), 'gw', 'mbx', 'ana'],
          links: LEGIT.concat([['fmta', 'dns', 'mgmt']]),
          packets: [{ p: ['fmta', 'dns'], k: 'alert', d: 1.4 }, Object.assign({}, OK_MAIL, { w: 1 })]
        },
        term: {
          chips: ['dig MX aurora-tech.com +short', 'smtp sessao'],
          cmds: [
            ['dig MX aurora-tech.com +short', '10 mx1.aurora-tech.com.\n20 mx2.aurora-tech.com.\n[d]O número menor tem prioridade; o segundo é reserva.[/]'],
            ['smtp sessao', '[d]servidor da Transvale (203.0.113.25) conversando com mx1.aurora-tech.com:25[/]\n220 mx1.aurora-tech.com ESMTP\nEHLO mail.transvale.example\n250-mx1.aurora-tech.com\n250 STARTTLS\n[c]MAIL FROM:<faturas@transvale.example>[/]      [d]← envelope (vira Return-Path)[/]\n250 OK\n[c]RCPT TO:<ana.souza@aurora-tech.com>[/]\n250 OK\nDATA\n354 pode enviar\n[y]From: "Transvale Faturamento" <faturas@transvale.example>[/]   [d]← cabeçalho (o que a Ana vê)[/]\nTo: ana.souza@aurora-tech.com\nSubject: Fatura 2026-11\n.\n250 OK: entregue']
          ]
        }
      },

      /* 2 */ {
        k: 'atk', short: 'Falsificação', t: 'O SMTP aceita qualquer remetente',
        body: [
          'O atacante monta o próprio servidor e conversa direto com o gateway da Aurora Tech. No envelope escreve <code>MAIL FROM:&lt;faturas@transvale.example&gt;</code>; no cabeçalho, <code>From: Transvale Faturamento</code>. O SMTP foi criado nos anos 80, entre servidores que confiavam uns nos outros, e não pergunta se ele pode usar esse nome.',
          'Sem verificação nenhuma, a mensagem chega à caixa da Ana com o remetente idêntico ao verdadeiro: “houve um erro na fatura, segue o boleto corrigido”. A única pista está no cabeçalho completo: a linha Received mais antiga mostra um servidor e um IP que não são da Transvale.'
        ],
        tip: ['warn', 'Falsificar o remetente não exige invadir nada: é só escrever outro nome. Por isso o domínio precisa publicar no DNS quem pode enviar por ele, e o destinatário precisa conferir.'],
        cap: 'O servidor do atacante entrega ao gateway uma fatura com o remetente da Transvale, e ela chega à Ana como se fosse verdadeira.',
        chg: [['!', 'MAIL FROM e From com o domínio da Transvale'], ['!', 'Enviado de 198.51.100.77, servidor do atacante']],
        cmd: 'cabecalho fatura-falsa',
        m: ['falsa (Transvale)', 'não verificado', 'entrega', 'entrou'],
        scene: {
          nodes: ['forn', 'fmta', 'atk', N('amta', { tag: ['From: faturas@transvale.example', 'red'] }), 'gw', 'mbx', N('ana', { st: 'infected' })],
          links: LEGIT.concat(EVIL, [['gw', 'mbx']]),
          packets: [{ p: ['atk', 'amta', 'gw', 'mbx', 'ana'], k: 'bad', d: 3.2 }]
        },
        term: {
          chips: ['cabecalho fatura-falsa'],
          cmds: [
            ['cabecalho fatura-falsa', 'Received: from mx1.aurora-tech.com by caixa.aurora-tech.com; Thu, 17 Dec 2026 10:12:09 -0300\nReceived: from [r]srv77.hospedagem-barata.example ([198.51.100.77])[/]\n        by mx1.aurora-tech.com; Thu, 17 Dec 2026 10:12:08 -0300   [d]← a mais antiga: a origem real[/]\nReturn-Path: <faturas@transvale.example>\nFrom: "Transvale Faturamento" <faturas@transvale.example>\nTo: ana.souza@aurora-tech.com\nSubject: Fatura 2026-11 (corrigida): novo boleto\n[y]Remetente idêntico ao verdadeiro; só a origem entrega a fraude.[/]']
          ]
        }
      },

      /* 3 */ {
        k: 'def', short: 'SPF', t: 'SPF: quem pode enviar pelo domínio',
        body: [
          'A Transvale publica no DNS um registro <b>SPF</b>: um TXT que lista os IPs autorizados a enviar e-mail pelo domínio. Ao receber uma mensagem, o gateway pega o domínio do <b>envelope</b> (<code>MAIL FROM</code>), busca o SPF dele e compara com o IP que está conectado.',
          'O IP 198.51.100.77 não está na lista, e o registro termina em <code>-all</code> (quem não está na lista falha): resultado <b>fail</b>. Mas o SPF tem dois pontos cegos. Ele confere o envelope, não o From que a pessoa vê: um atacante pode usar o próprio domínio no envelope, passar no SPF e manter <code>From: transvale</code>. E ele quebra quando a mensagem é encaminhada, porque o IP muda.'
        ],
        tip: ['key', '<code>-all</code> é falha (recusar ou tratar como falso); <code>~all</code> é falha leve (aceitar, mas marcar); <code>?all</code> é neutro. Um registro SPF pode fazer no máximo 10 consultas ao DNS; acima disso, o resultado é erro.'],
        cap: 'O gateway consulta o SPF da Transvale no DNS: o IP do atacante não está autorizado.',
        chg: [['+', 'Registro SPF da Transvale (-all)'], ['+', 'Gateway confere o SPF do envelope']],
        cmd: 'dig TXT transvale.example +short',
        m: ['falsa (Transvale)', 'fail / — / —', 'marca suspeito', 'em risco'],
        scene: {
          nodes: ['forn', 'fmta', N('dns', { tag: ['v=spf1 … -all', 'violet'] }), 'atk', 'amta', N('gw', { bd: ['SPF: fail', 'amber'] }), 'mbx', 'ana'],
          links: LEGIT.concat(EVIL, DNSQ),
          packets: [{ p: ['atk', 'amta', 'gw'], k: 'bad', d: 2.2 }, Q]
        },
        term: {
          chips: ['dig TXT transvale.example +short', 'spf verificar 198.51.100.77 transvale.example'],
          cmds: [
            ['dig TXT transvale.example +short', '"v=spf1 ip4:203.0.113.25 include:_spf.provedor-email.example [c]-all[/]"\n[d]Só 203.0.113.25 e os servidores do provedor de e-mail dela podem enviar.[/]'],
            ['spf verificar 198.51.100.77 transvale.example', 'domínio do envelope: transvale.example\nIP conectado:        198.51.100.77\nip4:203.0.113.25 ......................... não confere\ninclude:_spf.provedor-email.example ...... não confere\n-all ..................................... [r]fail[/]\nReceived-SPF: [r]fail[/] (198.51.100.77 não é remetente autorizado de transvale.example)']
          ]
        }
      },

      /* 4 */ {
        k: 'def', short: 'DKIM', t: 'DKIM: a assinatura do domínio',
        body: [
          'O servidor da Transvale passa a <b>assinar</b> cada mensagem com a chave privada do domínio. A assinatura vai no cabeçalho <code>DKIM-Signature</code>, com o domínio que assina (<code>d=transvale.example</code>), o <b>seletor</b> (<code>s=fat2026</code>), a lista de campos assinados e o hash do corpo.',
          'O gateway busca a chave pública em <code>fat2026._domainkey.transvale.example</code> e confere. Se alguém mudar uma vírgula do corpo ou o assunto, a assinatura quebra. Como o DKIM viaja dentro da mensagem, ele sobrevive a encaminhamentos. O atacante não tem a chave privada: a mensagem dele chega <b>sem assinatura</b> da Transvale.'
        ],
        tip: ['key', 'O seletor permite ter várias chaves ao mesmo tempo, uma por sistema que envia ou por período, e trocar a chave sem parar o e-mail. Mas o DKIM sozinho não diz o que fazer com mensagens sem assinatura: quem diz é o DMARC.'],
        cap: 'A fatura verdadeira chega assinada e confere com a chave pública no DNS; a falsa chega sem assinatura da Transvale.',
        chg: [['+', 'Assinatura DKIM nas mensagens da Transvale'], ['+', 'Chave pública no seletor fat2026']],
        cmd: 'dig TXT fat2026._domainkey.transvale.example +short',
        m: ['falsa (Transvale)', 'fail / none / —', 'marca suspeito', 'em risco'],
        scene: {
          nodes: [N('forn', {}), N('fmta', { bd: ['assina: d=transvale', 'green'] }), N('dns', { tag: ['chave pública DKIM', 'violet'] }), 'atk', 'amta', N('gw', { bd: ['DKIM: pass / none', 'amber'] }), 'mbx', 'ana'],
          links: LEGIT.concat(EVIL, DNSQ),
          packets: [OK_MAIL, { p: ['atk', 'amta', 'gw'], k: 'bad', d: 2.2, w: 0.8 }, Q]
        },
        term: {
          chips: ['dig TXT fat2026._domainkey.transvale.example +short', 'cabecalho fatura-verdadeira'],
          cmds: [
            ['dig TXT fat2026._domainkey.transvale.example +short', '"v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAx3v…"\n[d]A chave pública. A privada fica só no servidor da Transvale.[/]'],
            ['cabecalho fatura-verdadeira', 'DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed;\n   [c]d=transvale.example; s=fat2026;[/]\n   h=from:to:subject:date:message-id;\n   bh=2jUSOH9NhtVGCQWNr9BrIAPreKQjO6Sn7XIkfJVOzv8=;\n   b=dzdVyOfAKCdLXdJOc9G2q8LoXSlEniSbav+yuU4zGeeruD00lszZVoG4ZHRNiYzR…\nAuthentication-Results: mx1.aurora-tech.com;\n   spf=[g]pass[/] smtp.mailfrom=transvale.example;\n   dkim=[g]pass[/] header.d=transvale.example header.s=fat2026\n[d]bh = hash do corpo; b = assinatura de cabeçalhos escolhidos (h=) e do bh.[/]']
          ]
        }
      },

      /* 5 */ {
        k: 'def', short: 'DMARC', t: 'DMARC: alinhamento e o que fazer com quem falha',
        body: [
          'O <b>DMARC</b> junta os dois e liga tudo ao <b>From</b> que a pessoa vê. Uma mensagem passa no DMARC se o SPF passar com o domínio do envelope <b>alinhado</b> ao From, ou se o DKIM passar com o <code>d=</code> alinhado ao From. Alinhamento relaxado aceita o mesmo domínio organizacional (<code>mail.transvale.example</code> alinha com <code>transvale.example</code>); o estrito exige o nome exato.',
          'O dono do domínio publica a política em <code>_dmarc.transvale.example</code>. A Transvale começou com <code>p=none</code> (só monitorar e receber relatórios), usou os relatórios para achar todos os sistemas legítimos que enviavam por ela, passou a <code>p=quarantine</code> e chegou a <code>p=reject</code>. Agora o gateway recusa a fatura falsa ainda na conversa SMTP.'
        ],
        tip: ['warn', 'Quem decide a política é o dono do domínio <b>no From</b>, não quem recebe. A Aurora Tech também precisa publicar o próprio DMARC com <code>p=reject</code>, senão qualquer um envia e-mails falsos “da Aurora Tech” para clientes e fornecedores.'],
        cap: 'Sem SPF alinhado e sem DKIM alinhado, o DMARC falha; a política p=reject manda o gateway recusar a mensagem.',
        chg: [['+', 'DMARC da Transvale com p=reject'], ['+', 'Relatórios agregados (rua) para o dono do domínio'], ['~', 'Aurora Tech publica o próprio DMARC']],
        cmd: 'dig TXT _dmarc.transvale.example +short',
        m: ['falsa (Transvale)', 'fail / none / fail', 'rejeita (p=reject)', 'barrado'],
        scene: {
          nodes: ['forn', 'fmta', N('dns', { tag: ['_dmarc: p=reject', 'violet'] }), 'atk', 'amta', N('gw', { bd: ['DMARC: fail · reject', 'green'] }), 'mbx', 'ana'],
          links: LEGIT.concat(EVIL, DNSQ),
          packets: [OK_MAIL, { p: ['atk', 'amta', 'gw'], k: 'bad', d: 2.2, w: 0.8, blk: true }, Q]
        },
        term: {
          chips: ['dig TXT _dmarc.transvale.example +short', 'dmarc avaliar fatura-falsa', 'dmarc relatorio'],
          cmds: [
            ['dig TXT _dmarc.transvale.example +short', '"v=DMARC1; [c]p=reject[/]; rua=mailto:dmarc@transvale.example; adkim=r; aspf=r"\n[d]p = política · rua = para onde vão os relatórios agregados · adkim/aspf = alinhamento relaxado (r) ou estrito (s)[/]'],
            ['dmarc avaliar fatura-falsa', 'From (header.from):     transvale.example\nSPF:  [r]fail[/]  (smtp.mailfrom=transvale.example)      alinhado, mas falhou\nDKIM: [r]none[/]  (nenhuma assinatura de transvale.example)\nDMARC: [r]fail[/] → política do domínio: [c]reject[/]\n550 5.7.1 Rejected by DMARC policy of transvale.example'],
            ['dmarc relatorio', 'Relatório agregado recebido pela Transvale (ontem)\n[b]IP ORIGEM        MENSAGENS  SPF   DKIM  DMARC  AÇÃO[/]\n203.0.113.25     1.204      [g]pass[/]  [g]pass[/]  [g]pass[/]   entregue\n[r]198.51.100.77[/]    37         [r]fail[/]  [r]none[/]  [r]fail[/]   [g]rejeitada[/]\n[d]A Transvale descobre que alguém tentou usar o nome dela 37 vezes.[/]']
          ]
        }
      },

      /* 6 */ {
        k: 'atk', short: 'BEC', t: 'BEC com domínio parecido: lendo o cabeçalho',
        body: [
          'O atacante muda de tática. Registra <code>transva<b>1</b>e.example</code> (com o número 1 no lugar do L), configura SPF, DKIM e DMARC corretos para esse domínio e escreve à Ana: “mudamos de banco, pague a fatura de R$ 184 mil na nova conta”. É um golpe de <b>BEC</b> (comprometimento de e-mail corporativo): sem anexo, sem link, só um pedido convincente.',
          'Tudo passa: o domínio é mesmo dele. O cabeçalho conta o resto. O From mostra o <b>nome de exibição</b> “Transvale Faturamento”, mas o endereço é do domínio parecido; o <b>Reply-To</b> manda a resposta para um webmail gratuito; o Return-Path é do domínio falso; e a linha Received mais antiga mostra o mesmo IP de antes. O domínio foi registrado há 3 dias.'
        ],
        tip: ['key', 'SPF, DKIM e DMARC provam <b>de qual domínio</b> a mensagem veio, não que o domínio é honesto. Contra BEC, a defesa mais forte é o processo: troca de dados bancários só depois de confirmar por telefone, num número já cadastrado (<b>verificação fora de banda</b>).'],
        cap: 'A mensagem do domínio parecido passa em SPF, DKIM e DMARC e chega à Ana; só o cabeçalho e o processo de pagamento revelam o golpe.',
        chg: [['!', 'Domínio transva1e.example registrado há 3 dias'], ['!', 'Reply-To para um webmail gratuito'], ['!', 'Pedido de troca de conta bancária']],
        cmd: 'cabecalho nova-conta',
        m: ['domínio parecido', 'pass / pass / pass', 'entrega', 'entrou'],
        scene: {
          nodes: ['forn', 'fmta', 'dns', 'atk', N('amta', { tag: ['transva1e.example', 'red'] }), N('gw', { bd: ['DMARC: pass', 'amber'] }), 'mbx', N('ana', { st: 'infected', tag: ['pague na nova conta', 'red'] })],
          links: LEGIT.concat(EVIL, DNSQ),
          packets: [{ p: ['atk', 'amta', 'gw', 'mbx', 'ana'], k: 'bad', d: 3.2 }, Q]
        },
        term: {
          chips: ['cabecalho nova-conta', 'whois transva1e.example'],
          cmds: [
            ['cabecalho nova-conta', 'Received: from mx1.aurora-tech.com by caixa.aurora-tech.com; Thu, 17 Dec 2026 15:40:03 -0300\nReceived: from [r]mail.transva1e.example ([198.51.100.77])[/]\n        by mx1.aurora-tech.com; Thu, 17 Dec 2026 15:40:02 -0300   [d]← mais antiga: mesmo IP de antes[/]\nAuthentication-Results: mx1.aurora-tech.com;\n   spf=[g]pass[/] smtp.mailfrom=transva1e.example;\n   dkim=[g]pass[/] header.d=transva1e.example;\n   dmarc=[g]pass[/] header.from=[r]transva1e.example[/]\nReturn-Path: <bounce@[r]transva1e.example[/]>\nFrom: "Transvale Faturamento" <faturas@[r]transva1e.example[/]>\n[r]Reply-To: transvale.financeiro@webmail-gratis.example[/]\nSubject: Atualização cadastral: nova conta para pagamento\n[y]Tudo "pass" para o domínio errado.[/]'],
            ['whois transva1e.example', 'Domain Name: TRANSVA1E.EXAMPLE\nCreation Date: [r]2026-12-14[/] (3 dias)\nRegistrant: REDACTED FOR PRIVACY\n[d]O fornecedor verdadeiro tem o domínio há 11 anos.[/]']
          ]
        }
      },

      /* 7 */ {
        k: 'def', short: 'Gateway', t: 'Gateway de e-mail e sandbox',
        body: [
          'O <b>gateway de e-mail seguro</b> da Aurora Tech vai além da autenticação. Ele compara o domínio e o nome de exibição com os fornecedores e executivos conhecidos: “Transvale” vindo de um domínio de 3 dias, parecido com o verdadeiro, vai para a <b>quarentena</b>. Toda mensagem de fora ganha um <b>banner</b> “[EXTERNO]” no topo.',
          'Na semana seguinte chega um phishing com link e anexo. O link é <b>reescrito</b>: no clique, o gateway confere o destino de novo, porque muitos sites só viram maliciosos horas depois do envio. O anexo é aberto numa <b>sandbox</b>, que viu o documento baixar um programa da internet: bloqueado. E o botão “Reportar phishing” leva qualquer suspeita direto ao SOC.'
        ],
        tip: ['key', 'Nenhuma camada é suficiente sozinha. SPF, DKIM e DMARC barram a falsificação do domínio exato; o gateway pega domínios parecidos, links e anexos; e a pessoa treinada, com um processo de pagamento claro, pega o que passou.'],
        cap: 'O gateway segura o e-mail do domínio parecido e manda o anexo à sandbox, que o executa isolado e o bloqueia.',
        chg: [['+', 'Detecção de domínio parecido e de nome de exibição'], ['+', 'Banner [EXTERNO]'], ['+', 'Reescrita de links e verificação no clique'], ['+', 'Anexos executados na sandbox']],
        cmd: 'gateway quarentena',
        m: ['domínio parecido', 'pass / pass / pass', 'quarentena', 'bloqueado'],
        scene: {
          nodes: ['forn', 'fmta', 'atk', 'amta', N('gw', { bd: ['quarentena', 'green'] }), N('sbx', { tag: ['anexo: baixa malware', 'violet'] }), 'mbx', 'ana'],
          links: LEGIT.concat(EVIL, [['gw', 'sbx', 'mgmt']]),
          packets: [OK_MAIL, { p: ['atk', 'amta', 'gw'], k: 'bad', d: 2.2, w: 0.6, blk: true }, { p: ['gw', 'sbx'], k: 'alert', d: 1.4, w: 2 }]
        },
        term: {
          chips: ['gateway quarentena', 'sandbox relatorio'],
          cmds: [
            ['gateway quarentena', '[b]HORA   DE                               MOTIVO                                   AÇÃO[/]\n15:40  faturas@[r]transva1e.example[/]         domínio parecido com fornecedor (transvale)  [y]quarentena[/]\n                                         domínio criado há 3 dias\n09:02  avisos@banco-seguro.example      link para página de login falsa          [y]quarentena[/]\n09:15  rh@curriculos.example            anexo: sandbox detectou download         [r]bloqueado[/]'],
            ['sandbox relatorio', 'arquivo:   curriculo_maria.docm  (sha256 4e1a…c09b)\nexecução:  máquina virtual isolada, 3 minutos\n[r]macro → powershell.exe -nop -w hidden -enc …[/]\n[r]conexão → 203.0.113.50:443, baixa upd.exe[/]\nveredito:  [r]malicioso[/] · entregue à Ana: [g]não[/]']
          ]
        }
      },

      /* 8 */ {
        k: 'def', short: 'TLS e S/MIME', t: 'Cifrar o e-mail: TLS no transporte e S/MIME',
        body: [
          'Entre servidores, o SMTP pode subir para TLS com o comando <b>STARTTLS</b>. Só que ele é <b>oportunista</b>: se alguém no meio do caminho apagar a oferta de STARTTLS, os servidores conversam em texto aberto sem reclamar. O <b>MTA-STS</b> resolve isso: a Aurora Tech publica que o MX dela <b>exige</b> TLS com certificado válido, e servidores que respeitam a regra não entregam sem ele.',
          'O TLS protege cada trecho, mas a mensagem fica legível em cada servidor do caminho e na caixa postal. Para contratos, a Aurora Tech e a Transvale usam <b>S/MIME</b>: cada pessoa tem um certificado. A mensagem é <b>assinada</b> com a chave privada de quem envia (prova a autoria e que nada mudou) e <b>cifrada</b> com a chave pública de quem recebe (só ele abre), de ponta a ponta.'
        ],
        tip: ['key', 'TLS no transporte é como um carro-forte entre agências: protege o trajeto, mas a carta chega aberta em cada agência. S/MIME (ou PGP) é o cofre que só o destinatário abre, e a assinatura dá não-repúdio.'],
        cap: 'A fatura viaja por TLS exigido entre os servidores; o contrato vai assinado e cifrado com S/MIME até o PC da Ana.',
        chg: [['+', 'MTA-STS: TLS obrigatório no MX da Aurora Tech'], ['+', 'S/MIME para contratos com a Transvale']],
        cmd: 'dig TXT _mta-sts.aurora-tech.com +short',
        m: ['contrato assinado', 'pass / pass / pass', 'TLS exigido', 'protegida'],
        scene: {
          nodes: [N('forn', { bd: ['S/MIME: assina', 'green'] }), N('fmta', { bd: ['TLS', 'green'] }), 'dns', N('gw', { bd: ['MTA-STS: só TLS', 'green'] }), 'mbx', N('ana', { bd: ['S/MIME: decifra', 'green'] })],
          links: LEGIT.concat([['gw', 'dns', 'mgmt']]),
          packets: [{ p: ['forn', 'fmta', 'gw', 'mbx', 'ana'], k: 'rest', d: 3.2 }, Q]
        },
        term: {
          chips: ['dig TXT _mta-sts.aurora-tech.com +short', 'curl https://mta-sts.aurora-tech.com/.well-known/mta-sts.txt', 'smime verificar contrato.eml'],
          cmds: [
            ['dig TXT _mta-sts.aurora-tech.com +short', '"v=STSv1; id=20261201T000000"\n[d]Avisa que existe uma política; o id muda quando ela é atualizada.[/]'],
            ['curl https://mta-sts.aurora-tech.com/.well-known/mta-sts.txt', 'version: STSv1\nmode: [c]enforce[/]\nmx: mx1.aurora-tech.com\nmx: mx2.aurora-tech.com\nmax_age: 604800\n[d]enforce: sem TLS válido para esses MX, não entregue.[/]'],
            ['smime verificar contrato.eml', 'assinatura:  [g]válida[/] (Carlos Lima, carlos.lima@transvale.example)\ncertificado: emitido por AC Exemplo e-mail · válido até 2027-08-30\nconteúdo:    [g]íntegro[/] · cifrado para ana.souza@aurora-tech.com (AES-256)\n[d]Assinar usa a chave privada do remetente; cifrar usa a chave pública do destinatário.[/]']
          ]
        }
      },

      /* 9 */ {
        k: 'sum', short: 'Resumo', t: 'Resumo: camadas do e-mail seguro',
        body: [
          'O SMTP entrega o que receber, então o domínio precisa dizer quem pode falar por ele: o <b>SPF</b> lista os servidores, o <b>DKIM</b> assina a mensagem e o <b>DMARC</b> exige que um dos dois esteja alinhado ao From e manda recusar o resto. O cabeçalho conta a história: Received de baixo para cima, From contra Return-Path e Reply-To, e Authentication-Results.',
          'Domínio parecido passa por tudo isso, por isso vêm as outras camadas: <b>gateway</b> com detecção de imitação, reescrita de links e <b>sandbox</b>; pessoas treinadas e um processo que confirma pagamentos por outro canal. E para o conteúdo, TLS exigido no transporte e <b>S/MIME</b> de ponta a ponta.'
        ],
        tip: ['key', 'Na prova, se a pergunta pede a política que bloqueia e-mails que falham na autenticação, a resposta é DMARC com p=reject. Se pede o que assina a mensagem, é DKIM. Se pede a lista de servidores autorizados, é SPF. E se pede o golpe que desvia pagamentos se passando por fornecedor, é BEC.'],
        cap: 'Mensagem legítima entregue; a falsificação é recusada pelo DMARC e o domínio parecido fica na quarentena do gateway.',
        chg: [['+', 'Autenticação do domínio: SPF, DKIM e DMARC'], ['+', 'Análise: cabeçalho completo'], ['+', 'Filtro: gateway e sandbox'], ['+', 'Pessoas e processo: verificação fora de banda'], ['+', 'Sigilo: MTA-STS e S/MIME']],
        cmd: 'email resumo',
        m: ['todas', 'verificado', 'filtra', 'protegida'],
        scene: {
          nodes: ['forn', 'fmta', 'dns', 'atk', 'amta', N('gw', { bd: ['SPF · DKIM · DMARC', 'green'] }), 'sbx', 'mbx', 'ana'],
          links: LEGIT.concat(EVIL, DNSQ, [['gw', 'sbx', 'mgmt']]),
          packets: [OK_MAIL, { p: ['atk', 'amta', 'gw'], k: 'bad', d: 2.2, w: 0.8, blk: true }, Q, { p: ['gw', 'sbx'], k: 'alert', d: 1.4, w: 2.2 }]
        },
        term: {
          chips: ['email resumo'],
          cmds: [
            ['email resumo', '[b]PERGUNTA                                 RESPOSTA[/]\nquem pode enviar pelo domínio?           [c]SPF[/] (registro TXT, confere o envelope)\na mensagem foi alterada? quem assinou?   [c]DKIM[/] (assinatura, chave pública no DNS)\no que fazer com quem falha?              [c]DMARC[/] (alinhamento ao From; none/quarantine/reject)\nde onde veio de verdade?                 [c]Received[/] mais antiga (a de baixo)\nresposta vai para onde?                  [c]Reply-To[/] e Return-Path\ndomínio parecido, link, anexo?           [c]gateway + sandbox[/]\npedido de pagamento estranho?            [c]verificação fora de banda[/]\nsigilo no caminho / de ponta a ponta?    [c]STARTTLS + MTA-STS[/] / [c]S/MIME[/]']
          ]
        }
      }
    ]
  };

  window.LESSONS[L.id] = L;
})();
