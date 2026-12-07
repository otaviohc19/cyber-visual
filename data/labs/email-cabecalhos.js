/* Cyber Visual — data/labs/email-cabecalhos.js
   Blue team, lab 5: análise de cabeçalhos de um e-mail suspeito (.eml) com grep.
   From x Return-Path x Reply-To, Authentication-Results (SPF, DKIM, DMARC), Received mais antigo
   (origem real) e o link de phishing com domínio parecido. Pratica a lição "email".
   Domínios de terceiros em .example (RFC 2606) e IPs de documentação (RFC 5737).
   Formato: ver data/labs/terminal.js e data/labs/escopo.js (perguntas com ans: true). */
(function () {
  const norm = s => String(s || '').toLowerCase().replace(/^cv\{|\}$/g, '').trim();
  const DIR = '/home/ana/caso-8812';

  /* E-mail suspeito: From com o domínio verdadeiro (falsificado), envelope e link no domínio parecido. */
  const SUSPEITO = [
    'Return-Path: <bounce-7731@transva1e.example>',
    'Delivered-To: ana.souza@aurora-tech.com',
    'Received: from mx1.aurora-tech.com (mx1.aurora-tech.com [10.0.0.25])',
    '\tby caixa.aurora-tech.com with LMTP id kQ8xS; Thu, 17 Dec 2026 15:40:03 -0300',
    'Received: from relay2.envios-rapidos.example (relay2.envios-rapidos.example [192.0.2.140])',
    '\tby mx1.aurora-tech.com with ESMTPS id 4F2a9C; Thu, 17 Dec 2026 15:40:02 -0300',
    'Received: from notebook-cobranca (unknown [198.51.100.77])',
    '\tby relay2.envios-rapidos.example with ESMTPSA id 77QwE1; Thu, 17 Dec 2026 18:39:58 +0000',
    'Authentication-Results: mx1.aurora-tech.com;',
    '\tspf=fail (mx1.aurora-tech.com: domain of transva1e.example does not designate 192.0.2.140 as permitted sender) smtp.mailfrom=transva1e.example;',
    '\tdkim=none (message not signed);',
    '\tdmarc=fail (p=NONE sp=NONE dis=NONE) header.from=transvale.example',
    'From: "Transvale Faturamento" <faturas@transvale.example>',
    'Reply-To: cobranca.transvale@webmail-gratis.example',
    'To: ana.souza@aurora-tech.com',
    'Subject: URGENTE: boleto 2026-11 vence hoje - segunda via',
    'Date: Thu, 17 Dec 2026 18:39:55 +0000',
    'Message-ID: <a81f3c2e9b@notebook-cobranca>',
    'MIME-Version: 1.0',
    'Content-Type: text/html; charset=utf-8',
    'Content-Transfer-Encoding: 8bit',
    '',
    '<p>Prezada Ana,</p>',
    '<p>Identificamos que o boleto da fatura 2026-11 foi emitido com erro e vence <b>hoje</b>.',
    'Para evitar juros e a suspensão das coletas, baixe a segunda via no nosso portal:</p>',
    '<p><a href="https://portal.transva1e.example/boleto/2via?cliente=aurora-tech">https://portal.transvale.example/boletos</a></p>',
    '<p>Em caso de dúvida, responda a este e-mail.</p>',
    '<p>Atenciosamente,<br>Faturamento Transvale Logística</p>',
    ''
  ].join('\n');

  /* Fatura legítima do mês anterior, para comparação. */
  const LEGITIMO = [
    'Return-Path: <faturas@transvale.example>',
    'Delivered-To: ana.souza@aurora-tech.com',
    'Received: from mx1.aurora-tech.com (mx1.aurora-tech.com [10.0.0.25])',
    '\tby caixa.aurora-tech.com with LMTP id pP2mA; Tue, 17 Nov 2026 09:12:41 -0300',
    'Received: from mail.transvale.example (mail.transvale.example [203.0.113.25])',
    '\tby mx1.aurora-tech.com with ESMTPS id 9Hc31K; Tue, 17 Nov 2026 09:12:40 -0300',
    'Authentication-Results: mx1.aurora-tech.com;',
    '\tspf=pass (mx1.aurora-tech.com: domain of transvale.example designates 203.0.113.25 as permitted sender) smtp.mailfrom=transvale.example;',
    '\tdkim=pass header.d=transvale.example header.s=fat2026;',
    '\tdmarc=pass (p=NONE sp=NONE dis=NONE) header.from=transvale.example',
    'DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=transvale.example; s=fat2026;',
    '\th=from:to:subject:date:message-id; bh=2jUSOH9NhtVGCQWNr9BrIAPreKQjO6Sn7XIkfJVOzv8=;',
    '\tb=dzdVyOfAKCdLXdJOc9G2q8LoXSlEniSbav+yuU4zGeeruD00lszZVoG4ZHRNiYzR',
    'From: "Transvale Faturamento" <faturas@transvale.example>',
    'To: ana.souza@aurora-tech.com',
    'Subject: Fatura 2026-10 - Transvale Logística',
    'Date: Tue, 17 Nov 2026 12:12:38 +0000',
    'Message-ID: <fat-2026-10-88213@mail.transvale.example>',
    'MIME-Version: 1.0',
    'Content-Type: text/html; charset=utf-8',
    'Content-Transfer-Encoding: 8bit',
    '',
    '<p>Prezados, segue a fatura 2026-10. O boleto está disponível no portal:</p>',
    '<p><a href="https://portal.transvale.example/boletos">https://portal.transvale.example/boletos</a></p>',
    '<p>Faturamento Transvale Logística</p>',
    ''
  ].join('\n');

  window.LABS = window.LABS || [];
  window.LABS.push({
    id: 'email-cabecalhos', mod: 'blue', n: 5, ic: 'search',
    title: 'Cabeçalhos de um e-mail suspeito',
    lede: 'A Ana, do financeiro, reportou um e-mail “da Transvale” pedindo para baixar a segunda via de um boleto que vence hoje. O SOC salvou a mensagem original em .eml. Leia o cabeçalho como um analista: quem diz que enviou, o que a autenticação respondeu, de onde a mensagem saiu de verdade e para onde o link leva.',
    min: 15, lvl: 'Iniciante',
    cmds: ['ls -l', 'cat', 'grep -E', 'grep -A', 'grep -o', 'submit'],
    cfg: {
      user: 'ana', host: 'soc-analise', sudo: false,
      users: { ana: { uid: 1000, groups: ['ana', 'soc'], home: '/home/ana' } },
      dirs: { [DIR]: { owner: 'ana', mt: 'Dec 17 16:02' } },
      files: {
        [DIR + '/LEIA-ME.txt']: { c: 'Chamado 8812 - phishing reportado pelo botão do Outlook\nReportado por: ana.souza (financeiro), 17/12 15:52\n\nfatura-transvale.eml  mensagem suspeita, exportada com o cabeçalho completo\nfatura-outubro.eml    fatura verdadeira do mês passado, para comparação\n\nNão clique nos links. Não abra o .eml num programa de e-mail: leia como texto.\n', mt: 'Dec 17 16:02' },
        [DIR + '/fatura-transvale.eml']: { c: SUSPEITO, mt: 'Dec 17 16:01' },
        [DIR + '/fatura-outubro.eml']: { c: LEGITIMO, mt: 'Dec 17 16:01' }
      }
    },
    tasks: [
      { t: 'As evidências', sol: 'ls -l /home/ana/caso-8812',
        d: 'O SOC exportou o e-mail reportado em formato <b>.eml</b>: o texto bruto da mensagem, com o cabeçalho completo que o programa de e-mail esconde. Liste a pasta do chamado: <code>ls -l ~/caso-8812</code>. Leia também o <code>LEIA-ME.txt</code> se quiser o contexto.',
        hint: 'ls -l ~/caso-8812',
        ok: c => c.ok && /^ls\b/.test(c.line) && /caso-8812/.test(c.line) && /fatura-transvale\.eml/.test(c.out) },
      { t: 'Quem diz que enviou', sol: "grep -E '^(From|Return-Path|Reply-To):' /home/ana/caso-8812/fatura-transvale.eml",
        d: 'Três campos dizem “quem enviou” de jeitos diferentes. O <b>From</b> é o que a Ana viu na tela. O <b>Return-Path</b> é o endereço do envelope SMTP (o <code>MAIL FROM</code>), que é o que o SPF confere. O <b>Reply-To</b> diz para onde vai a resposta. Puxe os três de uma vez com uma expressão regular estendida: <code>grep -E \'^(From|Return-Path|Reply-To):\' ~/caso-8812/fatura-transvale.eml</code>. O <code>^</code> exige que o nome esteja no começo da linha. Compare os domínios.',
        hint: "grep -E '^(From|Return-Path|Reply-To):' ~/caso-8812/fatura-transvale.eml",
        ok: c => c.ok && /\bgrep\b/.test(c.line) && /fatura-transvale/.test(c.line) && /Return-Path: <bounce-7731@transva1e/.test(c.out) && /From: "Transvale/.test(c.out) },
      { t: 'O veredito da autenticação', sol: "grep -A3 '^Authentication-Results' /home/ana/caso-8812/fatura-transvale.eml",
        d: 'O servidor de entrada da Aurora Tech gravou o resultado das verificações no campo <b>Authentication-Results</b>. Ele ocupa várias linhas: no cabeçalho de e-mail, uma linha que começa com espaço ou tabulação continua a anterior (<b>cabeçalho dobrado</b>). Por isso use <code>-A3</code>, que mostra também as 3 linhas seguintes: <code>grep -A3 \'^Authentication-Results\' ~/caso-8812/fatura-transvale.eml</code>. Procure <code>spf=</code>, <code>dkim=</code> e <code>dmarc=</code>.',
        hint: "grep -A3 '^Authentication-Results' ~/caso-8812/fatura-transvale.eml",
        ok: c => c.ok && /fatura-transvale/.test(c.line) && /dmarc=fail/.test(c.out) && /dkim=none/.test(c.out) && /spf=fail/.test(c.out) },
      { t: 'Compare com uma fatura verdadeira', sol: "grep -A3 '^Authentication-Results' /home/ana/caso-8812/fatura-outubro.eml",
        d: 'A fatura de outubro veio mesmo da Transvale. Rode o mesmo comando nela: <code>grep -A3 \'^Authentication-Results\' ~/caso-8812/fatura-outubro.eml</code>. Na verdadeira, o SPF passa para o próprio domínio da Transvale, a mensagem tem assinatura <b>DKIM</b> com <code>header.d=transvale.example</code> e o <b>DMARC</b> passa, porque os dois estão <b>alinhados</b> ao From. Na suspeita, o SPF foi avaliado para outro domínio (o do Return-Path) e não há DKIM: nada alinhado, DMARC falha.',
        hint: "grep -A3 '^Authentication-Results' ~/caso-8812/fatura-outubro.eml",
        ok: c => c.ok && /fatura-outubro/.test(c.line) && /dkim=pass/.test(c.out) && /dmarc=pass/.test(c.out) },
      { t: 'Por que foi entregue?', sol: 'submit CV{none}', flag: true, ans: true,
        d: 'O DMARC falhou e mesmo assim a mensagem chegou à caixa da Ana. A resposta está no próprio resultado, entre parênteses depois de <code>dmarc=fail</code>: qual é a política (<code>p=</code>) publicada pela Transvale? Responda em minúsculas: <code>submit CV{politica}</code>. Com essa política, o domínio só monitora: o destinatário não recebe ordem de bloquear. É o estágio inicial de qualquer implantação de DMARC, e o motivo de a Transvale precisar chegar a <code>reject</code>.',
        hint: 'Leia o que vem logo depois de dmarc=fail, dentro dos parênteses.',
        ok: c => norm(c.flag) === 'none' },
      { t: 'De onde saiu de verdade', sol: "grep -A1 '^Received:' /home/ana/caso-8812/fatura-transvale.eml",
        d: 'Cada servidor que repassa a mensagem acrescenta uma linha <b>Received</b> no topo. Então a de cima é a última etapa (a entrega na caixa) e a de baixo é a mais antiga: quem colocou a mensagem no caminho. Cada Received também é dobrado em duas linhas: <code>grep -A1 \'^Received:\' ~/caso-8812/fatura-transvale.eml</code>. Leia de baixo para cima. Repare que o relay de envio (192.0.2.140) só repassou: a mensagem entrou nele vinda de outra máquina, com um nome que não resolve (<code>unknown</code>).',
        hint: "grep -A1 '^Received:' ~/caso-8812/fatura-transvale.eml",
        ok: c => c.ok && /fatura-transvale/.test(c.line) && /198\.51\.100\.77/.test(c.out) && /192\.0\.2\.140/.test(c.out) },
      { t: 'Qual é o IP de origem?', sol: 'submit CV{198.51.100.77}', flag: true, ans: true,
        d: 'Qual IP aparece no Received mais antigo, o de baixo? Responda: <code>submit CV{IP}</code>. Esse é o melhor indicador de origem que o cabeçalho oferece. Um cuidado: as linhas de baixo são escritas por servidores de fora e podem ser forjadas; a primeira linha em que dá para confiar é a escrita pelo seu próprio MX (aqui, a que mostra o relay 192.0.2.140 entregando ao <code>mx1</code>).',
        hint: 'É o endereço entre colchetes na linha “from notebook-cobranca”.',
        ok: c => norm(c.flag) === '198.51.100.77' },
      { t: 'Para onde o link leva', sol: "grep -o -E 'https?://[^\" <>]+' /home/ana/caso-8812/fatura-transvale.eml",
        d: 'Num e-mail em HTML, o texto que aparece do link e o destino real (o <code>href</code>) são coisas separadas. Extraia todos os endereços com <code>-o</code>, que mostra só o trecho que casou: <code>grep -o -E \'https?://[^" &lt;&gt;]+\' ~/caso-8812/fatura-transvale.eml</code>. A expressão pega <code>http://</code> ou <code>https://</code> seguido de tudo até aspas, espaço ou sinal de menor e maior. Compare os dois endereços que aparecem.',
        hint: "grep -o -E 'https?://[^\" <>]+' ~/caso-8812/fatura-transvale.eml",
        ok: c => c.ok && /\bgrep\b/.test(c.line) && /-\w*o/.test(c.line) && /portal\.transva1e\.example\/boleto/.test(c.out) },
      { t: 'Enviar a flag', sol: 'submit CV{transva1e.example}', flag: true,
        d: 'O texto do link mostra <code>portal.transvale.example</code>, mas o <code>href</code> leva a outro domínio, que imita o da Transvale trocando uma letra. Qual é esse domínio parecido, sem o <code>portal.</code> da frente? Envie: <code>submit CV{dominio}</code>. É o mesmo domínio do Return-Path: o atacante usou o domínio dele no envelope e falsificou só o From.',
        hint: 'Olhe com atenção a letra depois de “transva”.',
        ok: c => ['transva1e.example', 'portal.transva1e.example'].includes(norm(c.flag)) }
    ],
    end: 'Seu laudo: o From usa o domínio verdadeiro da Transvale, mas o envelope (<b>Return-Path</b>) e o link usam <b>transva1e.example</b>, um domínio parecido, e as respostas iriam para um <b>webmail gratuito</b> (Reply-To). No Authentication-Results, <b>SPF falhou</b> para o domínio do envelope, <b>não há DKIM</b> e o <b>DMARC falhou</b>, mas a política da Transvale é <b>p=none</b>, então nada foi bloqueado. O Received mais antigo mostra a origem <b>198.51.100.77</b>, que passou por um relay de envio em massa. Próximos passos: bloquear o domínio parecido e o IP no gateway, buscar e apagar a mesma mensagem das outras caixas, conferir nos logs do proxy se alguém clicou, e avisar a Transvale de que o nome dela está sendo usado, recomendando que o DMARC dela avance para <b>quarantine</b> e depois <b>reject</b>.'
  });
})();
