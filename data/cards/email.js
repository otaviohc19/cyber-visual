/* Cyber Visual — data/cards/email.js: flashcards dos termos-chave da lição (verso de cada termo). */
window.CARDS = window.CARDS || {};
window.CARDS.email = {
  'SMTP': 'Simple Mail Transfer Protocol: protocolo que leva o e-mail de servidor para servidor (porta 25) e do programa do usuário para o servidor (submissão, porta 587, com autenticação). Não confere quem é o remetente.',
  'Registro MX': 'Registro do DNS que diz quais servidores recebem e-mail para um domínio, com prioridade (o número menor vem primeiro). O servidor que envia consulta o MX para saber a quem entregar.',
  'MTA': 'Mail Transfer Agent: o servidor que recebe e repassa e-mails por SMTP. Cada MTA do caminho acrescenta uma linha Received no topo do cabeçalho.',
  'Envelope': 'Os endereços usados na conversa SMTP (MAIL FROM e RCPT TO), que servem aos servidores. O MAIL FROM vira o Return-Path, e o SPF confere esse domínio, não o From que aparece na tela.',
  'Cabeçalho From': 'O remetente que o programa de e-mail mostra para a pessoa. Pode ser diferente do envelope, e é o domínio que o DMARC protege, exigindo alinhamento com o SPF ou o DKIM.',
  'Reply-To': 'Campo do cabeçalho que diz para onde vai a resposta. Num golpe, costuma apontar para uma caixa do atacante, mesmo quando o From parece legítimo.',
  'Falsificação de remetente': 'Enviar um e-mail usando o endereço de outra pessoa ou empresa (spoofing). É fácil porque o SMTP não confere o remetente; SPF, DKIM e DMARC com política de rejeição impedem isso no domínio exato.',
  'Registro SPF': 'Registro TXT do DNS que começa com v=spf1 e lista os IPs e serviços autorizados a enviar pelo domínio. O destinatário confere o IP conectado contra o domínio do envelope. Pode fazer no máximo 10 consultas ao DNS.',
  '-all / ~all': 'O fim do registro SPF diz o que fazer com quem não está na lista: -all é falha (tratar como falso), ~all é falha leve (aceitar, mas marcar), ?all é neutro e +all autoriza qualquer um, o que anula o SPF.',
  'Assinatura DKIM': 'Cabeçalho DKIM-Signature com a assinatura digital de campos do cabeçalho e do hash do corpo, feita com a chave privada do domínio (d=). Prova que a mensagem não mudou e qual domínio assinou, e sobrevive a encaminhamentos.',
  'Seletor DKIM': 'O valor s= da assinatura, que indica onde buscar a chave pública: em seletor._domainkey.dominio. Permite várias chaves ao mesmo tempo e trocar a chave sem parar o envio.',
  'Política DMARC': 'Registro TXT em _dmarc.dominio que diz o que fazer com mensagens que falham: p=none (só monitora), p=quarantine (quarentena ou lixo eletrônico) ou p=reject (recusa). Quem decide é o dono do domínio do From.',
  'Alinhamento': 'Regra do DMARC: o domínio que passou no SPF (envelope) ou no DKIM (d=) precisa ser o mesmo do From. No modo relaxado basta o mesmo domínio organizacional; no estrito, o nome exato.',
  'Relatório DMARC (rua)': 'Relatórios agregados que os destinatários enviam ao endereço da tag rua=, listando IPs, volumes e resultados de SPF, DKIM e DMARC. Mostram quem envia em nome do domínio, legítimo ou não, e guiam a passagem de none para reject.',
  'Domínio parecido': 'Domínio registrado para imitar outro, trocando letras (transva1e no lugar de transvale), acrescentando palavras ou mudando o final. Passa em SPF, DKIM e DMARC porque é do atacante; é pego pelo gateway, pela idade do domínio e pela atenção.',
  'Nome de exibição': 'O nome que aparece antes do endereço no From, como “Transvale Faturamento”. Pode ser qualquer texto, e muitos programas mostram só ele, escondendo o endereço verdadeiro.',
  'Gateway de e-mail seguro': 'Filtro na entrada do e-mail (geralmente o MX) que confere SPF, DKIM e DMARC, bloqueia spam e malware, detecta imitação de fornecedores e executivos, reescreve links e manda anexos para a sandbox.',
  'Reescrita de URL': 'O gateway troca cada link da mensagem por um endereço dele, que confere o destino no momento do clique. Pega sites que só viraram maliciosos depois da entrega.',
  'Banner de e-mail externo': 'Aviso, como “[EXTERNO]”, inserido no topo das mensagens que vêm de fora da empresa. Ajuda a pessoa a desconfiar de um “colega” ou “diretor” que escreve de outro domínio.',
  'Botão de reportar phishing': 'Botão no programa de e-mail que envia a mensagem suspeita direto ao time de segurança, que pode analisar e apagar a mesma mensagem das outras caixas.',
  'STARTTLS': 'Comando do SMTP que sobe a conversa para TLS na mesma porta. É oportunista: se alguém no caminho apagar a oferta, os servidores seguem em texto aberto sem avisar.',
  'MTA-STS': 'Política publicada pelo domínio (registro _mta-sts no DNS e arquivo em https://mta-sts.dominio/.well-known/mta-sts.txt) que exige TLS com certificado válido para entregar nos MX dele. Impede o rebaixamento do STARTTLS.',
  'S/MIME': 'Padrão que assina e cifra e-mails de ponta a ponta com certificados X.509: assina com a chave privada de quem envia (integridade e não-repúdio) e cifra com a chave pública de quem recebe (sigilo).'
};
