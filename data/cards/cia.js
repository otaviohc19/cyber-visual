/* Cyber Visual — data/cards/cia.js: flashcards dos termos-chave da lição (verso de cada termo). */
window.CARDS = window.CARDS || {};
window.CARDS.cia = {
  'Tríade CIA': 'Os três pilares da segurança da informação: Confidentiality, Integrity, Availability (confidencialidade, integridade, disponibilidade). Em português também se diz tríade CID.',
  'Confidencialidade': 'Garantia de que só quem tem autorização vê a informação. Controles típicos: criptografia e controle de acesso, como o TLS que impede a leitura no Wi-Fi público.',
  'Integridade': 'Garantia de que o dado não foi alterado sem que se perceba. Controles típicos: hash e assinatura digital, como na conferência do instalador baixado.',
  'Disponibilidade': 'Garantia de que o sistema e os dados funcionam quando alguém autorizado precisa. Controles típicos: redundância, balanceador de carga, anti-DDoS e backup.',
  'Não-repúdio': 'Garantia de que o autor de uma ação não pode negar depois que a fez. Vem da assinatura digital com a chave privada e de logs confiáveis.',
  'TLS': 'Transport Layer Security: protocolo que cifra a comunicação entre navegador e servidor (o HTTPS), combinando uma chave de sessão. Protege o caminho, mas um site falso também pode ter HTTPS e cadeado.',
  'HSTS': 'HTTP Strict Transport Security: cabeçalho que manda o navegador usar sempre HTTPS naquele site, sem nunca voltar para http://. Evita que o acesso caia numa versão sem criptografia.',
  'SHA-256': 'Algoritmo de hash da família SHA-2 que gera um resumo fixo de 256 bits. Mudou um bit no arquivo, o hash muda por completo; serve para conferir integridade.',
  'Assinatura digital': 'Hash do conteúdo assinado com a chave privada de quem envia e verificado com a chave pública dele. Garante integridade, autenticidade e não-repúdio, mas não sigilo.',
  'Chave pública / privada': 'Par da criptografia assimétrica: a pública pode ser divulgada, a privada nunca sai do dono. Sigilo: cifra com a pública de quem recebe. Assinatura: assina com a privada de quem envia.',
  'Certificado': 'Documento digital, emitido e assinado por uma autoridade certificadora (CA), que liga uma chave pública a uma identidade, como o domínio da loja.',
  'DDoS': 'Distributed Denial of Service (negação de serviço distribuída): muitas máquinas, em geral uma botnet, inundam um serviço até ele parar. Ataca a disponibilidade, sem roubar nem alterar dados.',
  'Balanceador de carga': 'Equipamento ou serviço que distribui as requisições entre vários servidores. Se um cair, os outros seguem atendendo, o que melhora a disponibilidade.',
  'Alta disponibilidade': 'Projeto que mantém o serviço no ar mesmo com falhas, eliminando pontos únicos de falha com redundância. Mede-se em "noves": 99,99% admite cerca de 53 minutos fora por ano.'
};
