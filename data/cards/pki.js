/* Cyber Visual — data/cards/pki.js: flashcards dos termos-chave da lição (verso de cada termo). */
window.CARDS = window.CARDS || {};
window.CARDS.pki = {
  'PKI': 'Public Key Infrastructure: conjunto de autoridades, certificados, políticas e processos que garante que uma chave pública pertence a um nome, como um site.',
  'AC / CA': 'Autoridade Certificadora (Certificate Authority): entidade confiável que verifica a identidade e assina os certificados, além de revogá-los quando necessário.',
  'X.509': 'Padrão de certificado digital que reúne chave pública, nome do titular, período de validade e emissor, tudo assinado pela AC.',
  'CN / SAN': 'Common Name e Subject Alternative Name: campos do certificado com o nome do site. O SAN lista vários nomes e é o que os navegadores atuais conferem.',
  'AC raiz': 'Topo da cadeia de confiança, com certificado autoassinado já instalado no sistema e no navegador. Costuma ficar offline e só assinar ACs intermediárias.',
  'AC intermediária': 'AC assinada pela raiz que emite os certificados do dia a dia. Se for comprometida, revoga-se só ela e a raiz fica intacta.',
  'Cadeia de confiança': 'Sequência de assinaturas do certificado do site até a AC intermediária e dela até uma AC raiz confiável, que o navegador percorre para validar o certificado.',
  'CSR': 'Certificate Signing Request: pedido enviado à AC com a chave pública e o nome do site. A chave privada nunca sai do servidor.',
  'ACME': 'Automatic Certificate Management Environment: protocolo que automatiza a validação do domínio, a emissão e a renovação de certificados.',
  'DV / OV / EV': 'Níveis de validação do certificado: DV confere só o controle do domínio; OV também verifica a organização; EV faz a verificação mais rigorosa da empresa.',
  'Autoassinado': 'Certificado assinado pela própria chave, sem AC confiável por trás. O navegador mostra alerta; num site conhecido, pode indicar ataque on-path.',
  'CRL': 'Certificate Revocation List: lista assinada e publicada periodicamente pela AC com os números de série dos certificados revogados antes do vencimento.',
  'OCSP': 'Online Certificate Status Protocol: consulta em tempo real à AC sobre o status de um certificado, que responde válido, revogado ou desconhecido.',
  'OCSP stapling': 'O próprio servidor obtém uma resposta OCSP recente, assinada pela AC, e a anexa ao handshake TLS, então o navegador não precisa consultar a AC.',
  'Wildcard': 'Certificado para *.dominio, que cobre todos os subdomínios de um nível. Prático, mas se a chave vazar todos esses subdomínios ficam expostos.',
  'Key escrow': 'Guarda de uma cópia da chave com um terceiro confiável, para recuperá-la em caso de perda ou por exigência legal.',
  'HSM': 'Hardware Security Module: equipamento dedicado que gera, guarda e usa chaves criptográficas sem nunca deixar a chave privada sair dele.',
  'Certificate Transparency': 'Logs públicos onde as ACs registram todo certificado que emitem. Monitorá-los revela certificados emitidos para o seu domínio sem você ter pedido.'
};
