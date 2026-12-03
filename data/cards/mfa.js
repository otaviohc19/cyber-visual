/* Cyber Visual — data/cards/mfa.js: flashcards dos termos-chave da lição (verso de cada termo). */
window.CARDS = window.CARDS || {};
window.CARDS.mfa = {
  'Identificação': 'Dizer quem você é, por exemplo digitando o nome de usuário. Vem antes da autenticação e não prova nada sozinha.',
  'Autenticação': 'Provar que você é quem diz ser, com senha, token ou biometria. Não decide o que você pode fazer.',
  'Autorização': 'Decidir o que uma identidade já autenticada pode fazer ou acessar, como quais telas do CRM ela vê.',
  'Accounting': 'Registro do que cada identidade fez, em logs, para auditoria e investigação. Completa o AAA com autenticação e autorização.',
  'Fatores': 'Tipos de prova de identidade: algo que você sabe, tem ou é, e onde está. MFA exige tipos diferentes; senha + PIN é um fator só.',
  'SIM swap': 'Golpe em que o atacante convence a operadora a transferir o número da vítima para um chip dele, passando a receber os códigos de MFA por SMS.',
  'TOTP': 'Time-based One-Time Password: código que muda a cada 30 segundos, em geral,, gerado por um app a partir de um segredo e do relógio. Melhor que SMS, mas cai em phishing em tempo real.',
  'Push': 'Fator em que o app no celular recebe uma notificação para aprovar ou negar o login. É vulnerável a MFA fatigue e a phishing em tempo real.',
  'AitM': 'Adversary-in-the-Middle: página falsa que repassa senha e código de MFA ao site verdadeiro em tempo real e rouba o cookie de sessão. Só MFA resistente a phishing, como FIDO2, resiste.',
  'FIDO2 / passkey': 'Autenticação por par de chaves numa chave de segurança ou no celular, que assina um desafio ligado ao endereço do site. Por isso é MFA resistente a phishing.',
  'SSO': 'Single Sign-On: login único no provedor de identidade (IdP), que entrega tokens assinados aceitos por vários sistemas. Concentra o risco no IdP.',
  'SAML': 'Security Assertion Markup Language: padrão de SSO baseado em afirmações em XML, muito usado em sistemas corporativos.',
  'OpenID Connect': 'Camada de autenticação construída sobre o OAuth 2.0, que informa ao app quem é o usuário. Comum em SSO de apps web e móveis.',
  'OAuth 2.0': 'Padrão de autorização delegada: o usuário consente e o app recebe um token com escopo e prazo limitados, sem ver a senha. Não é autenticação.',
  'Federação': 'Relação de confiança entre organizações em que uma aceita o login feito no provedor de identidade da outra, sem criar contas duplicadas.',
  'PAM': 'Privileged Access Management: controle das contas de administrador com cofre de senhas, aprovação, acesso temporário e gravação das sessões.',
  'Just-in-time': 'Privilégio concedido só quando necessário e que expira sozinho, como admin no CRM por 1 hora após aprovação. Evita admin permanente.',
  'Acesso condicional': 'Política que decide o login pelo contexto, como aparelho gerenciado, país e nível de risco, pedindo prova extra ou negando quando algo foge do esperado.'
};
