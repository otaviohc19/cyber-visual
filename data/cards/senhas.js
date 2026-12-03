/* Cyber Visual — data/cards/senhas.js: flashcards dos termos-chave da lição (verso de cada termo). */
window.CARDS = window.CARDS || {};
window.CARDS.senhas = {
  'Força bruta': 'Ataque que testa muitas senhas, uma atrás da outra, contra a mesma conta. Online é lento e barulhento, e costuma esbarrar no bloqueio de conta.',
  'Ataque de dicionário': 'Força bruta que usa uma lista de senhas comuns ou palavras prováveis, com variações (trocar a por @, somar o ano), em vez de testar todas as combinações.',
  'Password spraying': 'Testar uma mesma senha comum em muitas contas diferentes, com pausas, para ficar abaixo do limite de bloqueio. O sinal está no conjunto: um IP, muitas contas, uma falha cada.',
  'Credential stuffing': 'Testar pares usuário e senha vazados de outro site. Não adivinha nada: só funciona porque as pessoas reutilizam a mesma senha em vários lugares.',
  'Ataque online': 'Tentativas feitas direto no sistema real, como o portal de login. Cada tentativa passa pelo servidor, fica no log e esbarra em bloqueio e limite de tentativas.',
  'Ataque offline': 'Quebra de hashes de senha roubados, feita no computador do atacante. Não há bloqueio nem log, por isso sal e alongamento (bcrypt, Argon2) são essenciais.',
  'Pass-the-hash': 'Ataque, comum em redes Windows, que usa o próprio hash da senha para se autenticar, sem precisar descobrir a senha original.',
  'Bloqueio de conta': 'Travar a conta após um número de senhas erradas para frear a força bruta. Costuma ser temporário e progressivo, porque também pode ser abusado para negar serviço.',
  'MFA fatigue': 'Ataque em que o atacante, já com a senha, dispara dezenas de pedidos de aprovação no celular da vítima até ela aprovar só para parar o incômodo.',
  'Number matching': 'Defesa contra MFA fatigue: para aprovar o login, a pessoa digita no celular o número que aparece na tela de login, o que impede aprovar sem estar entrando.',
  'Passkey / FIDO2': 'Login sem senha baseado em par de chaves guardado no aparelho, no padrão FIDO2. Resiste a phishing: a chave só responde ao site verdadeiro e não há nada para vazar.',
  'Gerenciador de senhas': 'Aplicativo que cria e guarda uma senha longa e única para cada site, eliminando a reutilização que alimenta o credential stuffing.',
  'Viagem impossível': 'Indicador de comprometimento: logins da mesma conta em lugares distantes num intervalo curto demais para a pessoa ter viajado, como São Paulo às 10h e outro continente às 10h20.'
};
