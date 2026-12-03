/* Cyber Visual — data/cards/web.js: flashcards dos termos-chave da lição (verso de cada termo). */
window.CARDS = window.CARDS || {};
window.CARDS.web = {
  'SQL injection': 'Ataque em que o texto digitado pelo usuário vira parte do comando SQL executado no banco, permitindo, por exemplo, pular a checagem de senha ou ler outras tabelas.',
  'Consulta parametrizada': 'Consulta (prepared statement) que envia o comando com espaços reservados e o dado do usuário à parte, sempre tratado como valor. É a defesa principal contra SQL injection.',
  'Validação de entrada': 'Conferir se o dado recebido tem o formato esperado (tipo, tamanho, caracteres permitidos) antes de usá-lo. Ajuda contra injeção, mas não substitui a consulta parametrizada.',
  'XSS': 'Cross-Site Scripting: script injetado num site que roda no navegador de outro usuário. Pode ser armazenado, refletido ou baseado em DOM. Defesa principal: escapar a saída.',
  'CSP': 'Content Security Policy: cabeçalho HTTP que diz ao navegador de quais origens ele pode carregar e executar scripts, limitando o estrago de um XSS.',
  'Cookie HttpOnly': 'Marca no cookie que impede scripts da página de lê-lo. Protege o cookie de sessão contra roubo por XSS.',
  'Directory traversal': 'Ataque que usa ../ no caminho de um arquivo para sair da pasta permitida e ler arquivos do sistema. Defesa: lista de arquivos permitidos ou ID, nunca o nome vindo do usuário.',
  'CSRF': 'Cross-Site Request Forgery: um site malicioso faz o navegador da vítima, ainda logada, enviar um pedido usando a sessão dela. Defesas: token anti-CSRF e cookie SameSite.',
  'SSRF': 'Server-Side Request Forgery: o atacante faz o servidor buscar um endereço que ele escolhe, geralmente interno. Difere do CSRF porque quem é enganado é o servidor, não o navegador.',
  'Buffer overflow': 'Escrever mais dados do que um espaço de memória comporta, sobrescrevendo a memória vizinha. Pode travar o programa ou permitir executar código do atacante.',
  'Race condition': 'Falha que depende da ordem ou do tempo entre operações simultâneas. O caso clássico é o TOCTOU: o sistema verifica algo e, antes de usar, o estado muda.',
  'WAF': 'Web Application Firewall: filtro na frente da aplicação web que bloqueia padrões de ataque como injeção e XSS. Funciona como controle compensatório: segura o ataque, mas não corrige o código.',
  'SAST': 'Static Application Security Testing: análise do código-fonte sem executá-lo, em busca de vulnerabilidades, geralmente a cada commit.',
  'DAST': 'Dynamic Application Security Testing: teste da aplicação em execução, atacando-a de fora como um invasor faria, sem olhar o código-fonte.',
  'OWASP Top 10': 'Lista de referência da OWASP com os dez riscos mais críticos em aplicações web. Na edição 2025, injeção é A05 e falhas na cadeia de suprimentos de software ganharam categoria própria.',
  'Segredo hardcoded': 'Senha, chave de API ou token escrito direto no código. Vaza junto com o repositório; o certo é guardá-lo num cofre de segredos.',
  'Varredura de segredos': 'Verificação automática de repositórios e commits em busca de senhas, chaves e tokens deixados no código, para revogá-los e removê-los antes que sejam explorados.',
  'Assinatura de código': 'Assinatura digital aplicada a um software ou pacote que prova quem o publicou e que ele não foi alterado depois disso.'
};
