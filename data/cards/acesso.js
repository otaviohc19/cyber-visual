/* Cyber Visual — data/cards/acesso.js: flashcards dos termos-chave da lição (verso de cada termo). */
window.CARDS = window.CARDS || {};
window.CARDS.acesso = {
  'Sujeito': 'Quem pede o acesso: uma pessoa, um processo ou um programa que quer agir sobre um objeto.',
  'Objeto': 'Recurso que está sendo acessado, como um arquivo, uma pasta, um banco de dados ou um sistema.',
  'ACL': 'Access Control List: lista ligada a um objeto que diz quais sujeitos podem fazer quais ações nele, como ler, escrever ou apagar.',
  'DAC': 'Discretionary Access Control: o dono do recurso decide quem pode acessá-lo, como numa pasta compartilhada. Flexível, mas depende do bom senso de cada dono.',
  'MAC': 'Mandatory Access Control: o sistema decide comparando o rótulo de classificação do objeto com a habilitação do sujeito. Nem o dono pode abrir exceções.',
  'RBAC': 'Role-Based Access Control: permissões atribuídas a cargos ou grupos, e as pessoas herdam as do seu papel. É o modelo mais comum em empresas.',
  'ABAC': 'Attribute-Based Access Control: a decisão combina atributos do sujeito, do objeto e do contexto, como departamento, aparelho, local, horário e classificação do arquivo.',
  'Baseado em regras': 'Modelo em que regras fixas definidas pelo administrador valem para todos, como restrição de horário ou ACL de firewall, independentemente de quem seja a pessoa.',
  'Restrição de horário': 'Regra que só permite o acesso dentro de uma janela de horário, como das 7h às 20h. Exemplo típico do controle baseado em regras.',
  'Menor privilégio': 'Cada pessoa ou programa recebe só o acesso necessário para o trabalho, e só pelo tempo necessário. Limita o estrago de malware, erro ou abuso.',
  'Separação de funções': 'Dividir uma tarefa crítica entre pessoas diferentes, como cadastrar fornecedor e aprovar pagamento, para que uma fraude exija conluio.',
  'Permission creep': 'Acúmulo de privilégios: a pessoa muda de função ou entra em projetos e mantém os acessos antigos. Combate-se com revisão de acesso periódica.',
  'Revisão de acesso': 'Verificação periódica em que os gestores confirmam ou removem cada acesso de suas áreas, corrigindo acúmulos e sobras.',
  'Conta órfã': 'Conta que continua ativa depois que o dono saiu da empresa. Ninguém percebe quando é usada, por isso deve ser desativada no desligamento.',
  'Conta de serviço': 'Conta usada por um programa ou serviço, não por uma pessoa, como a que gera relatórios. Deve ter só o mínimo necessário e um responsável definido.',
  'Acesso de emergência': 'Procedimento para obter acesso privilegiado quando o login normal falha, usando uma conta reservada guardada em cofre, com alerta a cada uso.',
  'Break glass': 'Nome da conta ou procedimento de acesso de emergência: fica lacrada em cofre, cada uso gera alerta e revisão, e a senha é trocada depois.',
  'Just-in-time': 'Privilégio concedido na hora em que é necessário e que expira sozinho, em vez de ficar permanente na conta.'
};
