/* Cyber Visual — data/cards/nuvem.js: flashcards dos termos-chave da lição (verso de cada termo). */
window.CARDS = window.CARDS || {};
window.CARDS.nuvem = {
  'Plano de controle': 'Na nuvem, a API que cria, altera e apaga recursos e permissões (criar VM, mudar uma política, desligar um log). É o caminho de quem administra, e de quem rouba uma credencial de administrador.',
  'Plano de dados': 'Na nuvem, o uso do recurso em si: ler um objeto do bucket, acessar o site na VM, consultar o banco. Um bucket público é exposto pelo plano de dados, sem passar pela administração.',
  'Política de IAM': 'Documento que diz quais ações uma identidade pode executar em quais recursos, e sob quais condições. Sem política, nada é permitido; o menor privilégio é escrever só o necessário.',
  'Negação explícita': 'Regra “Deny” numa política de IAM. Ela vence qualquer “Allow”, venha de onde vier, e é usada para impor limites que ninguém pode contornar, como proibir desligar os logs.',
  'Conta raiz': 'A identidade dona da conta de nuvem, com poder total. Deve ter MFA forte, nenhuma chave de acesso, e só ser usada em tarefas que exigem ela, nunca no dia a dia.',
  'Chave de acesso': 'Par de identificador e segredo usado por scripts e programas para chamar a API da nuvem em nome de um usuário. Na AWS, as de longa duração começam com AKIA. Não pede MFA e não expira: se vazar, o atacante age como o dono.',
  'Função (role)': 'Identidade de IAM sem senha nem chave fixa, assumida por quem tem permissão (pessoa, VM, pipeline). Quem assume recebe credenciais temporárias com as permissões da função.',
  'Credenciais temporárias': 'Chaves emitidas ao assumir uma função, com prazo curto (por exemplo, 1 hora). Na AWS começam com ASIA e vêm com um token de sessão. Se vazarem, param de funcionar sozinhas.',
  'Federação de cargas de trabalho': 'Um sistema de fora, como um pipeline de CI, prova quem é com um token OIDC emitido por ele mesmo e troca esse token por credenciais temporárias da nuvem. Elimina segredos guardados no pipeline.',
  'Cofre de segredos': 'Serviço que guarda senhas, chaves e tokens cifrados, controla quem lê cada um, registra o acesso e faz rotação automática. Exemplos: AWS Secrets Manager, Azure Key Vault, HashiCorp Vault.',
  'Política de bucket': 'Política presa ao próprio bucket de armazenamento, que diz quem pode ler ou gravar nele. “Principal: *” significa qualquer pessoa na internet, sem autenticação.',
  'Bloqueio de acesso público': 'Configuração do armazenamento de objetos (por bucket ou para a conta inteira) que impede políticas e ACLs públicas de terem efeito. Evita o erro mais comum de vazamento em nuvem.',
  'URL pré-assinada': 'Link para um objeto que carrega uma assinatura feita com a credencial de quem o gerou e um prazo de validade. Permite compartilhar um arquivo com alguém de fora sem deixar o bucket público.',
  'KMS': 'Key Management Service: serviço da nuvem que cria, guarda e controla o uso de chaves de criptografia, com as chaves mestras protegidas em HSMs e cada uso registrado. No Azure, o equivalente é o Key Vault.',
  'Criptografia de envelope': 'O dado é cifrado com uma chave de dados, e a chave de dados é cifrada pela chave mestra do KMS e guardada junto. A chave mestra nunca sai do KMS, e trocar a chave mestra não exige recifrar todos os dados.',
  'Chave gerenciada pelo cliente': 'Chave do KMS criada e controlada pela empresa, com política própria, rotação e registro de uso. Ler um dado cifrado com ela exige permissão no recurso e permissão de usar a chave.',
  'BYOK': 'Bring Your Own Key: a empresa gera o material da chave fora da nuvem (por exemplo, no próprio HSM) e o importa para o KMS. Dá mais controle sobre a origem e a revogação da chave.',
  'Cripto-shredding': 'Tornar dados ilegíveis para sempre apagando a chave que os cifra, em vez de apagar cada cópia. Útil para descarte na nuvem, onde não dá para destruir os discos.',
  'Trilha de auditoria': 'Registro das chamadas à API da nuvem: quem, o quê, quando, de onde e com qual credencial. Exemplos: AWS CloudTrail e Azure Activity Log. Deve ir para uma conta separada, e desligá-la deve gerar alerta.',
  'Shadow IT': 'Uso de aplicativos e serviços de nuvem sem aprovação da TI, como um drive pessoal para arquivos da empresa. O CASB descobre e controla esse uso.',
  'Guardrail': 'Regra aplicada a todas as contas de uma organização na nuvem, que nem o administrador de uma conta consegue contornar. Exemplos: proibir regiões não usadas e impedir que a trilha de auditoria seja desligada.',
  'Zona de disponibilidade': 'Um ou mais datacenters isolados dentro de uma região, com energia, refrigeração e rede próprias. Rodar em várias zonas protege contra a queda de um datacenter.',
  'Região': 'Área geográfica do provedor, como São Paulo, formada por várias zonas de disponibilidade. Replicar para outra região protege contra a perda da região inteira; a escolha também depende da lei sobre onde os dados podem ficar.'
};
