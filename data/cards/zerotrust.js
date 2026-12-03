/* Cyber Visual — data/cards/zerotrust.js: flashcards dos termos-chave da lição (verso de cada termo). */
window.CARDS = window.CARDS || {};
window.CARDS.zerotrust = {
  'IaaS': 'Infrastructure as a Service: aluga-se a infraestrutura, como máquinas virtuais, rede e armazenamento. O cliente cuida do sistema operacional, dos patches, das aplicações e dos dados.',
  'PaaS': 'Platform as a Service: plataforma pronta para rodar seu código, como um banco gerenciado. O provedor cuida do sistema e do motor; o cliente, do aplicativo e dos dados.',
  'SaaS': 'Software as a Service: programa pronto usado pela internet, como o e-mail. O provedor cuida de quase tudo; o cliente continua responsável pelas contas, acessos e dados.',
  'Responsabilidade compartilhada': 'Divisão de deveres na nuvem: o provedor protege a nuvem (prédios, hardware, rede, virtualização) e o cliente protege o que coloca nela (configuração, identidades e dados).',
  'Erro de configuração': 'Ajuste errado feito pelo cliente, como deixar um bucket público. É a causa mais comum de vazamento em nuvem e é responsabilidade do cliente, não do provedor.',
  'IaC': 'Infrastructure as Code: criar a infraestrutura a partir de arquivos de código revisados e versionados, em vez de cliques no console. Evita erros de configuração e garante ambientes repetíveis.',
  'CSPM': 'Cloud Security Posture Management: ferramenta que vigia continuamente as contas de nuvem e avisa sobre configurações erradas, como recursos públicos, sem criptografia ou com permissões largas demais.',
  'CASB': 'Cloud Access Security Broker: fica entre usuários e serviços de nuvem, mostrando quais SaaS são usados (inclusive shadow IT) e aplicando políticas de segurança, como DLP e controle de acesso.',
  'Confiança implícita': 'Tratar como confiável quem já está dentro da rede, por exemplo conectado à VPN. É o modelo castelo e fosso que o zero trust abandona.',
  'Zero trust': 'Modelo em que nenhum acesso é confiável por estar dentro da rede. Cada pedido é verificado explicitamente, com menor privilégio por sessão, assumindo que já houve violação.',
  'Identidade adaptativa': 'Controle em que a exigência de verificação muda com o risco do contexto, como local, aparelho e comportamento. Um acesso arriscado pode pedir MFA extra ou ser negado.',
  'Policy Engine': 'Policy Engine (PE): componente do plano de controle do zero trust que decide se um pedido de acesso é aceito, avaliando identidade, aparelho, risco e políticas.',
  'Policy Administrator': 'Policy Administrator (PA): componente do plano de controle que transforma a decisão do Policy Engine em comandos e manda o PEP abrir ou fechar a sessão.',
  'Policy Enforcement Point': 'Policy Enforcement Point (PEP): componente do plano de dados, no caminho entre sujeito e recurso, que abre ou fecha a conexão. Não decide, só aplica a ordem do PA.',
  'ZTNA': 'Zero Trust Network Access: libera só aplicações específicas depois de verificar identidade e aparelho, em vez da rede inteira como na VPN tradicional. Reduz o movimento lateral.',
  'SASE': 'Secure Access Service Edge: entrega rede e segurança juntas a partir da nuvem (SD-WAN, ZTNA, filtro web, CASB, firewall), perto de onde cada usuário está.',
  'Nuvem pública': 'Infraestrutura de um provedor compartilhada por muitos clientes, acessada pela internet e paga conforme o uso.',
  'Nuvem privada': 'Nuvem usada por uma única organização, no datacenter próprio ou de um provedor dedicado. Dá mais controle, mas a empresa arca com mais custo e gestão.',
  'Nuvem híbrida': 'Combinação integrada de nuvem pública e privada (ou datacenter próprio), com dados e aplicações circulando entre elas.',
  'Nuvem comunitária': 'Nuvem compartilhada por organizações de um mesmo setor, com requisitos parecidos de segurança e conformidade, dividindo custos.',
  'Multicloud': 'Uso de serviços de mais de um provedor de nuvem pública ao mesmo tempo. Evita dependência de um só fornecedor, mas aumenta a complexidade de configuração.',
  'Serverless': 'Modelo em que o código roda em funções sob demanda e o provedor administra todos os servidores. O cliente cuida do código, das permissões e dos dados.',
  'Microsserviços': 'Arquitetura em que a aplicação é dividida em serviços pequenos e independentes que se comunicam por APIs. Cada um pode ser atualizado e escalado separadamente.',
  'Soberania de dados': 'Princípio de que os dados ficam sujeitos às leis do país onde estão armazenados. Influencia a escolha da região da nuvem.',
  'SSE': 'Security Service Edge: a parte de segurança do SASE, sem a parte de rede (SD-WAN). Reúne serviços como ZTNA, filtro web (SWG) e CASB entregues pela nuvem.'
};
