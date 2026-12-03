/* Cyber Visual — data/cards/rede.js: flashcards dos termos-chave da lição (verso de cada termo). */
window.CARDS = window.CARDS || {};
window.CARDS.rede = {
  'ARP': 'Address Resolution Protocol: traduz endereço IP em endereço físico (MAC) dentro da rede local, na camada 2. Aceita respostas sem autenticação, até as que não pediu.',
  'ARP poisoning': 'Envio de respostas ARP falsas para associar o IP de outro equipamento, como o roteador, ao MAC do atacante, que passa a receber o tráfego das vítimas.',
  'On-path': 'Ataque em que o atacante fica no meio da conversa e pode ler ou alterar o tráfego. É o nome atual do man-in-the-middle.',
  'DAI': 'Dynamic ARP Inspection: recurso do switch que confere cada resposta ARP com a tabela de qual IP pertence a cada porta e descarta as que não batem.',
  'Port security': 'Recurso do switch que limita quais endereços MAC, e quantos, podem usar cada porta, bloqueando aparelhos desconhecidos.',
  '802.1X': 'Padrão de controle de acesso à rede por porta: o aparelho só entra na rede cabeada ou sem fio depois de se autenticar, geralmente num servidor RADIUS.',
  'Evil twin': 'Ponto de acesso falso que imita o nome da rede Wi-Fi verdadeira para atrair as vítimas e ficar no meio da navegação delas. É um tipo de rogue AP.',
  'Rogue AP': 'Qualquer ponto de acesso sem fio não autorizado ligado ou próximo à rede, até um roteador que um funcionário plugou. O evil twin é o rogue que imita a rede de propósito.',
  'Deauth': 'Ataque que envia quadros de desautenticação forjados para derrubar clientes do Wi-Fi, muitas vezes para forçá-los a reconectar num evil twin. O PMF do WPA3 corta esse truque.',
  'WPA3-Enterprise': 'Modo do WPA3 com 802.1X: cada pessoa entra com a própria credencial e o aparelho valida o certificado do servidor, o que derrota o evil twin.',
  'WIDS': 'Wireless Intrusion Detection System: sistema que monitora o espectro sem fio e alerta sobre rogue APs, evil twins e ataques como deauth.',
  'DNS poisoning': 'Inserir respostas DNS falsas no cache de um resolvedor, que passa a mandar todos os usuários de um nome legítimo para o IP do atacante.',
  'DNSSEC': 'DNS Security Extensions: o dono do domínio assina as respostas DNS e o resolvedor confere a assinatura. Garante integridade e autenticidade, não sigilo.',
  'Domain hijacking': 'Tomada do domínio pela conta no registrador, trocando seu DNS para a internet inteira. Defesas: bloqueio de transferência e MFA no registrador.',
  'DDoS amplificado': 'Negação de serviço distribuída em que pedidos pequenos, com o IP da vítima falsificado, fazem servidores abertos (DNS, NTP, memcached) mandarem respostas muito maiores à vítima.',
  'Anti-spoofing': 'Filtragem que descarta pacotes com endereço de origem falsificado, por exemplo um IP que não pertence à rede de onde veio. Impede a reflexão usada no DDoS amplificado.'
};
