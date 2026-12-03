/* Cyber Visual — data/cards/redes.js: flashcards dos termos-chave da lição (verso de cada termo). */
window.CARDS = window.CARDS || {};
window.CARDS.redes = {
  'Modelo OSI': 'Modelo de referência com 7 camadas: física, enlace, rede, transporte, sessão, apresentação e aplicação. Serve para estudar e localizar problemas e ataques.',
  'TCP/IP': 'Pilha de protocolos que a internet usa de fato, com 4 camadas: acesso à rede, internet, transporte e aplicação.',
  'Camada 2': 'Enlace de dados: entrega dentro da rede local usando endereço MAC, em quadros. É onde trabalha o switch e onde acontece o ARP spoofing.',
  'Camada 3': 'Rede: endereçamento IP e roteamento entre redes, em pacotes. É onde trabalha o roteador e onde acontece o IP spoofing.',
  'Camada 4': 'Transporte: TCP e UDP, com portas que identificam o programa, em segmentos. Firewall com estado atua aqui; o SYN flood ataca esta camada.',
  'Camada 7': 'Aplicação: protocolos usados pelos programas, como HTTP, DNS e SMTP. WAF e firewall de nova geração atuam aqui; SQL injection e DNS spoofing também.',
  'MAC': 'Media Access Control: endereço de 48 bits gravado na placa de rede. Só vale dentro da rede local (camada 2).',
  'IPv4': 'Endereço IP de 32 bits, escrito em quatro números de 0 a 255, como 192.168.1.20. Identifica o aparelho e permite atravessar redes (camada 3).',
  'IPv6': 'Endereço IP de 128 bits, escrito em hexadecimal, como 2001:db8::20. Resolve a falta de endereços do IPv4.',
  'IP privado': 'Endereço IPv4 reservado para redes internas, que não é roteado na internet: 10.0.0.0/8, 172.16.0.0/12 e 192.168.0.0/16. Sai para a internet via NAT.',
  'NAT': 'Network Address Translation: o roteador troca o IP privado dos aparelhos internos pelo IP público da empresa ao sair para a internet.',
  'Porta': 'Número que identifica o programa ou serviço dentro do aparelho (camada 4), como 443 para HTTPS, 22 para SSH e 53 para DNS.',
  'TCP': 'Transmission Control Protocol: protocolo de transporte com conexão, que garante entrega e ordem e reenvia o que se perde. Abre a conexão com o handshake de três vias.',
  'UDP': 'User Datagram Protocol: protocolo de transporte sem conexão e sem confirmação, mais leve e rápido. Usado em DNS, voz e vídeo.',
  'Handshake': 'Abertura de uma conexão TCP em três passos: SYN ("posso falar?"), SYN-ACK ("pode") e ACK ("combinado"). Só depois disso os dados trafegam.',
  'DHCP': 'Dynamic Host Configuration Protocol: entrega automaticamente IP, máscara, gateway e DNS ao aparelho, em quatro etapas: Discover, Offer, Request e Ack.',
  'DNS': 'Domain Name System: traduz nomes como loja.aurora-tech.com em endereços IP. Alvo de envenenamento e DNS spoofing, que devolvem o IP errado.',
  'ARP': 'Address Resolution Protocol: descobre qual endereço MAC corresponde a um IPv4 na rede local. No IPv6, esse papel é do NDP.',
  'Encapsulamento': 'Cada camada embrulha o dado com o próprio cabeçalho: o pedido vira segmento (portas), pacote (IPs), quadro (MACs) e bits no meio físico.',
  'ARP spoofing': 'Ataque de camada 2 em que o atacante responde ao ARP com o próprio MAC, se passa pelo roteador e fica no meio da conversa (on-path). Defesa: inspeção de ARP.',
  'SYN flood': 'Ataque de negação de serviço na camada 4: envia milhares de SYN e nunca completa o handshake, esgotando a fila de conexões do servidor. Defesa: SYN cookies.',
  'WPA3': 'Wi-Fi Protected Access 3: padrão atual de segurança do Wi-Fi, mais forte que WPA2 contra quebra de senha. Redes abertas e WEP não devem ser usadas.',
  'IoT': 'Internet of Things (internet das coisas): câmeras, impressoras, sensores e outros aparelhos conectados, muitas vezes com senha padrão e pouca atualização. Ficam em rede separada.',
  'ICS / SCADA': 'Industrial Control Systems e Supervisory Control and Data Acquisition: sistemas que controlam máquinas e processos físicos. Muitas vezes não podem parar para patch, então ficam isolados.',
  'Sistema embarcado': 'Computador dedicado a uma função, dentro de um aparelho como câmera, roteador ou sensor. Costuma ter firmware raramente atualizado e recursos limitados.'
};
