/* Cyber Visual — data/cards/segmentacao.js: flashcards dos termos-chave da lição (verso de cada termo). */
window.CARDS = window.CARDS || {};
window.CARDS.segmentacao = {
  'Rede plana': 'Rede sem divisões nem regras internas: todos os aparelhos se alcançam. Qualquer aparelho invadido chega a todos os outros.',
  'Segmentação': 'Dividir a rede em zonas com regras de tráfego entre elas, para reduzir a superfície de ataque e limitar o movimento lateral.',
  'VLAN': 'Virtual LAN: rede lógica separada sobre os mesmos switches. Separa, mas não filtra sozinha: as regras ficam no roteador ou firewall entre as VLANs.',
  'DMZ / screened subnet': 'Zona separada entre a internet e a rede interna para os serviços expostos, como site e proxy reverso. Não deve guardar dados sensíveis nem iniciar conexão com a rede interna.',
  'Zona de confiança': 'Segmento da rede com nível de confiança e regras próprias, como usuários, servidores, IoT ou DMZ. O tráfego entre zonas passa por controles.',
  'Superfície de ataque': 'Conjunto de todos os pontos por onde um atacante pode tentar entrar ou interagir com um sistema. Segmentar e fechar portas reduz essa superfície.',
  'Movimento lateral': 'Avanço do atacante de um aparelho comprometido para outros dentro da rede, como da câmera IP até o banco de dados.',
  'Raio de impacto': 'Até onde o dano de uma invasão consegue se espalhar. A segmentação não impede a invasão, mas reduz esse raio à zona atingida.',
  'Jump server': 'Servidor intermediário (bastion), com MFA e sessões gravadas, que é o único ponto de onde se administra uma zona sensível.',
  'Air gap': 'Isolamento físico total: o sistema não tem nenhuma conexão de rede com o resto. Ainda exige controle de mídias, como pendrives.',
  'Microssegmentação': 'Regras de tráfego por servidor ou carga de trabalho, mesmo dentro da mesma VLAN. Controla o tráfego leste-oeste, geralmente via software (SDN, grupos de segurança).',
  'Tráfego leste-oeste': 'Tráfego que circula dentro da rede, entre servidores. Difere do norte-sul, que entra e sai da rede, e é onde acontece a maior parte do movimento lateral.',
  'SDN': 'Software-Defined Networking: rede controlada por software central, separando controle e encaminhamento. Permite regras que acompanham o servidor, como na microssegmentação.',
  'IoT': 'Internet of Things: aparelhos conectados como câmeras, impressoras, TVs e sensores. Raramente recebem atualização, por isso devem ficar numa zona isolada.',
  'OT / ICS': 'Operational Technology e Industrial Control Systems: sistemas que controlam processos físicos, como linhas de produção. Muitas vezes não podem ser atualizados, então pedem isolamento forte ou air gap.'
};
