/* Cyber Visual — data/cards/firewall.js: flashcards dos termos-chave da lição (verso de cada termo). */
window.CARDS = window.CARDS || {};
window.CARDS.firewall = {
  'ACL': 'Access Control List: lista de regras que permite ou nega tráfego por origem, destino, protocolo e porta. É lida de cima para baixo e vale a primeira regra que casar.',
  'Negação implícita': 'Regra final de uma ACL que bloqueia tudo o que não foi liberado explicitamente antes. Se nenhuma regra permitiu, o tráfego é negado.',
  'Stateless': 'Firewall que avalia cada pacote sozinho, só por IP e porta (camadas 3 e 4), sem lembrar conexões. Por isso precisa de regras extras para deixar as respostas voltarem.',
  'Stateful': 'Firewall que mantém uma tabela de estados das conexões: a resposta a uma conexão aberta de dentro entra sozinha, e pacotes não solicitados são descartados.',
  'NGFW': 'Next-Generation Firewall: firewall que enxerga a camada 7, identificando aplicação, usuário e URL, com reputação de endereços, IPS e inspeção TLS, além de IP e porta.',
  'UTM': 'Unified Threat Management: um único equipamento que reúne firewall, IPS, antivírus de rede, filtro de conteúdo e outros recursos. Simplifica a gestão, mas concentra o ponto de falha.',
  'WAF': 'Web Application Firewall: protege aplicações web analisando requisições HTTP/HTTPS e bloqueando ataques como injeção de SQL e XSS. Costuma ficar no proxy reverso, na frente dos servidores.',
  'Inspeção TLS': 'Decifrar o tráfego TLS no firewall ou proxy, examinar o conteúdo e cifrar de novo, para ver ameaças escondidas na criptografia. Exige cuidado com privacidade e com a lei.',
  'IDS': 'Intrusion Detection System: recebe uma cópia do tráfego, fora do caminho, e só detecta e alerta. Não impede o ataque, ao contrário do IPS.',
  'IPS': 'Intrusion Prevention System: fica em linha, com todo o tráfego passando por ele, e descarta na hora o que casa com ataques. Um falso positivo bloqueia tráfego legítimo.',
  'Assinatura': 'Detecção por padrões de ataques já conhecidos, como o texto UNION SELECT. Gera poucos falsos positivos, mas não reconhece ataques novos sem assinatura.',
  'Anomalia': 'Detecção por desvio do comportamento normal (baseline), como um servidor enviando 40 vezes mais dados que o costume. Pode achar ataques novos, mas gera mais falsos positivos.',
  'Falso positivo': 'Alerta disparado para algo inofensivo. O oposto, falso negativo, é um ataque real sem alerta, o erro mais perigoso.',
  'SPAN / TAP': 'Formas de entregar uma cópia do tráfego a um sensor como o IDS. SPAN é uma porta espelhada configurada no switch; TAP é um dispositivo físico inserido no cabo.',
  'Fail-open / fail-closed': 'Comportamento quando o equipamento falha. Fail-open deixa o tráfego passar sem inspeção (prioriza disponibilidade); fail-closed bloqueia tudo (prioriza segurança).',
  'Proxy de saída': 'Forward proxy: intermediário por onde os usuários acessam a internet. Filtra por URL e categoria, registra acessos, faz cache e esconde os endereços internos.',
  'Proxy reverso': 'Intermediário na frente dos servidores que recebe os visitantes da internet, esconde os servidores internos, centraliza o TLS, aplica WAF e balanceia a carga.'
};
