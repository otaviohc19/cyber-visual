/* Cyber Visual — data/cards/siem.js: flashcards dos termos-chave da lição (verso de cada termo). */
window.CARDS = window.CARDS || {};
window.CARDS.siem = {
  'Log': 'Registro de eventos que um sistema grava, como logins, conexões e programas executados. É a base para detectar e investigar incidentes.',
  'Syslog': 'Protocolo e formato padrão para enviar mensagens de log pela rede a um coletor central. Muito usado por firewalls, equipamentos de rede e Linux, sem precisar de agente.',
  'Agente': 'Programa instalado no PC ou servidor que coleta os logs e os envia ao coletor ou SIEM. A alternativa é a coleta sem agente, via syslog ou API.',
  'Normalização': 'Converter logs de fontes diferentes para um formato comum, com campos como data, usuário e IP padronizados, para poder buscar e correlacionar tudo junto.',
  'NTP': 'Network Time Protocol: sincroniza os relógios de todos os sistemas com uma fonte de hora. Sem ele, a linha do tempo de um incidente fica errada.',
  'SIEM': 'Security Information and Event Management: agrega, normaliza, guarda e correlaciona logs de várias fontes, gerando alertas e permitindo buscar tudo num lugar só.',
  'Correlação': 'Juntar eventos de fontes diferentes que, isolados, parecem banais, para revelar um ataque, como falhas de login, processo novo e saída para IP raro no mesmo PC.',
  'Falso positivo': 'Alerta disparado para algo inofensivo, como o scanner de vulnerabilidades da própria empresa. Em excesso, causa fadiga de alertas.',
  'Falso negativo': 'Ataque real que não gera alerta. É o erro mais perigoso, e pode surgir quando as regras são ajustadas de forma apertada demais.',
  'Alert fatigue': 'Fadiga de alertas: excesso de alertas, muitos falsos, faz o analista começar a ignorá-los, e o alerta verdadeiro se perde no ruído.',
  'Ajuste de regras': 'Tuning: refinar as regras de detecção para cortar falsos positivos recorrentes, definir severidades e enriquecer alertas, sem criar falsos negativos.',
  'SOAR': 'Security Orchestration, Automation and Response: recebe alertas e executa playbooks automaticamente em várias ferramentas, como isolar o PC, desativar a conta e bloquear o IP.',
  'Playbook': 'Sequência definida de passos de resposta para um tipo de alerta ou incidente. No SOAR, esses passos são executados de forma automatizada.',
  'NetFlow': 'Registro das conversas da rede: quem falou com quem, por qual porta, por quanto tempo e quantos bytes, sem o conteúdo dos pacotes.',
  'Captura de pacotes': 'Packet capture (pcap): grava o conteúdo completo da comunicação na rede. Mostra tudo, mas ocupa muito espaço, por isso é usada por pouco tempo ou em pontos críticos.',
  'Metadados': 'Dados sobre os dados, como cabeçalhos de e-mail e propriedades de arquivos, que mostram origem, autor e datas sem ser o conteúdo em si.',
  'Retenção': 'Tempo que os logs ficam guardados conforme a política ou a lei, de preferência de forma imutável e com hash, para servirem de evidência.'
};
