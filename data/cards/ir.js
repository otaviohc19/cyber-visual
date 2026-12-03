/* Cyber Visual — data/cards/ir.js: flashcards dos termos-chave da lição (verso de cada termo). */
window.CARDS = window.CARDS || {};
window.CARDS.ir = {
  'CSIRT': 'Computer Security Incident Response Team: equipe responsável por responder a incidentes de segurança, com papéis, contatos e autoridade definidos no plano.',
  'Plano de resposta': 'Documento preparado antes do incidente que define equipe, quem decide, contatos, ferramentas, critérios de gravidade e comunicação. Precisa ser testado.',
  'Tabletop': 'Exercício de discussão em mesa: a equipe percorre um cenário hipotético e diz o que faria, sem mexer nos sistemas. Revela falhas do plano.',
  'IoC': 'Indicator of Compromise: evidência técnica de que houve invasão, como IPs, domínios, nomes de arquivo e hashes. Usado para caçar o mesmo ataque em outros sistemas.',
  'Linha do tempo': 'Reconstrução em ordem cronológica dos eventos do incidente, mostrando desde quando o atacante estava presente e o que fez. Depende de relógios sincronizados.',
  'Threat hunting': 'Busca proativa por ameaças que não geraram alerta, partindo de hipóteses ou IoCs, como procurar os sinais do ataque em todos os outros servidores.',
  'Contenção': 'Fase que limita o estrago e impede o avanço do atacante, como isolar o servidor da rede sem desligá-lo, preservando a memória como evidência.',
  'Ordem de volatilidade': 'Ordem de coleta de evidências do mais volátil ao menos: cache e registradores, memória RAM, arquivos temporários, disco, logs remotos e backups.',
  'Imagem forense': 'Cópia bit a bit de um disco ou da memória, com hash para provar que é idêntica ao original. A análise é feita na cópia, nunca no original.',
  'Cadeia de custódia': 'Registro de quem coletou cada evidência, quando, como, onde está guardada e quem a manuseou. Sem ela, a prova pode ser contestada na Justiça.',
  'Legal hold': 'Ordem para preservar todos os dados ligados a um caso ou processo, suspendendo apagamentos e rotinas de descarte.',
  'Erradicação': 'Fase que remove o atacante de vez e fecha a porta de entrada: reconstruir sistemas, remover persistência, trocar credenciais e corrigir a vulnerabilidade.',
  'Recuperação': 'Fase que devolve os sistemas à operação normal, com dados conferidos contra backup limpo e monitoração reforçada para confirmar que o atacante não voltou.',
  'Causa raiz': 'Motivo de fundo que permitiu o incidente, não só o sintoma. Exemplo: o plugin estava desatualizado porque não havia inventário nem rotina de atualização.',
  'Lições aprendidas': 'Última fase: reunião sem culpados para avaliar o que funcionou e o que falhou, gerando ações com dono e prazo e atualizando o plano.',
  'ANPD / LGPD': 'A LGPD (Lei Geral de Proteção de Dados) exige comunicar à ANPD (Autoridade Nacional de Proteção de Dados) e aos titulares incidentes que possam causar risco ou dano relevante.',
  'Cyber Kill Chain': 'Modelo da Lockheed Martin que divide um ataque em sete etapas: reconhecimento, armamento, entrega, exploração, instalação, comando e controle, e ações no objetivo.',
  'Diamond Model': 'Modelo de análise de intrusão que descreve cada evento por quatro elementos ligados: adversário, capacidade, infraestrutura e vítima.',
  'MITRE ATT&CK': 'Base de conhecimento pública das táticas (objetivos) e técnicas (como fazem) usadas por atacantes reais. Serve para mapear ataques, detecções e lacunas.',
  'Negociação': 'Contato com o criminoso num ransomware, decidido pela direção com jurídico, seguradora e polícia. Pagar não garante receber a chave nem que os dados sejam apagados.',
  'E-discovery': 'Processo de identificar, preservar, coletar e entregar informações eletrônicas, como e-mails e arquivos, pedidas num processo judicial ou investigação.',
  'Relatório pós-incidente (PIR)': 'Post-Incident Report: documento final que registra o que aconteceu, a linha do tempo, a causa raiz, o impacto e as ações de melhoria com dono e prazo.'
};
