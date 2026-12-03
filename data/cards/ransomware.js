/* Cyber Visual — data/cards/ransomware.js: flashcards dos termos-chave da lição (verso de cada termo). */
window.CARDS = window.CARDS || {};
window.CARDS.ransomware = {
  'Phishing': 'Mensagem falsa, em geral por e-mail, que se passa por alguém confiável para fazer a vítima clicar, abrir um anexo ou entregar dados. Porta de entrada comum do ransomware.',
  'C2': 'Command and Control (comando e controle): canal que o malware abre de dentro para fora até o atacante, para receber ordens. Muitas vezes se disfarça de HTTPS na porta 443.',
  'Movimento lateral': 'Avanço do atacante de uma máquina comprometida para outras na mesma rede, em geral com credenciais roubadas, como o salto do PC da Ana para o AD e os servidores.',
  'Menor privilégio': 'Princípio de dar a cada conta só o acesso mínimo necessário para a tarefa. Ex.: o técnico usa conta comum no dia a dia e conta admin só em estação de administração.',
  'SPF / DKIM / DMARC': 'Autenticação de e-mail: SPF (Sender Policy Framework) lista quem pode enviar pelo domínio; DKIM (DomainKeys Identified Mail) assina a mensagem; DMARC diz o que fazer quando falham: none, quarantine ou reject.',
  'BIMI': 'Brand Indicators for Message Identification: registro DNS que faz clientes de e-mail compatíveis mostrarem o logotipo da marca, só para domínios com DMARC em quarantine ou reject.',
  'Sandbox': 'Ambiente isolado onde um arquivo suspeito é executado e observado antes de chegar ao usuário. Se ele se comportar como malware, é barrado sem afetar a rede real.',
  'EDR': 'Endpoint Detection and Response: agente no computador que detecta comportamento malicioso, mesmo de malware novo, e responde, por exemplo isolando a máquina da rede.',
  'SIEM': 'Security Information and Event Management: reúne e correlaciona os logs de todas as máquinas num lugar só e gera alertas para o SOC.',
  'MFA': 'Multi-Factor Authentication (autenticação multifator): exige dois ou mais fatores de tipos diferentes, como senha e código no celular. Com MFA, a senha roubada sozinha não abre nada.',
  'Segmentação': 'Divisão da rede em partes separadas, com firewall interno ou VLANs entre elas, como escritório e servidores. Dificulta o movimento lateral.',
  'Backup 3-2-1': 'Regra de backup: três cópias dos dados, em dois tipos de mídia diferentes, sendo uma fora da empresa (offsite).',
  'Imutabilidade': 'Propriedade de um backup que não pode ser apagado nem alterado por um período definido, nem por um administrador. Assim o ransomware não consegue cifrar a cópia.',
  'RPO / RTO': 'RPO (Recovery Point Objective): quanto dado se aceita perder, medido em tempo desde o último backup. RTO (Recovery Time Objective): em quanto tempo o serviço precisa voltar.'
};
