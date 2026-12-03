/* Cyber Visual — data/cards/analise.js: flashcards dos termos-chave da lição (verso de cada termo). */
window.CARDS = window.CARDS || {};
window.CARDS.analise = {
  'Triagem': 'Primeira análise de um alerta para decidir, com dados e rápido: é real ou falso positivo, qual o tamanho e qual a urgência. Só depois vem a resposta completa.',
  'Falso positivo': 'Alerta disparado para algo inofensivo, como a TI trabalhando cedo. A triagem existe para separá-lo do alerta verdadeiro.',
  'Evento 4624': 'Evento de segurança do Windows que registra logon com sucesso. Sozinho é rotina; depois de muitos 4625, sugere senha descoberta.',
  'Evento 4625': 'Evento de segurança do Windows que registra falha de logon. Muitos contra várias contas indicam password spraying; muitos contra uma conta, força bruta.',
  'Evento 4688': 'Evento de segurança do Windows que registra a criação de um processo, mostrando qual programa iniciou qual, como um PowerShell aberto pelo Word.',
  'Evento 7045': 'Evento do log de sistema do Windows que registra a instalação de um novo serviço, técnica comum de persistência de malware.',
  'auth.log': 'Arquivo /var/log/auth.log do Linux (Debian e Ubuntu) que registra autenticações, como logins SSH e uso de sudo. Em distribuições Red Hat, o equivalente é /var/log/secure.',
  'grep': 'Comando de Linux que procura linhas de texto que casam com um padrão, inclusive regex. Usado para filtrar logs grandes em segundos.',
  'Regex': 'Expressão regular: linguagem para descrever padrões de texto, como UNION|SELECT, usada no grep e em scripts para achar ataques, IPs e hashes em logs.',
  'jq': 'Ferramenta de linha de comando para ler e filtrar dados em JSON, como exportações do SIEM, extraindo só os campos úteis.',
  'Cabeçalho de e-mail': 'Parte da mensagem, escondida pelo leitor comum, que registra o caminho e as verificações do e-mail: Received, Return-Path, Reply-To e Authentication-Results. Revela remetentes falsificados.',
  'Received': 'Campo do cabeçalho que cada servidor de e-mail acrescenta ao repassar a mensagem. Lido de baixo para cima, mostra o caminho desde o servidor de origem.',
  'Return-Path': 'Campo do cabeçalho com o endereço do remetente do envelope, para onde vão as devoluções. Um domínio diferente do From pode indicar fraude.',
  'Authentication-Results': 'Campo que o servidor de destino acrescenta ao cabeçalho com o resultado das verificações SPF, DKIM e DMARC. Vale mais que o From, que qualquer um escreve.',
  'Wireshark': 'Analisador de pacotes com interface gráfica que captura ou abre arquivos pcap e mostra cada protocolo em detalhe, com filtros para achar o tráfego suspeito.',
  'tcpdump': 'Ferramenta de linha de comando para capturar e exibir pacotes de rede, gerando arquivos pcap. Comum em servidores, sem interface gráfica.',
  'Filtro de exibição': 'Display filter: filtro do Wireshark, como ip.addr == 203.0.113.50 ou dns, que mostra só os pacotes de interesse de uma captura. Diferente do filtro de captura, não descarta nada.',
  'Beaconing': 'Contato do malware com o servidor de comando e controle (C2) em intervalos regulares, como a cada 60 segundos. A regularidade de máquina denuncia a infecção.',
  'Túnel DNS': 'Uso de consultas DNS para esconder dados ou comandos nos nomes, gerando subdomínios longos e aleatórios sob um mesmo domínio. Serve para exfiltração e C2.',
  'Hash': 'Valor de tamanho fixo calculado do arquivo, como SHA-256, que funciona como sua identidade. Usado para consultar reputação e provar que o arquivo não mudou.',
  'strings': 'Ferramenta que extrai o texto legível de um binário, revelando sem executá-lo pistas como domínios de C2, caminhos de registro e mensagens.',
  'Sandbox': 'Ambiente isolado e descartável onde um arquivo suspeito é executado para observar o comportamento (processos, rede, persistência) sem risco para a rede real.',
  'Script': 'Pequeno programa, em Python, PowerShell ou bash, que automatiza tarefas repetitivas, como extrair IPs, domínios e hashes de logs.',
  'SOAR': 'Security Orchestration, Automation and Response: executa playbooks que aplicam ações em várias ferramentas, como bloquear IP e isolar o PC, com o analista revisando as decisões.'
};
