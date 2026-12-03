/* Cyber Visual — data/cards/purview.js: flashcards dos termos-chave da lição (verso de cada termo). */
window.CARDS = window.CARDS || {};
window.CARDS.purview = {
  'Service Trust Portal': 'Site da Microsoft com relatórios de auditoria independentes, certificações (como ISO 27001 e SOC) e documentos de conformidade que comprovam a parte dela na responsabilidade compartilhada.',
  'Princípios de privacidade': 'Compromissos da Microsoft com os dados dos clientes, em quatro áreas: você controla seus dados, sabe onde ficam e como são usados, eles são protegidos em repouso e em trânsito, e a Microsoft os defende.',
  'Portal do Microsoft Purview': 'Console web onde ficam as soluções de governança, proteção de dados e conformidade da Microsoft, como Compliance Manager, DLP e eDiscovery.',
  'Compliance Manager': 'Ferramenta do Purview que transforma regulamentos em avaliações com ações de melhoria e calcula a pontuação de conformidade.',
  'Ação de melhoria': 'Tarefa recomendada pelo Compliance Manager para cumprir um requisito, como ativar MFA ou criar política de DLP, com instruções e pontos.',
  'Pontuação de conformidade': 'Medida do progresso nas ações de melhoria, somando as cumpridas pela Microsoft e pela empresa. Não é certificado de conformidade com a lei.',
  'Tipo de informação confidencial': 'Padrão que identifica dados sensíveis, como CPF ou número de cartão, por expressão regular, função de validação e palavras próximas.',
  'Classificador treinável': 'Classificador de aprendizado de máquina que reconhece tipos de documento pelo conteúdo, como contratos ou currículos, em vez de padrões fixos.',
  'Content explorer': 'Mostra quais itens têm dados confidenciais ou rótulos e onde estão. É a fotografia dos dados.',
  'Activity explorer': 'Mostra o histórico de ações sobre dados rotulados ou confidenciais: quem rotulou, copiou, compartilhou ou baixou. É o filme dos dados.',
  'Rótulo de confidencialidade': 'Classificação (ex.: Confidencial) gravada no arquivo que viaja com ele e pode aplicar criptografia, marca d’água e cabeçalho. Define quem abre, não quanto tempo guardar.',
  'Política de rótulo': 'Publica rótulos de confidencialidade para usuários ou grupos e define opções, como o rótulo padrão dos documentos novos.',
  'DLP': 'Data Loss Prevention (prevenção contra perda de dados): políticas que detectam dados confidenciais e bloqueiam ou alertam o compartilhamento indevido em e-mail, Teams, OneDrive e dispositivos.',
  'Política de retenção': 'Regra de retenção aplicada a locais inteiros, como todas as caixas de e-mail: guarda por um prazo, apaga depois, ou os dois.',
  'Rótulo de retenção': 'Regra de retenção aplicada a itens específicos, como um contrato. Também pode declarar o item como registro.',
  'Gerenciamento de registros': 'Records management: controla itens declarados como registro, que ficam bloqueados contra edição e exclusão até o fim do prazo de retenção.',
  'Gerenciamento de risco interno': 'Insider risk management: correlaciona sinais, como data de saída no RH e downloads em massa, para detectar riscos de pessoas da casa, com nomes pseudonimizados por padrão.',
  'eDiscovery': 'Identifica, preserva, busca e exporta conteúdo eletrônico (e-mails, arquivos, chats) para processos judiciais e investigações.',
  'Preservação (hold)': 'Bloqueio que impede apagar o conteúdo ligado a um caso, mesmo que a política de retenção mande excluir. É o legal hold aplicado no Microsoft 365.',
  'Auditoria': 'Microsoft Purview Audit: registra atividades de usuários e administradores (acessar, baixar, compartilhar, apagar) para investigações e como evidência.',
};
