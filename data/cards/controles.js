/* Cyber Visual — data/cards/controles.js: flashcards dos termos-chave da lição (verso de cada termo). */
window.CARDS = window.CARDS || {};
window.CARDS.controles = {
  'Técnico': 'Categoria de controle executado por tecnologia: MFA, firewall, criptografia, monitoramento. Se uma máquina executa, é técnico.',
  'Gerencial': 'Categoria de controle (managerial) feito de decisões e documentos da gestão: política, análise de risco, plano de segurança.',
  'Operacional': 'Categoria de controle executado por pessoas no dia a dia: ronda do vigilante, rotina de backup, treinamento. Difere do gerencial porque é execução, não decisão.',
  'Físico': 'Categoria de controle que protege o espaço e pode ser tocado: porta, fechadura, câmera, cerca, iluminação.',
  'Preventivo': 'Tipo de controle que age antes e impede o incidente: porta com crachá, MFA, firewall bloqueando uma porta, permissões mínimas.',
  'Dissuasivo': 'Tipo de controle (deterrent) que desencoraja o ataque sem impedi-lo: placa de "área monitorada", câmera visível, iluminação forte, aviso de login.',
  'Detectivo': 'Tipo de controle que identifica um incidente que aconteceu ou está acontecendo, sem impedi-lo: câmera com alerta, logs, alarmes, IDS e auditorias.',
  'Corretivo': 'Tipo de controle que age depois e devolve o ambiente ao normal: restaurar backup, reinstalar o servidor, aplicar patch, trocar senhas expostas.',
  'Compensatório': 'Tipo de controle alternativo, usado quando o ideal não é viável, com proteção parecida: vigilante na porta com o leitor quebrado, ou sistema legado isolado.',
  'Diretivo': 'Tipo de controle que diz às pessoas o que fazer: políticas, normas, procedimentos e placas de instrução. Só funciona se seguido, por isso anda com treinamento.',
  'Tailgating': 'Entrar numa área protegida colado em quem tem acesso, aproveitando a porta aberta. No piggybacking, a pessoa autorizada deixa entrar de propósito. Defesa: access control vestibule, catraca e treinamento.',
  'Access control vestibule': 'Antessala com duas portas em que só uma abre por vez, deixando passar uma pessoa de cada vez. Controle físico preventivo contra tailgating; antes chamado mantrap.',
  'Crachá': 'Cartão de identificação que libera a porta no leitor e mostra quem a pessoa é. Controle físico preventivo; sozinho não impede tailgating.'
};
