/* Cyber Visual — data/cards/risco.js: flashcards dos termos-chave da lição (verso de cada termo). */
window.CARDS = window.CARDS || {};
window.CARDS.risco = {
  'Ativo': 'Qualquer coisa de valor que a organização precisa proteger: dados, sistemas, equipamentos, pessoas, processos e reputação. Tem dono, valor e classificação.',
  'Ameaça': 'Quem ou o que pode causar dano a um ativo: um grupo criminoso, um funcionário, um erro humano ou uma enchente. Não confundir com a vulnerabilidade, que é a fraqueza.',
  'Vulnerabilidade': 'Fraqueza que pode ser explorada por uma ameaça, como um plugin desatualizado com falha de injeção de SQL. Sozinha ainda não é incidente.',
  'Exploit': 'Código ou técnica que aproveita uma vulnerabilidade para causar efeito. Falha com exploit público disponível é prioridade máxima de correção.',
  'Risco': 'Possibilidade de uma ameaça explorar uma vulnerabilidade e causar dano a um ativo, medida por probabilidade e impacto. Quando acontece, vira incidente.',
  'Probabilidade × impacto': 'Forma de medir o risco: a chance de ocorrer multiplicada pelo estrago. Numa matriz 5 × 5 (análise qualitativa), probabilidade 3 e impacto 5 dão 15, risco alto.',
  'CVSS': 'Common Vulnerability Scoring System: nota de 0 a 10 que mede a gravidade de uma vulnerabilidade. De 9,0 a 10 é crítica.',
  'SLE / ARO / ALE': 'Análise quantitativa: SLE (Single Loss Expectancy) = AV × EF, perda por ocorrência; ARO (Annualized Rate of Occurrence), ocorrências por ano; ALE (Annualized Loss Expectancy) = SLE × ARO, perda anual esperada.',
  'Mitigar': 'Tratamento de risco que aplica controles para reduzir a probabilidade ou o impacto, como corrigir o plugin e colocar um WAF na frente do site.',
  'Transferir': 'Tratamento de risco que passa o custo do prejuízo para terceiros, como seguro cibernético ou terceirização. A responsabilidade continua sendo da empresa.',
  'Evitar': 'Tratamento de risco que elimina a atividade que gera o risco, como tirar o recurso do ar ou não lançar o serviço.',
  'Aceitar': 'Tratamento de risco em que a organização decide, de forma consciente e documentada, conviver com ele sem novos controles. Ignorar o risco não é aceitar.',
  'Risco residual': 'Risco que sobra depois dos controles aplicados. Já o risco inerente é o de antes dos controles. O dono do risco decide se o residual é aceitável.',
  'Apetite de risco': 'Quanto risco a organização está disposta a assumir para atingir seus objetivos. Serve de régua para decidir se o risco residual pode ser aceito.',
  'Registro de riscos': 'Documento que lista cada risco com dono, avaliação, tratamento escolhido e situação, revisado periodicamente. Em inglês, risk register.'
};
