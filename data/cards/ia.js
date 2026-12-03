/* Cyber Visual — data/cards/ia.js: flashcards dos termos-chave da lição (verso de cada termo). */
window.CARDS = window.CARDS || {};
window.CARDS.ia = {
  'LLM': 'Large Language Model: modelo de IA que lê e gera texto. Para ele, instrução e dado são o mesmo texto, o que abre espaço para a injeção de prompt.',
  'Injeção de prompt': 'Texto que faz o modelo seguir instruções do atacante em vez das regras do sistema. Na forma direta, vem do próprio usuário na conversa.',
  'Injeção indireta': 'Injeção de prompt escondida em dados que o modelo lê, como página, e-mail, PDF ou avaliação de produto. O comando chega pelos dados, não pelo usuário.',
  'Jailbreak': 'Técnica para driblar as proteções e regras de segurança do modelo, por exemplo pedindo que ele finja ser um personagem sem regras.',
  'Perda de dados': 'Saída de dados sensíveis para fora do controle da empresa, seja colados numa IA pública ou revelados pelo próprio modelo a quem não devia vê-los.',
  'Shadow AI': 'Uso de ferramentas de IA sem aprovação da empresa, uma forma de shadow IT. Arrisca vazamento e privacidade; a resposta é oferecer IA aprovada, com DLP e política de uso.',
  'Envenenamento': 'Adulterar os dados de treino ou de consulta de um modelo para mudar seu comportamento, como ensinar um antifraude que um padrão de golpe é seguro.',
  'Manipulação do modelo': 'Alterar diretamente o próprio modelo ou seus parâmetros, em vez dos dados de treino ou das entradas.',
  'Evasão': 'Montar uma entrada feita para o modelo classificar errado, como compras ajustadas para ficar logo abaixo dos limites que o antifraude considera suspeitos.',
  'Alucinação': 'Resposta inventada pelo modelo que soa plausível e confiante, mas está errada. Mitigação: citar a fonte e admitir que não sabe em vez de inventar.',
  'Viés': 'Tendência do modelo a decidir de forma desigual para certos grupos, geralmente porque aprendeu com dados de treino desequilibrados.',
  'Explicabilidade': 'Capacidade de explicar por que o modelo tomou uma decisão. Sem ela, ninguém consegue justificar uma recusa ao cliente nem auditar o modelo.',
  'Ética': 'Uso da IA de forma justa, transparente e responsável, evitando decisões discriminatórias ou injustificáveis que geram risco legal e de reputação.',
  'Sequestro de sessão': 'No contexto de agentes de IA, o texto do atacante assume o controle da sessão ou das ações do agente, por exemplo enviando a conversa a um site externo.',
  'Execução de código': 'Quando instruções do atacante, via injeção de prompt, levam um agente com ferramentas a rodar código ou comandos no sistema.',
  'Guardrails': 'Controles em volta do modelo, como filtros de entrada e saída, limites de ferramentas e aprovações, que barram ações e respostas indevidas. A proteção real fica fora do prompt.',
  'Humano no circuito': 'Exigir que uma pessoa revise e aprove as ações sensíveis ou destrutivas de um sistema de IA antes que elas aconteçam.',
  'IA agêntica': 'IA que, além de responder, age por conta própria usando ferramentas: isola máquina, abre chamado, faz reembolso. Por ter permissões, precisa de menor privilégio e supervisão.',
  'Análise preditiva': 'Uso de IA para prever o que tende a acontecer a partir de dados históricos, como apontar quais alertas do SIEM tendem a virar incidente.',
  'Baseline com IA': 'Perfil do comportamento normal de cada conta ou sistema construído por IA, usado para destacar desvios que podem indicar ataque.'
};
