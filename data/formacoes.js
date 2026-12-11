/* Cyber Visual — data/formacoes.js
   Formações: cursos estruturados montados com as lições, os labs e os flashcards que já existem.
   Só dados, sem lógica (a tela fica em js/formacoes.js; as páginas para buscadores e a apresentação
   para parceiros saem de scripts/seo.mjs). Nada aqui bloqueia conteúdo: a ementa é a ordem recomendada.
   Campos de cada formação:
   - id, t (título), nivel, publico, resumo;
   - objetivos: o que a pessoa sabe fazer ao terminar (4 a 6 frases);
   - pre: pré-requisitos, em texto; preLessons: lições recomendadas antes (não contam no progresso);
   - certs: ids de COURSE.certs (ou 'secplus') para os quais a formação prepara; prepara: texto curto;
   - modulos: ementa em ordem. Cada módulo tem t (título), about, lessons (ids de data/lessons) e
     labs (ids de data/labs). Todo módulo com lições ganha um item de revisão com flashcards;
   - projeto: id do lab de projeto final (data/labs/proj-*.js) e o que ele cobra;
   - aval: avaliação final (n questões sorteadas das lições da formação, nota mínima em %).
   A carga horária é calculada em js/formacoes.js e em scripts/seo.mjs pela mesma regra (CARGA). */
window.FORMACOES = [
  {
    id: 'fundamentos', t: 'Fundamentos de Cibersegurança', short: 'Fundamentos', nivel: 'Iniciante', cor: 'cyan',
    publico: 'Quem está começando na área, vindo de suporte, desenvolvimento ou de outra carreira, e quer uma base sólida antes de escolher uma especialização.',
    resumo: 'A base de toda a área: princípios, risco, criptografia, redes, os ataques mais comuns e a gestão de identidade e acesso, com os primeiros passos no terminal Linux e na leitura de tráfego.',
    objetivos: [
      'Explicar confidencialidade, integridade e disponibilidade e usar esses conceitos para avaliar um cenário real.',
      'Diferenciar ameaça, vulnerabilidade e risco e escolher o tipo de controle adequado para cada situação.',
      'Reconhecer os ataques mais comuns (phishing, ransomware, malware, ataques a senhas, web e de rede) e as defesas que os interrompem.',
      'Entender como hash, criptografia simétrica e assimétrica e certificados protegem dados e conexões.',
      'Aplicar autenticação forte, MFA e menor privilégio no controle de acesso.',
      'Navegar no terminal Linux, ler logs de autenticação e interpretar uma captura de tráfego simples.'
    ],
    pre: 'Nenhum conhecimento prévio de segurança. Ajuda ter familiaridade com o uso básico de computador e internet.',
    preLessons: [],
    certs: ['cc'], prepara: 'ISC2 Certified in Cybersecurity (CC)',
    modulos: [
      { t: 'Princípios de segurança', about: 'Os conceitos que aparecem em qualquer prova e em qualquer conversa sobre segurança.', lessons: ['cia', 'risco', 'controles', 'cripto'], labs: ['terminal'] },
      { t: 'Redes e o primeiro contato com logs', about: 'Como os dados viajam e onde o analista olha quando algo dá errado.', lessons: ['redes'], labs: ['logs', 'net-sniffing'] },
      { t: 'Ameaças e ataques', about: 'Os ataques que mais derrubam empresas, contados do ponto de vista de quem defende.', lessons: ['ransomware', 'malware', 'engsocial', 'email', 'senhas', 'web', 'rede', 'ia'], labs: [] },
      { t: 'Identidade e acesso', about: 'Quem pode entrar, como prova quem é e até onde pode ir.', lessons: ['mfa', 'acesso', 'pki'], labs: ['id-mfa-ca'] }
    ],
    projeto: { lab: 'proj-fundamentos', t: 'Projeto final: avaliação de segurança de uma pequena empresa', about: 'Você investiga um servidor de uma empresa fictícia, encontra os problemas de configuração e de acesso e registra o que achou, aplicando os conceitos de todos os módulos.' },
    aval: { n: 30, min: 70 }
  },
  {
    id: 'soc', t: 'Analista de SOC (Blue team)', short: 'Analista de SOC', nivel: 'Intermediário', cor: 'violet',
    publico: 'Quem já tem a base de segurança e quer trabalhar num centro de operações de segurança (SOC), monitorando, investigando e respondendo a incidentes.',
    resumo: 'A rotina de um analista de SOC: logs e SIEM, consultas KQL, análise de tráfego, investigação em Linux e Windows, inteligência de ameaças e resposta a incidentes, com um incidente completo como projeto final.',
    objetivos: [
      'Ler e correlacionar logs de Linux, Windows e de um SIEM para separar alertas verdadeiros de ruído.',
      'Escrever consultas KQL para caçar força bruta, password spraying e atividade suspeita no Microsoft Sentinel.',
      'Analisar capturas de tráfego com tcpdump e tshark e reconhecer handshakes, filtros e indicadores de ataque.',
      'Investigar um servidor comprometido: processos, conexões, persistência e indicadores de comprometimento.',
      'Conduzir a resposta a incidentes, da detecção à contenção, e registrar a linha do tempo.',
      'Priorizar vulnerabilidades e comunicar os achados em relatórios claros.'
    ],
    pre: 'Ter concluído a formação Fundamentos de Cibersegurança ou ter conhecimento equivalente (CIA, redes, tipos de ataque).',
    preLessons: ['cia', 'risco', 'redes', 'malware'],
    certs: ['cysa'], prepara: 'CompTIA Cybersecurity Analyst (CySA+)',
    modulos: [
      { t: 'Linux e logs para o analista', about: 'O terminal que todo analista usa e os logs que contam o que aconteceu.', lessons: ['siem'], labs: ['terminal', 'logs', 'permissoes', 'processos'] },
      { t: 'SIEM e caça a ameaças com KQL', about: 'Do alerta isolado ao incidente: consultas, correlação e inteligência.', lessons: ['intel'], labs: ['kql-basico', 'kql-cacada', 'kql-incidente'] },
      { t: 'Análise de tráfego e de artefatos', about: 'Pacotes, e-mails e arquivos: onde a evidência costuma estar.', lessons: ['analise', 'email'], labs: ['email-cabecalhos', 'net-sniffing', 'net-handshakes', 'net-filtros', 'net-interfaces', 'forense-triagem', 'forense-yara'] },
      { t: 'Investigação no Windows e vulnerabilidades', about: 'Contas, eventos de logon, tarefas e serviços, e como priorizar o que corrigir.', lessons: ['vuln'], labs: ['win-powershell', 'win-contas', 'win-persistencia'] },
      { t: 'Resposta a incidentes', about: 'O servidor foi invadido: descubra por onde, cace a persistência e faça a contenção.', lessons: ['ir'], labs: ['webshell', 'persistencia', 'iocs', 'contencao', 'web-logs', 'id-incidente', 'forense-linha-tempo', 'forense-ofuscacao'] }
    ],
    projeto: { lab: 'proj-soc', t: 'Projeto final: investigação de um incidente de ponta a ponta', about: 'Um alerta chega ao SOC. Você investiga os logs, confirma o comprometimento, identifica os indicadores, contém a ameaça e registra a linha do tempo.' },
    aval: { n: 30, min: 70 }
  },
  {
    id: 'arquitetura', t: 'Arquitetura e Governança', short: 'Arquitetura e Governança', nivel: 'Intermediário', cor: 'blue',
    publico: 'Profissionais de infraestrutura, nuvem e gestão de TI que desenham ambientes, definem políticas ou respondem por conformidade e LGPD.',
    resumo: 'Como desenhar um ambiente seguro e governá-lo: segmentação, firewalls, zero trust, proteção de dados, gestão de riscos, LGPD e as soluções de segurança e conformidade da Microsoft.',
    objetivos: [
      'Desenhar uma rede segmentada, com DMZ, zonas e regras de firewall que seguem o menor privilégio.',
      'Aplicar os princípios de zero trust e da responsabilidade compartilhada em ambientes de nuvem.',
      'Proteger dados em repouso e em trânsito e verificar um handshake TLS e seus certificados.',
      'Conduzir uma análise de riscos e de impacto no negócio (BIA) e escolher como tratar cada risco.',
      'Relacionar políticas, auditoria e LGPD às obrigações reais de uma empresa.',
      'Posicionar Microsoft Entra, Defender, Sentinel e Purview numa arquitetura de segurança e conformidade.'
    ],
    pre: 'Ter concluído a formação Fundamentos de Cibersegurança ou ter conhecimento equivalente. Experiência com redes ou nuvem ajuda.',
    preLessons: ['cia', 'risco', 'controles', 'redes'],
    certs: ['secplus', 'sc900'], prepara: 'CompTIA Security+ (domínios 3 e 5) e Microsoft SC-900',
    modulos: [
      { t: 'Rede segura', about: 'Segmentação, zonas e os equipamentos que filtram o tráfego.', lessons: ['segmentacao', 'firewall'], labs: ['net-filtros'] },
      { t: 'Nuvem, zero trust e proteção de dados', about: 'Nunca confiar, sempre verificar, e manter os dados protegidos onde estiverem.', lessons: ['zerotrust', 'nuvem', 'dados'], labs: ['net-handshakes'] },
      { t: 'Governança, risco e conformidade', about: 'Riscos, continuidade, políticas, auditoria e LGPD.', lessons: ['grc', 'continuidade', 'lgpd'], labs: [] },
      { t: 'Segurança e conformidade na Microsoft', about: 'Identidade, proteção e conformidade com as ferramentas da Microsoft (SC-900).', lessons: ['entra', 'msseg', 'purview'], labs: ['id-entra-logins', 'id-mfa-ca', 'id-ad'] }
    ],
    projeto: { lab: 'proj-arquitetura', t: 'Projeto final: revisão de arquitetura e conformidade', about: 'Você avalia a arquitetura de uma empresa fictícia, encontra as falhas de segmentação, de proteção de dados e de conformidade e propõe as correções.' },
    aval: { n: 30, min: 70 }
  },
  {
    id: 'pentest', t: 'Pentest Ético', short: 'Pentest Ético', nivel: 'Intermediário', cor: 'red',
    publico: 'Quem quer entender o lado de quem ataca, com autorização: escopo, reconhecimento, falhas web e de rede, e o relatório que leva à correção.',
    resumo: 'O teste de invasão feito do jeito certo: escopo e regras de engajamento, reconhecimento, ataques de rede e web, gestão de vulnerabilidades e o relatório final, sempre com autorização e sem causar dano.',
    objetivos: [
      'Definir escopo, regras de engajamento e autorização antes de qualquer teste.',
      'Fazer o reconhecimento de uma rede e identificar serviços expostos e más configurações.',
      'Explicar e reconhecer ataques web (SQLi, XSS e o OWASP Top 10) e de rede (MITM, DoS e DNS).',
      'Ler o tráfego de rede para confirmar o que um serviço revela e o que a criptografia protege.',
      'Classificar e priorizar vulnerabilidades e escrever um relatório com recomendações de correção.'
    ],
    pre: 'Ter concluído a formação Fundamentos de Cibersegurança ou dominar os conceitos de CIA, risco, criptografia e redes (OSI, TCP/IP). As lições abaixo são o ponto de partida recomendado.',
    preLessons: ['cia', 'risco', 'controles', 'cripto', 'redes'],
    certs: [], prepara: 'Base para o CompTIA PenTest+',
    modulos: [
      { t: 'Planejamento e reconhecimento', about: 'Autorização primeiro; depois, descobrir o que existe na rede.', lessons: ['rede'], labs: ['escopo', 'recon', 'net-sniffing', 'net-interfaces'] },
      { t: 'Aplicações web e configuração', about: 'As falhas mais exploradas em aplicações e servidores.', lessons: ['web'], labs: ['configuracao', 'net-handshakes', 'web-logs', 'web-cabecalhos', 'web-idor', 'web-waf'] },
      { t: 'Vulnerabilidades e relatório', about: 'Priorizar o que importa e transformar achados em correções.', lessons: ['vuln'], labs: ['net-filtros', 'relatorio'] }
    ],
    projeto: { lab: 'proj-pentest', t: 'Projeto final: teste de invasão autorizado', about: 'Com o escopo assinado, você reconhece o ambiente, encontra as falhas sem explorá-las além do permitido e entrega o relatório com as recomendações.' },
    aval: { n: 25, min: 70 }
  }
];

/* Carga horária estimada. Usada pela tela (js/formacoes.js) e pelas páginas geradas no build
   (scripts/seo.mjs), para as duas mostrarem sempre o mesmo número. Regra, em minutos:
   - lições: o tempo de cada lição (campo min) mais 15 minutos de exercícios (as questões de fixação);
   - labs: o tempo de cada lab (campo min);
   - revisão: 30 segundos por flashcard (um por termo-chave das lições);
   - projeto final: o tempo do lab de projeto (60 minutos enquanto ele não estiver publicado);
   - avaliação final: 1 minuto e meio por questão.
   O total é arredondado para cima, em horas inteiras. */
window.FORMACAO_CARGA = function (f, LES, LABS) {
  const ls = f.modulos.flatMap(m => m.lessons).filter(id => LES[id]);
  const labOf = id => (LABS || []).find(l => l.id === id);
  const labs = f.modulos.flatMap(m => m.labs);
  const lessonMin = ls.reduce((a, id) => a + LES[id].min, 0);
  const exMin = ls.length * 15;
  const labMin = labs.reduce((a, id) => a + ((labOf(id) || {}).min || 0), 0);
  const cards = ls.reduce((a, id) => a + ((LES[id].exam && LES[id].exam.terms) || []).length, 0);
  const revMin = Math.round(cards * 0.5);
  const pl = labOf(f.projeto.lab);
  const projMin = pl ? pl.min : 60;
  const avalMin = Math.round(f.aval.n * 1.5);
  const total = lessonMin + exMin + labMin + revMin + projMin + avalMin;
  return { lessons: ls.length, labs: labs.length, cards, lessonMin, exMin, labMin, revMin, projMin, avalMin, total, horas: Math.ceil(total / 60) };
};
