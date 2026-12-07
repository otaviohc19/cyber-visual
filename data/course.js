/* Cyber Visual — data/course.js
   Estrutura da trilha (iniciante → Security+). Só dados, sem lógica.
   Cada lição pronta registra os próprios dados em window.LESSONS (arquivos em data/lessons/).
   d: domínios do Security+ que a lição cobre. */
window.LESSONS = {};

window.COURSE = {
  /* Autor: aparece no topo (botão do LinkedIn) e no rodapé da página inicial. */
  author: { name: 'Otávio Rodrigues', linkedin: 'https://www.linkedin.com/in/otaviohcardoso' },
  /* Endereço publicado e repositório (o link "Reportar problema" das questões abre uma issue lá). */
  site: 'https://cyber-visual.pages.dev',
  repo: 'https://github.com/otaviohc19/cyber-visual',
  modules: [
    { n: '01', t: 'Fundamentos', c: 'cyan', lessons: [
      { id: 'cia',        t: 'Tríade CIA e não-repúdio',                    d: ['1.0', '3.0'] },
      { id: 'risco',      t: 'Ameaça, vulnerabilidade e risco',             d: ['1.0', '2.0', '5.0'] },
      { id: 'controles',  t: 'Tipos de controles de segurança',             d: ['1.0'] },
      { id: 'cripto',     t: 'Criptografia: hash, simétrica e assimétrica', d: ['1.0'] },
      { id: 'redes',      t: 'Fundamentos de redes: OSI, TCP/IP e endereços', d: ['2.0', '3.0'] }
    ]},
    { n: '02', t: 'Ameaças e ataques', c: 'red', lessons: [
      { id: 'ransomware', t: 'Ransomware: do phishing à recuperação',       d: ['2.0', '3.0', '4.0'] },
      { id: 'malware',    t: 'Malware e indicadores de comprometimento',    d: ['2.0', '4.0'] },
      { id: 'engsocial',  t: 'Engenharia social além do phishing',          d: ['2.0', '5.0'] },
      { id: 'email',      t: 'Segurança de e-mail: SPF, DKIM, DMARC e cabeçalhos', d: ['2.0', '4.0'] },
      { id: 'senhas',     t: 'Ataques a senhas e credenciais',              d: ['2.0'] },
      { id: 'web',        t: 'Ataques web: SQLi, XSS e OWASP Top 10',       d: ['2.0', '4.0'] },
      { id: 'rede',       t: 'Ataques de rede: MITM, DoS e DNS',            d: ['2.0'] },
      { id: 'ia',         t: 'IA: ameaças e uso seguro',                    d: ['2.0', '4.0'] }
    ]},
    { n: '03', t: 'Identidade e acesso', c: 'amber', lessons: [
      { id: 'mfa',        t: 'Autenticação e MFA',                          d: ['4.0'] },
      { id: 'acesso',     t: 'Controle de acesso e menor privilégio',       d: ['4.0'] },
      { id: 'pki',        t: 'PKI e certificados (HTTPS por dentro)',       d: ['1.0'] }
    ]},
    { n: '04', t: 'Arquitetura segura', c: 'blue', lessons: [
      { id: 'segmentacao', t: 'Segmentação, DMZ e zonas',                   d: ['3.0'] },
      { id: 'firewall',   t: 'Firewall, IDS/IPS e proxy',                   d: ['3.0', '4.0'] },
      { id: 'zerotrust',  t: 'Nuvem e zero trust',                          d: ['1.0', '3.0'] },
      { id: 'nuvem',      t: 'Segurança em nuvem: identidade, chaves e logs', d: ['3.0', '4.0'] },
      { id: 'dados',      t: 'Proteção de dados, endpoints e mudanças',     d: ['1.0', '3.0', '4.0'] }
    ]},
    { n: '05', t: 'Operações de segurança', c: 'violet', lessons: [
      { id: 'siem',       t: 'Logs, SIEM e alertas',                        d: ['4.0'] },
      { id: 'analise',    t: 'Análise na prática: logs, e-mail, pacotes e arquivos', d: ['4.0'] },
      { id: 'ir',         t: 'Resposta a incidentes na prática',            d: ['4.0'] },
      { id: 'vuln',       t: 'Gestão de vulnerabilidades',                  d: ['2.0', '4.0', '5.0'] },
      { id: 'intel',      t: 'Inteligência, caça a ameaças e relatórios',   d: ['2.0', '4.0'] }
    ]},
    { n: '06', t: 'Governança e risco', c: 'green', lessons: [
      { id: 'grc',        t: 'Gestão de riscos e BIA',                      d: ['3.0', '5.0'] },
      { id: 'continuidade', t: 'Continuidade e recuperação: backups, RTO, RPO e testes', d: ['3.0', '5.0'] },
      { id: 'lgpd',       t: 'Políticas, auditoria e LGPD',                 d: ['3.0', '5.0'] }
    ]},
    { n: '07', t: 'Microsoft (SC-900)', c: 'cyan', lessons: [
      { id: 'entra',      t: 'Microsoft Entra: identidade na nuvem',        d: ['4.0'] },
      { id: 'msseg',      t: 'Segurança Microsoft: Azure, Defender e Sentinel', d: ['3.0', '4.0'] },
      { id: 'purview',    t: 'Microsoft Purview: conformidade e proteção de dados', d: ['3.0', '5.0'] }
    ]}
  ],

  /* CompTIA Security+ V8 (SY0-801), lançado em 17/11/2026 — domínios e pesos da página oficial
     comptia.org/en-us/certifications/security/v8 (conferidos em 02/12/2026).
     No lançamento o V8 só existe em inglês; o SY0-701 (V7) segue disponível até ser aposentado. */
  secplus: {
    code: 'SY0-801',
    intro: 'A certificação de entrada mais pedida em vagas de segurança. Cobre conceitos, ataques, arquitetura, operação e governança — exatamente a ordem desta trilha.',
    note: 'Pesos oficiais do Security+ V8 (SY0-801), lançado em 17/11/2026. No lançamento ele só existe em inglês; quem for fazer a prova em português ainda encontra o SY0-701, organizado nos mesmos cinco grandes domínios, com pesos um pouco diferentes. Confira datas e idiomas em comptia.org.',
    facts: [['Questões', 'até 90'], ['Duração', '90 min'], ['Aprovação', '750 / 900'], ['Formato', 'múltipla escolha + PBQs']],
    domains: [
      { code: '1.0', t: 'Conceitos gerais de segurança', w: 16, about: 'Defesa em profundidade, CIA, AAA, não-repúdio, categorias e tipos de controle, gestão de mudanças e criptografia (PKI, certificados, hash, assinatura).' },
      { code: '2.0', t: 'Ameaças, vulnerabilidades e ataques', w: 24, about: 'Atores e motivações, vetores de ataque, superfícies vulneráveis, indicadores de malware e de ataques a redes, aplicações e credenciais, e as ameaças ligadas ao uso de IA.' },
      { code: '3.0', t: 'Arquitetura de segurança', w: 19, about: 'Modelos de arquitetura (nuvem, on-premises, OT, air gap), zero trust e acesso seguro, proteção de dados, resiliência, backup e métricas de recuperação.' },
      { code: '4.0', t: 'Operações de segurança', w: 27, about: 'Controles de mitigação, gestão de ativos e de vulnerabilidades, monitoramento e alertas, identidade e acesso, automação (inclusive com IA), resposta a incidentes e investigação.' },
      { code: '5.0', t: 'Gestão e supervisão do programa', w: 14, about: 'Políticas, padrões e procedimentos, gestão de riscos e BIA, risco de terceiros, conformidade e privacidade, auditoria e pentest, e conscientização.' }
    ]
  },

  /* Outras certificações. Cada domínio lista as lições que o cobrem (ids de data/lessons).
     w = peso usado na barra; wl = como o peso aparece (quando a prova dá faixa ou decimal).
     Dados conferidos nas páginas oficiais em 02/12/2026. */
  certs: [
    {
      id: 'cc', name: 'ISC2 Certified in Cybersecurity', short: 'ISC2 CC', code: 'CC', org: 'ISC2', level: 'Entrada',
      intro: 'A certificação de entrada da ISC2, a mesma organização do CISSP. Cobre princípios, governança, identidade, redes e nuvem, e operações. É a que mais aproveita o que já está neste curso.',
      facts: [['Itens', '100 a 125'], ['Duração', '2 h'], ['Aprovação', '700 / 1000'], ['Formato', 'adaptativo (CAT)']],
      domains: [
        { code: '1', t: 'Princípios de segurança', w: 24, about: 'CIA, AAA, não-repúdio e privacidade; gestão de riscos; governança; tipos de controle; conduta ética.', lessons: ['cia', 'risco', 'controles', 'lgpd'] },
        { code: '2', t: 'Governança de segurança', w: 17.3, wl: '17,3%', about: 'GRC, continuidade e recuperação de desastres, conscientização e indicadores (KRIs, painéis).', lessons: ['grc', 'continuidade', 'lgpd', 'engsocial', 'risco'] },
        { code: '3', t: 'Identidade e acesso (IAM)', w: 20, about: 'Ciclo de vida da identidade, menor privilégio, separação de funções e modelos de controle de acesso.', lessons: ['mfa', 'acesso', 'senhas'] },
        { code: '4', t: 'Redes e nuvem', w: 21.3, wl: '21,3%', about: 'Segurança de rede, firewall, Wi-Fi, IoT, segmentação, defesa em profundidade, zero trust e modelos de nuvem.', lessons: ['redes', 'rede', 'segmentacao', 'firewall', 'zerotrust', 'nuvem', 'pki'] },
        { code: '5', t: 'Operações e resposta a incidentes', w: 17.3, wl: '17,3%', about: 'Proteção de dados e criptografia, monitoramento, inteligência de ameaças, resposta a incidentes, ativos, mudanças e testes de segurança.', lessons: ['cripto', 'dados', 'siem', 'ir', 'malware', 'vuln', 'intel', 'email', 'continuidade'] }
      ],
      full: true,
      gaps: 'Os cinco domínios estão cobertos, incluindo fundamentos de redes (OSI, TCP/IP, IPv4 e IPv6), o Código de Ética da ISC2 e criptografia pós-quântica. Mapeamento feito a partir do esboço oficial do exame.',
      note: 'Esboço do exame em vigor desde 01/09/2026 (isc2.org). A prova não é oferecida em português. A ISC2 já teve programas com curso e prova gratuitos para o CC; confira no site se há um ativo.'
    },
    {
      id: 'sc900', name: 'Microsoft Security, Compliance, and Identity Fundamentals', short: 'SC-900', code: 'SC-900', org: 'Microsoft', level: 'Fundamentos',
      intro: 'Fundamentos de segurança, conformidade e identidade aplicados aos produtos da Microsoft. Prova curta, disponível em português, boa para quem vai trabalhar com ambientes Microsoft 365 e Azure.',
      facts: [['Duração', '45 min'], ['Aprovação', '700 / 1000'], ['Idioma', 'inclui português (Brasil)'], ['Foco', 'conceitos + produtos Microsoft']],
      domains: [
        { code: '1', t: 'Conceitos de segurança, conformidade e identidade', w: 12.5, wl: '10–15%', about: 'Responsabilidade compartilhada, defesa em profundidade, zero trust, criptografia, GRC e conceitos de identidade.', lessons: ['zerotrust', 'nuvem', 'cia', 'entra', 'acesso', 'cripto', 'lgpd'] },
        { code: '2', t: 'Microsoft Entra (identidade)', w: 27.5, wl: '25–30%', about: 'Autenticação, MFA, acesso condicional, governança de identidade e proteção de identidades.', lessons: ['entra', 'mfa', 'acesso', 'senhas'] },
        { code: '3', t: 'Soluções de segurança da Microsoft', w: 37.5, wl: '35–40%', about: 'Proteção de rede e de nuvem no Azure, Defender (XDR), Sentinel (SIEM e SOAR).', lessons: ['msseg', 'siem', 'firewall', 'segmentacao', 'malware'] },
        { code: '4', t: 'Soluções de conformidade da Microsoft', w: 22.5, wl: '20–25%', about: 'Purview: classificação, DLP, retenção, risco interno, eDiscovery e auditoria.', lessons: ['purview', 'dados', 'lgpd', 'ir'] }
      ],
      full: true,
      gaps: 'Os quatro domínios estão cobertos: o módulo 07 traz Entra, Azure, Defender XDR, Sentinel e Purview, com os nomes do guia de estudo de 21/10/2026. Para ver as telas reais, complemente com o Microsoft Learn e uma conta de avaliação.',
      note: 'Habilidades medidas conforme a atualização de 21/10/2026 (learn.microsoft.com). O número de questões não é divulgado.'
    },
    {
      id: 'cysa', name: 'CompTIA Cybersecurity Analyst', short: 'CySA+', code: 'CS0-004', org: 'CompTIA', level: 'Intermediária',
      intro: 'O passo seguinte ao Security+ para quem quer trabalhar num SOC: operação de segurança, gestão de vulnerabilidades, resposta a incidentes e comunicação. A CompTIA sugere cerca de 4 anos de experiência.',
      facts: [['Questões', 'até 85'], ['Duração', '165 min'], ['Aprovação', '750 / 900'], ['Lançamento', '23/06/2026']],
      domains: [
        { code: '1', t: 'Operações de segurança', w: 34, about: 'Arquitetura em operações, indicadores de atividade maliciosa, ferramentas, inteligência e caça a ameaças, melhoria de processos e IA no SOC.', lessons: ['siem', 'analise', 'email', 'intel', 'malware', 'redes', 'segmentacao', 'zerotrust', 'nuvem', 'firewall', 'ia'] },
        { code: '2', t: 'Gestão de vulnerabilidades', w: 26, about: 'Métodos de varredura, análise da saída das ferramentas, priorização, mitigação e tipos de controle.', lessons: ['vuln', 'web', 'risco', 'controles'] },
        { code: '3', t: 'Resposta e gestão de incidentes', w: 24, about: 'Modelos de ataque (Kill Chain, ATT&CK, Diamond), processo de resposta e técnicas de resposta.', lessons: ['ir', 'analise', 'ransomware', 'malware', 'continuidade'] },
        { code: '4', t: 'Relatórios e comunicação', w: 16, about: 'Relatórios de vulnerabilidades e de incidentes, comunicação com partes interessadas e autoridades.', lessons: ['intel', 'vuln', 'ir', 'lgpd'] }
      ],
      full: true,
      gaps: 'Os quatro domínios estão cobertos, incluindo análise de logs, e-mail, pacotes e arquivos, inteligência, caça a ameaças e relatórios. A prova é prática: complemente praticando com as ferramentas de verdade (Wireshark, um SIEM, uma sandbox) num laboratório.',
      note: 'Versão V4 (CS0-004), lançada em 23/06/2026 (comptia.org). A V3 (CS0-003) sai de linha em inglês em 22/12/2026 e nas traduções em 23/03/2027; a V4 em português está anunciada como “em breve”.'
    }
  ]
};
