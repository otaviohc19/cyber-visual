/* Cyber Visual — data/lessons/msseg.js
   Lição: Segurança Microsoft: Azure, Defender e Sentinel (SC-900, área 3).
   VNets e NSGs → DDoS Protection, Azure Firewall e WAF → Bastion e Key Vault → Defender for Cloud
   (CSPM, recomendações, proteção de cargas) → Defender for Office 365 e for Endpoint → Defender for
   Identity e for Cloud Apps → Defender XDR (portal, incidentes, Vulnerability Management, Threat
   Intelligence) → Microsoft Sentinel (SIEM e SOAR) → resumo.
   Nomes conforme o guia de estudo do SC-900 (habilidades de 21/10/2026). Saídas do console simuladas;
   a consulta KQL do passo 8 usa uma tabela real (SigninLogs). Recursos, IPs e números são fictícios.
   Formato da cena e marcações do console: ver data/lessons/ransomware.js. */
(function () {
  const N = (id, o) => Object.assign({ id }, o || {});
  const B = (sx, sy, w, d, h, c, ic, lb) => ({ cx: (sx + sy) / 2, cy: (sy - sx) / 2, w, d, h, c, ic, lb });

  const AZ = ['net', 'edge', 'afw', 'web', 'db', 'kv'];
  const AZL = [['net', 'edge'], ['edge', 'afw'], ['afw', 'web'], ['web', 'db'], ['web', 'kv', 'mgmt']];
  const WEB = [{ p: ['net', 'edge', 'afw', 'web', 'db'], d: 3 }];

  const L = {
    id: 'msseg',
    title: 'Segurança Microsoft: Azure, Defender e Sentinel',
    lede: 'A loja roda no Azure e os funcionários usam Microsoft 365. Veja que serviço protege cada parte: rede do Azure, postura da nuvem, e-mail, notebooks, identidades e aplicativos, tudo amarrado no Defender XDR e no Microsoft Sentinel.',
    min: 17, lvl: 'Iniciante',
    metrics: ['Área', 'Serviço Microsoft', 'Ameaça', 'Situação'],
    legend: [['ok', 'tráfego normal'], ['bad', 'ataque'], ['alert', 'sinais e alertas'], ['rest', 'bloqueio / resposta']],

    pos: {
      net:  B(-27, -7,  2.2, 2.2, 34, 'red',    'globe',  'Internet'),
      edge: B(-17, -4,  1.6, 2.8, 46, 'amber',  'shield', 'DDoS Protection + WAF'),
      afw:  B(-9,  -6,  1.6, 2.8, 50, 'amber',  'wall',   'Azure Firewall'),
      web:  B(-2, -12,  2.4, 2.4, 44, 'blue',   'server', 'VMs da loja (VNet)'),
      db:   B(5,  -18,  2.4, 2.4, 46, 'blue',   'db',     'Banco de dados'),
      bas:  B(-6, -22,  2,   2,   32, 'green',  'key',    'Azure Bastion'),
      kv:   B(10, -10,  2,   2,   34, 'violet', 'lock',   'Key Vault'),
      mail: B(-20, 10,  2.2, 2.2, 34, 'blue',   'mail',   'E-mail (Microsoft 365)'),
      pc:   B(-12, 15,  2.2, 2.2, 30, 'slate',  'pc',     'Notebooks'),
      ad:   B(-4,  10,  2.2, 2.2, 38, 'slate',  'server', 'AD local'),
      saas: B(2,   18,  2.2, 2.2, 34, 'slate',  'cloud',  'Apps SaaS'),
      dfc:  B(14,  -1,  2.2, 2.2, 38, 'green',  'shield', 'Defender for Cloud'),
      xdr:  B(12,  12,  2.4, 2.4, 42, 'green',  'shield', 'Defender XDR'),
      sen:  B(21,   5,  2.4, 2.4, 44, 'violet', 'eye',    'Microsoft Sentinel')
    },
    zones: [
      { id: 'azr', lb: 'AZURE',              c: 'blue',   ids: ['web', 'db', 'bas', 'kv', 'afw'], lx: 3 },
      { id: 'm365', lb: 'MICROSOFT 365 E ESCRITÓRIO', c: 'blue', ids: ['mail', 'pc', 'ad', 'saas'], lx: 2 },
      { id: 'sec', lb: 'SEGURANÇA',          c: 'green',  ids: ['dfc', 'xdr', 'sen'], lx: 2.4 }
    ],

    learn: [
      { t: 'Segmentar redes no Azure com VNets e NSGs', at: 0 },
      { t: 'Diferenciar DDoS Protection, Azure Firewall e WAF', at: 1 },
      { t: 'Usar Azure Bastion e Key Vault', at: 2 },
      { t: 'Melhorar a postura com o Defender for Cloud', at: 3 },
      { t: 'Saber o que cada Defender do XDR protege', at: 4 },
      { t: 'Investigar no portal do Microsoft Defender', at: 6 },
      { t: 'Explicar SIEM e SOAR com o Microsoft Sentinel', at: 7 }
    ],

    exam: {
      items: [
        'Na rede do Azure, as <b>VNets</b> (redes virtuais) e as sub-redes fazem a segmentação, e os <b>NSGs</b> (grupos de segurança de rede) permitem ou negam tráfego por IP, porta e protocolo.',
        'O <b>Azure DDoS Protection</b> absorve ataques de negação de serviço por volume. O <b>Azure Firewall</b> filtra o tráfego de forma central, com inteligência de ameaças, e o <b>WAF</b> (firewall de aplicação web) protege aplicações web na camada 7.',
        'O <b>Azure Bastion</b> dá acesso RDP e SSH pelo navegador, sem precisar de IP público nas máquinas virtuais. O <b>Azure Key Vault</b> guarda segredos, chaves e certificados.',
        'O <b>Microsoft Defender for Cloud</b> faz <b>CSPM</b> (gerenciamento da postura de segurança na nuvem), com recomendações, pontuação segura e conformidade com padrões. Ele também protege cargas de trabalho, como servidores, bancos de dados, armazenamento e contêineres.',
        'O <b>Defender XDR</b> reúne o Defender <b>for Office 365</b> (e-mail e colaboração), <b>for Endpoint</b> (dispositivos), <b>for Identity</b> (sinais do Active Directory local) e <b>for Cloud Apps</b> (um CASB, que controla apps SaaS), além do <b>Vulnerability Management</b> e do <b>Microsoft Threat Intelligence</b>. Tudo isso aparece no <b>portal do Microsoft Defender</b> como incidentes correlacionados.',
        'O <b>Microsoft Sentinel</b> é um <b>SIEM</b>, que coleta e correlaciona dados de todas as fontes, e um <b>SOAR</b>, que responde com playbooks automatizados. Ele trabalha com conectores de dados, regras de análise, incidentes, caça a ameaças e automação.'
      ],
      terms: ['VNet', 'NSG', 'Azure DDoS Protection', 'Azure Firewall', 'Azure WAF', 'Azure Bastion', 'Azure Key Vault', 'Defender for Cloud', 'CSPM', 'Pontuação segura', 'Proteção de cargas de trabalho', 'Defender XDR', 'Defender for Office 365', 'Defender for Endpoint', 'Defender for Identity', 'Defender for Cloud Apps', 'Defender Vulnerability Management', 'Microsoft Threat Intelligence', 'Portal do Microsoft Defender', 'Microsoft Sentinel', 'SIEM', 'SOAR', 'Playbook', 'KQL']
    },

    termAll: [
      ['whoami', 'analista de segurança em nuvem — Aurora Tech'],
      ['date', 'sex 04 dez 2026 11:00:00 -03']
    ],

    steps: [
      /* 1 */ {
        k: 'con', short: 'VNet e NSG', t: 'Rede no Azure: VNets e NSGs',
        body: [
          'A loja online roda em máquinas virtuais no Azure. Elas ficam numa <b>rede virtual</b> (VNet), dividida em <b>sub-redes</b>: uma para o site, outra para o banco de dados. É a mesma <b>segmentação</b> de uma rede física, só que definida por configuração.',
          'Cada sub-rede tem um <b>grupo de segurança de rede</b> (NSG): uma lista de regras que permite ou nega tráfego por origem, destino, porta e protocolo. O banco só aceita conexões da sub-rede do site, na porta do banco. Mais nada.'
        ],
        tip: ['key', 'NSG é um filtro simples (com estado), por regra e prioridade. Para inspeção central e mais inteligente, usa-se o Azure Firewall.'],
        cap: 'O tráfego da internet chega às VMs da loja, que falam com o banco por uma regra específica.',
        m: ['rede do Azure', 'VNet + NSG', '—', 'normal'],
        scene: {
          nodes: ['net', 'afw', N('web', { bd: ['SUB-REDE WEB', 'blue'] }), N('db', { bd: ['NSG: SÓ DA WEB', 'green'] }), 'kv'],
          links: [['net', 'afw'], ['afw', 'web'], ['web', 'db'], ['web', 'kv', 'mgmt']],
          packets: [{ p: ['net', 'afw', 'web', 'db'], d: 3 }]
        },
        term: {
          chips: ['az nsg regras nsg-db'],
          cmds: [
            ['az nsg regras nsg-db', '[b]PRIORIDADE  NOME             ORIGEM            PORTA   AÇÃO[/]\n100         sql-da-web       10.10.1.0/24      1433    [g]Permitir[/]\n4096        nega-tudo        qualquer          qualquer [r]Negar[/]\n[d]Regras avaliadas do menor número de prioridade para o maior; a primeira que casa decide. Saída simulada.[/]']
          ]
        }
      },

      /* 2 */ {
        k: 'def', short: 'Borda', t: 'DDoS Protection, Azure Firewall e WAF',
        body: [
          'Na semana da promoção, a loja sofre três tipos de ataque. Uma enxurrada de tráfego tenta derrubá-la: o <b>Azure DDoS Protection</b> absorve e filtra o volume. Tentativas de SQL injection chegam ao site: o <b>WAF</b> (firewall de aplicação web), que entende HTTP, as barra na camada 7.',
          'E uma VM tenta falar com um servidor de comando conhecido: o <b>Azure Firewall</b>, filtro central e com estado para todo o tráfego da VNet, bloqueia graças à <b>filtragem por inteligência de ameaças</b>. Cada um cuida de uma camada.'
        ],
        tip: ['key', 'Volume → DDoS Protection. Aplicação web (SQLi, XSS) → WAF. Política de rede central entre redes e para a internet → Azure Firewall.'],
        cap: 'Na borda, o DDoS Protection e o WAF filtram; dentro, o Azure Firewall corta a saída para o C2.',
        chg: [['+', 'DDoS mitigado: 38 Gbps filtrados'], ['+', 'WAF: 1.204 requisições de SQLi bloqueadas'], ['+', 'Azure Firewall: saída para IP de C2 negada']],
        cmd: 'az firewall log --negados --hoje',
        m: ['borda e saída', 'DDoS Protection, WAF, Firewall', 'DDoS + SQLi + C2', 'BLOQUEADO'],
        scene: {
          nodes: [N('net', { tag: ['DDoS + SQLi', 'red'] }), N('edge', { bd: ['FILTRANDO', 'green'] }), N('afw', { bd: ['INTEL. DE AMEAÇAS', 'green'] }), 'web', 'db', 'kv'],
          links: [['net', 'edge', 'bad'], ['edge', 'afw'], ['afw', 'web'], ['web', 'db'], ['web', 'kv', 'mgmt']],
          packets: [{ p: ['net', 'edge'], k: 'bad', d: 1.2, g: 0.2, blk: true }, { p: ['web', 'afw'], k: 'bad', d: 1.4, w: 1, blk: true }].concat(WEB)
        },
        term: {
          chips: ['az firewall log --negados --hoje', 'az waf log --bloqueados --resumo'],
          cmds: [
            ['az firewall log --negados --hoje', '[b]HORA    ORIGEM        DESTINO             MOTIVO[/]\n10:12   10.10.1.7     198.51.100.66:443   [r]negado: inteligência de ameaças (C2 conhecido)[/]\n[d]Uma VM da loja tentou contato com um servidor de comando: investigar a VM.[/]'],
            ['az waf log --bloqueados --resumo', '[b]REGRA                       BLOQUEIOS[/]\nSQL injection               1.204\nXSS                         311\nVarredura de caminhos       96']
          ]
        }
      },

      /* 3 */ {
        k: 'def', short: 'Bastion e Key Vault', t: 'Entrar nas VMs sem expor e guardar segredos',
        body: [
          'Para administrar as VMs, a equipe usava RDP com IP público, porta aberta para o mundo. Com o <b>Azure Bastion</b>, o acesso RDP e SSH acontece pelo navegador, dentro do portal do Azure: as VMs <b>não precisam de IP público</b> nem de porta de gerenciamento exposta.',
          'A senha do banco estava escrita na configuração do site. Agora ela mora no <b>Azure Key Vault</b>, o cofre de <b>segredos</b>, <b>chaves</b> de criptografia e <b>certificados</b>. O site busca o segredo com sua identidade gerenciada, e cada acesso fica registrado.'
        ],
        tip: ['key', 'Bastion tira as portas de administração da internet; Key Vault tira os segredos do código. Dois ataques comuns a menos.'],
        cap: 'Administradores entram pelo Bastion; o site busca a senha do banco no Key Vault.',
        chg: [['-', 'IPs públicos das VMs removidos'], ['+', 'Acesso administrativo só via Azure Bastion'], ['-', 'Senha do banco removida do código'], ['+', 'Segredos no Key Vault com acesso por identidade gerenciada']],
        cmd: 'az keyvault segredos kv-loja',
        m: ['administração e segredos', 'Bastion + Key Vault', 'portas expostas, senha no código', 'MITIGADO'],
        scene: {
          nodes: ['net', 'edge', 'afw', N('web', { bd: ['SEM IP PÚBLICO', 'green'] }), 'db', N('bas', { tag: ['RDP/SSH pelo navegador', 'green'] }), N('kv', { tag: ['senha do banco', 'violet'] })],
          links: AZL.concat([['bas', 'web', 'mgmt']]),
          packets: [{ p: ['bas', 'web'], k: 'rest', d: 1.8 }, { p: ['web', 'kv'], k: 'alert', d: 1.4, w: 1 }].concat(WEB)
        },
        term: {
          chips: ['az keyvault segredos kv-loja'],
          cmds: [
            ['az keyvault segredos kv-loja', '[b]SEGREDO             QUEM PODE LER              ÚLTIMO ACESSO[/]\nsenha-banco-loja    vm-loja (identidade gerenciada)  hoje 10:58\ncert-loja-https     app-gateway                      ontem\n[d]Nenhuma pessoa lê os segredos no dia a dia; só as identidades dos serviços.[/]']
          ]
        }
      },

      /* 4 */ {
        k: 'imp', short: 'Defender for Cloud', t: 'Defender for Cloud: a postura da nuvem',
        body: [
          'Configuração errada é a principal causa de incidentes em nuvem. O <b>Microsoft Defender for Cloud</b> faz <b>CSPM</b> (gestão da postura de segurança): avalia os recursos contra políticas e padrões e gera <b>recomendações</b> e uma <b>pontuação segura</b>. A da Aurora Tech está em 54%.',
          'As recomendações apontam: uma conta de armazenamento com acesso público, VMs sem atualização, MFA ausente em donos da assinatura. Além da postura, os planos de <b>proteção de cargas de trabalho</b> geram alertas: foi o Defender for Servers que avisou da VM falando com o C2.'
        ],
        tip: ['key', 'CSPM previne (corrige configuração antes do ataque); proteção de cargas de trabalho detecta (alerta quando algo acontece no recurso).'],
        cap: 'O Defender for Cloud avalia os recursos do Azure e aponta o que corrigir primeiro.',
        chg: [['!', 'Armazenamento com acesso público'], ['!', '3 VMs sem atualização crítica'], ['+', 'Pontuação segura: 54% → 81% após correções']],
        cmd: 'defender-cloud recomendacoes --top 4',
        m: ['postura do Azure', 'Defender for Cloud', 'configuração errada', 'EM RISCO'],
        scene: {
          nodes: ['net', 'edge', 'afw', N('web', { st: 'infected' }), 'db', 'kv', N('dfc', { tag: ['pontuação segura 54%', 'amber'] })],
          links: AZL.concat([['dfc', 'web', 'mgmt'], ['dfc', 'db', 'mgmt']]),
          packets: [{ p: ['web', 'dfc'], k: 'alert', d: 1.8 }, { p: ['db', 'dfc'], k: 'alert', d: 1.8, w: 0.8 }].concat(WEB)
        },
        term: {
          chips: ['defender-cloud recomendacoes --top 4', 'defender-cloud alertas'],
          cmds: [
            ['defender-cloud recomendacoes --top 4', '[b]RECOMENDAÇÃO                                       GRAVIDADE   RECURSOS[/]\nContas de armazenamento devem impedir acesso público [r]alta[/]        1\nAplicar atualizações do sistema nas VMs              [r]alta[/]        3\nDonos da assinatura devem ter MFA                    [r]alta[/]        2\nRestringir portas de gerenciamento                   [y]média[/]       2\nPontuação segura: [y]54%[/]   [d](saída simulada)[/]'],
            ['defender-cloud alertas', '[b]ALERTA                                        RECURSO      GRAVIDADE[/]\nComunicação com IP malicioso detectada        vm-loja-02   [r]alta[/]\n[d]Gerado pelo plano de proteção de servidores.[/]']
          ]
        }
      },

      /* 5 */ {
        k: 'atk', short: 'E-mail e endpoint', t: 'Defender for Office 365 e for Endpoint',
        body: [
          'No escritório, chega uma campanha de phishing. O <b>Defender for Office 365</b> abre os anexos numa área isolada antes de entregar (<b>Anexos Seguros</b>) e verifica cada link no clique (<b>Links Seguros</b>). Quase tudo é barrado; um e-mail passa e um vendedor abre o anexo.',
          'No notebook, o <b>Defender for Endpoint</b> vê o documento iniciar o PowerShell e baixar um arquivo: comportamento típico de ataque. Ele bloqueia o processo, isola o notebook da rede e inicia uma investigação automática.'
        ],
        tip: ['key', 'Office 365 protege a <b>caixa de entrada e a colaboração</b> (e-mail, Teams, SharePoint); Endpoint protege o <b>dispositivo</b>.'],
        cap: 'A maior parte do phishing para no e-mail; o que passou é contido no notebook.',
        chg: [['+', '214 e-mails de phishing bloqueados'], ['!', '1 anexo aberto num notebook'], ['+', 'Notebook isolado e processo bloqueado pelo Defender for Endpoint']],
        cmd: 'defender endpoint alerta NB-VEND-07',
        m: ['e-mail e dispositivos', 'Defender for Office 365 / Endpoint', 'phishing + malware', 'CONTIDO'],
        scene: {
          nodes: ['net', N('mail', { bd: ['214 BLOQUEADOS', 'green'] }), N('pc', { st: 'isolated', tag: ['processo bloqueado', 'green'] }), 'ad', 'saas', N('xdr', { bd: ['ENDPOINT + O365', 'green'] })],
          links: [['net', 'mail', 'bad'], ['mail', 'pc', 'bad'], ['pc', 'ad'], ['pc', 'saas'], ['xdr', 'mail', 'mgmt'], ['xdr', 'pc', 'mgmt']],
          packets: [{ p: ['net', 'mail'], k: 'bad', d: 1.4, g: 0.3 }, { p: ['mail', 'pc'], k: 'bad', d: 1.6, w: 1 }, { p: ['xdr', 'pc'], k: 'rest', d: 1.6, w: 2 }]
        },
        term: {
          chips: ['defender office relatorio --hoje', 'defender endpoint alerta NB-VEND-07'],
          cmds: [
            ['defender office relatorio --hoje', '[b]PROTEÇÃO              DETECÇÕES[/]\nAnexos Seguros        [g]121 bloqueados[/]\nLinks Seguros         [g]93 cliques bloqueados[/]\nAntiphishing          [g]38 imitações de diretores[/]\nEntregue com risco    [y]1[/] (macro em documento novo)'],
            ['defender endpoint alerta NB-VEND-07', 'Alerta:   documento do Office iniciou PowerShell que baixou um executável\nAção:     [g]processo bloqueado · dispositivo isolado[/]\nInvestigação automática: [g]concluída[/] · 2 arquivos removidos']
          ]
        }
      },

      /* 6 */ {
        k: 'atk', short: 'Identidade e apps', t: 'Defender for Identity e for Cloud Apps',
        body: [
          'O atacante tentou aproveitar o notebook para mapear o AD local. O <b>Defender for Identity</b>, com sensores nos controladores de domínio, reconhece o padrão de <b>reconhecimento</b> de contas e grupos e o uso de uma credencial fora do normal.',
          'Ao mesmo tempo, o <b>Defender for Cloud Apps</b>, o <b>CASB</b> da Microsoft, mostra 140 apps SaaS em uso, dezenas sem aprovação (shadow IT), e um aplicativo que pediu permissão para ler todos os e-mails de um usuário: um consentimento OAuth suspeito, revogado na hora.'
        ],
        tip: ['key', 'Defender for <b>Identity</b> olha o <b>AD local</b>; Defender for <b>Cloud Apps</b> olha os <b>aplicativos SaaS</b> e o que eles podem acessar.'],
        cap: 'Sinais do AD local e dos apps SaaS chegam ao Defender XDR.',
        chg: [['!', 'Reconhecimento no AD a partir do NB-VEND-07'], ['!', 'App com permissão para ler todos os e-mails'], ['+', 'Consentimento OAuth revogado'], ['+', '31 apps não aprovados marcados como sancionar ou bloquear']],
        cmd: 'defender cloud-apps descoberta --resumo',
        m: ['AD local e SaaS', 'Defender for Identity / Cloud Apps', 'reconhecimento + app suspeito', 'DETECTADO'],
        scene: {
          nodes: ['net', 'mail', N('pc', { st: 'isolated' }), N('ad', { tag: ['reconhecimento detectado', 'amber'] }), N('saas', { tag: ['app lê todos os e-mails', 'amber'] }), 'xdr'],
          links: [['pc', 'ad', 'bad'], ['net', 'saas'], ['xdr', 'ad', 'mgmt'], ['xdr', 'saas', 'mgmt'], ['mail', 'pc']],
          packets: [{ p: ['pc', 'ad'], k: 'bad', d: 1.6 }, { p: ['ad', 'xdr'], k: 'alert', d: 1.8, w: 0.8 }, { p: ['saas', 'xdr'], k: 'alert', d: 1.8, w: 1.4 }]
        },
        term: {
          chips: ['defender identity alertas', 'defender cloud-apps descoberta --resumo'],
          cmds: [
            ['defender identity alertas', '[b]ALERTA                                         ORIGEM       GRAVIDADE[/]\nReconhecimento de usuários e grupos (SAMR)     NB-VEND-07   [y]média[/]\nUso suspeito de credencial                      NB-VEND-07   [r]alta[/]'],
            ['defender cloud-apps descoberta --resumo', 'Apps SaaS em uso: 140 · aprovados: 109 · [y]não aprovados: 31[/]\nApp OAuth "PDF Express Pro": permissão [r]Mail.Read (todos os e-mails)[/] → [g]revogado[/]\n[d]Saída simulada.[/]']
          ]
        }
      },

      /* 7 */ {
        k: 'def', short: 'Defender XDR', t: 'Defender XDR: tudo num incidente só',
        body: [
          'Sozinhos, os alertas parecem quatro problemas. No <b>portal do Microsoft Defender</b>, o <b>Defender XDR</b> correlaciona e-mail, notebook, identidade e apps num <b>incidente</b> só, com a história completa: phishing → anexo → PowerShell → reconhecimento no AD.',
          'Do mesmo portal, a equipe usa o <b>Defender Vulnerability Management</b> para ver quais notebooks têm a falha que o anexo explorou, e a <b>Microsoft Threat Intelligence</b> para saber quem é o grupo por trás e o que ele costuma fazer em seguida.'
        ],
        tip: ['key', 'XDR = detecção e resposta <b>estendidas</b>: em vez de um painel por produto, um incidente que conta a história inteira entre e-mail, endpoint, identidade e nuvem.'],
        cap: 'O Defender XDR junta os sinais num incidente e mostra o caminho do ataque.',
        chg: [['+', 'Incidente 4120 com 7 alertas correlacionados'], ['+', '42 notebooks com a falha explorada → atualização priorizada'], ['+', 'Perfil do grupo atacante consultado']],
        cmd: 'defender incidente 4120',
        m: ['e-mail, endpoint, identidade, apps', 'Defender XDR', 'campanha de phishing', 'CONTIDO'],
        scene: {
          nodes: ['net', 'mail', N('pc', { st: 'isolated' }), 'ad', 'saas', N('xdr', { tag: ['incidente 4120: 7 alertas', 'green'] })],
          links: [['xdr', 'mail', 'mgmt'], ['xdr', 'pc', 'mgmt'], ['xdr', 'ad', 'mgmt'], ['xdr', 'saas', 'mgmt'], ['net', 'mail'], ['mail', 'pc'], ['pc', 'ad']],
          packets: [{ p: ['mail', 'xdr'], k: 'alert', d: 1.8 }, { p: ['pc', 'xdr'], k: 'alert', d: 1.8, w: 0.5 }, { p: ['ad', 'xdr'], k: 'alert', d: 1.8, w: 1 }, { p: ['saas', 'xdr'], k: 'alert', d: 1.8, w: 1.5 }]
        },
        term: {
          chips: ['defender incidente 4120', 'defender vulnerabilidades --cve-explorada'],
          cmds: [
            ['defender incidente 4120', '[b]INCIDENTE 4120 · alta · 7 alertas · 4 fontes[/]\n10:02  Defender for Office 365  anexo com macro entregue\n10:06  Defender for Endpoint    PowerShell baixou executável · dispositivo isolado\n10:09  Defender for Identity    reconhecimento SAMR no AD\n10:15  Defender for Cloud Apps  consentimento OAuth suspeito\nEstado: [g]contido[/] · ativos afetados: 1 notebook, 1 conta'],
            ['defender vulnerabilidades --cve-explorada', 'Falha explorada pelo anexo: [r]presente em 42 notebooks[/] (versão antiga do Office)\nRecomendação: atualizar · prioridade [r]crítica[/] (exploração ativa)\n[d]Defender Vulnerability Management · saída simulada.[/]']
          ]
        }
      },

      /* 8 */ {
        k: 'def', short: 'Sentinel', t: 'Microsoft Sentinel: SIEM e SOAR na nuvem',
        body: [
          'Nem tudo é Microsoft: o firewall de uma filial, um sistema legado e logs de outra nuvem também importam. O <b>Microsoft Sentinel</b> é o <b>SIEM</b> que reúne tudo isso por <b>conectores de dados</b>, aplica <b>regras de análise</b> para gerar <b>incidentes</b> e permite <b>caçar</b> com consultas em <b>KQL</b>.',
          'Ele também é <b>SOAR</b>: <b>playbooks</b> automatizam a resposta. Quando a regra de “login de país incomum + acesso a dado sensível” dispara, o playbook desativa a sessão, abre o chamado e avisa o plantão, sem esperar ninguém acordar.'
        ],
        tip: ['key', '<b>SIEM</b> coleta, correlaciona e alerta; <b>SOAR</b> orquestra e automatiza a resposta. O Sentinel faz os dois, na nuvem.'],
        cap: 'O Sentinel recebe dados do Azure, do Defender e de fora da Microsoft e dispara playbooks.',
        chg: [['+', '14 conectores de dados ativos'], ['+', 'Regra de análise: login incomum + dado sensível'], ['+', 'Playbook: revogar sessão + chamado + aviso ao plantão']],
        cmd: 'sentinel consulta "SigninLogs | where ResultType != \'0\' | summarize falhas=count() by UserPrincipalName | top 3 by falhas"',
        m: ['toda a empresa', 'Microsoft Sentinel', '—', 'CONTROLADO'],
        scene: {
          nodes: ['net', 'edge', 'afw', 'web', 'db', 'kv', 'mail', 'pc', 'ad', 'saas', 'dfc', 'xdr', N('sen', { tag: ['SIEM + SOAR', 'violet'] })],
          links: AZL.concat([['dfc', 'sen', 'mgmt'], ['xdr', 'sen', 'mgmt'], ['afw', 'sen', 'mgmt'], ['mail', 'pc'], ['pc', 'ad']]),
          packets: [{ p: ['dfc', 'sen'], k: 'alert', d: 1.6 }, { p: ['xdr', 'sen'], k: 'alert', d: 1.6, w: 0.6 }, { p: ['afw', 'sen'], k: 'alert', d: 2.4, w: 1.2 }]
        },
        term: {
          chips: ['sentinel conectores', 'sentinel consulta "SigninLogs | where ResultType != \'0\' | summarize falhas=count() by UserPrincipalName | top 3 by falhas"', 'sentinel playbook mostrar resposta-login-incomum'],
          cmds: [
            ['sentinel conectores', '[b]CONECTOR                         ESTADO[/]\nMicrosoft Entra ID (logins)      [g]conectado[/]\nMicrosoft Defender XDR           [g]conectado[/]\nDefender for Cloud               [g]conectado[/]\nAzure Firewall                   [g]conectado[/]\nFirewall da filial (Syslog/CEF)  [g]conectado[/]\n… 14 no total'],
            ['sentinel consulta "SigninLogs | where ResultType != \'0\' | summarize falhas=count() by UserPrincipalName | top 3 by falhas"', 'UserPrincipalName              falhas\nana.souza@aurora-tech.com      [y]41[/]\nrafael.ti@aurora-tech.com      7\nmarcos.v@aurora-tech.com       5\n[d]KQL: a linguagem de consulta do Sentinel. ResultType "0" = login com sucesso.[/]'],
            ['sentinel playbook mostrar resposta-login-incomum', 'Gatilho:  incidente da regra “login incomum + dado sensível”\n1. revogar sessões do usuário no Entra ID\n2. abrir chamado no service desk\n3. avisar o plantão no Teams\n4. anexar a linha do tempo ao incidente']
          ]
        }
      },

      /* 9 */ {
        k: 'sum', short: 'Resumo', t: 'Resumo: que serviço protege o quê',
        body: [
          'No <b>Azure</b>: VNets e <b>NSGs</b> segmentam; <b>DDoS Protection</b>, <b>WAF</b> e <b>Azure Firewall</b> filtram; <b>Bastion</b> tira a administração da internet; <b>Key Vault</b> guarda segredos; <b>Defender for Cloud</b> cuida da postura e dos alertas das cargas de trabalho.',
          'No <b>Microsoft 365</b> e no escritório: o <b>Defender XDR</b> (Office 365, Endpoint, Identity, Cloud Apps, Vulnerability Management e Threat Intelligence) correlaciona incidentes no portal do Defender. E o <b>Microsoft Sentinel</b> junta tudo, inclusive o que não é Microsoft, como SIEM e SOAR.'
        ],
        tip: ['key', 'Na prova, associe pela pergunta: “postura da nuvem/pontuação segura” → Defender for Cloud; “anexos e links” → Defender for Office 365; “AD local” → Defender for Identity; “shadow IT/CASB” → Defender for Cloud Apps; “SIEM/SOAR” → Sentinel.'],
        cap: 'Cada parte do ambiente com seu serviço, e todos os sinais chegando ao Sentinel.',
        chg: [['+', 'Rede → VNet, NSG, DDoS Protection, WAF, Azure Firewall'], ['+', 'Acesso e segredos → Bastion, Key Vault'], ['+', 'Postura → Defender for Cloud'], ['+', 'Ameaças → Defender XDR'], ['+', 'Visão geral e automação → Sentinel']],
        cmd: 'microsoft seguranca mapa',
        m: ['tudo', 'Azure + Defender + Sentinel', '—', 'CONTROLADO'],
        scene: {
          nodes: ['net', 'edge', 'afw', 'web', 'db', 'bas', 'kv', 'mail', 'pc', 'ad', 'saas', 'dfc', 'xdr', 'sen'],
          links: AZL.concat([['bas', 'web', 'mgmt'], ['dfc', 'sen', 'mgmt'], ['xdr', 'sen', 'mgmt'], ['mail', 'pc'], ['pc', 'ad'], ['xdr', 'pc', 'mgmt']]),
          packets: WEB.concat([{ p: ['xdr', 'sen'], k: 'alert', d: 1.6, w: 1 }])
        },
        term: {
          chips: ['microsoft seguranca mapa'],
          cmds: [
            ['microsoft seguranca mapa', '[b]O QUE PROTEGER                    SERVIÇO[/]\n[c]Volume contra o site[/]              Azure DDoS Protection\n[c]Ataques à aplicação web[/]         Azure WAF\n[c]Tráfego entre redes/internet[/]    Azure Firewall · NSGs\n[c]RDP/SSH sem IP público[/]          Azure Bastion\n[c]Segredos, chaves, certificados[/]  Azure Key Vault\n[c]Postura e cargas no Azure[/]       Microsoft Defender for Cloud\n[c]E-mail · dispositivos · AD · SaaS[/] Defender XDR (Office 365, Endpoint, Identity, Cloud Apps)\n[c]Tudo junto + automação[/]          Microsoft Sentinel']
          ]
        }
      }
    ]
  };

  window.LESSONS[L.id] = L;
})();
