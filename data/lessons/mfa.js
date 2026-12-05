/* Cyber Visual — data/lessons/mfa.js
   Lição: Autenticação e MFA.
   AAA → fatores → SMS cai por SIM swap → TOTP cai por phishing em tempo real (AitM) → FIDO2 resiste
   → SSO (SAML/OIDC) → OAuth (autorização delegada) → PAM e acesso condicional.
   Formato da cena e marcações do console: ver data/lessons/ransomware.js. */
(function () {
  const N = (id, o) => Object.assign({ id }, o || {});
  const B = (sx, sy, w, d, h, c, ic, lb) => ({ cx: (sx + sy) / 2, cy: (sy - sx) / 2, w, d, h, c, ic, lb });

  const APPS = [['idp', 'mail', 'mgmt'], ['idp', 'crm', 'mgmt'], ['idp', 'rh', 'mgmt']];
  const LINKS = [['ana', 'idp']].concat(APPS);
  const LOGIN = { p: ['ana', 'idp'], d: 1.6 };
  const INTO = { p: ['idp', 'crm'], d: 1.4, w: 1.1 };

  const L = {
    id: 'mfa',
    title: 'Autenticação e MFA',
    lede: 'Quem é você, o que pode fazer e o que fez: entenda o AAA, por que nem todo segundo fator é igual e como SSO, OAuth e acesso privilegiado se encaixam.',
    min: 15, lvl: 'Iniciante',
    metrics: ['Fatores', 'Método', 'Resiste a phishing', 'Conta'],
    legend: [['ok', 'login'], ['bad', 'ataque'], ['rest', 'token / acesso liberado'], ['alert', 'pedido de autorização']],

    pos: {
      atk:   B(-12, -16, 2.2, 2.2, 38, 'red',    'hood',   'Atacante'),
      fake:  B(-6,  -14, 2.2, 2.2, 36, 'red',    'server', 'Login falso'),
      fido:  B(-14, -2, 1.6, 1.6, 20, 'green',  'key',    'Chave FIDO2'),
      ana:   B(-22,   2, 2.2, 2.2, 32, 'slate',  'user',   'Ana'),
      cel:   B(-18,   8, 1.6, 1.6, 22, 'slate',  'phone',  'Celular da Ana'),
      op:    B(-8,   14, 2.2, 2.2, 32, 'amber',  'phone',  'Operadora'),
      idp:   B(0,     0, 2.6, 2.6, 48, 'violet', 'user',   'Provedor de identidade'),
      third: B(4,   -12, 2,   2,   30, 'amber',  'doc',    'App de agenda (terceiro)'),
      mail:  B(15,  -7, 2.2, 2.2, 40, 'blue',   'mail',   'E-mail'),
      crm:   B(20,  -2, 2.2, 2.2, 40, 'blue',   'server', 'CRM'),
      rh:    B(13,   6, 2.2, 2.2, 40, 'blue',   'doc',    'Sistema de RH'),
      pam:   B(22,   8, 2,   2,   34, 'green',  'lock',   'Cofre de admin (PAM)')
    },
    zones: [
      { id: 'usr',  lb: 'USUÁRIA',    c: 'green',  ids: ['fido', 'ana', 'cel'] },
      { id: 'atk',  lb: 'ATACANTE',   c: 'red',    ids: ['atk', 'fake'] },
      { id: 'op',   lb: 'OPERADORA',  c: 'violet', ids: ['op'] },
      { id: 'apps', lb: 'SISTEMAS DA EMPRESA', c: 'blue', ids: ['mail', 'crm', 'rh', 'pam'] }
    ],

    learn: [
      { t: 'Diferenciar identificação, autenticação, autorização e accounting', at: 0 },
      { t: 'Classificar os fatores de autenticação', at: 1 },
      { t: 'Entender por que SMS e TOTP podem cair', at: 3 },
      { t: 'Usar FIDO2 como MFA resistente a phishing', at: 4 },
      { t: 'Explicar SSO com SAML e OpenID Connect', at: 5 },
      { t: 'Separar OAuth (autorização) de autenticação', at: 6 },
      { t: 'Controlar acesso privilegiado com PAM e acesso condicional', at: 7 }
    ],

    exam: {
      items: [
        'A sigla <b>AAA</b> reúne <b>autenticação</b> (provar quem você é), <b>autorização</b> (definir o que você pode fazer) e <b>accounting</b> (registrar o que você fez). A <b>identificação</b>, que é dizer quem você é, vem antes de tudo.',
        'Os fatores de autenticação são algo que você <b>sabe</b>, algo que você <b>tem</b> e algo que você <b>é</b> (biometria), além de <b>onde você está</b>. Dois itens do mesmo tipo, como senha e PIN, não formam MFA (autenticação multifator).',
        'O SMS é o segundo fator mais fraco, por causa da troca fraudulenta de chip (<i>SIM swap</i>). Códigos TOTP (senha temporária baseada em tempo) e notificações push não resistem a phishing em tempo real. Já as chaves <b>FIDO2</b> e as <b>passkeys</b> resistem, porque a chave confere se o site é o verdadeiro.',
        'O <b>SSO</b> (login único) usa <b>SAML</b>, baseado em XML e comum em empresas, ou <b>OpenID Connect</b>, que funciona sobre o OAuth 2.0. O <b>OAuth</b> serve para <b>autorização delegada</b>, e a <b>federação</b> é confiar no provedor de identidade de outra organização.',
        'O <b>PAM</b> (gerenciamento de acesso privilegiado) dá acesso de administrador sob demanda (<i>just-in-time</i>), com cofre de senhas, aprovação e gravação da sessão. O <b>acesso condicional</b> decide com base no contexto: aparelho, local e risco.'
      ],
      terms: ['Identificação', 'Autenticação', 'Autorização', 'Accounting', 'Fatores', 'SIM swap', 'TOTP', 'Push', 'AitM', 'FIDO2 / passkey', 'SSO', 'SAML', 'OpenID Connect', 'OAuth 2.0', 'Federação', 'PAM', 'Just-in-time', 'Acesso condicional']
    },

    termAll: [
      ['whoami', 'analista — identidade e acesso da Aurora Tech'],
      ['date', 'seg 07 dez 2026 09:00:41 -03']
    ],

    steps: [
      /* 1 */ {
        k: 'con', short: 'AAA', t: 'Quem é, o que pode, o que fez (AAA)',
        body: [
          'A Ana digita o usuário <code>ana.souza</code>: isso é <b>identificação</b>, só dizer quem é. Ao digitar a senha, ela <b>prova</b> que é ela: <b>autenticação</b>. Quem confere é o <b>provedor de identidade</b> da empresa.',
          'Depois, o sistema decide o que ela pode ver no CRM: <b>autorização</b>. E tudo fica registrado no log: <b>accounting</b>. Autenticação, autorização e accounting formam o <b>AAA</b>.'
        ],
        tip: ['key', 'Autenticar é provar <b>quem</b> você é. Autorizar é decidir <b>o que</b> você pode fazer. Uma não implica a outra.'],
        cap: 'A Ana se autentica no provedor de identidade, que libera o acesso ao CRM.',
        m: ['1 (senha)', 'usuário + senha', 'BAIXA', 'normal'],
        scene: { nodes: ['ana', 'idp', 'mail', 'crm', 'rh'], links: LINKS, packets: [LOGIN, INTO] },
        term: {
          chips: ['id ana.souza', 'tail -n 2 acesso.log'],
          cmds: [
            ['id ana.souza', 'usuário=[c]ana.souza[/]        [d]← identificação[/]\ngrupos=financeiro, crm-leitura  [d]← base da autorização[/]'],
            ['tail -n 2 acesso.log', '09:00:12  [g]AUTENTICADO[/]  ana.souza  método=senha  ip=10.0.1.21   [d]← accounting[/]\n09:00:15  [g]AUTORIZADO[/]   ana.souza  app=CRM  permissão=leitura']
          ]
        }
      },

      /* 2 */ {
        k: 'con', short: 'Fatores', t: 'Fatores: saber, ter, ser',
        body: [
          'Um fator de autenticação é um <b>tipo</b> de prova. Algo que você <b>sabe</b> (senha, PIN), algo que você <b>tem</b> (celular, token, cartão) e algo que você <b>é</b> (digital, rosto). Às vezes entra também <b>onde você está</b>.',
          '<b>MFA</b> exige fatores de <b>tipos diferentes</b>. A empresa liga o MFA: além da senha, a Ana recebe um código no celular. Senha + pergunta secreta não contaria, porque as duas são “algo que você sabe”.'
        ],
        tip: ['warn', 'Pegadinha comum: “senha + PIN” ou “senha + pergunta de segurança” é autenticação de <b>um fator</b>, só que com duas etapas.'],
        cap: 'Agora o login pede a senha (sabe) e um código que chega no celular (tem).',
        chg: [['+', 'Segundo fator: código no celular']],
        cmd: 'mfa fatores',
        m: ['2', 'senha + código SMS', 'BAIXA', 'normal'],
        scene: {
          nodes: [N('ana', { bd: ['SABE', 'blue'] }), N('cel', { bd: ['TEM', 'green'] }), 'idp', 'mail', 'crm', 'rh'],
          links: LINKS.concat([['ana', 'cel']]),
          packets: [LOGIN, { p: ['idp', 'ana', 'cel'], k: 'alert', d: 1.8, w: 0.9 }, { p: ['idp', 'crm'], d: 1.4, w: 2.2 }]
        },
        term: {
          chips: ['mfa fatores'],
          cmds: [
            ['mfa fatores', '[b]FATOR              EXEMPLOS[/]\n[c]Algo que sabe[/]      senha, PIN, pergunta secreta\n[c]Algo que tem[/]       celular, token, cartão inteligente, chave FIDO2\n[c]Algo que é[/]         digital, rosto, íris, voz\n[c]Onde está[/]          país, rede da empresa (atributo de contexto)\n[y]MFA = pelo menos dois TIPOS diferentes.[/]']
          ]
        }
      },

      /* 3 */ {
        k: 'atk', short: 'SIM swap', t: 'SMS: o golpe da troca de chip',
        body: [
          'O atacante já tem a senha da Ana (de um vazamento). Falta o código por SMS. Ele liga para a <b>operadora</b> fingindo ser a Ana, diz que perdeu o celular e pede um chip novo para o mesmo número. Isso é <b>SIM swap</b>.',
          'O celular da Ana fica sem sinal e todos os SMS passam a chegar no chip do atacante, inclusive o código de login. O segundo fator dependia de um terceiro que foi enganado.'
        ],
        tip: ['warn', 'SMS ainda é melhor que nada, mas é o segundo fator mais fraco: depende da operadora e pode ser desviado ou interceptado.'],
        cap: 'A operadora transfere o número para o atacante, que recebe o código e entra na conta.',
        chg: [['!', 'Número da Ana transferido para outro chip'], ['!', 'Código SMS recebido pelo atacante']],
        cmd: 'operadora historico 11-9xxxx-5678',
        m: ['2', 'senha + código SMS', 'BAIXA', 'INVADIDA'],
        scene: {
          nodes: ['ana', N('cel', { st: 'isolated', tag: ['sem sinal', 'amber'] }), N('op', { tag: ['chip trocado', 'red'] }), 'atk', N('idp', { tag: ['login do atacante', 'red'] }), 'mail', 'crm', 'rh'],
          links: LINKS.concat([['ana', 'cel'], ['op', 'cel', 'cut'], ['atk', 'op', 'bad'], ['atk', 'idp', 'bad']]),
          packets: [{ p: ['atk', 'op'], k: 'bad', d: 1.8 }, { p: ['op', 'atk'], k: 'bad', d: 1.8, w: 1.2 }, { p: ['atk', 'idp', 'mail'], k: 'bad', d: 2, w: 2.2 }]
        },
        term: {
          chips: ['operadora historico 11-9xxxx-5678', 'tail -n 1 acesso.log'],
          cmds: [
            ['operadora historico 11-9xxxx-5678', '14:02  ligação para a central: “perdi o celular, quero um chip novo”\n14:06  [r]troca de chip aprovada[/] (validação: nome + data de nascimento)\n14:06  chip antigo desativado · [r]SMS redirecionados para o chip novo[/]'],
            ['tail -n 1 acesso.log', '14:11:40  [g]AUTENTICADO[/]  ana.souza  método=senha+SMS  ip=[r]203.0.113.117[/]  [y]← não é a Ana[/]']
          ]
        }
      },

      /* 4 */ {
        k: 'atk', short: 'Phishing AitM', t: 'Phishing em tempo real: o código também cai',
        body: [
          'A empresa troca o SMS por um app de códigos (<b>TOTP</b>). Então o atacante manda à Ana um link para <code>login-aurora-tech.com</code>, uma cópia perfeita da tela de login.',
          'A Ana digita senha e código. A página falsa repassa os dois <b>na hora</b> para o site verdadeiro, completa o login e guarda o <b>cookie de sessão</b>. É um <b>adversary-in-the-middle (AitM)</b>: o código era válido, só foi entregue para o lugar errado.'
        ],
        tip: ['warn', 'TOTP, push e SMS dependem de a pessoa perceber que o site é falso. Se ela não perceber, entrega o segundo fator junto com a senha.'],
        cap: 'A Ana entrega senha + código ao login falso, que os repassa ao verdadeiro e rouba a sessão.',
        chg: [['!', 'Página de login falsa idêntica'], ['!', 'Senha + código repassados em tempo real']],
        cmd: 'cat link_recebido.txt',
        m: ['2', 'senha + TOTP', 'BAIXA', 'INVADIDA'],
        scene: {
          nodes: [N('ana', { tag: ['digitou senha + código', 'red'] }), 'cel', 'atk', N('fake', { tag: ['login-aurora-tech.com', 'red'] }), N('idp', { tag: ['sessão roubada', 'red'] }), 'mail', 'crm', 'rh'],
          links: APPS.concat([['ana', 'fake', 'bad'], ['fake', 'idp', 'bad'], ['atk', 'fake', 'bad']]),
          packets: [{ p: ['ana', 'fake'], k: 'bad', d: 1.6 }, { p: ['fake', 'idp'], k: 'bad', d: 1.4, w: 1 }, { p: ['idp', 'fake', 'atk'], k: 'bad', d: 1.8, w: 1.9 }]
        },
        term: {
          chips: ['cat link_recebido.txt', 'proxy-reverso log'],
          cmds: [
            ['cat link_recebido.txt', 'Assunto: Sua senha expira hoje\nAtualize em: https://[r]login-aurora-tech.com[/]/sso?ref=ana\n[d]O real é login.aurora-tech.com — reparou no hífen?[/]'],
            ['proxy-reverso log', '[d]# servidor do atacante, repassando tudo ao site real[/]\n10:31:02  usuário=ana.souza  senha=[r]********[/]\n10:31:09  código TOTP=[r]482913[/]  → repassado em 0,4 s  → [r]aceito[/]\n10:31:10  cookie de sessão capturado: [r]sid=7ac1…f02[/]']
          ]
        }
      },

      /* 5 */ {
        k: 'def', short: 'FIDO2', t: 'FIDO2: o fator que não se deixa enganar',
        body: [
          'A Aurora Tech distribui <b>chaves de segurança FIDO2</b> (ou passkeys no celular). No login, a chave assina um desafio, e a assinatura inclui o <b>endereço do site</b> que está pedindo.',
          'Na página falsa, a chave percebe que o site não é <code>login.aurora-tech.com</code> e não responde. Não há código para digitar, copiar ou repassar. Por isso FIDO2 é chamado de MFA <b>resistente a phishing</b>.'
        ],
        tip: ['key', 'A biometria ou o PIN da chave ficam <b>no próprio aparelho</b>: servem para destravar a chave, não viajam pela rede.'],
        cap: 'Na página falsa, a chave não responde; no site real, o login acontece normalmente.',
        chg: [['+', 'Chaves FIDO2 / passkeys para todos'], ['+', 'SMS desativado como segundo fator']],
        cmd: 'webauthn log ana.souza',
        m: ['2 (chave + PIN)', 'FIDO2 / passkey', 'ALTA', 'PROTEGIDA'],
        scene: {
          nodes: [N('ana', { bd: ['FIDO2', 'green'] }), N('fido', { tag: ['só responde ao site real', 'green'] }), 'cel', 'atk', 'fake', 'idp', 'mail', 'crm', 'rh'],
          links: LINKS.concat([['ana', 'fido'], ['ana', 'fake', 'bad'], ['atk', 'fake', 'bad']]),
          packets: [{ p: ['ana', 'fake'], k: 'bad', d: 1.6, blk: true }, { p: ['fido', 'ana', 'idp'], k: 'rest', d: 2, w: 1.2 }, { p: ['idp', 'crm'], k: 'rest', d: 1.4, w: 2.4 }]
        },
        term: {
          chips: ['webauthn log ana.souza'],
          cmds: [
            ['webauthn log ana.souza', '10:31:02  pedido de login vindo de [r]login-aurora-tech.com[/]\n          chave registrada para [g]login.aurora-tech.com[/] → [r]sem credencial para este site[/]\n10:35:40  pedido de login vindo de [g]login.aurora-tech.com[/]\n          PIN confirmado no aparelho · assinatura [g]válida[/] → [g]AUTENTICADO[/]']
          ]
        }
      },

      /* 6 */ {
        k: 'con', short: 'SSO', t: 'SSO: um login, vários sistemas',
        body: [
          'Em vez de uma senha por sistema, a Ana entra <b>uma vez</b> no provedor de identidade (IdP). E-mail, CRM e RH confiam no IdP: recebem dele um <b>token assinado</b> dizendo “esta é a Ana e ela pertence ao financeiro”. Isso é <b>SSO</b>.',
          'Os padrões mais comuns são <b>SAML</b> (XML, muito usado em sistemas corporativos) e <b>OpenID Connect</b> (sobre OAuth 2.0, comum em apps web e móveis). Quando a Ana sair da empresa, basta desativar uma conta para cortar tudo.'
        ],
        tip: ['key', 'SSO concentra o risco: o IdP vira a joia da coroa. Por isso ele merece o MFA mais forte e o monitoramento mais atento.'],
        cap: 'Um login no IdP (violeta) gera tokens assinados (verde) aceitos por todos os sistemas.',
        chg: [['+', 'Provedor de identidade central'], ['+', 'Apps confiam em tokens SAML / OIDC'], ['~', 'Desligamento: uma conta, todos os acessos']],
        cmd: 'saml decode resposta.xml',
        m: ['2 (chave + PIN)', 'SSO (SAML / OIDC)', 'ALTA', 'PROTEGIDA'],
        scene: {
          nodes: [N('ana', { bd: ['FIDO2', 'green'] }), 'fido', N('idp', { tag: ['um login, vários sistemas', 'violet'] }), 'mail', 'crm', 'rh'],
          links: LINKS.concat([['ana', 'fido']]),
          packets: [{ p: ['ana', 'idp'], k: 'alert', d: 1.6 }, { p: ['idp', 'mail'], k: 'rest', d: 1.2, w: 1.1 }, { p: ['idp', 'crm'], k: 'rest', d: 1.2, w: 1.4 }, { p: ['idp', 'rh'], k: 'rest', d: 1.2, w: 1.7 }]
        },
        term: {
          chips: ['saml decode resposta.xml', 'sso apps ana.souza'],
          cmds: [
            ['saml decode resposta.xml', 'Issuer:     https://idp.aurora-tech.com\nSubject:    [c]ana.souza@aurora-tech.com[/]\nAttributes: grupo=financeiro\nValid:      09:00 → 17:00\nSignature:  [g]válida[/] (certificado do IdP)\n[d]O CRM nunca vê a senha da Ana: só confia nessa afirmação assinada.[/]'],
            ['sso apps ana.souza', 'E-mail ............ [g]OIDC[/]\nCRM ............... [g]SAML[/]\nSistema de RH ..... [g]SAML[/]']
          ]
        }
      },

      /* 7 */ {
        k: 'con', short: 'OAuth', t: 'OAuth: autorizar sem entregar a senha',
        body: [
          'A Ana quer que um app de agenda de terceiros leia o calendário dela. Antigamente, ela daria a senha ao app. Com <b>OAuth 2.0</b>, o IdP mostra uma tela de consentimento: “Agenda Fácil quer <b>ler seu calendário</b>”.',
          'Ela aceita e o app recebe um <b>token</b> limitado a esse <b>escopo</b> e com prazo de validade. O app nunca vê a senha e não consegue ler e-mails nem mexer no RH. OAuth é <b>autorização delegada</b>, não autenticação.'
        ],
        tip: ['key', '<b>Federação</b> é parente: a Aurora Tech pode aceitar o login de um parceiro, confiando no IdP <b>dele</b>, sem criar contas duplicadas.'],
        cap: 'A Ana consente (violeta) e o app recebe só um token de leitura de calendário (verde).',
        chg: [['+', 'Token com escopo “ler calendário”'], ['+', 'Validade de 1 hora, revogável']],
        cmd: 'oauth token info',
        m: ['—', 'OAuth 2.0 (autorização)', 'ALTA', 'PROTEGIDA'],
        scene: {
          nodes: [N('ana', { bd: ['FIDO2', 'green'] }), 'fido', 'idp', N('third', { tag: ['escopo: ler calendário', 'amber'] }), 'mail', 'crm', 'rh'],
          links: LINKS.concat([['ana', 'fido'], ['idp', 'third'], ['third', 'mail']]),
          packets: [{ p: ['ana', 'idp'], k: 'alert', d: 1.6 }, { p: ['idp', 'third'], k: 'rest', d: 1.4, w: 1.1 }, { p: ['third', 'mail'], k: 'rest', d: 1.4, w: 2 }]
        },
        term: {
          chips: ['oauth token info'],
          cmds: [
            ['oauth token info', 'client:      Agenda Fácil\nusuário:     ana.souza\nscope:       [g]calendar.read[/]\nexpires_in:  3600 s\n[d]Tentar ler e-mails com este token → 403 Forbidden (fora do escopo).[/]']
          ]
        }
      },

      /* 8 */ {
        k: 'def', short: 'PAM', t: 'Acesso privilegiado e acesso condicional',
        body: [
          'Contas de administrador são o alvo preferido. Com <b>PAM</b>, ninguém tem admin permanente: a Ana pede acesso ao CRM, o gestor aprova e ela recebe permissão por <b>1 hora</b> (<i>just-in-time</i>). A senha fica num cofre, é trocada depois e a sessão é gravada.',
          'O IdP também passa a aplicar <b>acesso condicional</b>: aparelho da empresa e atualizado, país esperado, risco baixo. Fora disso, pede uma prova extra ou nega. E todo o caminho fica no log, completando o <b>accounting</b>.'
        ],
        tip: ['key', 'Menor privilégio no tempo também: acesso de admin só quando precisa, pelo tempo que precisa.'],
        cap: 'O pedido de admin passa pelo cofre PAM (violeta), que libera acesso temporário ao CRM.',
        chg: [['+', 'Admin sob demanda por 1 hora (PAM)'], ['+', 'Acesso condicional no IdP'], ['+', 'Sessões de admin gravadas']],
        cmd: 'pam solicitar admin-crm --tempo 1h',
        m: ['2 + contexto', 'condicional + PAM', 'ALTA', 'PROTEGIDA'],
        scene: {
          nodes: [N('ana', { bd: ['FIDO2', 'green'] }), 'fido', N('idp', { bd: ['CONDICIONAL', 'green'] }), 'mail', 'crm', 'rh', N('pam', { tag: ['admin por 1 h', 'green'] })],
          links: LINKS.concat([['ana', 'fido'], ['idp', 'pam'], ['pam', 'crm', 'mgmt']]),
          packets: [{ p: ['ana', 'idp', 'pam'], k: 'alert', d: 2 }, { p: ['pam', 'crm'], k: 'rest', d: 1.2, w: 1.4 }]
        },
        term: {
          chips: ['pam solicitar admin-crm --tempo 1h', 'idp politica acesso-condicional'],
          cmds: [
            ['pam solicitar admin-crm --tempo 1h', 'Pedido #882 · admin-crm · 1 h · motivo: “corrigir cadastro de cliente”\n09:14  [g]aprovado[/] por renata.alves (gestora)\n09:14  credencial temporária liberada · [y]sessão gravada[/]\n10:14  acesso expirado · [g]senha do admin trocada automaticamente[/]'],
            ['idp politica acesso-condicional', '[b]CONDIÇÃO                         AÇÃO[/]\naparelho gerenciado e atualizado  [g]permitir[/]\npaís fora da lista                [r]bloquear[/]\nrisco de login alto               [y]exigir chave FIDO2 de novo[/]\napp de admin                      [y]exigir PAM[/]']
          ]
        }
      },

      /* 9 */ {
        k: 'sum', short: 'Resumo', t: 'Resumo: identidade em camadas',
        body: [
          '<b>AAA</b> separa provar quem é, decidir o que pode e registrar o que fez. <b>MFA</b> combina fatores de tipos diferentes, mas eles não são iguais: SMS cai por SIM swap, TOTP e push caem por phishing em tempo real, <b>FIDO2</b> resiste.',
          '<b>SSO</b> (SAML, OIDC) centraliza o login; <b>OAuth</b> delega permissões sem entregar senha; <b>PAM</b> e <b>acesso condicional</b> protegem o que é mais sensível.'
        ],
        tip: ['key', 'Na prova: “resistente a phishing” → FIDO2/passkey. “Autorização delegada” → OAuth. “Afirmação em XML” → SAML. “Admin temporário” → PAM / just-in-time.'],
        cap: 'Login com FIDO2 no IdP, SSO para os sistemas e admin só via cofre PAM.',
        chg: [['+', 'SMS → trocado por FIDO2'], ['+', 'Senhas por sistema → SSO'], ['+', 'Senha dada a apps → OAuth'], ['+', 'Admin permanente → PAM just-in-time']],
        cmd: 'aaa resumo',
        m: ['2 + contexto', 'FIDO2 + SSO + PAM', 'ALTA', 'PROTEGIDA'],
        scene: {
          nodes: [N('ana', { bd: ['FIDO2', 'green'] }), 'fido', 'cel', 'atk', 'fake', N('idp', { bd: ['CONDICIONAL', 'green'] }), 'mail', 'crm', 'rh', 'pam'],
          links: LINKS.concat([['ana', 'fido'], ['idp', 'pam'], ['pam', 'crm', 'mgmt'], ['ana', 'fake', 'bad']]),
          packets: [{ p: ['ana', 'fake'], k: 'bad', d: 1.6, blk: true }, { p: ['ana', 'idp'], k: 'alert', d: 1.6, w: 0.8 }, { p: ['idp', 'mail'], k: 'rest', d: 1.2, w: 1.9 }, { p: ['idp', 'rh'], k: 'rest', d: 1.2, w: 2.2 }]
        },
        term: {
          chips: ['aaa resumo'],
          cmds: [
            ['aaa resumo', '[b]CONCEITO           PERGUNTA                       EXEMPLO NA LIÇÃO[/]\n[c]Autenticação[/]       quem é você?                   FIDO2 + PIN\n[c]Autorização[/]        o que pode fazer?              grupo financeiro, escopo OAuth\n[c]Accounting[/]         o que fez?                     acesso.log, sessão gravada no PAM\n[v]SSO[/]                um login vale para todos?      SAML / OIDC no IdP\n[v]PAM[/]                admin quando e por quanto?     just-in-time, 1 hora']
          ]
        }
      }
    ]
  };

  window.LESSONS[L.id] = L;
})();
