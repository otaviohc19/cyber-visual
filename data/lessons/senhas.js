/* Cyber Visual — data/lessons/senhas.js
   Lição: Ataques a senhas e credenciais.
   Quatro jeitos de uma senha cair (força bruta, spraying, credential stuffing, quebra offline)
   e as defesas em camadas (MFA, limites + SIEM, senhas vazadas bloqueadas, passkeys).
   Formato da cena e marcações do console: ver data/lessons/ransomware.js. */
(function () {
  const N = (id, o) => Object.assign({ id }, o || {});
  const B = (sx, sy, w, d, h, c, ic, lb) => ({ cx: (sx + sy) / 2, cy: (sy - sx) / 2, w, d, h, c, ic, lb });

  const USERS = ['ana', 'bruno', 'caio'];
  const BASE = USERS.concat(['portal', 'ad']);
  const LINKS = [['ana', 'portal'], ['bruno', 'portal'], ['caio', 'portal'], ['portal', 'ad']];
  const ATK = [['atk', 'portal', 'bad']];
  const LOGINS = [{ p: ['ana', 'portal', 'ad'], d: 2 }, { p: ['caio', 'portal', 'ad'], d: 2, w: 1.1 }];
  const HIT = (n, k, w) => ({ p: ['atk', 'portal'], k: k || 'bad', d: 1, w: w || 0, g: 0.25 });

  const L = {
    id: 'senhas',
    title: 'Ataques a senhas e credenciais',
    lede: 'Força bruta, password spraying, credential stuffing e quebra offline: quatro jeitos de uma senha cair, e por que MFA e passkeys mudam o jogo.',
    min: 13, lvl: 'Iniciante',
    metrics: ['Ataque', 'Tentativas', 'Contas invadidas', 'Defesa'],
    legend: [['ok', 'login normal'], ['bad', 'ataque'], ['alert', 'MFA / alerta']],

    pos: {
      leak:   B(-26, -14, 2.2, 2.2, 36, 'red',    'db',     'Vazamento antigo'),
      atk:    B(-19,  -6, 2.2, 2.2, 38, 'red',    'hood',   'Atacante'),
      ana:    B(-22,   6, 2,   2,   30, 'slate',  'user',   'Ana'),
      bruno:  B(-17,   9, 2,   2,   30, 'slate',  'user',   'Bruno'),
      caio:   B(-12,  12, 2,   2,   30, 'slate',  'user',   'Caio'),
      mfa:    B(-7,   15, 1.8, 1.8, 24, 'green',  'phone',  'App de MFA'),
      portal: B(-4,    0, 2.4, 2.4, 44, 'blue',   'lock',   'Portal de login'),
      ad:     B(4,    -4, 2.4, 2.4, 50, 'violet', 'key',    'AD (contas)'),
      siem:   B(8,     8, 2.2, 2.2, 38, 'violet', 'eye',    'SIEM')
    },
    zones: [
      { id: 'inet', lb: 'INTERNET',     c: 'red',   ids: ['leak', 'atk'] },
      { id: 'usr',  lb: 'FUNCIONÁRIOS', c: 'green', ids: ['ana', 'bruno', 'caio', 'mfa'] },
      { id: 'aur',  lb: 'AURORA TECH',  c: 'blue',  ids: ['portal', 'ad', 'siem'] }
    ],

    learn: [
      { t: 'Diferenciar força bruta e password spraying', at: 2 },
      { t: 'Entender credential stuffing e o risco de reutilizar senha', at: 3 },
      { t: 'Explicar por que o ataque offline não tem limite', at: 4 },
      { t: 'Usar MFA sem cair em “MFA fatigue”', at: 5 },
      { t: 'Detectar ataques a senha com limites e SIEM', at: 6 },
      { t: 'Montar uma política de senhas moderna com passkeys', at: 7 }
    ],

    exam: {
      items: [
        'Na <b>força bruta</b>, o atacante testa muitas senhas contra uma única conta. No <b>password spraying</b>, ele testa poucas senhas comuns contra muitas contas, ficando abaixo do limite de bloqueio.',
        'No <b>credential stuffing</b>, o atacante testa pares de e-mail e senha vazados de outro site. Isso só funciona porque as pessoas <b>reutilizam</b> senhas.',
        'O ataque <b>online</b> esbarra em bloqueio e limite de tentativas. O ataque <b>offline</b>, feito com os hashes em mãos, não tem limite nenhum, e por isso o sal e o alongamento são tão importantes.',
        'As defesas são <b>MFA</b> (autenticação multifator), bloqueio e limite de tentativas, detecção no SIEM (a central que analisa os logs), bloqueio de senhas já vazadas, gerenciador de senhas e <b>passkeys (FIDO2)</b>, que resistem a phishing.',
        'Os indicadores que caem são muitas falhas seguidas de um sucesso, <b>viagem impossível</b>, login fora do horário e bloqueios de conta em massa.'
      ],
      terms: ['Força bruta', 'Ataque de dicionário', 'Password spraying', 'Credential stuffing', 'Ataque online', 'Ataque offline', 'Pass-the-hash', 'Bloqueio de conta', 'MFA fatigue', 'Number matching', 'Passkey / FIDO2', 'Gerenciador de senhas', 'Viagem impossível']
    },

    termAll: [
      ['whoami', 'analista — SOC da Aurora Tech'],
      ['date', 'sex 04 dez 2026 03:22:18 -03']
    ],

    steps: [
      /* 1 */ {
        k: 'con', short: 'Como cai', t: 'Como uma senha cai',
        body: [
          'Os funcionários da Aurora Tech entram no portal com usuário e senha, conferidos no AD. Para o atacante, cada senha é uma porta.',
          'Existem dois jeitos de atacar: <b>online</b>, tentando senhas direto no portal (lento e barulhento), e <b>offline</b>, quebrando hashes roubados no próprio computador (rápido e invisível). E há um atalho: senhas que já vazaram em outro lugar.'
        ],
        tip: ['key', 'Uma senha só protege enquanto é <b>secreta</b>, <b>difícil de adivinhar</b> e <b>única</b>. Cada ataque desta lição quebra uma dessas três condições.'],
        cap: 'Login normal: os funcionários entram pelo portal, que confere a senha no AD.',
        m: ['—', '—', '0', '—'],
        scene: { nodes: BASE, links: LINKS, packets: LOGINS.concat([{ p: ['bruno', 'portal', 'ad'], d: 2, w: 2.1 }]) },
        term: {
          chips: ['cat ataques_senha.txt'],
          cmds: [
            ['cat ataques_senha.txt', '[b]ATAQUE               ONDE      COMO[/]\n[c]Força bruta[/]          online    muitas senhas, uma conta\n[c]Password spraying[/]    online    uma senha comum, muitas contas\n[c]Credential stuffing[/]  online    pares vazados de outro site\n[r]Quebra offline[/]       offline   hashes roubados + GPU, sem limite']
          ]
        }
      },

      /* 2 */ {
        k: 'atk', short: 'Força bruta', t: 'Força bruta: martelando uma conta',
        body: [
          'O atacante escolhe a conta <code>admin</code> e dispara uma lista de senhas, uma atrás da outra. Isso é <b>força bruta</b>; usando uma lista de senhas comuns, chama-se <b>ataque de dicionário</b>.',
          'Na quinta falha, o portal <b>bloqueia a conta</b> por 15 minutos. Online, força bruta é lenta e chama atenção: cada tentativa passa pelo servidor e fica no log.'
        ],
        tip: ['warn', 'Bloqueio tem efeito colateral: o atacante pode bloquear contas de propósito só para atrapalhar (negação de serviço). Por isso o bloqueio costuma ser temporário e progressivo.'],
        cap: 'Uma rajada de tentativas contra a conta admin (vermelho) até o portal bloquear.',
        chg: [['!', 'Tentativas em sequência na conta admin'], ['+', 'Conta bloqueada após 5 falhas']],
        cmd: 'tail -n 6 auth.log',
        m: ['Força bruta online', '5 numa conta', '0', 'bloqueio de conta'],
        scene: {
          nodes: ['atk', 'ana', 'bruno', 'caio', N('portal', { tag: ['admin bloqueado', 'amber'] }), 'ad'],
          links: LINKS.concat(ATK),
          packets: [0, 0.3, 0.6, 0.9, 1.2].map(w => HIT(0, 'bad', w)).concat([LOGINS[0]])
        },
        term: {
          chips: ['tail -n 6 auth.log'],
          cmds: [
            ['tail -n 6 auth.log', '03:00:01  [r]FALHA[/]     admin  de 203.0.113.45  senha=123456\n03:00:02  [r]FALHA[/]     admin  de 203.0.113.45  senha=admin\n03:00:02  [r]FALHA[/]     admin  de 203.0.113.45  senha=password\n03:00:03  [r]FALHA[/]     admin  de 203.0.113.45  senha=Aurora123\n03:00:03  [r]FALHA[/]     admin  de 203.0.113.45  senha=qwerty\n03:00:04  [y]BLOQUEADA[/] admin  por 15 min (5 falhas seguidas)\n[d](o log real nunca grava a senha tentada; aqui é só para estudo)[/]']
          ]
        }
      },

      /* 3 */ {
        k: 'atk', short: 'Spraying', t: 'Password spraying: uma senha, todas as contas',
        body: [
          'O atacante muda de tática: em vez de muitas senhas numa conta, tenta <b>uma</b> senha comum, como <code>Verao2026!</code>, em <b>todas</b> as contas. Depois espera meia hora e tenta outra.',
          'Cada conta leva só uma falha e nunca chega ao limite de bloqueio. Entre 300 funcionários, alguém usa a senha da estação: o Bruno. Isso é <b>password spraying</b>.'
        ],
        tip: ['warn', 'O sinal está no conjunto, não na conta: <b>um mesmo IP</b> errando a senha de <b>centenas de contas diferentes</b>, uma vez cada.'],
        cap: 'Tentativas espaçadas em várias contas, sem bloquear nenhuma. A do Bruno cai.',
        chg: [['!', 'Uma tentativa por conta, abaixo do limite'], ['!', 'Conta do Bruno invadida']],
        cmd: 'grep 203.0.113.45 auth.log',
        m: ['Password spraying', '1 por conta', '1', '—'],
        scene: {
          nodes: ['atk', 'ana', N('bruno', { st: 'infected', tag: ['senha: Verao2026!', 'red'] }), 'caio', 'portal', 'ad'],
          links: LINKS.concat(ATK),
          packets: [{ p: ['atk', 'portal', 'ad'], k: 'bad', d: 2.2 }, { p: ['atk', 'portal', 'ad'], k: 'bad', d: 2.2, w: 1.4 }, LOGINS[1]]
        },
        term: {
          chips: ['grep 203.0.113.45 auth.log'],
          cmds: [
            ['grep 203.0.113.45 auth.log', '03:30:10  [r]FALHA[/]    ana.souza    de 203.0.113.45\n03:30:12  [r]FALHA[/]    caio.melo    de 203.0.113.45\n03:30:15  [r]FALHA[/]    diego.reis   de 203.0.113.45\n  … [d](mais 296 contas, 1 falha cada)[/]\n03:31:02  [g]SUCESSO[/]  [r]bruno.lima[/]   de 203.0.113.45\n[y]Nenhuma conta chegou a 5 falhas: o bloqueio não disparou.[/]']
          ]
        }
      },

      /* 4 */ {
        k: 'atk', short: 'Stuffing', t: 'Credential stuffing: a senha que vazou em outro lugar',
        body: [
          'Um fórum de jogos onde o Caio tinha cadastro foi invadido anos atrás, e a lista de e-mails e senhas circula na internet. O atacante testa esses pares no portal da Aurora Tech.',
          'O Caio usava a <b>mesma senha</b> no fórum e no trabalho, então ela funciona de primeira. Isso é <b>credential stuffing</b>: não há adivinhação, só reaproveitamento de credenciais vazadas.'
        ],
        tip: ['warn', 'Senha forte não salva quem reutiliza: se ela vazou em qualquer site, vale em todos onde foi repetida.'],
        cap: 'A lista vazada (violeta) alimenta o atacante, que entra na conta do Caio na primeira tentativa.',
        chg: [['!', 'Lista vazada com 12 mil e-mails da empresa'], ['!', 'Conta do Caio invadida']],
        cmd: 'head -n 3 combolist.txt',
        m: ['Credential stuffing', '12 mil pares', '2', '—'],
        scene: {
          nodes: [N('leak', { tag: ['senhas de 2021', 'red'] }), 'atk', 'ana', N('bruno', { st: 'infected' }), N('caio', { st: 'infected', tag: ['reusou a senha', 'red'] }), 'portal', 'ad'],
          links: LINKS.concat(ATK, [['leak', 'atk', 'mgmt']]),
          packets: [{ p: ['leak', 'atk'], k: 'alert', d: 1.2 }, { p: ['atk', 'portal', 'ad'], k: 'bad', d: 2.2, w: 1 }, LOGINS[0]]
        },
        term: {
          chips: ['head -n 3 combolist.txt', 'grep SUCESSO auth.log'],
          cmds: [
            ['head -n 3 combolist.txt', '[d]# lista fictícia: e-mail:senha vazados de outro site[/]\nana.souza@aurora-tech.com:[y]Gato#Preto88[/]\ncaio.melo@aurora-tech.com:[r]Flamengo@1981[/]\ndiego.reis@aurora-tech.com:[y]diego2019[/]'],
            ['grep sucesso auth.log', '03:31:02  [g]SUCESSO[/]  bruno.lima  de 203.0.113.45   [d](spraying)[/]\n04:12:47  [g]SUCESSO[/]  [r]caio.melo[/]   de 203.0.113.117  [d](credential stuffing)[/]']
          ]
        }
      },

      /* 5 */ {
        k: 'imp', short: 'Offline', t: 'Quebra offline: sem limite nenhum',
        body: [
          'Com a conta do Bruno, o atacante consegue extrair do AD a base de <b>hashes</b> das senhas e leva para casa. Agora não há portal, bloqueio nem log: só uma placa de vídeo testando bilhões de combinações por segundo.',
          'Com dicionário e regras (trocar “a” por “@”, somar o ano no final), a maioria das senhas humanas cai em horas. Em redes Windows, alguns ataques nem precisam quebrar: usam o próprio hash para logar (<b>pass-the-hash</b>).'
        ],
        tip: ['key', 'Aqui entra o que você viu na lição de criptografia: sal e alongamento (bcrypt, Argon2) fazem cada tentativa offline custar caro.'],
        cap: 'Os hashes saem do AD para o atacante, que os quebra no próprio computador.',
        chg: [['!', 'Base de hashes do AD copiada'], ['!', '61% das senhas quebradas em 6 horas']],
        cmd: 'hashcat -m 1000 ntds.hashes rockyou.txt -r best64.rule',
        m: ['Offline (cracking)', 'bilhões por segundo', '61% das contas', '—'],
        scene: {
          nodes: ['leak', N('atk', { tag: ['GPU quebrando', 'red'] }), 'ana', N('bruno', { st: 'infected' }), N('caio', { st: 'infected' }), 'portal', N('ad', { st: 'infected', tag: ['hashes copiados', 'red'] })],
          links: [['ana', 'portal'], ['bruno', 'portal'], ['caio', 'portal'], ['portal', 'ad', 'bad']].concat(ATK),
          packets: [{ p: ['ad', 'portal', 'atk'], k: 'bad', d: 2.4 }]
        },
        term: {
          chips: ['hashcat -m 1000 ntds.hashes rockyou.txt -r best64.rule'],
          cmds: [
            ['hashcat -m 1000 ntds.hashes rockyou.txt -r best64.rule', 'Hash.Mode........: 1000 (NTLM)\nSpeed.#1.........: [r]~100 GH/s[/] [d](ilustrativo, 1 GPU moderna)[/]\nRecovered........: [r]183/300 (61.00%)[/] em 6h02m\n[d]Exemplos de senhas quebradas: Verao2026!, Aurora@123, Flamengo@1981…[/]']
          ]
        }
      },

      /* 6 */ {
        k: 'def', short: 'MFA', t: 'Defesa 1: MFA, a senha não basta',
        body: [
          'Volte no tempo e ligue o <b>MFA</b>. O atacante acerta a senha do Bruno por spraying, mas o portal pede um segundo fator: uma aprovação no app do celular dele.',
          'O Bruno não estava tentando entrar, então nega. Com MFA, uma senha descoberta, vazada ou quebrada deixa de ser suficiente para entrar. Ele também troca a senha na hora.'
        ],
        tip: ['warn', 'Atacantes reagem com <b>MFA fatigue</b>: mandam dezenas de notificações às 3h até alguém aprovar para parar o barulho. A defesa é o <b>number matching</b>: digitar no celular o número que aparece na tela de login.'],
        cap: 'A senha está certa, mas o pedido de aprovação (verde) é negado no celular do Bruno.',
        chg: [['+', 'MFA obrigatório no portal'], ['+', 'Aprovação com número (number matching)']],
        cmd: 'mfa log bruno.lima',
        m: ['Spraying + stuffing', 'senha certa', '0', 'MFA'],
        scene: {
          nodes: ['leak', 'atk', 'ana', N('bruno', { bd: ['MFA', 'green'] }), 'caio', N('mfa', { tag: ['NEGADO', 'green'] }), N('portal', { tag: ['senha OK, falta 2º fator', 'amber'] }), 'ad'],
          links: LINKS.concat(ATK, [['portal', 'mfa', 'mgmt'], ['bruno', 'mfa']]),
          packets: [{ p: ['atk', 'portal'], k: 'bad', d: 1.4 }, { p: ['portal', 'mfa'], k: 'alert', d: 1.8, w: 1.1 }]
        },
        term: {
          chips: ['mfa log bruno.lima'],
          cmds: [
            ['mfa log bruno.lima', '03:31:02  push enviado     origem: 203.0.113.45 (país estranho)\n03:31:02  pedido: digite no app o número [c]47[/] mostrado no login\n03:31:20  [g]NEGADO[/] por bruno.lima   → [y]alerta enviado à segurança[/]\n[d]Sem ver a tela do atacante, o Bruno não sabe o número: aprovar sem querer fica muito mais difícil.[/]']
          ]
        }
      },

      /* 7 */ {
        k: 'def', short: 'Detecção', t: 'Defesa 2: limites e detecção',
        body: [
          'O portal passa a limitar tentativas <b>por IP</b>, e não só por conta: 300 falhas vindas do mesmo endereço em 20 minutos travam aquele IP. Os logs vão para o <b>SIEM</b>.',
          'O SIEM procura padrões: <b>spraying</b> (um IP, muitas contas, uma falha cada), <b>stuffing</b> (muitas contas acertando de primeira a partir de IPs novos) e <b>viagem impossível</b> (São Paulo às 10h, outro continente às 10h20).'
        ],
        tip: ['key', 'Ataque a senha deixa rastro nos logs de autenticação. Quem não coleta e não olha esses logs só descobre quando é tarde.'],
        cap: 'O IP do atacante é travado e o SIEM (violeta) abre um alerta de password spraying.',
        chg: [['+', 'Limite de tentativas por IP'], ['+', 'Regras de spraying e viagem impossível no SIEM']],
        cmd: 'siem alertas --hoje',
        m: ['Spraying', 'barrado', '0', 'limite + SIEM'],
        scene: {
          nodes: ['leak', 'atk', 'ana', N('bruno', { bd: ['MFA', 'green'] }), 'caio', 'mfa', N('portal', { bd: ['LIMITE POR IP', 'green'] }), 'ad', N('siem', { bd: ['ALERTA', 'violet'] })],
          links: LINKS.concat(ATK, [['portal', 'siem', 'mgmt']]),
          packets: [HIT(0, 'bad', 0), HIT(0, 'bad', 0.5), { p: ['atk', 'portal'], k: 'bad', d: 1, w: 1, blk: true }, { p: ['portal', 'siem'], k: 'alert', d: 1.4, w: 0.6 }]
        },
        term: {
          chips: ['siem alertas --hoje'],
          cmds: [
            ['siem alertas --hoje', '[b]HORA   REGRA                 DETALHE[/]\n03:50  [r]PASSWORD SPRAY[/]        203.0.113.45 · 312 contas · 1 falha cada · 20 min\n04:12  [y]CREDENTIAL STUFFING[/]   9 contas acertaram de primeira a partir de IPs novos\n09:20  [y]VIAGEM IMPOSSÍVEL[/]     ana.souza: São Paulo 09:02 → Varsóvia 09:20\nAção automática: [g]IP 203.0.113.45 bloqueado por 24 h[/]']
          ]
        }
      },

      /* 8 */ {
        k: 'def', short: 'Passkeys', t: 'Defesa 3: senhas melhores e passkeys',
        body: [
          'A política muda: <b>comprimento</b> vale mais que complexidade (frases longas), o sistema <b>recusa senhas que já vazaram</b> e não obriga a trocar a cada 90 dias, só quando houver suspeita. Um <b>gerenciador de senhas</b> cria uma senha única por site.',
          'O passo seguinte é tirar a senha da equação: <b>passkeys</b> (padrão FIDO2) usam um par de chaves guardado no celular ou no notebook. Não há nada para adivinhar, vazar ou digitar num site falso.'
        ],
        tip: ['key', 'Passkey resiste a <b>phishing</b> porque a chave só responde ao site verdadeiro: uma página falsa, mesmo idêntica, não recebe nada.'],
        cap: 'Com passkeys, não existe senha para o atacante adivinhar, reaproveitar ou quebrar.',
        chg: [['+', 'Senhas vazadas recusadas na criação'], ['+', 'Gerenciador de senhas para todos'], ['+', 'Passkeys no portal']],
        cmd: 'senha checar "Verao2026!"',
        m: ['—', '—', '0', 'passkeys'],
        scene: {
          nodes: ['leak', 'atk', N('ana', { bd: ['PASSKEY', 'green'] }), N('bruno', { bd: ['PASSKEY', 'green'] }), N('caio', { bd: ['PASSKEY', 'green'] }), 'mfa', 'portal', N('ad', { tag: ['senhas vazadas recusadas', 'green'] }), 'siem'],
          links: LINKS.concat(ATK, [['portal', 'siem', 'mgmt']]),
          packets: LOGINS.concat([{ p: ['bruno', 'portal', 'ad'], d: 2, w: 2.1 }, { p: ['atk', 'portal'], k: 'bad', d: 1.4, w: 0.6, blk: true }])
        },
        term: {
          chips: ['senha checar "Verao2026!"', 'senha checar "girafa-lanterna-sabia-quintal"'],
          cmds: [
            ['senha checar "verao2026!"', '[r]RECUSADA[/]: apareceu [r]1.203 vezes[/] em vazamentos conhecidos.\n[d]A checagem envia só os 5 primeiros caracteres do hash SHA-1 da senha (k-anonimato): a senha nunca sai do seu computador.[/]'],
            ['senha checar "girafa-lanterna-sabia-quintal"', '[g]ACEITA[/]: 30 caracteres, nenhuma ocorrência em vazamentos.\n[d]Quatro palavras aleatórias: fácil de lembrar, muito difícil de adivinhar.[/]']
          ]
        }
      },

      /* 9 */ {
        k: 'sum', short: 'Resumo', t: 'Resumo: ataques e defesas',
        body: [
          'Online, o atacante adivinha (<b>força bruta</b>, <b>spraying</b>) ou reaproveita (<b>credential stuffing</b>). Offline, quebra hashes roubados sem limite nenhum.',
          'As defesas se somam: <b>MFA</b> com number matching, limite por IP e <b>SIEM</b> olhando padrões, senhas longas e únicas com gerenciador, bloqueio de senhas vazadas e, por fim, <b>passkeys</b>.'
        ],
        tip: ['key', 'Se a pergunta da prova cita “mesma senha comum em muitas contas” é spraying; “credenciais de outro vazamento” é stuffing; “muitas tentativas numa conta” é força bruta.'],
        cap: 'Logins normais com passkey; o atacante é barrado e cada tentativa vira alerta.',
        chg: [['+', 'Força bruta → bloqueio + limite'], ['+', 'Spraying → limite por IP + SIEM'], ['+', 'Stuffing → senha única + MFA'], ['+', 'Offline → sal, alongamento e passkeys']],
        cmd: 'senhas resumo',
        m: ['vários', 'barradas', '0', 'em camadas'],
        scene: {
          nodes: ['leak', 'atk', N('ana', { bd: ['PASSKEY', 'green'] }), N('bruno', { bd: ['PASSKEY', 'green'] }), N('caio', { bd: ['PASSKEY', 'green'] }), 'mfa', N('portal', { bd: ['LIMITE POR IP', 'green'] }), 'ad', 'siem'],
          links: LINKS.concat(ATK, [['portal', 'siem', 'mgmt'], ['portal', 'mfa', 'mgmt']]),
          packets: LOGINS.concat([{ p: ['atk', 'portal'], k: 'bad', d: 1.4, w: 0.6, blk: true }, { p: ['portal', 'siem'], k: 'alert', d: 1.4, w: 1.3 }])
        },
        term: {
          chips: ['senhas resumo'],
          cmds: [
            ['senhas resumo', '[b]ATAQUE               SINAL NO LOG                        DEFESA PRINCIPAL[/]\n[c]Força bruta[/]          muitas falhas, uma conta            bloqueio progressivo\n[c]Password spraying[/]    um IP, muitas contas, 1 falha cada  limite por IP + SIEM\n[c]Credential stuffing[/]  acertos de primeira, IPs novos      senha única + MFA\n[r]Quebra offline[/]       (nenhum: acontece fora)             sal + alongamento, passkeys']
          ]
        }
      }
    ]
  };

  window.LESSONS[L.id] = L;
})();
