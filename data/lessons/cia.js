/* Cyber Visual — data/lessons/cia.js
   Lição: Tríade CIA e não-repúdio.
   Um ataque para cada pilar, sempre seguido do controle que resolve:
   confidencialidade (sniffing → TLS), integridade (arquivo trocado → hash),
   autenticidade/não-repúdio (assinatura digital) e disponibilidade (DDoS → redundância).
   Formato da cena e marcações do console: ver data/lessons/ransomware.js. */
(function () {
  const N = (id, o) => Object.assign({ id }, o || {});
  const B = (sx, sy, w, d, h, c, ic, lb) => ({ cx: (sx + sy) / 2, cy: (sy - sx) / 2, w, d, h, c, ic, lb });

  const BASE = ['ana', 'wifi', 'net', 'web1', 'db'];
  const LINKS = [['ana', 'wifi'], ['wifi', 'net'], ['net', 'web1'], ['web1', 'db']];
  const FULL = [['ana', 'wifi'], ['wifi', 'net'], ['net', 'ddos'], ['ddos', 'lb'], ['lb', 'web1'], ['lb', 'web2'], ['web1', 'db'], ['web2', 'db'], ['key', 'web1', 'mgmt']];
  const VISIT = { p: ['ana', 'wifi', 'net', 'web1'], d: 2.6 };
  const TLS = ['TLS', 'green'], AES = ['AES', 'green'];
  const OK = 'OK';

  const L = {
    id: 'cia',
    title: 'Tríade CIA e não-repúdio',
    lede: 'Confidencialidade, integridade e disponibilidade: veja um ataque contra cada pilar e o controle que protege cada um, até chegar no não-repúdio.',
    min: 12, lvl: 'Iniciante',
    metrics: ['Confidencialidade', 'Integridade', 'Disponibilidade', 'Não-repúdio'],
    legend: [['ok', 'tráfego'], ['bad', 'ataque'], ['rest', 'protegido / cifrado'], ['alert', 'assinatura']],

    pos: {
      ana:  B(-22,  1,   2.2, 2.2, 30, 'slate',  'pc',     'PC da Ana'),
      wifi: B(-17, -4,   2,   2,   26, 'slate',  'wifi',   'Wi-Fi do café'),
      atk:  B(-11,  6,   2.2, 2.2, 34, 'red',    'hood',   'Atacante'),
      net:  B(-6,  -9,   2.4, 2.4, 30, 'slate',  'cloud',  'Internet'),
      ddos: B(-1,  -4,   2.2, 2.2, 36, 'green',  'shield', 'Anti-DDoS'),
      lb:   B(4,   -2,   2.2, 2.2, 34, 'amber',  'split',  'Balanceador'),
      web1: B(10,  -8,   2.4, 2.4, 48, 'blue',   'server', 'Servidor 1'),
      web2: B(10,   4,   2.4, 2.4, 48, 'blue',   'server', 'Servidor 2'),
      db:   B(16,  -2,   2.4, 2.4, 42, 'blue',   'db',     'Banco de dados'),
      key:  B(21,  -7,   2,   2,   30, 'violet', 'key',    'Chave privada')
    },
    zones: [
      { id: 'cafe', lb: 'CAFÉ · WI-FI PÚBLICO', c: 'green',  ids: ['ana', 'wifi', 'atk'] },
      { id: 'inet', lb: 'INTERNET',             c: 'red',    ids: ['net'] },
      { id: 'dc',   lb: 'LOJA · DATACENTER',    c: 'blue',   ids: ['lb', 'web1', 'web2', 'db', 'key'] }
    ],

    learn: [
      { t: 'Explicar os três pilares da tríade CIA', at: 0 },
      { t: 'Proteger dados em trânsito com TLS', at: 2 },
      { t: 'Conferir a integridade de um arquivo com hash', at: 4 },
      { t: 'Entender assinatura digital e não-repúdio', at: 5 },
      { t: 'Manter um serviço no ar com redundância', at: 7 }
    ],

    exam: {
      items: [
        'Saiba qual controle protege qual pilar. A <b>criptografia</b> protege a confidencialidade, o <b>hash</b> protege a integridade, e <b>redundância e backup</b> protegem a disponibilidade.',
        'A <b>assinatura digital</b> garante três coisas ao mesmo tempo: integridade, autenticidade e não-repúdio.',
        'Hash não é cifragem: ele é de <b>mão única</b>. Por isso não existe “decifrar” um hash.',
        'Na assinatura digital, o remetente assina com a própria <b>chave privada</b>, e qualquer pessoa verifica com a <b>chave pública</b> dele. Para garantir sigilo, é o contrário: você cifra com a chave pública do destinatário.',
        'A sigla <b>AAA</b> costuma aparecer junto com este assunto: autenticação (provar quem você é), autorização (definir o que você pode fazer) e registro (<i>accounting</i>, guardar o que você fez). Logs confiáveis, que são a parte do registro, também sustentam o não-repúdio.',
        'Este assunto cai principalmente no domínio <b>1.0</b> da prova. Os ataques de negação de serviço distribuída (DDoS) e os ataques no caminho (<i>on-path</i>) voltam no domínio <b>2.0</b>, e alta disponibilidade e redundância voltam no domínio <b>3.0</b>.'
      ],
      terms: ['Tríade CIA', 'Confidencialidade', 'Integridade', 'Disponibilidade', 'Não-repúdio', 'TLS', 'HSTS', 'SHA-256', 'Assinatura digital', 'Chave pública / privada', 'Certificado', 'DDoS', 'Balanceador de carga', 'Alta disponibilidade']
    },

    termAll: [
      ['whoami', 'analista — SOC da Aurora Tech'],
      ['date', 'qua 02 dez 2026 15:20:04 -03']
    ],

    steps: [
      /* 1 */ {
        k: 'ctx', short: 'Os 3 pilares', t: 'O que proteger, afinal?',
        body: [
          'A Ana está num café, no Wi-Fi público, entrando na loja online da Aurora Tech para baixar o app e fazer um pedido.',
          'Segurança da informação protege três coisas, a <b>tríade CIA</b>: <b>confidencialidade</b> (só quem deve vê), <b>integridade</b> (ninguém altera sem ser percebido) e <b>disponibilidade</b> (funciona quando precisa).'
        ],
        tip: ['key', 'Em português também se diz tríade <b>CID</b>. Na prova vem em inglês: <i>Confidentiality, Integrity, Availability</i>.'],
        cap: 'A Ana acessa a loja pelo Wi-Fi do café. Por enquanto, nada de errado.',
        m: [OK, OK, OK, '—'],
        scene: { nodes: BASE, links: LINKS, packets: [VISIT, { p: ['web1', 'db'], d: 1.2, w: 1.6 }] },
        term: {
          chips: ['cat pilares.txt'],
          cmds: [
            ['cat pilares.txt', '[b]PILAR              PERGUNTA                       EXEMPLO DE FALHA[/]\n[c]Confidencialidade[/]  Quem pode ver?                 senha vazada\n[c]Integridade[/]        Está do jeito que deveria?     valor do boleto alterado\n[c]Disponibilidade[/]    Está no ar quando preciso?     site fora do ar\n[d]Bônus:[/] [v]Não-repúdio[/]  Dá para negar que fez?         “não fui eu que publiquei”']
          ]
        }
      },

      /* 2 */ {
        k: 'atk', short: 'Sigilo', t: 'Confidencialidade: alguém está ouvindo',
        body: [
          'Na mesa ao lado, um atacante está na mesma rede Wi-Fi e captura o tráfego. A página de login antiga da loja ainda usa <code>http://</code>, sem criptografia.',
          'Tudo passa em <b>texto puro</b>: o e-mail e a senha da Ana aparecem inteiros na tela do atacante. A confidencialidade foi quebrada.'
        ],
        tip: ['warn', 'Wi-Fi aberto não protege nada sozinho. Quem está na mesma rede pode ler o que não estiver cifrado.'],
        cap: 'Cada pacote que a Ana envia também é copiado pelo atacante na mesma rede.',
        chg: [['!', 'Senha capturada em texto puro']],
        cmd: 'tcpdump -A port 80',
        m: ['VIOLADA', OK, OK, '—'],
        scene: {
          nodes: BASE.concat([N('atk', { tag: ['senha capturada', 'red'] })]),
          links: LINKS.concat([['wifi', 'atk', 'bad']]),
          packets: [VISIT, { p: ['ana', 'wifi', 'atk'], k: 'bad', d: 1.8, w: 0.3 }]
        },
        term: {
          chips: ['tcpdump -A port 80', 'curl -I http://loja.aurora-tech.com'],
          cmds: [
            ['tcpdump -a port 80', 'POST /login HTTP/1.1\nHost: loja.aurora-tech.com\nContent-Type: application/x-www-form-urlencoded\n\nemail=ana@exemplo.com&[r]senha=Cafe@2026[/]\n[d]Sem criptografia, qualquer um no caminho lê o conteúdo.[/]'],
            ['curl -i http://loja.aurora-tech.com', 'HTTP/1.1 200 OK\nServer: nginx\nContent-Type: text/html\n[y]Nenhum redirecionamento para HTTPS e nenhum cabeçalho HSTS.[/]']
          ]
        }
      },

      /* 3 */ {
        k: 'def', short: 'TLS', t: 'Criptografia: TLS no caminho',
        body: [
          'A loja passa a aceitar só <b>HTTPS</b>. Navegador e servidor combinam uma chave de sessão com <b>TLS</b>, e todo o conteúdo viaja cifrado.',
          'O atacante continua capturando os pacotes, mas só vê bytes embaralhados. Para os dados guardados vale a mesma ideia: <b>criptografia em repouso</b> no banco, junto com controle de acesso.'
        ],
        tip: ['key', 'Confidencialidade = <b>criptografia</b> + <b>controle de acesso</b>. Um sem o outro deixa brecha.'],
        cap: 'O tráfego (verde) agora vai cifrado. O atacante ainda copia, mas não consegue ler.',
        chg: [['+', 'HTTPS com TLS 1.3'], ['+', 'HSTS: o navegador nunca volta para http'], ['+', 'Banco cifrado em repouso (AES)']],
        cmd: 'curl -vI https://loja.aurora-tech.com',
        m: ['PROTEGIDA', OK, OK, '—'],
        scene: {
          nodes: ['ana', 'wifi', 'net', N('web1', { bd: TLS }), N('db', { bd: AES }), N('atk', { tag: ['só bytes cifrados', 'amber'] })],
          links: LINKS.concat([['wifi', 'atk', 'cut']]),
          packets: [{ p: ['ana', 'wifi', 'net', 'web1'], k: 'rest', d: 2.6 }, { p: ['ana', 'wifi', 'atk'], k: 'rest', d: 1.8, w: 0.3 }]
        },
        term: {
          chips: ['curl -vI https://loja.aurora-tech.com', 'tcpdump -X port 443'],
          cmds: [
            ['curl -vi https://loja.aurora-tech.com', '* Connected to loja.aurora-tech.com (203.0.113.10) port 443\n* SSL connection using [g]TLSv1.3 / TLS_AES_256_GCM_SHA384[/]\n* Server certificate: CN=loja.aurora-tech.com · emissor: AC Exemplo · válido até 2027-03-01\n< HTTP/2 200\n< strict-transport-security: [g]max-age=31536000; includeSubDomains[/]'],
            ['tcpdump -x port 443', '0x0000:  1703 0300 45a8 9f3c 7e01 d2b4 6a0c 11f9  ....E..<~...j...\n0x0010:  c2e7 5b30 8d4a 03ee 91b7 2f6c 08d5 aa12  ..[0.J..../l....\n[g]Conteúdo cifrado: sem a chave de sessão, são só bytes aleatórios.[/]']
          ]
        }
      },

      /* 4 */ {
        k: 'atk', short: 'Arquivo trocado', t: 'Integridade: o arquivo foi trocado',
        body: [
          'A Ana procura o app da loja num buscador e clica num link de “download rápido”. O site é falso e entrega um instalador <b>alterado</b>, com um programa espião escondido.',
          'Nome e ícone são idênticos ao original. Sem uma forma de conferir o conteúdo, a Ana não tem como perceber a troca. A integridade foi quebrada.'
        ],
        tip: ['warn', 'TLS protege o caminho, não a origem: um site falso também pode ter HTTPS e cadeado.'],
        cap: 'Um instalador adulterado chega ao PC da Ana por um site de download falso.',
        chg: [['!', 'Instalador alterado por terceiros']],
        cmd: 'sha256sum app_loja.exe',
        m: [OK, 'VIOLADA', OK, '—'],
        scene: {
          nodes: ['wifi', N('net', { tag: ['site falso', 'red'] }), N('web1', { bd: TLS }), N('db', { bd: AES }), N('ana', { st: 'infected', tag: ['app_loja.exe', 'red'] })],
          links: LINKS,
          packets: [{ p: ['net', 'wifi', 'ana'], k: 'bad', d: 2 }]
        },
        term: {
          chips: ['sha256sum app_loja.exe', 'ls -l app_loja.exe'],
          cmds: [
            ['sha256sum app_loja.exe', 'c0ffee5d1e8a77b3f2d94a0e6c51b8a9d3e7f2061b4c8d5a9e0f3b7c2d6a1e84  app_loja.exe\n[d]Um código de 64 caracteres. Sozinho ele não diz nada: falta comparar com o oficial.[/]'],
            ['ls -l app_loja.exe', '-rwxr-xr-x 1 ana ana 48213504 dez  2 15:11 app_loja.exe\n[d]Mesmo nome, tamanho parecido. A diferença não aparece a olho nu.[/]']
          ]
        }
      },

      /* 5 */ {
        k: 'def', short: 'Hash', t: 'Hash: a impressão digital do arquivo',
        body: [
          'Um <b>hash</b> como o SHA-256 transforma qualquer arquivo num código de tamanho fixo. Se mudar um único bit, o hash muda por completo.',
          'A loja publica o hash oficial na página de downloads. A Ana calcula o hash do arquivo que baixou e compara: não bate. Ela apaga o instalador antes de abrir.'
        ],
        tip: ['warn', 'Hash prova que o arquivo é igual à referência, mas não prova <b>quem</b> publicou a referência. Se o atacante trocar o arquivo e o hash no mesmo lugar, a conferência passa. Para isso existe a assinatura digital.'],
        cap: 'O hash oficial vem da loja (verde) e não confere com o arquivo falso, que é barrado.',
        chg: [['+', 'Hash SHA-256 publicado pela loja'], ['~', 'Ana confere antes de instalar']],
        cmd: 'sha256sum -c app_loja.sha256',
        m: [OK, 'PROTEGIDA', OK, '—'],
        scene: {
          nodes: ['wifi', 'net', N('web1', { bd: TLS }), N('db', { bd: AES }), N('ana', { tag: ['hash não confere', 'amber'] })],
          links: LINKS,
          packets: [{ p: ['web1', 'net', 'wifi', 'ana'], k: 'rest', d: 2.4 }, { p: ['net', 'wifi', 'ana'], k: 'bad', d: 1.8, w: 0.9, blk: true }]
        },
        term: {
          chips: ['sha256sum -c app_loja.sha256', 'echo "pagar 1200" | sha256sum', 'echo "pagar 1201" | sha256sum'],
          cmds: [
            ['sha256sum -c app_loja.sha256', 'app_loja.exe: [r]FALHOU[/]\nsha256sum: AVISO: 1 hash calculado NÃO confere\n[g]Arquivo descartado antes de ser executado.[/]'],
            ['echo "pagar 1200" | sha256sum', '7e16d39d534edd31cafe31f6d1878c36e2e224e4a5aa6160aa84d67a5e87a16a  -'],
            ['echo "pagar 1201" | sha256sum', '78e9fb7ad4918c13115a849b94a12026c37026d32c0d0afe771c23889048b24e  -\n[y]Trocou um caractere e o hash mudou inteiro (efeito avalanche).[/]']
          ]
        }
      },

      /* 6 */ {
        k: 'def', short: 'Assinatura', t: 'Assinatura digital e não-repúdio',
        body: [
          'A loja assina o instalador com a sua <b>chave privada</b>, que só ela tem e fica guardada num cofre de hardware (HSM). Qualquer pessoa verifica a assinatura com a <b>chave pública</b>, que vem num certificado emitido por uma autoridade confiável.',
          'Se o arquivo mudar, a verificação falha (<b>integridade</b>). Se a assinatura confere, só a loja poderia ter assinado (<b>autenticidade</b>) e ela não pode negar depois que publicou (<b>não-repúdio</b>).'
        ],
        tip: ['key', 'Regra de ouro: <b>assina</b> com a chave privada de quem envia; <b>cifra</b> com a chave pública de quem recebe.'],
        cap: 'A chave privada assina (violeta) e o PC da Ana confere a assinatura antes de instalar.',
        chg: [['+', 'Chave privada da loja guardada em HSM'], ['+', 'Instalador assinado'], ['+', 'Sistema verifica a assinatura sozinho']],
        cmd: 'openssl dgst -sha256 -verify loja_pub.pem -signature app_loja.sig app_loja.exe',
        m: [OK, 'PROTEGIDA', OK, 'GARANTIDO'],
        scene: {
          nodes: ['wifi', 'net', N('web1', { bd: TLS }), N('db', { bd: AES }), N('key', { bd: ['HSM', 'green'] }), N('ana', { tag: ['assinatura OK', 'green'] })],
          links: LINKS.concat([['key', 'web1', 'mgmt']]),
          packets: [{ p: ['key', 'web1'], k: 'alert', d: 1.2 }, { p: ['web1', 'net', 'wifi', 'ana'], k: 'rest', d: 2.6, w: 1 }]
        },
        term: {
          chips: ['openssl dgst -sha256 -verify loja_pub.pem -signature app_loja.sig app_loja.exe', 'openssl x509 -in loja.crt -noout -subject -issuer'],
          cmds: [
            ['openssl dgst -sha256 -verify loja_pub.pem -signature app_loja.sig app_loja.exe', '[g]Verified OK[/]\n[d]O arquivo é exatamente o que a loja assinou, e só quem tem a chave privada da loja poderia assinar.[/]'],
            ['openssl x509 -in loja.crt -noout -subject -issuer', 'subject=CN = Aurora Tech Ltda, O = Aurora Tech\nissuer=CN = AC Exemplo Code Signing, O = AC Exemplo\n[d]A autoridade certificadora garante que essa chave pública é mesmo da Aurora Tech.[/]']
          ]
        }
      },

      /* 7 */ {
        k: 'atk', short: 'DDoS', t: 'Disponibilidade: o site caiu',
        body: [
          'Black Friday. Um grupo aluga uma <b>botnet</b>, com milhares de dispositivos infectados, e dispara tantas requisições que o único servidor da loja não dá conta.',
          'Nada foi roubado nem alterado, mas ninguém consegue comprar. É um ataque de <b>negação de serviço distribuída (DDoS)</b> contra a disponibilidade.'
        ],
        tip: ['warn', 'Disponibilidade também cai sem atacante: disco queimado, falta de energia, atualização mal feita. Todo <b>ponto único de falha</b> é um risco.'],
        cap: 'Uma enxurrada de requisições derruba o único servidor. A Ana não consegue entrar.',
        chg: [['!', 'Servidor sobrecarregado'], ['!', 'Clientes sem acesso à loja']],
        cmd: 'tail -n 4 access.log',
        m: [OK, OK, 'FORA DO AR', 'GARANTIDO'],
        scene: {
          nodes: ['wifi', N('net', { tag: ['botnet', 'red'] }), N('web1', { st: 'infected', tag: ['503', 'red'] }), N('db', { bd: AES }), N('key', { bd: ['HSM', 'green'] }), N('ana', { tag: ['site não carrega', 'amber'] })],
          links: LINKS.concat([['key', 'web1', 'mgmt']]),
          packets: [0, 0.35, 0.7, 1.05, 1.4].map(w => ({ p: ['net', 'web1'], k: 'bad', d: 1.1, w, g: 0.3 }))
            .concat([{ p: ['ana', 'wifi', 'net', 'web1'], d: 2.6, w: 0.5, blk: true }])
        },
        term: {
          chips: ['tail -n 4 access.log', 'uptime'],
          cmds: [
            ['tail -n 4 access.log', '203.0.113.51    GET /            [r]503[/]\n103.77.19.4    GET /?q=8f3a     [r]503[/]\n203.0.113.117   GET /?q=c1d9     [r]503[/]\n201.44.90.12   GET /carrinho    [r]503[/]  [d]← a Ana, no meio da multidão[/]'],
            ['uptime', ' 15:31:07 up 41 days,  load average: [r]96.40, 88.12, 61.03[/]\n[d]Máquina com 4 núcleos tentando atender quase 100 vezes a capacidade.[/]']
          ]
        }
      },

      /* 8 */ {
        k: 'def', short: 'Redundância', t: 'Redundância e proteção contra DDoS',
        body: [
          'Na frente da loja entra um serviço <b>anti-DDoS</b> (CDN com limpeza de tráfego) que descarta o ataque antes de chegar ao datacenter.',
          'Atrás dele, um <b>balanceador de carga</b> divide os acessos entre dois servidores. Se um cair, o outro segue atendendo. Backup e plano de continuidade completam o pilar.'
        ],
        tip: ['key', 'Disponibilidade se mede em “noves”: <b>99,9%</b> permite cerca de 8h45 fora do ar por ano; <b>99,99%</b>, cerca de 53 minutos.'],
        cap: 'O anti-DDoS barra o ataque e o balanceador reparte os clientes entre dois servidores.',
        chg: [['+', 'Anti-DDoS na borda'], ['+', 'Balanceador de carga'], ['+', 'Segundo servidor (redundância)']],
        cmd: 'lb status',
        m: [OK, OK, 'PROTEGIDA', 'GARANTIDO'],
        scene: {
          nodes: ['wifi', N('net', { tag: ['botnet', 'red'] }), N('ddos', { tag: ['filtrando', 'green'] }), 'lb', N('web1', { bd: TLS }), N('web2', { bd: TLS }),
            N('db', { bd: AES }), N('key', { bd: ['HSM', 'green'] }), 'ana'],
          links: FULL,
          packets: [0, 0.5, 1].map(w => ({ p: ['net', 'ddos'], k: 'bad', d: 1, w, blk: true }))
            .concat([{ p: ['ana', 'wifi', 'net', 'ddos', 'lb', 'web1'], k: 'rest', d: 3, w: 0.3 }, { p: ['ana', 'wifi', 'net', 'ddos', 'lb', 'web2'], k: 'rest', d: 3, w: 1.8 }])
        },
        term: {
          chips: ['lb status', 'ddos stats'],
          cmds: [
            ['lb status', '[b]SERVIDOR   ESTADO   CONEXÕES[/]\nweb1       [g]UP[/]       1.204\nweb2       [g]UP[/]       1.187\n[d]Se um servidor parar de responder, o balanceador tira ele da roda sozinho.[/]'],
            ['ddos stats', 'Últimos 10 min:  [r]2,3 milhões[/] requisições descartadas\n                 [g]41 mil[/] requisições legítimas entregues']
          ]
        }
      },

      /* 9 */ {
        k: 'sum', short: 'Resumo', t: 'Resumo: CIA + não-repúdio',
        body: [
          'Cada ataque mirou um pilar diferente, e cada pilar tem seus controles típicos.',
          '<b>Confidencialidade</b> → criptografia e controle de acesso. <b>Integridade</b> → hash e assinatura. <b>Disponibilidade</b> → redundância, anti-DDoS e backup. <b>Não-repúdio</b> → assinatura digital e logs confiáveis.'
        ],
        tip: ['key', 'Na prova, leia o cenário e pergunte: o que foi afetado, o <b>sigilo</b>, a <b>exatidão</b> ou o <b>acesso</b>? A resposta aponta o pilar.'],
        cap: 'Todos os controles juntos: tráfego cifrado, arquivo assinado e serviço redundante.',
        chg: [['+', 'C → TLS + criptografia em repouso'], ['+', 'I → hash + assinatura'], ['+', 'A → anti-DDoS + balanceador'], ['+', 'Não-repúdio → chave privada em HSM']],
        cmd: 'cia resumo',
        m: ['PROTEGIDA', 'PROTEGIDA', 'PROTEGIDA', 'GARANTIDO'],
        scene: {
          nodes: ['ana', 'wifi', N('atk', { tag: ['só bytes cifrados', 'amber'] }), 'net', 'ddos', 'lb', N('web1', { bd: TLS }), N('web2', { bd: TLS }), N('db', { bd: AES }), N('key', { bd: ['HSM', 'green'] })],
          links: FULL.concat([['wifi', 'atk', 'cut']]),
          packets: [{ p: ['ana', 'wifi', 'net', 'ddos', 'lb', 'web1'], k: 'rest', d: 3 }, { p: ['net', 'ddos'], k: 'bad', d: 1, w: 0.6, blk: true }, { p: ['key', 'web1'], k: 'alert', d: 1.2, w: 1.5 }]
        },
        term: {
          chips: ['cia resumo'],
          cmds: [
            ['cia resumo', '[b]PILAR              ATAQUE NA LIÇÃO          CONTROLE[/]\n[c]Confidencialidade[/]  sniffing no Wi-Fi        TLS, HSTS, AES em repouso\n[c]Integridade[/]        instalador trocado       hash SHA-256, assinatura\n[c]Disponibilidade[/]    DDoS na Black Friday     anti-DDoS, balanceador, 2 servidores\n[v]Não-repúdio[/]        “não fui eu”             assinatura com chave privada em HSM']
          ]
        }
      }
    ]
  };

  window.LESSONS[L.id] = L;
})();
