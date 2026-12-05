/* Cyber Visual — data/lessons/segmentacao.js
   Lição: Segmentação, DMZ e zonas.
   Rede plana → câmera IP invadida chega ao banco → VLANs → DMZ → invasão contida na DMZ
   → jump server → air gap → microssegmentação.
   Usa scene.zones para mostrar a "rede única" no começo e as zonas separadas depois.
   Formato da cena e marcações do console: ver data/lessons/ransomware.js. */
(function () {
  const N = (id, o) => Object.assign({ id }, o || {});
  const B = (sx, sy, w, d, h, c, ic, lb) => ({ cx: (sx + sy) / 2, cy: (sy - sx) / 2, w, d, h, c, ic, lb });

  const INNER = ['pc1', 'pc2', 'cam', 'prt', 'core', 'web', 'db', 'erp'];
  const BASE = ['net', 'fw'].concat(INNER);
  const FLAT = [['net', 'fw'], ['fw', 'core'], ['core', 'pc1'], ['core', 'pc2'], ['core', 'cam'], ['core', 'prt'], ['core', 'web'], ['core', 'db'], ['core', 'erp']];
  const SEG = [['net', 'fw'], ['fw', 'core'], ['core', 'pc1'], ['core', 'pc2'], ['core', 'cam'], ['core', 'prt'], ['core', 'db'], ['core', 'erp'], ['db', 'erp']];
  const DMZ = SEG.concat([['fw', 'web'], ['web', 'core']]);
  const Z_FLAT = ['inet', 'flat'];
  const Z_VLAN = ['inet', 'usr', 'iot', 'srv'];
  const Z_DMZ = Z_VLAN.concat(['dmz']);
  const WORK = { p: ['pc1', 'core', 'erp'], d: 1.8 };
  const SITE = { p: ['net', 'fw', 'web'], d: 1.8, w: 0.6 };

  const L = {
    id: 'segmentacao',
    title: 'Segmentação, DMZ e zonas',
    lede: 'Numa rede plana, uma câmera invadida chega ao banco de dados. Divida a rede em zonas, crie uma DMZ e veja o estrago de um ataque ficar preso onde começou.',
    min: 14, lvl: 'Iniciante',
    metrics: ['Arquitetura', 'Zonas', 'Alcance do invasor', 'Risco'],
    legend: [['ok', 'tráfego permitido'], ['bad', 'ataque / movimento lateral'], ['alert', 'administração']],

    pos: {
      atk:  B(-27, -9,  2.2, 2.2, 36, 'red',    'hood',   'Atacante'),
      net:  B(-24, -2,  2.2, 2.2, 28, 'slate',  'cloud',  'Internet'),
      fw:   B(-17,  0,  1.6, 2.8, 54, 'amber',  'wall',   'Firewall de borda'),
      pc1:  B(-6,  -8,  2,   2,   30, 'slate',  'pc',     'PC Ana'),
      pc2:  B(-1, -11,  2,   2,   30, 'slate',  'pc',     'PC Bruno'),
      cam:  B(0,    4,  1.8, 1.8, 26, 'slate',  'eye',    'Câmera IP'),
      prt:  B(4,    8,  1.8, 1.8, 26, 'slate',  'doc',    'Impressora'),
      core: B(4,   -2,  2.2, 2.2, 32, 'blue',   'switch', 'Núcleo da rede'),
      web:  B(-10, 10,  2.2, 2.2, 44, 'blue',   'server', 'Site da empresa'),
      db:   B(17,  -6,  2.4, 2.4, 48, 'blue',   'db',     'Banco de dados'),
      erp:  B(13, -12,  2.2, 2.2, 44, 'blue',   'server', 'ERP'),
      jump: B(22,  -2,  2,   2,   34, 'green',  'lock',   'Jump server'),
      ot:   B(22,  10,  2.2, 2.2, 38, 'amber',  'router', 'Linha de produção')
    },
    zones: [
      { id: 'inet', lb: 'INTERNET',       c: 'red',    ids: ['atk', 'net'] },
      { id: 'flat', lb: 'REDE ÚNICA',     c: 'blue',   ids: INNER, lx: 4 },
      { id: 'usr',  lb: 'VLAN USUÁRIOS',  c: 'green',  ids: ['pc1', 'pc2'] },
      { id: 'iot',  lb: 'VLAN IoT',       c: 'violet', ids: ['cam', 'prt'] },
      { id: 'dmz',  lb: 'DMZ',            c: 'red',    ids: ['web'] },
      { id: 'srv',  lb: 'VLAN SERVIDORES', c: 'blue',  ids: ['db', 'erp', 'jump'] },
      { id: 'gap',  lb: 'AIR GAP',        c: 'violet', ids: ['ot'], pad: 1.7 }
    ],

    learn: [
      { t: 'Entender o risco de uma rede plana', at: 1 },
      { t: 'Separar a rede por função com VLANs', at: 2 },
      { t: 'Colocar serviços expostos numa DMZ', at: 3 },
      { t: 'Limitar o raio de impacto de uma invasão', at: 4 },
      { t: 'Administrar zonas sensíveis por jump server', at: 5 },
      { t: 'Isolar sistemas críticos com air gap', at: 6 },
      { t: 'Controlar o tráfego leste-oeste com microssegmentação', at: 7 }
    ],

    exam: {
      items: [
        'A <b>segmentação</b> divide a rede em zonas, com regras controlando o tráfego entre elas. Ela reduz a <b>superfície de ataque</b> e dificulta o <b>movimento lateral</b> do invasor.',
        'A <b>VLAN</b> (rede local virtual) é uma segmentação lógica feita no switch. O tráfego entre VLANs passa por um roteador ou firewall com regras.',
        'A <b>DMZ</b>, também chamada de <b>screened subnet</b>, é a zona onde ficam os serviços expostos à internet, separada da rede interna.',
        'O <b>jump server</b> (ou bastion) é um ponto único e controlado de onde você administra as zonas sensíveis. O <b>air gap</b> é o isolamento físico total, sem nenhuma conexão.',
        'A <b>microssegmentação</b> aplica regras por servidor ou por carga de trabalho e controla o tráfego <b>leste-oeste</b>, que é o tráfego entre servidores. Ela é comum com SDN (redes definidas por software) e na nuvem.'
      ],
      terms: ['Rede plana', 'Segmentação', 'VLAN', 'DMZ / screened subnet', 'Zona de confiança', 'Superfície de ataque', 'Movimento lateral', 'Raio de impacto', 'Jump server', 'Air gap', 'Microssegmentação', 'Tráfego leste-oeste', 'SDN', 'IoT', 'OT / ICS']
    },

    termAll: [
      ['whoami', 'analista — redes da Aurora Tech'],
      ['date', 'ter 08 dez 2026 15:40:05 -03']
    ],

    steps: [
      /* 1 */ {
        k: 'con', short: 'Rede plana', t: 'Rede plana: tudo fala com tudo',
        body: [
          'A rede da Aurora Tech cresceu sem planejamento. PCs, câmeras, impressora, o site e o banco de dados estão todos na <b>mesma rede</b>, ligados ao mesmo núcleo, sem nenhuma regra entre eles.',
          'Isso é uma <b>rede plana</b>. É simples de montar, mas qualquer aparelho que for invadido enxerga e alcança todos os outros, inclusive os mais valiosos.'
        ],
        tip: ['key', 'A pergunta da segmentação é: <b>se este aparelho cair, até onde o invasor chega?</b> Numa rede plana, a resposta é “em tudo”.'],
        cap: 'Uma rede só: tudo passa pelo mesmo núcleo e cada aparelho alcança todos os outros.',
        m: ['rede plana', '1', '—', 'Alto'],
        scene: { zones: Z_FLAT, nodes: BASE, links: FLAT, packets: [WORK, { p: ['net', 'fw', 'core', 'web'], d: 2.4, w: 0.6 }, { p: ['cam', 'core', 'db'], d: 1.8, w: 1.4 }] },
        term: {
          chips: ['nmap -sn 10.0.0.0/24'],
          cmds: [
            ['nmap -sn 10.0.0.0/24', '10.0.0.10  PC Ana\n10.0.0.11  PC Bruno\n10.0.0.30  Câmera IP\n10.0.0.31  Impressora\n10.0.0.50  Site da empresa\n10.0.0.60  ERP\n10.0.0.61  [r]Banco de dados[/]\n[y]Todos no mesmo endereço de rede: qualquer um alcança qualquer um.[/]']
          ]
        }
      },

      /* 2 */ {
        k: 'atk', short: 'Câmera invadida', t: 'A câmera que abriu a porta',
        body: [
          'Para ver as imagens de casa, alguém liberou no firewall o acesso da internet à câmera IP. Ela ainda usa a <b>senha de fábrica</b>. Um robô que varre a internet encontra e invade a câmera em minutos.',
          'De dentro da câmera, o atacante enxerga a rede inteira e chega ao banco de dados com os clientes. Um aparelho de R$ 300 virou a porta de entrada para o ativo mais valioso da empresa: isso é <b>movimento lateral</b>.'
        ],
        tip: ['warn', 'Aparelhos IoT (câmeras, impressoras, TVs, sensores) raramente recebem atualização e quase nunca têm antivírus. São os vizinhos que você não quer ao lado do banco de dados.'],
        cap: 'A câmera invadida (vermelho) fala direto com o banco de dados, porque nada as separa.',
        chg: [['!', 'Câmera exposta à internet com senha de fábrica'], ['!', 'Movimento lateral até o banco de dados']],
        cmd: 'tail -n 3 nucleo.log',
        m: ['rede plana', '1', 'toda a rede', 'Crítico'],
        scene: {
          zones: Z_FLAT,
          nodes: ['atk', 'net', 'fw', 'pc1', 'pc2', N('cam', { st: 'infected', tag: ['senha admin/admin', 'red'] }), 'prt', 'core', 'web', N('db', { st: 'infected', tag: ['lido pela câmera', 'red'] }), 'erp'],
          links: FLAT.concat([['atk', 'net', 'bad']]),
          packets: [{ p: ['atk', 'net', 'fw', 'core', 'cam'], k: 'bad', d: 2.6 }, { p: ['cam', 'core', 'db'], k: 'bad', d: 1.8, w: 1.6 }]
        },
        term: {
          chips: ['scan-internet 203.0.113.50', 'tail -n 3 nucleo.log'],
          cmds: [
            ['scan-internet 203.0.113.50', '203.0.113.50:8080  [r]Câmera IP · painel web · login padrão aceito (admin/admin)[/]\n[d]Varreduras como essa rodam o tempo todo, para a internet inteira.[/]'],
            ['tail -n 3 nucleo.log', '02:10:44  10.0.0.30 (câmera) → 10.0.0.61:5432 (banco)   [r]permitido[/]\n02:10:45  10.0.0.30 (câmera) → 10.0.0.61:5432 (banco)   [r]permitido[/]\n02:11:02  10.0.0.30 (câmera) → 10.0.0.60:445  (ERP)     [r]permitido[/]\n[y]Não existe regra nenhuma entre os aparelhos.[/]']
          ]
        }
      },

      /* 3 */ {
        k: 'def', short: 'VLANs', t: 'VLANs: separando por função',
        body: [
          'A rede é dividida em <b>VLANs</b>, redes lógicas sobre os mesmos switches: uma para usuários, uma para IoT e uma para servidores. O núcleo passa a ser um <b>firewall interno</b>: tráfego de uma VLAN para outra só passa se houver regra.',
          'A regra da VLAN de IoT é simples: câmeras falam com o gravador de vídeo e com mais nada. Mesmo invadida, a câmera não alcança o banco. Os PCs continuam usando o ERP normalmente.'
        ],
        tip: ['key', 'VLAN separa, mas não filtra sozinha. Quem impõe as regras é o roteador ou firewall entre as VLANs. Sem regras, é só uma rede plana com outro nome.'],
        cap: 'Três VLANs; o firewall interno barra a câmera e deixa os PCs chegarem ao ERP.',
        chg: [['+', 'VLAN de usuários, IoT e servidores'], ['+', 'Firewall entre as VLANs'], ['-', 'Acesso da internet à câmera removido']],
        cmd: 'vlan listar',
        m: ['VLANs', '3', 'só a VLAN de IoT', 'Médio'],
        scene: {
          zones: Z_VLAN,
          nodes: ['atk', 'net', 'fw', 'pc1', 'pc2', N('cam', { st: 'infected' }), 'prt', N('core', { bd: ['FIREWALL INTERNO', 'amber'] }), N('web', { tag: ['ainda na rede interna', 'amber'] }), 'db', 'erp'],
          links: SEG.concat([['core', 'web']]),
          packets: [{ p: ['cam', 'core'], k: 'bad', d: 1.4, blk: true }, WORK, { p: ['erp', 'db'], d: 1.2, w: 1.4 }]
        },
        term: {
          chips: ['vlan listar', 'fw regras entre-vlans'],
          cmds: [
            ['vlan listar', '[b]VLAN  NOME         REDE           APARELHOS[/]\n10    usuarios     10.0.10.0/24   PCs\n20    iot          10.0.20.0/24   câmeras, impressora\n30    servidores   10.0.30.0/24   ERP, banco de dados'],
            ['fw regras entre-vlans', '[b]ORIGEM        DESTINO              PORTA   AÇÃO[/]\nusuarios      servidores (ERP)     443     [g]permitir[/]\nusuarios      iot (impressora)     9100    [g]permitir[/]\nservidores    servidores           5432    [g]permitir[/] (ERP → banco)\niot           [r]qualquer outra[/]       *       [r]negar[/]\n*             *                    *       [r]negar[/] (padrão)']
          ]
        }
      },

      /* 4 */ {
        k: 'def', short: 'DMZ', t: 'DMZ: o que fica de frente para a internet',
        body: [
          'O site precisa receber visitas da internet, então nunca será totalmente confiável. Ele vai para uma <b>DMZ</b> (<i>screened subnet</i>): uma zona separada, entre a internet e a rede interna.',
          'As regras ficam assim: a internet só chega à DMZ na porta 443; a DMZ só chega ao banco na porta do banco, e só a partir do servidor do site; a DMZ <b>nunca</b> inicia conexão com os PCs. A rede interna continua fechada para quem vem de fora.'
        ],
        tip: ['key', 'Na DMZ fica tudo que precisa ser acessado de fora: site, servidor de e-mail de entrada, proxy reverso, VPN. Nada de dados sensíveis guardados ali.'],
        cap: 'Visitantes chegam só à DMZ (porta 443); do site, só uma conexão estreita até o banco.',
        chg: [['+', 'DMZ para o site'], ['+', 'Internet → DMZ só na porta 443'], ['+', 'DMZ → banco só na porta do banco']],
        cmd: 'fw regras dmz',
        m: ['DMZ + VLANs', '4', '—', 'Baixo'],
        scene: {
          zones: Z_DMZ,
          nodes: ['atk', 'net', 'fw', 'pc1', 'pc2', 'cam', 'prt', N('core', { bd: ['FIREWALL INTERNO', 'amber'] }), N('web', { tag: ['só 443 vindo de fora', 'green'] }), 'db', 'erp'],
          links: DMZ,
          packets: [SITE, { p: ['web', 'core', 'db'], d: 1.8, w: 1.6 }, WORK]
        },
        term: {
          chips: ['fw regras dmz'],
          cmds: [
            ['fw regras dmz', '[b]ORIGEM          DESTINO               PORTA   AÇÃO[/]\ninternet        dmz (site)            443     [g]permitir[/]\ndmz (site)      servidores (banco)    5432    [g]permitir[/]\ndmz             usuarios              *       [r]negar[/]\ninternet        rede interna          *       [r]negar[/]']
          ]
        }
      },

      /* 5 */ {
        k: 'atk', short: 'DMZ invadida', t: 'O site é invadido, mas o estrago fica preso',
        body: [
          'Meses depois, uma falha no sistema do site é explorada e o atacante assume o servidor da DMZ. Ele tenta o de sempre: varrer a rede e pular para os PCs e para o ERP.',
          'Tudo bloqueado. Da DMZ, ele só alcança o banco pela porta permitida, e essa conexão é vigiada. O <b>raio de impacto</b> ficou do tamanho da DMZ, e não da empresa inteira.'
        ],
        tip: ['warn', 'Segmentação não impede a invasão; ela limita até onde a invasão chega. Por isso aparece junto com detecção: as tentativas bloqueadas viram alerta.'],
        cap: 'O site invadido tenta chegar aos PCs e ao ERP e é barrado pelo firewall interno.',
        chg: [['!', 'Servidor do site comprometido'], ['+', 'Tentativas de movimento lateral bloqueadas e alertadas']],
        cmd: 'tail -n 4 fw.log',
        m: ['DMZ + VLANs', '4', 'só a DMZ', 'Médio'],
        scene: {
          zones: Z_DMZ,
          nodes: ['atk', 'net', 'fw', 'pc1', 'pc2', 'cam', 'prt', N('core', { bd: ['FIREWALL INTERNO', 'amber'] }), N('web', { st: 'infected', tag: ['invadido', 'red'] }), 'db', 'erp'],
          links: DMZ.concat([['atk', 'net', 'bad']]),
          packets: [{ p: ['atk', 'net', 'fw', 'web'], k: 'bad', d: 2.2 }, { p: ['web', 'core', 'pc1'], k: 'bad', d: 1.8, w: 1.2, blk: true }, { p: ['web', 'core', 'erp'], k: 'bad', d: 1.8, w: 1.8, blk: true }]
        },
        term: {
          chips: ['tail -n 4 fw.log'],
          cmds: [
            ['tail -n 4 fw.log', '03:22:10  dmz-site → 10.0.10.10:445  (PC Ana)   [r]NEGADO[/]\n03:22:10  dmz-site → 10.0.10.11:3389 (PC Bruno) [r]NEGADO[/]\n03:22:11  dmz-site → 10.0.30.60:22   (ERP)      [r]NEGADO[/]\n03:22:11  [y]ALERTA: varredura partindo da DMZ (42 destinos em 10 s)[/]']
          ]
        }
      },

      /* 6 */ {
        k: 'def', short: 'Jump server', t: 'Jump server: uma porta só para administrar',
        body: [
          'Antes, os administradores entravam nos servidores direto do PC de trabalho. Agora existe um <b>jump server</b> (ou <i>bastion</i>): o único ponto de onde se administra a VLAN de servidores.',
          'Para usá-lo, é preciso MFA. Cada sessão fica gravada. E acesso administrativo vindo de qualquer outro lugar, mesmo de um PC interno, é negado. Se o PC do Bruno for infectado, o malware não tem como abrir SSH ou RDP nos servidores.'
        ],
        tip: ['key', 'Jump server concentra a administração num ponto fácil de proteger e de auditar. Junte com o PAM da lição de MFA: acesso de admin sob demanda, pelo bastion.'],
        cap: 'A Ana administra pelo jump server (violeta); o acesso direto do PC do Bruno ao banco é barrado.',
        chg: [['+', 'Jump server com MFA e gravação'], ['-', 'Administração direta a partir dos PCs']],
        cmd: 'ssh -J jump.aurora-tech.com admin@db01',
        m: ['DMZ + VLANs + jump', '5', '—', 'Baixo'],
        scene: {
          zones: Z_DMZ,
          nodes: ['net', 'fw', N('pc1', { tag: ['admin via jump', 'green'] }), N('pc2', { tag: ['SSH direto negado', 'amber'] }), 'cam', 'prt', N('core', { bd: ['FIREWALL INTERNO', 'amber'] }), 'web', 'db', 'erp', N('jump', { bd: ['MFA + GRAVAÇÃO', 'green'] })],
          links: DMZ.concat([['core', 'jump'], ['jump', 'db', 'mgmt'], ['jump', 'erp', 'mgmt']]),
          packets: [{ p: ['pc1', 'core', 'jump'], k: 'alert', d: 2 }, { p: ['jump', 'db'], k: 'alert', d: 1.2, w: 1.6 }, { p: ['pc2', 'core', 'db'], k: 'bad', d: 1.8, w: 0.6, blk: true }]
        },
        term: {
          chips: ['ssh -J jump.aurora-tech.com admin@db01', 'tail -n 1 fw.log'],
          cmds: [
            ['ssh -j jump.aurora-tech.com admin@db01', 'jump.aurora-tech.com: confirme o login na chave FIDO2… [g]ok[/]\n[y]Esta sessão está sendo gravada.[/]\nadmin@db01:~$'],
            ['tail -n 1 fw.log', '15:44:02  10.0.10.11 (PC Bruno) → 10.0.30.61:22 (banco)  [r]NEGADO[/] — admin só via jump server']
          ]
        }
      },

      /* 7 */ {
        k: 'con', short: 'Air gap', t: 'Air gap: quando nenhuma conexão é a regra',
        body: [
          'A linha de produção é controlada por sistemas industriais (<b>OT</b>) antigos, que não podem ser atualizados sem parar a fábrica. Para eles, a empresa escolhe o isolamento total: um <b>air gap</b>.',
          'Sem cabo para a rede da empresa, sem Wi-Fi, sem rota. Nada chega e nada sai pela rede. Atualizações entram por mídia verificada numa estação de quarentena, num procedimento controlado.'
        ],
        tip: ['warn', 'Air gap não é invencível: pendrives e notebooks de manutenção já levaram malware a redes isoladas. O controle das mídias é parte do isolamento.'],
        cap: 'A linha de produção fica numa ilha: nenhuma ligação com o resto da rede.',
        chg: [['+', 'Rede de produção fisicamente isolada'], ['+', 'Estação de quarentena para mídias']],
        cmd: 'ping ot-plc01',
        m: ['zonas + air gap', '6', '—', 'Baixo'],
        scene: {
          zones: Z_DMZ.concat(['gap']),
          nodes: ['atk', 'net', 'fw', 'pc1', 'pc2', 'cam', 'prt', N('core', { bd: ['FIREWALL INTERNO', 'amber'] }), 'web', 'db', 'erp', 'jump', N('ot', { tag: ['sem cabo, sem Wi-Fi', 'violet'] })],
          links: DMZ.concat([['core', 'jump'], ['jump', 'db', 'mgmt']]),
          packets: [WORK, SITE]
        },
        term: {
          chips: ['ping ot-plc01', 'cat procedimento_midias_ot.md'],
          cmds: [
            ['ping ot-plc01', 'ping: ot-plc01: [y]rede inalcançável[/]\n[d]Não há rota, cabo ou rádio entre a rede da empresa e a produção.[/]'],
            ['cat procedimento_midias_ot.md', '1. Mídia nova passa na estação de quarentena (antivírus + hash conferido).\n2. Só mídias lacradas e registradas entram na sala de produção.\n3. Notebooks de fornecedores [r]não[/] se conectam à rede de produção.']
          ]
        }
      },

      /* 8 */ {
        k: 'def', short: 'Microssegmentação', t: 'Microssegmentação: regras entre servidores',
        body: [
          'Dentro da VLAN de servidores, eles ainda conversavam livremente. Com a <b>microssegmentação</b>, cada servidor ganha a própria regra: o ERP fala com o banco na porta do banco; o banco não inicia conexão com ninguém; o ERP não fala com o site.',
          'Isso controla o tráfego <b>leste-oeste</b>, entre servidores, que os firewalls de borda nem enxergam. Em datacenters e na nuvem, é feito por software (SDN, grupos de segurança) e acompanha o servidor para onde ele for.'
        ],
        tip: ['key', 'Norte-sul é o tráfego que entra e sai da rede; leste-oeste é o que circula dentro dela. A maior parte do movimento lateral acontece no leste-oeste.'],
        cap: 'Cada servidor só fala com quem precisa; o resto é negado mesmo dentro da mesma VLAN.',
        chg: [['+', 'Regras por servidor (microssegmentação)'], ['+', 'Tráfego leste-oeste negado por padrão']],
        cmd: 'microseg politicas',
        m: ['microssegmentação', 'por servidor', 'um servidor só', 'Baixo'],
        scene: {
          zones: Z_DMZ.concat(['gap']),
          nodes: ['net', 'fw', 'pc1', 'pc2', 'cam', 'prt', N('core', { bd: ['FIREWALL INTERNO', 'amber'] }), 'web', N('db', { bd: ['MICROSSEG', 'green'] }), N('erp', { bd: ['MICROSSEG', 'green'] }), N('jump', { bd: ['MICROSSEG', 'green'] }), 'ot'],
          links: DMZ.concat([['core', 'jump'], ['jump', 'db', 'mgmt'], ['erp', 'jump']]),
          packets: [{ p: ['erp', 'db'], d: 1.2 }, { p: ['erp', 'jump'], k: 'bad', d: 1.4, w: 0.6, blk: true }, { p: ['web', 'core', 'db'], d: 1.8, w: 1.2 }]
        },
        term: {
          chips: ['microseg politicas'],
          cmds: [
            ['microseg politicas', '[b]DE        PARA      PORTA   AÇÃO[/]\nerp       db        5432    [g]permitir[/]\nsite      db        5432    [g]permitir[/]\njump      *         22      [g]permitir[/]\nerp       jump      *       [r]negar[/]\ndb        *         *       [r]negar[/] (banco não inicia conexões)\n*         *         *       [r]negar[/] (padrão)']
          ]
        }
      },

      /* 9 */ {
        k: 'sum', short: 'Resumo', t: 'Resumo: zonas e regras entre elas',
        body: [
          'A <b>rede plana</b> deixava uma câmera chegar ao banco. <b>VLANs</b> com firewall interno separaram por função; a <b>DMZ</b> isolou o que fica exposto; o <b>jump server</b> concentrou a administração; o <b>air gap</b> protegeu o que não pode ser atualizado; a <b>microssegmentação</b> fechou o tráfego entre servidores.',
          'O efeito somado: quando algo for invadido, e um dia vai ser, o atacante fica preso numa zona pequena e cada tentativa de sair vira alerta.'
        ],
        tip: ['key', 'Na prova: “sistemas expostos à internet” → DMZ / screened subnet; “isolamento físico” → air gap; “administração por ponto único” → jump server; “tráfego entre servidores” → microssegmentação.'],
        cap: 'Cada zona com o seu propósito e só as conexões necessárias entre elas.',
        chg: [['+', 'Rede plana → VLANs + firewall interno'], ['+', 'Site exposto → DMZ'], ['+', 'Admin espalhado → jump server'], ['+', 'OT frágil → air gap'], ['+', 'Leste-oeste → microssegmentação']],
        cmd: 'segmentacao resumo',
        m: ['zonas + microsseg.', '6', 'uma zona só', 'Baixo'],
        scene: {
          zones: Z_DMZ.concat(['gap']),
          nodes: ['atk', 'net', 'fw', 'pc1', 'pc2', 'cam', 'prt', N('core', { bd: ['FIREWALL INTERNO', 'amber'] }), 'web', 'db', 'erp', 'jump', 'ot'],
          links: DMZ.concat([['core', 'jump'], ['jump', 'db', 'mgmt'], ['atk', 'net', 'bad']]),
          packets: [SITE, WORK, { p: ['atk', 'net', 'fw'], k: 'bad', d: 1.6, w: 1, blk: true }, { p: ['cam', 'core'], k: 'bad', d: 1.4, w: 1.8, blk: true }]
        },
        term: {
          chips: ['segmentacao resumo'],
          cmds: [
            ['segmentacao resumo', '[b]TÉCNICA             SEPARA                      EXEMPLO NA LIÇÃO[/]\n[c]VLAN[/]                funções na mesma rede       usuários × IoT × servidores\n[c]DMZ[/]                 exposto × interno           site da empresa\n[c]Jump server[/]         administração               SSH só pelo bastion\n[c]Air gap[/]             tudo, fisicamente           linha de produção (OT)\n[c]Microssegmentação[/]   servidor × servidor         ERP → banco, e mais nada']
          ]
        }
      }
    ]
  };

  window.LESSONS[L.id] = L;
})();
