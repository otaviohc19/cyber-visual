/* Cyber Visual — data/lessons/ransomware.js
   Lição: Ransomware, do phishing à recuperação.
   Os passos 1–5 contam o ataque; 6–10 voltam no tempo e mostram as camadas de defesa.
   Cena:  nodes (id ou {id, st, tag, bd, c}) · links [a, b, tipo] · packets {p, k, d, w, blk}
   st:    infected | locked | isolated | restoring
   k:     ok (tráfego normal) | bad (ataque) | alert (log/alerta) | rest (restauração)
   Saída do console: [r]vermelho[/] [g]verde[/] [y]amarelo[/] [c]ciano[/] [v]violeta[/] [d]apagado[/] [b]negrito[/] */
(function () {
  const N = (id, o) => Object.assign({ id }, o || {});
  const B = (sx, sy, w, d, h, c, ic, lb) => ({ cx: (sx + sy) / 2, cy: (sy - sx) / 2, w, d, h, c, ic, lb });

  /* ---------- peças reaproveitadas ---------- */
  const BASE = ['web', 'fw', 'mail', 'pc1', 'pc2', 'dc', 'fs', 'bkp'];
  const LAN = [['mail', 'pc1'], ['mail', 'pc2'], ['pc1', 'dc'], ['pc1', 'fs'], ['pc2', 'fs'], ['fs', 'bkp']];
  const EDGE = [['web', 'fw'], ['fw', 'mail']];
  const EDGE_SEG = [['web', 'fw'], ['fw', 'seg'], ['seg', 'mail']];
  const SEGM = [['mail', 'pc1'], ['mail', 'pc2'], ['pc1', 'ifw'], ['pc2', 'ifw'], ['ifw', 'dc'], ['ifw', 'fs'], ['fs', 'bkp']];
  const SOC = [['soc', 'pc1', 'mgmt'], ['soc', 'pc2', 'mgmt'], ['soc', 'fs', 'mgmt']];
  const NORMAL = [{ p: ['web', 'fw', 'mail', 'pc2'], d: 2.6, w: 0.4 }];
  const NORMAL_SEG = [{ p: ['web', 'fw', 'seg', 'mail', 'pc2'], d: 3, w: 0.4 }];
  const C2 = [{ p: ['pc1', 'fw', 'atk'], k: 'bad', d: 1.8 }, { p: ['atk', 'fw', 'pc1'], k: 'bad', d: 1.8, w: 1.2 }];
  const EDR = ['EDR', 'green'], MFA = ['MFA', 'green'];

  const L = {
    id: 'ransomware',
    title: 'Ransomware: do phishing à recuperação',
    lede: 'Acompanhe um ataque do primeiro e-mail até os arquivos cifrados. Depois, volte no tempo e veja cada camada de defesa que teria parado o atacante.',
    min: 15, lvl: 'Iniciante',
    metrics: ['Risco', 'Hosts comprometidos', 'Alertas', 'MITRE ATT&CK'],
    legend: [['ok', 'tráfego normal'], ['bad', 'ataque'], ['alert', 'alerta / log'], ['rest', 'restauração']],

    /* at(sx, sy): posição na TELA (sx → direita, sy → baixo) convertida para o grid isométrico.
       O fluxo vai da esquerda (internet) para a direita (servidores), com SOC em cima e backup embaixo. */
    pos: {
      atk:  B(-19.5, -2,  2.2, 2.2, 40, 'red',    'hood',   'Atacante'),
      web:  B(-23.5, 2,  2.2, 2.2, 28, 'slate',  'cloud',  'Internet'),
      fw:   B(-15,  0, 1.6, 2.8, 56, 'amber',  'wall',   'Firewall'),
      seg:  B(-8.6,  0,  2.2, 2.2, 36, 'green',  'filter', 'Gateway'),
      mail: B(-4,  -4.6,  2.4, 2.4, 44, 'blue',   'mail',   'E-mail'),
      pc1:  B(0.6,   0,  2.2, 2.2, 30, 'slate',  'pc',     'PC Ana'),
      pc2:  B(-4,   4.6,  2.2, 2.2, 30, 'slate',  'pc',     'PC Bruno'),
      ifw:  B(6.5,  0,  1.2, 2.4, 36, 'amber',  'wall',   'FW interno'),
      fs:   B(11.5, 2,  2.4, 2.4, 50, 'blue',   'server', 'Arquivos'),
      dc:   B(18.5, -3, 2.4, 2.4, 50, 'violet', 'key',    'AD (logins)'),
      soc:  B(5,  -11,  2.6, 2.6, 42, 'violet', 'eye',    'SIEM / SOC'),
      bkp:  B(11, 15.5, 2.4, 2.4, 42, 'blue',   'db',     'Backup'),
      cld:  B(17.5, 12.5, 2.2, 2.2, 34, 'green',  'cloud',  'Cópia offsite')
    },
    zones: [
      { id: 'inet', lb: 'INTERNET',   c: 'red',    ids: ['web', 'atk'] },
      { id: 'lan',  lb: 'ESCRITÓRIO', c: 'blue',   ids: ['seg', 'mail', 'pc1', 'pc2'] },
      { id: 'srv',  lb: 'SERVIDORES', c: 'blue',   ids: ['dc', 'fs'] },
      { id: 'soc',  lb: 'SOC',        c: 'violet', ids: ['soc'] },
      { id: 'bkp',  lb: 'BACKUP',     c: 'green',  ids: ['bkp', 'cld'] }
    ],

    learn: [
      { t: 'Reconhecer um e-mail de phishing pelos cabeçalhos', at: 1 },
      { t: 'Entender como o atacante se espalha pela rede', at: 3 },
      { t: 'Bloquear e-mails falsos com gateway, SPF, DKIM e DMARC', at: 5 },
      { t: 'Detectar e conter um host com EDR e SIEM', at: 6 },
      { t: 'Recuperar com backup 3-2-1 imutável', at: 8 }
    ],

    exam: {
      items: [
        'As variações de phishing caem muito: o <b>spear phishing</b> mira um alvo específico, o <b>whaling</b> mira executivos, o <b>vishing</b> usa voz, o <b>smishing</b> usa SMS e o <b>BEC</b> usa um e-mail corporativo comprometido.',
        'O <b>SPF</b> lista quem pode enviar e-mails pelo domínio, e o <b>DKIM</b> assina a mensagem. O <b>DMARC</b> diz o que fazer quando essas verificações falham: nada (<code>none</code>), mandar para quarentena (<code>quarantine</code>) ou rejeitar (<code>reject</code>). O <b>BIMI</b> mostra o logotipo da marca nos e-mails que passam no DMARC.',
        'A resposta a incidentes segue esta ordem: preparação, detecção, análise, contenção, erradicação, recuperação e lições aprendidas.',
        'O <b>RPO</b> (objetivo de ponto de recuperação) é quanto dado você aceita perder. O <b>RTO</b> (objetivo de tempo de recuperação) é em quanto tempo o sistema precisa voltar a funcionar.',
        'Esta lição cobre três domínios da prova: o <b>2.0</b>, com phishing e malware, o <b>3.0</b>, com segmentação e backup, e o <b>4.0</b>, com e-mail seguro, EDR (detecção e resposta no endpoint) e resposta a incidentes.'
      ],
      terms: ['Phishing', 'C2', 'Movimento lateral', 'Menor privilégio', 'SPF / DKIM / DMARC', 'BIMI', 'Sandbox', 'EDR', 'SIEM', 'MFA', 'Segmentação', 'Backup 3-2-1', 'Imutabilidade', 'RPO / RTO']
    },

    termAll: [
      ['whoami', 'analista — SOC da Aurora Tech'],
      ['hostname', 'soc-console'],
      ['date', 'qua 02 dez 2026 03:47:12 -03']
    ],

    steps: [
      /* 1 */ {
        k: 'ctx', short: 'Cenário', t: 'Uma empresa comum',
        body: [
          'A <b>Aurora Tech</b> tem dois computadores no escritório, um servidor de e-mail, um <b>AD</b> (onde ficam os logins), um servidor de arquivos e um backup ligado na rede como uma pasta comum.',
          'O firewall deixa passar só o tráfego esperado, como e-mails chegando. Os pontos azuis são o dia a dia. Até aqui, nada de errado.'
        ],
        tip: ['key', 'Segurança começa por saber o que você tem. Um <b>inventário de ativos</b> é o primeiro controle de qualquer framework.'],
        cap: 'Tráfego normal: e-mails entram pelo firewall e chegam aos PCs; os arquivos vão para o backup.',
        m: ['Baixo', '0 / 6', '0', '—'],
        scene: {
          nodes: BASE, links: EDGE.concat(LAN),
          packets: [{ p: ['web', 'fw', 'mail', 'pc1'], d: 2.6 }, { p: ['web', 'fw', 'mail', 'pc2'], d: 2.6, w: 1.3 }, { p: ['pc2', 'fs'], d: 1.3, w: 0.6 }, { p: ['fs', 'bkp'], d: 1.6, w: 2 }]
        },
        term: {
          chips: ['cat inventario.txt', 'ping -c 2 fs01'],
          cmds: [
            ['cat inventario.txt', '[b]HOST       IP          FUNÇÃO[/]\nFW01       10.0.0.1    firewall de borda\nMAIL01     10.0.1.5    servidor de e-mail\nPC-ANA     10.0.1.21   financeiro\nPC-BRUNO   10.0.1.22   comercial\nDC01       10.0.2.10   Active Directory (logins)\nFS01       10.0.2.20   arquivos\nBKP01      10.0.2.30   backup [y](pasta de rede, sempre montada)[/]'],
            ['ping -c 2 fs01', 'PING fs01 (10.0.2.20): 56 bytes\n64 bytes from 10.0.2.20: icmp_seq=0 ttl=63 time=0.84 ms\n64 bytes from 10.0.2.20: icmp_seq=1 ttl=63 time=0.79 ms\n[g]2 pacotes enviados, 2 recebidos, 0% de perda[/]']
          ]
        }
      },

      /* 2 */ {
        k: 'atk', short: 'Phishing', t: 'O e-mail isca',
        body: [
          'O atacante manda um e-mail que parece do financeiro: <i>“URGENTE: fatura vencida, pague hoje”</i>. O remetente é <code>financeiro@aur0ra-tech.com</code>, com um <b>zero</b> no lugar do “o”.',
          'O firewall deixa passar: para ele, é só mais um e-mail. O anexo se chama <code>fatura.pdf.exe</code>, mas o Windows esconde a extensão e a Ana vê apenas “fatura.pdf”.'
        ],
        tip: ['warn', 'Urgência, medo e autoridade são os gatilhos da engenharia social. Desconfie de qualquer mensagem que pede pressa.'],
        cap: 'Um e-mail falso atravessa o firewall e chega na caixa de entrada da Ana.',
        chg: [['+', 'Atacante na internet'], ['!', 'E-mail com anexo malicioso']],
        cmd: 'cat fatura_vencida.eml',
        m: ['Médio', '0 / 6', '0', 'T1566 Phishing'],
        scene: {
          nodes: BASE.concat(['atk']).map(id => id === 'pc1' ? N('pc1', { tag: ['fatura.pdf.exe', 'red'] }) : id),
          links: EDGE.concat(LAN, [['atk', 'fw', 'bad']]),
          packets: NORMAL.concat([{ p: ['atk', 'fw', 'mail', 'pc1'], k: 'bad', d: 3, w: 1.4 }])
        },
        term: {
          chips: ['cat fatura_vencida.eml', 'file fatura.pdf.exe'],
          cmds: [
            ['cat fatura_vencida.eml', 'From: "Financeiro Aurora" <[r]financeiro@aur0ra-tech.com[/]>\nTo: ana@aurora-tech.com\nSubject: URGENTE: Fatura vencida - pague hoje\nReceived: from [r]198.51.100.107[/] (desconhecido)\nReceived-SPF: [y]none[/] (aur0ra-tech.com sem registro SPF)\nAuthentication-Results: dkim=[y]none[/]; dmarc=[y]none[/]\nX-Domain-Age: [r]2 dias[/]\nAttachment: [r]fatura.pdf.exe[/] (412 KB)\n\n[d]Sinais: domínio parecido, registrado há 2 dias, sem autenticação e com executável anexado.[/]'],
            ['file fatura.pdf.exe', 'fatura.pdf.exe: [r]PE32+ executable (GUI) x86-64, for MS Windows[/]\n[d]Não é um PDF: é um programa.[/]']
          ]
        }
      },

      /* 3 */ {
        k: 'atk', short: 'Execução', t: 'Um clique e o PC é do atacante',
        body: [
          'A Ana abre o anexo. Nada aparece na tela, mas o programa se instala em segundo plano e abre uma conexão de volta para o atacante: um canal de <b>comando e controle (C2)</b>.',
          'Pela porta 443, essa conexão parece tráfego HTTPS normal. Agora o atacante tem um pé dentro da rede e pode mandar ordens para o PC da Ana.'
        ],
        tip: ['warn', 'O firewall costuma bloquear o que <b>entra</b>, mas libera quase tudo que <b>sai</b>. O C2 aproveita exatamente isso.'],
        cap: 'O PC da Ana está infectado e conversa com o atacante pela internet.',
        chg: [['!', 'PC da Ana infectado'], ['+', 'Canal C2 de saída pela porta 443']],
        cmd: 'netstat -an | grep 443',
        m: ['Alto', '1 / 6', '0', 'T1204 Execução'],
        scene: {
          nodes: BASE.concat(['atk']).map(id => id === 'pc1' ? N('pc1', { st: 'infected', tag: ['C2 ativo', 'red'] }) : id),
          links: EDGE.concat(LAN, [['atk', 'fw', 'bad'], ['pc1', 'fw', 'bad']]),
          packets: NORMAL.concat(C2)
        },
        term: {
          chips: ['netstat -an | grep 443', 'sha256sum fatura.pdf.exe', 'vt lookup 9f2c41e7'],
          cmds: [
            ['netstat -an | grep 443', 'tcp  10.0.1.21:49822  [r]198.51.100.107:443[/]  ESTABLISHED  [r]fatura.pdf.exe[/]\ntcp  10.0.1.21:49810  142.250.79.36:443   ESTABLISHED  chrome.exe'],
            ['sha256sum fatura.pdf.exe', '9f2c41e7b0d8a3c56e1f7a29d4c8b0e3f6a1d2c9e8b7a6f5d4c3b2a1908f7e6d  fatura.pdf.exe'],
            ['vt lookup 9f2c41e7', 'Hash 9f2c41e7…  [r]54 / 72 antivírus detectam[/]\nFamília: [r]Trojan.Ransom.Generic[/]\nPrimeira vez visto: 2026-11-28\n[d](consulta simulada a um serviço de reputação de arquivos)[/]']
          ]
        }
      },

      /* 4 */ {
        k: 'atk', short: 'Mov. lateral', t: 'Movimento lateral',
        body: [
          'Do PC da Ana, o malware rouba senhas guardadas na memória. Uma delas é do técnico de TI, que fez login ali semana passada com a conta <b>ti.admin</b>, administradora do domínio.',
          'Com essa senha, o atacante entra no AD, no servidor de arquivos e no PC do Bruno. São 3h da manhã e ninguém está olhando os logs.'
        ],
        tip: ['warn', 'Conta de administrador usada em PC comum é um presente para o atacante. Por isso existe o <b>princípio do menor privilégio</b>.'],
        cap: 'Com uma senha de admin roubada, o atacante pula do PC da Ana para o resto da rede.',
        chg: [['!', 'Senha de admin roubada'], ['!', 'AD, arquivos e PC do Bruno comprometidos']],
        cmd: 'grep 4624 seguranca.log',
        m: ['Alto', '4 / 6', '0', 'T1078 Contas válidas'],
        scene: {
          nodes: ['web', 'fw', 'mail', 'bkp', 'atk',
            N('pc1', { st: 'infected', tag: ['ti.admin', 'red'] }), N('pc2', { st: 'infected' }), N('dc', { st: 'infected' }), N('fs', { st: 'infected' })],
          links: EDGE.concat(LAN, [['atk', 'fw', 'bad'], ['pc1', 'fw', 'bad'], ['pc1', 'pc2', 'bad']]),
          packets: C2.concat([{ p: ['pc1', 'dc'], k: 'bad', d: 1.4, w: 0.2 }, { p: ['pc1', 'fs'], k: 'bad', d: 1.6, w: 0.8 }, { p: ['pc1', 'pc2'], k: 'bad', d: 1.4, w: 1.4 }])
        },
        term: {
          chips: ['grep 4624 seguranca.log', 'net group "Domain Admins"'],
          cmds: [
            ['grep 4624 seguranca.log', '[d]# evento 4624 = login com sucesso no Windows[/]\n03:12:04  4624  user=[r]AURORA\\ti.admin[/]  origem=10.0.1.21 (PC-ANA)  destino=DC01\n03:12:41  4624  user=[r]AURORA\\ti.admin[/]  origem=10.0.1.21 (PC-ANA)  destino=FS01\n03:13:02  4624  user=[r]AURORA\\ti.admin[/]  origem=10.0.1.21 (PC-ANA)  destino=PC-BRUNO\n[y]Admin logando a partir de um PC do financeiro, de madrugada.[/]'],
            ['net group "domain admins"', 'Nome do grupo   Domain Admins\nMembros\n-------------------------------\nAdministrator    [r]ti.admin[/]\n[d]A conta do dia a dia do técnico é a mesma conta de administrador.[/]']
          ]
        }
      },

      /* 5 */ {
        k: 'imp', short: 'Impacto', t: 'Tudo cifrado',
        body: [
          'Às 3h40 o ransomware dispara ao mesmo tempo em todas as máquinas. Os arquivos viram <code>.aurora_locked</code> e aparece um bilhete pedindo <b>5 BTC</b> em 72 horas.',
          'O backup estava montado na rede como uma pasta comum, então foi cifrado junto. Sem uma cópia limpa, a empresa está parada.'
        ],
        tip: ['warn', 'Muitos grupos também copiam os dados antes de cifrar e ameaçam vazá-los (<b>dupla extorsão</b>). Pagar não garante nada.'],
        cap: 'Arquivos, servidores e até o backup foram cifrados. A empresa parou.',
        chg: [['!', 'Arquivos e backup cifrados'], ['!', 'Pedido de resgate']],
        cmd: 'ls /srv/arquivos',
        m: ['Crítico', '5 / 6', '0', 'T1486 Criptografia'],
        scene: {
          nodes: ['web', 'fw', 'mail', 'atk', N('pc1', { st: 'locked' }), N('pc2', { st: 'locked' }), N('dc', { st: 'locked' }),
            N('fs', { st: 'locked', tag: ['5 BTC em 72h', 'red'] }), N('bkp', { st: 'locked' })],
          links: EDGE.concat(LAN, [['atk', 'fw', 'bad'], ['pc1', 'fw', 'bad']]),
          packets: [{ p: ['fs', 'bkp'], k: 'bad', d: 1.3 }, { p: ['pc1', 'fw', 'atk'], k: 'bad', d: 1.8, w: 0.6 }]
        },
        term: {
          chips: ['ls /srv/arquivos', 'cat LEIA-ME_RECUPERAR.txt', 'ls /mnt/backup'],
          cmds: [
            ['ls /srv/arquivos', '[r]contratos_2026.xlsx.aurora_locked[/]\n[r]folha_pagamento.pdf.aurora_locked[/]\n[r]clientes.db.aurora_locked[/]\n[r]propostas/[/] [d](2.311 arquivos .aurora_locked)[/]\n[y]LEIA-ME_RECUPERAR.txt[/]'],
            ['cat leia-me_recuperar.txt', '[r]SEUS ARQUIVOS FORAM CIFRADOS.[/]\nTambém copiamos 38 GB dos seus dados.\nPague 5 BTC em até 72 horas ou publicaremos tudo.\n[d](bilhete fictício, criado para esta lição)[/]'],
            ['ls /mnt/backup', '[r]backup_2026-12-01.vhdx.aurora_locked[/]\n[r]backup_2026-11-30.vhdx.aurora_locked[/]\n[y]O backup estava sempre montado: o ransomware cifrou como qualquer outra pasta.[/]']
          ]
        }
      },

      /* 6 */ {
        k: 'def', short: 'Gateway', t: 'Camada 1: barrar o e-mail',
        body: [
          'Agora vamos <b>voltar no tempo</b> e defender. Primeiro, um <b>gateway de e-mail</b> na entrada: ele avalia o remetente, detecta domínios parecidos com o seu, bloqueia anexos executáveis e abre o resto numa <b>sandbox</b> antes de entregar.',
          'O seu domínio também publica <b>SPF, DKIM e DMARC</b> com <code>p=reject</code>. Assim ninguém de fora consegue mandar e-mail forjado em nome de <code>@aurora-tech.com</code>, e o atacante é forçado a usar um domínio falso, que o gateway reconhece.'
        ],
        tip: ['key', 'Treinamento também é camada: <b>simulações de phishing</b> ensinam as pessoas a reportar em vez de clicar.'],
        cap: 'O gateway rejeita o e-mail falso antes de ele chegar a qualquer caixa de entrada.',
        chg: [['+', 'Gateway de e-mail com sandbox'], ['+', 'SPF, DKIM e DMARC p=reject'], ['+', 'Treinamento de phishing']],
        cmd: 'tail -n 3 gateway.log',
        m: ['Baixo', '0 / 6', '1 bloqueio', 'T1566 barrada'],
        scene: {
          nodes: BASE.concat(['atk', N('seg', { tag: ['REJEITADO', 'green'] })]),
          links: EDGE_SEG.concat(LAN, [['atk', 'fw', 'bad']]),
          packets: NORMAL_SEG.concat([{ p: ['atk', 'fw', 'seg'], k: 'bad', d: 2.2, w: 1.2, blk: true }])
        },
        term: {
          chips: ['tail -n 3 gateway.log', 'dig +short TXT _dmarc.aurora-tech.com', 'dig +short TXT aurora-tech.com', 'dig +short TXT default._bimi.aurora-tech.com'],
          cmds: [
            ['dig +short TXT default._bimi.aurora-tech.com', '"v=BIMI1; l=https://aurora-tech.com/marca/logo.svg"\n[d]Com DMARC em quarantine ou reject, clientes de e-mail compatíveis mostram o logotipo ao lado da mensagem.[/]'],
            ['tail -n 3 gateway.log', '03:01:12  [g]ENTREGUE[/]   de=nfe@fornecedor.com.br  spf=pass dkim=pass dmarc=pass\n03:01:17  [r]REJEITADO[/]  de=financeiro@aur0ra-tech.com  motivo=[y]domínio parecido (aurora-tech.com)[/], idade=2d, anexo executável\n03:01:40  [y]QUARENTENA[/] de=promo@desconto-top.xyz  sandbox=macro suspeita em .docm'],
            ['dig +short txt _dmarc.aurora-tech.com', '"v=DMARC1; [g]p=reject[/]; rua=mailto:dmarc@aurora-tech.com"\n[d]Quem falhar em SPF e DKIM usando nosso domínio é rejeitado.[/]'],
            ['dig +short txt aurora-tech.com', '"v=spf1 include:_spf.provedor-email.com [g]-all[/]"\n[d]-all = qualquer servidor fora da lista falha no SPF.[/]']
          ]
        }
      },

      /* 7 */ {
        k: 'def', short: 'EDR + SIEM', t: 'Camada 2: se passar, o EDR vê',
        body: [
          'Suponha que um e-mail passe mesmo assim. No PC da Ana roda um <b>EDR</b>: ele vê um “PDF” criando processos e abrindo conexão para um IP desconhecido, um comportamento típico de malware.',
          'O EDR <b>isola</b> o PC da rede na hora (só o SOC continua falando com ele) e manda o alerta para o <b>SIEM</b>, que junta os logs de todas as máquinas num lugar só.'
        ],
        tip: ['key', 'Detecção por <b>comportamento</b> pega até malware novo, que ainda não tem assinatura no antivírus.'],
        cap: 'O EDR detecta o comportamento, isola o PC da Ana e avisa o SOC. O ataque não se espalha.',
        chg: [['+', 'EDR em todos os computadores'], ['+', 'SIEM recebendo os logs'], ['~', 'PC da Ana isolado']],
        cmd: 'edr alerts',
        m: ['Médio', '1 / 6 (contido)', '1', 'T1204 detectada'],
        scene: {
          nodes: ['web', 'fw', 'mail', 'dc', 'fs', 'bkp', 'atk', 'seg', 'soc',
            N('pc1', { st: 'isolated', tag: ['ISOLADO', 'amber'], bd: EDR }), N('pc2', { bd: EDR })],
          links: EDGE_SEG.concat([['mail', 'pc1', 'cut'], ['mail', 'pc2'], ['pc1', 'dc', 'cut'], ['pc1', 'fs', 'cut'], ['pc2', 'fs'], ['fs', 'bkp']], SOC),
          packets: [{ p: ['pc1', 'soc'], k: 'alert', d: 2 }, { p: ['pc1', 'dc'], k: 'bad', d: 1.5, w: 0.9, blk: true }].concat(NORMAL_SEG)
        },
        term: {
          chips: ['edr alerts', 'edr isolate PC-ANA', 'siem search host=PC-ANA'],
          cmds: [
            ['edr alerts', '[b]ID    HOST     SEVERIDADE  REGRA[/]\n4471  PC-ANA   [r]ALTA[/]        Documento gerou processo filho + conexão externa\n4472  PC-ANA   [r]ALTA[/]        Leitura da memória do LSASS (roubo de credenciais)'],
            ['edr isolate pc-ana', '[g]PC-ANA isolado.[/] Só o console do SOC pode se comunicar com ele.\n[d]Contenção: o atacante perde o C2 e não consegue pular para outras máquinas.[/]'],
            ['siem search host=pc-ana', '03:02:55  email      entregue anexo fatura.pdf.exe para ana@\n03:03:10  [y]edr[/]        processo fatura.pdf.exe → powershell.exe\n03:03:11  [y]firewall[/]   saída 10.0.1.21 → [r]198.51.100.107:443[/]\n03:03:12  [v]edr[/]        [g]host isolado automaticamente[/]\n[d]O SIEM junta eventos de fontes diferentes numa linha do tempo só.[/]']
          ]
        }
      },

      /* 8 */ {
        k: 'def', short: 'Acesso', t: 'Camada 3: menor privilégio, MFA e segmentação',
        body: [
          'E se o atacante roubasse uma senha mesmo assim? O técnico de TI agora usa uma <b>conta comum</b> no dia a dia e uma <b>conta admin separada</b>, só em estações de administração.',
          'Para entrar no AD e nos servidores é preciso <b>MFA</b>, e um <b>firewall interno</b> separa o escritório dos servidores. A senha sozinha não abre nada.'
        ],
        tip: ['key', 'Zero trust em uma frase: nunca confie em algo só porque está “dentro” da rede. Verifique sempre.'],
        cap: 'A tentativa de pular para os servidores esbarra no firewall interno e no MFA.',
        chg: [['+', 'Firewall interno (segmentação)'], ['+', 'MFA no AD e nos servidores'], ['~', 'Contas admin separadas']],
        cmd: 'grep DENY fw-interno.log',
        m: ['Baixo', '1 / 6 (contido)', '2', 'T1078 barrada'],
        scene: {
          nodes: ['web', 'fw', 'mail', 'bkp', 'atk', 'seg', 'soc', 'ifw',
            N('pc1', { st: 'infected', tag: ['senha roubada', 'red'], bd: EDR }), N('pc2', { bd: EDR }), N('dc', { bd: MFA }), N('fs', { bd: MFA })],
          links: EDGE_SEG.concat(SEGM, SOC),
          packets: [{ p: ['pc1', 'ifw'], k: 'bad', d: 1.4, blk: true }, { p: ['pc2', 'ifw', 'fs'], d: 2.2, w: 0.8 }, { p: ['pc1', 'soc'], k: 'alert', d: 2, w: 0.4 }]
        },
        term: {
          chips: ['grep DENY fw-interno.log', 'grep MFA auth.log', 'net group "Domain Admins"'],
          cmds: [
            ['grep deny fw-interno.log', '03:12:03  [r]DENY[/]  10.0.1.21 (PC-ANA) → 10.0.2.10:445 (SMB)  regra=[y]escritorio-nao-acessa-admin[/]\n03:12:03  [r]DENY[/]  10.0.1.21 (PC-ANA) → 10.0.2.20:3389 (RDP) regra=[y]escritorio-nao-acessa-admin[/]\n[d]PCs comuns só falam com os servidores nas portas que realmente precisam.[/]'],
            ['grep mfa auth.log', '03:12:30  DC01  user=ana  senha=[g]OK[/]  MFA=[r]NEGADO[/] (sem aprovação no app)  → [g]acesso bloqueado[/]\n[d]Com a senha certa, mas sem o segundo fator, a porta continua fechada.[/]'],
            ['net group "domain admins"', 'Nome do grupo   Domain Admins\nMembros\n-------------------------------\nAdministrator    [g]adm.joao[/]\n[d]A conta adm.joao só faz login em estações de administração. A conta do dia a dia (joao) não é admin.[/]']
          ]
        }
      },

      /* 9 */ {
        k: 'def', short: 'Backup', t: 'Camada 4: backup que o ransomware não alcança',
        body: [
          'Última linha de defesa: regra <b>3-2-1</b>. Três cópias dos dados, em dois tipos de mídia, sendo uma fora da empresa.',
          'O backup agora é <b>imutável</b>: nem um administrador consegue apagar ou alterar por 30 dias. Ainda há uma cópia <b>offsite</b> na nuvem. Se tudo der errado, a restauração leva horas, não semanas.'
        ],
        tip: ['key', 'Backup que nunca foi testado não é backup. Faça <b>testes de restauração</b> periódicos e meça o RTO real.'],
        cap: 'Mesmo com o servidor cifrado, a tentativa de cifrar o backup falha e os arquivos são restaurados.',
        chg: [['+', 'Backup imutável (30 dias)'], ['+', 'Cópia offsite'], ['~', 'Teste de restauração mensal']],
        cmd: 'backup list FS01',
        m: ['Baixo', '0 / 6', '2', 'T1490 sem efeito'],
        scene: {
          nodes: ['web', 'fw', 'mail', 'seg', 'soc', 'ifw', N('pc1', { bd: EDR }), N('pc2', { bd: EDR }), N('dc', { bd: MFA }),
            N('fs', { st: 'restoring', tag: ['restaurando…', 'green'], bd: MFA }), N('bkp', { c: 'green', bd: ['IMUTÁVEL', 'green'] }), 'cld'],
          links: EDGE_SEG.concat(SEGM, SOC, [['bkp', 'cld']]),
          packets: [{ p: ['fs', 'bkp'], k: 'bad', d: 1.3, blk: true }, { p: ['bkp', 'fs'], k: 'rest', d: 1.4, w: 1 }, { p: ['bkp', 'fs'], k: 'rest', d: 1.4, w: 1.7 }, { p: ['bkp', 'cld'], k: 'ok', d: 1.8, w: 0.5 }]
        },
        term: {
          chips: ['backup list FS01', 'backup delete FS01 --all', 'backup restore FS01 --snapshot 03h00'],
          cmds: [
            ['backup list fs01', '[b]SNAPSHOT          TAMANHO   IMUTÁVEL ATÉ   CÓPIA OFFSITE[/]\n2026-12-02 03h00  412 GB    [g]2027-01-01[/]     [g]sim[/]\n2026-12-02 02h00  412 GB    [g]2027-01-01[/]     [g]sim[/]\n2026-12-01 23h00  411 GB    [g]2026-12-31[/]     [g]sim[/]\n[d]Snapshots de hora em hora → RPO de 1 hora.[/]'],
            ['backup delete fs01 --all', '[r]ERRO:[/] snapshots imutáveis até 2027-01-01.\nNem administradores podem apagar ou alterar.\n[g]É exatamente isso que salva a empresa quando o atacante vira admin.[/]'],
            ['backup restore fs01 --snapshot 03h00', 'Restaurando FS01 a partir de 2026-12-02 03h00…\n[g]✓[/] 18.442 arquivos restaurados\n[g]✓[/] integridade verificada (hash)\nTempo total: [c]2h14[/]  [d](dentro do RTO de 4h)[/]']
          ]
        }
      },

      /* 10 */ {
        k: 'sum', short: 'Resumo', t: 'Defesa em profundidade',
        body: [
          'Nenhuma camada é perfeita, mas o atacante precisa vencer <b>todas</b>. Gateway de e-mail, EDR com SIEM, menor privilégio com MFA e segmentação, e backup imutável: cada uma corta uma etapa do ataque.',
          'Quando algo acontece, o time segue o processo de <b>resposta a incidentes</b>: preparar, detectar, analisar, conter, erradicar, recuperar e aprender.'
        ],
        tip: ['key', 'Para cada controle, pergunte: <b>qual etapa do ataque ele interrompe?</b> Se a resposta for “nenhuma”, ele talvez não seja prioridade.'],
        cap: 'Todas as camadas juntas: o ataque é barrado na porta e, se passar, é contido a tempo.',
        chg: [['+', 'Phishing → gateway e treinamento'], ['+', 'Execução → EDR e SIEM'], ['+', 'Mov. lateral → MFA e segmentação'], ['+', 'Impacto → backup imutável']],
        cmd: 'ir checklist',
        m: ['Baixo', '0 / 6', '—', '4 camadas'],
        scene: {
          nodes: ['web', 'fw', 'mail', 'atk', N('seg', { tag: ['REJEITADO', 'green'] }), 'soc', 'ifw', N('pc1', { bd: EDR }), N('pc2', { bd: EDR }),
            N('dc', { bd: MFA }), N('fs', { bd: MFA }), N('bkp', { c: 'green', bd: ['IMUTÁVEL', 'green'] }), 'cld'],
          links: EDGE_SEG.concat(SEGM, SOC, [['bkp', 'cld'], ['atk', 'fw', 'bad']]),
          packets: NORMAL_SEG.concat([{ p: ['atk', 'fw', 'seg'], k: 'bad', d: 2.2, w: 1.2, blk: true }, { p: ['pc1', 'ifw', 'fs'], d: 2, w: 0.2 }, { p: ['fs', 'bkp', 'cld'], k: 'ok', d: 2.6, w: 1.6 }])
        },
        term: {
          chips: ['ir checklist', 'help'],
          cmds: [
            ['ir checklist', '[b]Resposta a incidentes: o que cada camada fez neste caso[/]\n[c]1. Preparação[/]      inventário, backup imutável, treinamento\n[c]2. Detecção[/]        EDR viu o comportamento suspeito\n[c]3. Análise[/]         SIEM montou a linha do tempo\n[c]4. Contenção[/]       PC da Ana isolado\n[c]5. Erradicação[/]     reimagem do PC, troca de senhas\n[c]6. Recuperação[/]     restauração a partir do snapshot\n[c]7. Lições[/]          relatório e ajuste das regras']
          ]
        }
      }
    ]
  };

  window.LESSONS[L.id] = L;
})();
