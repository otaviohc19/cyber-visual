/* Cyber Visual — data/lessons/rede.js
   Lição: Ataques de rede — MITM (on-path), DoS e DNS.
   ARP poisoning → DAI + TLS; evil twin → WPA3-Enterprise + WIDS; DNS poisoning → DNSSEC;
   e DDoS refletido/amplificado.
   Formato da cena e marcações do console: ver data/lessons/ransomware.js. */
(function () {
  const N = (id, o) => Object.assign({ id }, o || {});
  const B = (sx, sy, w, d, h, c, ic, lb) => ({ cx: (sx + sy) / 2, cy: (sy - sx) / 2, w, d, h, c, ic, lb });

  const BASE = ['ana', 'bruno', 'sw', 'gw', 'dns', 'ap', 'loja'];
  const LINKS = [['ana', 'sw'], ['bruno', 'sw'], ['ap', 'sw'], ['sw', 'gw'], ['sw', 'dns'], ['gw', 'loja']];
  const WEB = { p: ['ana', 'sw', 'gw', 'loja'], d: 2.6 };
  const WEB_TLS = { p: ['ana', 'sw', 'gw', 'loja'], k: 'rest', d: 2.6 };
  const LOOKUP = { p: ['bruno', 'sw', 'dns'], d: 1.6, w: 1.2 };

  const L = {
    id: 'rede',
    title: 'Ataques de rede: MITM, DoS e DNS',
    lede: 'Ficar no meio da conversa, imitar o Wi-Fi, mentir no DNS e afogar um site em tráfego: quatro ataques de rede e as defesas de cada um.',
    min: 15, lvl: 'Iniciante',
    metrics: ['Ataque', 'Onde atua', 'Impacto', 'Defesa'],
    legend: [['ok', 'tráfego normal'], ['bad', 'ataque'], ['rest', 'cifrado / legítimo'], ['alert', 'alerta']],

    pos: {
      rogue: B(-27,  5,  1.8, 1.8, 26, 'red',    'wifi',   'Wi-Fi gêmeo'),
      ap:    B(-25, -3,  1.8, 1.8, 26, 'slate',  'wifi',   'Wi-Fi da empresa'),
      ana:   B(-20,  2,  2,   2,   30, 'slate',  'pc',     'Ana'),
      bruno: B(-17,  9,  2,   2,   30, 'slate',  'pc',     'Bruno'),
      atk:   B(-17, -6,  2,   2,   34, 'red',    'hood',   'Atacante na rede'),
      sw:    B(-12,  0,  2.6, 1.6, 22, 'blue',   'switch', 'Switch'),
      dns:   B(-10, -9,  2.2, 2.2, 40, 'violet', 'globe',  'DNS interno'),
      gw:    B(-4,   0,  2.2, 2.2, 34, 'amber',  'router', 'Roteador'),
      loja:  B(10,  -4,  2.4, 2.4, 46, 'blue',   'server', 'Loja (real)'),
      fake:  B(14,  10,  2.2, 2.2, 40, 'red',    'server', 'Loja falsa'),
      open:  B(16,   0,  2.2, 2.2, 34, 'slate',  'globe',  'DNS abertos'),
      bot:   B(21, -14,  2.2, 2.2, 36, 'red',    'hood',   'Botnet')
    },
    zones: [
      { id: 'lan',  lb: 'REDE DA EMPRESA', c: 'blue', ids: ['rogue', 'ap', 'ana', 'bruno', 'atk', 'sw', 'dns', 'gw'] },
      { id: 'inet', lb: 'INTERNET',        c: 'red',  ids: ['loja', 'fake', 'open', 'bot'] }
    ],

    learn: [
      { t: 'Entender o papel do ARP e do DNS', at: 0 },
      { t: 'Reconhecer um ataque on-path por ARP poisoning', at: 1 },
      { t: 'Barrar on-path com DAI e criptografia', at: 2 },
      { t: 'Identificar evil twin e rogue AP', at: 3 },
      { t: 'Proteger o DNS com DNSSEC', at: 6 },
      { t: 'Explicar DDoS refletido e amplificado', at: 7 }
    ],

    exam: {
      items: [
        'No ataque <b>on-path</b> (o antigo “man-in-the-middle”), o atacante se coloca no meio da conversa. Na rede local, ele faz isso com <b>ARP poisoning</b> e, no Wi-Fi, com um <b>evil twin</b>. As defesas são a DAI (inspeção dinâmica de ARP), o 802.1X e a criptografia de ponta a ponta.',
        'O <b>evil twin</b> imita o nome da rede Wi-Fi verdadeira, enquanto o <b>rogue AP</b> é qualquer ponto de acesso não autorizado ligado à rede. Os ataques de <b>deauth</b> (desautenticação) derrubam os clientes para que eles se reconectem no gêmeo falso.',
        'No <b>DNS poisoning</b>, o atacante coloca respostas falsas no cache do resolvedor. No <b>domain hijacking</b>, ele toma o domínio no registrador. As defesas são <b>DNSSEC</b>, resolvedor confiável, bloqueio de transferência do domínio e MFA (autenticação multifator) na conta do registrador.',
        'No <b>DDoS refletido e amplificado</b>, o atacante envia pedidos pequenos com o IP da vítima falsificado, e os servidores mandam respostas grandes para ela. Os serviços mais abusados são DNS, NTP e memcached. Para se defender, use proteção anti-DDoS, filtro anti-spoofing e não deixe resolvedores DNS abertos.',
        'Também caem na prova o <b>MAC flooding</b> (lotar a tabela de endereços do switch), o <b>replay</b> de credenciais capturadas e os ataques via Bluetooth.'
      ],
      terms: ['ARP', 'ARP poisoning', 'On-path', 'DAI', 'Port security', '802.1X', 'Evil twin', 'Rogue AP', 'Deauth', 'WPA3-Enterprise', 'WIDS', 'DNS poisoning', 'DNSSEC', 'Domain hijacking', 'DDoS amplificado', 'Anti-spoofing']
    },

    termAll: [
      ['whoami', 'analista — redes da Aurora Tech'],
      ['date', 'sex 04 dez 2026 15:02:33 -03']
    ],

    steps: [
      /* 1 */ {
        k: 'con', short: 'Como funciona', t: 'Como a rede encontra os outros',
        body: [
          'Para sair da rede, o PC da Ana manda tudo ao <b>roteador</b>. Mas, dentro da rede local, ele precisa do endereço físico (MAC) do roteador. Quem traduz IP em MAC é o <b>ARP</b>: “quem tem o 10.0.1.1?”, “sou eu, meu MAC é tal”.',
          'Para achar a loja, o PC pergunta ao <b>DNS</b>: “qual o IP de loja.aurora-tech.com?”. ARP e DNS foram criados para redes de confiança: <b>aceitam respostas sem autenticação</b>. É essa confiança que os ataques exploram.'
        ],
        tip: ['key', 'ARP funciona na camada 2 (enlace), dentro da rede local. DNS funciona na camada 7 (aplicação) e vale para a internet toda.'],
        cap: 'A Ana navega pelo switch e pelo roteador até a loja; o Bruno consulta o DNS.',
        m: ['—', '—', '—', '—'],
        scene: { nodes: BASE, links: LINKS, packets: [WEB, LOOKUP] },
        term: {
          chips: ['arp -a', 'dig +short loja.aurora-tech.com'],
          cmds: [
            ['arp -a', '? (10.0.1.1)  at [g]aa:bb:cc:00:00:01[/]  [roteador]\n? (10.0.1.53) at aa:bb:cc:00:00:35  [DNS interno]\n? (10.0.1.22) at aa:bb:cc:00:01:16  [PC do Bruno]'],
            ['dig +short loja.aurora-tech.com', '[g]203.0.113.10[/]  [d](IP verdadeiro da loja)[/]']
          ]
        }
      },

      /* 2 */ {
        k: 'atk', short: 'ARP poisoning', t: 'ARP poisoning: o atacante no meio',
        body: [
          'Um atacante ligado à rede (um visitante, um notebook infectado) começa a gritar respostas ARP falsas: “o 10.0.1.1 sou eu”. O PC da Ana acredita e passa a mandar tudo para ele.',
          'O atacante repassa o tráfego ao roteador verdadeiro, então nada parece quebrado, mas agora ele vê e pode alterar tudo o que não estiver cifrado. Isso é um ataque <b>on-path</b> (o nome antigo é <i>man-in-the-middle</i>).'
        ],
        tip: ['warn', 'Sinal clássico no <code>arp -a</code>: <b>dois IPs diferentes com o mesmo MAC</b>, um deles o roteador.'],
        cap: 'O tráfego da Ana passa pelo atacante antes de seguir para o roteador.',
        chg: [['!', 'Respostas ARP falsas na rede'], ['!', 'Tráfego da Ana desviado pelo atacante']],
        cmd: 'arp -a',
        m: ['ARP poisoning', 'rede local (camada 2)', 'tráfego interceptado', '—'],
        scene: {
          nodes: ['ana', 'bruno', 'sw', 'gw', 'dns', 'ap', 'loja', N('atk', { tag: ['“sou o roteador”', 'red'] })],
          links: LINKS.concat([['atk', 'sw', 'bad']]),
          packets: [{ p: ['ana', 'sw', 'atk'], k: 'bad', d: 1.8 }, { p: ['atk', 'sw', 'gw', 'loja'], k: 'bad', d: 2.4, w: 1.4 }]
        },
        term: {
          chips: ['arp -a', 'tcpdump -n arp'],
          cmds: [
            ['arp -a', '? (10.0.1.1)  at [r]de:ad:be:ef:00:66[/]  [roteador?]\n? (10.0.1.66) at [r]de:ad:be:ef:00:66[/]  [notebook visitante]\n[y]Mesmo MAC para dois IPs: alguém está se passando pelo roteador.[/]'],
            ['tcpdump -n arp', '15:04:01 ARP, Reply [r]10.0.1.1 is-at de:ad:be:ef:00:66[/]\n15:04:02 ARP, Reply [r]10.0.1.1 is-at de:ad:be:ef:00:66[/]\n15:04:03 ARP, Reply [r]10.0.1.1 is-at de:ad:be:ef:00:66[/]\n[d]Respostas sem ninguém ter perguntado, a cada segundo.[/]']
          ]
        }
      },

      /* 3 */ {
        k: 'def', short: 'DAI + TLS', t: 'Defesa: inspeção de ARP e criptografia',
        body: [
          'O switch passa a fazer <b>Dynamic ARP Inspection (DAI)</b>: ele sabe qual IP pertence a cada porta e descarta respostas ARP que não batem. Com <b>port security</b> e <b>802.1X</b>, um aparelho desconhecido nem ganha acesso à rede.',
          'E a segunda camada: tudo que importa vai cifrado de ponta a ponta (HTTPS, VPN). Mesmo que alguém consiga ficar no meio, só vê dados embaralhados.'
        ],
        tip: ['key', 'Criptografia não impede o on-path, mas o torna <b>inútil</b>: interceptar texto cifrado não revela nada.'],
        cap: 'O switch descarta o ARP falso; o tráfego da Ana segue cifrado (verde) direto ao roteador.',
        chg: [['+', 'Dynamic ARP Inspection no switch'], ['+', 'Port security e 802.1X'], ['+', 'Tráfego sensível sempre cifrado']],
        cmd: 'show ip arp inspection log',
        m: ['ARP poisoning', 'rede local (camada 2)', 'BLOQUEADO', 'DAI + 802.1X + TLS'],
        scene: {
          nodes: ['ana', 'bruno', N('sw', { bd: ['DAI', 'green'] }), 'gw', 'dns', 'ap', 'loja', N('atk', { tag: ['ARP descartado', 'amber'] })],
          links: LINKS.concat([['atk', 'sw', 'bad']]),
          packets: [{ p: ['atk', 'sw'], k: 'bad', d: 1.2, blk: true }, WEB_TLS]
        },
        term: {
          chips: ['show ip arp inspection log'],
          cmds: [
            ['show ip arp inspection log', '15:10:01  [r]DESCARTADO[/]  porta Gi0/7  ARP diz 10.0.1.1 = de:ad:be:ef:00:66\n          motivo: 10.0.1.1 pertence à porta Gi0/1 (roteador)\n15:10:01  porta Gi0/7 [y]desativada[/] por violação · alerta enviado']
          ]
        }
      },

      /* 4 */ {
        k: 'atk', short: 'Evil twin', t: 'Evil twin: o Wi-Fi gêmeo',
        body: [
          'No estacionamento, o atacante liga um ponto de acesso com o mesmo nome da rede da empresa, <code>AURORA-CORP</code>, e com sinal mais forte. Depois manda pacotes de <b>deauth</b> que derrubam a Ana da rede verdadeira.',
          'O notebook reconecta sozinho no sinal mais forte, que é o do gêmeo. Uma página de login falsa pede a senha da rede e o atacante fica no meio de toda a navegação. Isso é um <b>evil twin</b>.'
        ],
        tip: ['warn', '<b>Rogue AP</b> é qualquer ponto de acesso não autorizado, até um roteador que um funcionário ligou na tomada. <b>Evil twin</b> é o rogue que imita a rede verdadeira de propósito.'],
        cap: 'O Wi-Fi gêmeo (vermelho) derruba a Ana da rede real e ela reconecta no falso.',
        chg: [['!', 'Ponto de acesso com o mesmo nome'], ['!', 'Pacotes de deauth contra a Ana']],
        cmd: 'nmcli dev wifi list',
        m: ['Evil twin', 'Wi-Fi', 'senha da rede capturada', '—'],
        scene: {
          nodes: [N('rogue', { tag: ['AURORA-CORP (falso)', 'red'] }), N('ana', { st: 'infected' }), 'bruno', 'sw', 'gw', 'dns', 'ap', 'loja'],
          links: LINKS.concat([['rogue', 'ana', 'bad']]),
          packets: [{ p: ['rogue', 'ana'], k: 'bad', d: 1.2 }, { p: ['ana', 'rogue'], k: 'bad', d: 1.2, w: 1 }]
        },
        term: {
          chips: ['nmcli dev wifi list', 'tcpdump -i wlan0mon deauth'],
          cmds: [
            ['nmcli dev wifi list', 'SSID          BSSID              SINAL  SEGURANÇA\nAURORA-CORP   3c:84:6a:10:00:01   58     WPA2-Enterprise\n[r]AURORA-CORP   02:13:37:be:ef:01   92     WPA2-PSK[/]  [y]← mesmo nome, outro BSSID, sinal forte[/]'],
            ['tcpdump -i wlan0mon deauth', '15:20:11  [r]Deauthentication[/]  BSSID 3c:84:6a:10:00:01 → ana-notebook  (forjado)\n15:20:11  [r]Deauthentication[/]  BSSID 3c:84:6a:10:00:01 → ana-notebook  (forjado)\n[d]Pacotes falsos em nome do AP verdadeiro, mandando a Ana sair.[/]']
          ]
        }
      },

      /* 5 */ {
        k: 'def', short: 'WPA3 + WIDS', t: 'Defesa: WPA3-Enterprise e WIDS',
        body: [
          'A rede passa a usar <b>WPA3-Enterprise</b> com 802.1X: cada pessoa entra com a própria credencial e o notebook <b>confere o certificado</b> do servidor antes de entregar qualquer coisa. O gêmeo não tem esse certificado, então o notebook recusa.',
          'WPA3 também protege os quadros de gerenciamento (<b>PMF</b>), o que corta o deauth forjado. E um <b>WIDS</b> (detecção de intrusão sem fio) vigia o ar e alerta quando aparece um AP desconhecido com o nome da empresa.'
        ],
        tip: ['key', 'Senha única compartilhada (WPA2-PSK) é fácil de imitar. Credencial por pessoa + validação do certificado é o que derrota o evil twin.'],
        cap: 'A Ana fica na rede verdadeira; o gêmeo é recusado e denunciado pelo WIDS.',
        chg: [['+', 'WPA3-Enterprise com validação de certificado'], ['+', 'Quadros de gerenciamento protegidos (PMF)'], ['+', 'WIDS procurando APs estranhos']],
        cmd: 'wids alertas',
        m: ['Evil twin', 'Wi-Fi', 'BLOQUEADO', 'WPA3-Enterprise + WIDS'],
        scene: {
          nodes: [N('rogue', { tag: ['detectado pelo WIDS', 'amber'] }), N('ana', { bd: ['802.1X', 'green'] }), 'bruno', 'sw', 'gw', 'dns', N('ap', { bd: ['WPA3', 'green'] }), 'loja'],
          links: LINKS.concat([['ana', 'ap'], ['rogue', 'ana', 'cut']]),
          packets: [{ p: ['rogue', 'ana'], k: 'bad', d: 1.2, blk: true }, { p: ['ana', 'ap', 'sw', 'gw', 'loja'], k: 'rest', d: 3, w: 0.5 }]
        },
        term: {
          chips: ['wids alertas', 'wpa_cli status'],
          cmds: [
            ['wids alertas', '15:21:03  [r]EVIL TWIN[/]  SSID AURORA-CORP  BSSID 02:13:37:be:ef:01  (não cadastrado)\n          local estimado: estacionamento, setor B\n15:21:03  [y]DEAUTH FLOOD[/]  bloqueado por PMF'],
            ['wpa_cli status', 'ssid=AURORA-CORP\nkey_mgmt=[g]WPA3-EAP (802.1X)[/]\nEAP method=[g]EAP-TLS[/]\nserver certificate: CN=radius.aurora-tech.com · [g]validado[/]\npmf=[g]required[/]']
          ]
        }
      },

      /* 6 */ {
        k: 'atk', short: 'DNS poisoning', t: 'DNS poisoning: o endereço mentiroso',
        body: [
          'O atacante agora mira o DNS. Ele inunda o resolvedor interno com respostas forjadas até uma ser aceita: “loja.aurora-tech.com = 198.51.100.66”. A mentira fica guardada no <b>cache</b>.',
          'Todo mundo que digita o endereço certo vai parar numa <b>loja falsa</b> idêntica, que coleta logins e cartões. O usuário não errou nada: a resposta do DNS é que estava envenenada.'
        ],
        tip: ['warn', 'Parente próximo: <b>domain hijacking</b>, quando o atacante invade a conta no registrador e troca o DNS do próprio domínio. Aí o erro vale para a internet inteira.'],
        cap: 'O DNS envenenado manda o Bruno (e todos) para a loja falsa.',
        chg: [['!', 'Resposta falsa no cache do DNS'], ['!', 'Usuários desviados para a loja falsa']],
        cmd: 'dig +short loja.aurora-tech.com',
        m: ['DNS poisoning', 'DNS (camada 7)', 'usuários desviados', '—'],
        scene: {
          nodes: ['ana', 'bruno', 'sw', 'gw', N('dns', { st: 'infected', tag: ['loja = IP falso', 'red'] }), 'ap', 'loja', N('fake', { tag: ['coletando logins', 'red'] }), 'atk'],
          links: LINKS.concat([['atk', 'sw', 'bad'], ['gw', 'fake', 'bad']]),
          packets: [{ p: ['atk', 'sw', 'dns'], k: 'bad', d: 1.8 }, { p: ['bruno', 'sw', 'dns'], d: 1.6, w: 0.9 }, { p: ['bruno', 'sw', 'gw', 'fake'], k: 'bad', d: 2.6, w: 1.8 }]
        },
        term: {
          chips: ['dig +short loja.aurora-tech.com', 'dig +short @1.1.1.1 loja.aurora-tech.com'],
          cmds: [
            ['dig +short loja.aurora-tech.com', '[r]198.51.100.66[/]  [d](resposta do DNS interno)[/]'],
            ['dig +short @1.1.1.1 loja.aurora-tech.com', '[g]203.0.113.10[/]  [d](resposta de um resolvedor externo)[/]\n[y]Respostas diferentes para o mesmo nome: o cache interno foi envenenado.[/]']
          ]
        }
      },

      /* 7 */ {
        k: 'def', short: 'DNSSEC', t: 'Defesa: DNSSEC e DNS protegido',
        body: [
          'Com <b>DNSSEC</b>, o dono do domínio <b>assina</b> as respostas DNS. O resolvedor confere a assinatura e descarta qualquer resposta forjada, por mais que o atacante insista.',
          'Junto: o resolvedor só aceita consultas da própria rede, usa portas e IDs aleatórios, e conversa com os servidores externos por canal cifrado (<b>DNS over TLS/HTTPS</b>). No registrador, cadeado de transferência e MFA impedem o domain hijacking.'
        ],
        tip: ['key', 'DNSSEC garante <b>integridade e autenticidade</b> da resposta, não sigilo. Quem quer esconder as consultas usa DoT/DoH.'],
        cap: 'A resposta forjada falha na assinatura e é descartada; o Bruno chega à loja real.',
        chg: [['+', 'DNSSEC validado no resolvedor'], ['+', 'DNS over TLS para fora'], ['+', 'Cadeado e MFA no registrador']],
        cmd: 'dig +dnssec loja.aurora-tech.com',
        m: ['DNS poisoning', 'DNS (camada 7)', 'BLOQUEADO', 'DNSSEC + DoT'],
        scene: {
          nodes: ['ana', 'bruno', 'sw', 'gw', N('dns', { bd: ['DNSSEC', 'green'] }), 'ap', 'loja', 'fake', 'atk'],
          links: LINKS.concat([['atk', 'sw', 'bad']]),
          packets: [{ p: ['atk', 'sw', 'dns'], k: 'bad', d: 1.8, blk: true }, LOOKUP, { p: ['bruno', 'sw', 'gw', 'loja'], k: 'rest', d: 2.6, w: 1.8 }]
        },
        term: {
          chips: ['dig +dnssec loja.aurora-tech.com'],
          cmds: [
            ['dig +dnssec loja.aurora-tech.com', ';; flags: qr rd ra [g]ad[/]   [d](ad = resposta autenticada pelo DNSSEC)[/]\nloja.aurora-tech.com.  300  IN  A      [g]203.0.113.10[/]\nloja.aurora-tech.com.  300  IN  RRSIG  A 13 3 300 … aurora-tech.com. kq9…\n[d]Resposta forjada sem RRSIG válido → descartada (SERVFAIL).[/]']
          ]
        }
      },

      /* 8 */ {
        k: 'atk', short: 'DDoS amplificado', t: 'DDoS refletido e amplificado',
        body: [
          'Para derrubar a loja, uma <b>botnet</b> manda consultas DNS pequenas para milhares de <b>resolvedores abertos</b> na internet, mas <b>falsificando o IP de origem</b>: coloca o IP da loja.',
          'Cada resolvedor responde para a loja, e a resposta é dezenas de vezes maior que a pergunta (aqui, 50 vezes). O ataque é <b>refletido</b> (vem de servidores inocentes) e <b>amplificado</b> (cresce no caminho). O link da loja satura e ela sai do ar.'
        ],
        tip: ['key', 'A defesa combina as lições anteriores: <b>anti-DDoS</b> na frente da loja, provedores filtrando IP falsificado (<b>anti-spoofing</b>) e ninguém deixando resolvedor DNS aberto para a internet.'],
        cap: 'Pedidos pequenos com o IP da loja (vermelho) voltam multiplicados dos DNS abertos.',
        chg: [['!', 'Consultas com IP de origem falsificado'], ['!', 'Respostas 50× maiores contra a loja']],
        cmd: 'ddos calc --pedido 60 --resposta 3000',
        m: ['DDoS amplificado', 'rede (camadas 3/4)', 'FORA DO AR', '—'],
        scene: {
          nodes: ['ana', 'bruno', 'sw', 'gw', 'dns', 'ap', N('loja', { st: 'infected', tag: ['link saturado', 'red'] }), N('open', { tag: ['× 3.000 resolvedores', 'amber'] }), N('bot', { tag: ['origem falsificada', 'red'] })],
          links: LINKS.concat([['bot', 'open', 'bad'], ['open', 'loja', 'bad']]),
          packets: [{ p: ['bot', 'open'], k: 'bad', d: 1.4 }].concat([0.6, 0.9, 1.2, 1.5].map(w => ({ p: ['open', 'loja'], k: 'bad', d: 1, w, g: 0.3 })))
        },
        term: {
          chips: ['ddos calc --pedido 60 --resposta 3000', 'iftop -i wan0'],
          cmds: [
            ['ddos calc --pedido 60 --resposta 3000', 'Pedido:   60 bytes   (com IP de origem = loja)\nResposta: 3.000 bytes\nFator de amplificação: [r]50×[/]\nBotnet enviando 800 Mbps → loja recebe [r]~40 Gbps[/]'],
            ['iftop -i wan0', 'loja (wan0)  ⇐  [r]39,8 Gb/s[/]   origem: 3.124 resolvedores DNS diferentes, porta 53\n[d]Link contratado: 10 Gb/s.[/]']
          ]
        }
      },

      /* 9 */ {
        k: 'sum', short: 'Resumo', t: 'Resumo: quatro ataques, quatro defesas',
        body: [
          '<b>ARP poisoning</b> e <b>evil twin</b> colocam o atacante no meio da conversa (on-path). <b>DNS poisoning</b> manda as pessoas ao lugar errado. <b>DDoS amplificado</b> afoga o serviço usando servidores inocentes.',
          'As defesas: DAI, 802.1X e criptografia contra on-path; WPA3-Enterprise e WIDS no Wi-Fi; DNSSEC no DNS; anti-DDoS e anti-spoofing contra amplificação.'
        ],
        tip: ['key', 'Na prova, pergunte “em que camada o atacante está mentindo?”: endereço físico (ARP), rede sem fio (evil twin), nome (DNS) ou volume (DDoS).'],
        cap: 'Rede protegida em todas as camadas: switch, Wi-Fi, DNS e borda.',
        chg: [['+', 'ARP poisoning → DAI + 802.1X + TLS'], ['+', 'Evil twin → WPA3-Enterprise + WIDS'], ['+', 'DNS poisoning → DNSSEC'], ['+', 'DDoS amplificado → anti-DDoS + anti-spoofing']],
        cmd: 'rede resumo',
        m: ['vários', 'todas as camadas', 'BLOQUEADO', 'em camadas'],
        scene: {
          nodes: ['rogue', N('ana', { bd: ['802.1X', 'green'] }), 'bruno', N('sw', { bd: ['DAI', 'green'] }), 'gw', N('dns', { bd: ['DNSSEC', 'green'] }), N('ap', { bd: ['WPA3', 'green'] }), N('loja', { bd: ['ANTI-DDoS', 'green'] }), 'open', 'bot'],
          links: LINKS.concat([['bot', 'open', 'bad'], ['open', 'loja', 'bad'], ['ana', 'ap']]),
          packets: [WEB_TLS, { p: ['open', 'loja'], k: 'bad', d: 1.2, w: 0.5, blk: true }, { p: ['rogue', 'ana'], k: 'bad', d: 1.2, w: 1, blk: true }]
        },
        term: {
          chips: ['rede resumo'],
          cmds: [
            ['rede resumo', '[b]ATAQUE             MENTIRA SOBRE…        DEFESA[/]\n[c]ARP poisoning[/]      quem é o roteador     DAI, port security, 802.1X, TLS\n[c]Evil twin[/]          qual é a rede Wi-Fi   WPA3-Enterprise, PMF, WIDS\n[c]DNS poisoning[/]      qual é o IP do site   DNSSEC, DoT/DoH, MFA no registrador\n[c]DDoS amplificado[/]   quem fez o pedido     anti-DDoS, anti-spoofing, sem DNS aberto']
          ]
        }
      }
    ]
  };

  window.LESSONS[L.id] = L;
})();
