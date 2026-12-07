/* Cyber Visual — data/labs/net-interfaces.js
   Redes e captura de tráfego, lab 4: permissões de captura (root, capabilities, grupo wireshark, Npcap no Windows),
   por que o switch esconde o tráfego dos outros (modo promíscuo não resolve; porta SPAN resolve) e o modo monitor do Wi-Fi.
   cfg.ifaces descreve as placas do notebook; cfg.caps['@eth0'] etc. é o tráfego que cada uma "vê" numa captura ao vivo.
   Formato dos labs: ver data/labs/terminal.js. */
(function () {
  const norm = s => String(s || '').normalize('NFD').replace(/[̀-ͯ]/g, '').toLowerCase().replace(/^cv\{|\}$/g, '').trim();
  const H = {
    ana: ['10.20.0.15', '02:16:3e:a0:00:15', 'nb-ana.aurora-tech.com'],
    gw: ['10.20.0.1', '02:16:3e:a0:00:01', 'gw.aurora-tech.com'],
    dns: ['10.20.0.53', '02:16:3e:a0:00:53', 'dns.aurora-tech.com'],
    chamados: ['10.20.0.80', '02:16:3e:a0:00:80', 'chamados.aurora-tech.com'],
    impressora: ['10.20.0.90', '02:16:3e:a0:00:90', 'impressora-2andar.aurora-tech.com'],
    bruno: ['10.20.0.31', '02:16:3e:a0:00:31', 'nb-bruno.aurora-tech.com'],
    carla: ['10.20.0.42', '02:16:3e:a0:00:42', 'nb-carla.aurora-tech.com'],
    portal: ['203.0.113.10', '02:16:3e:a0:00:01', 'portal.aurora-tech.com', 54],
    anaw: ['10.30.0.15', '02:16:3e:a0:02:15', ''],
    wgw: ['10.30.0.1', '02:16:3e:a0:02:01', '']
  };
  const A = 'ana:52310', P = 'portal:443';
  const job = '\u001b%-12345X@PJL JOB NAME="relatorio-vendas.pdf"\r\n@PJL ENTER LANGUAGE=PDF\r\n';
  const B = '[1.0* 2.0* 5.5* 11.0* 6.0 9.0 12.0 18.0 Mbit]';
  window.LABS = window.LABS || [];
  window.LABS.push({
    id: 'net-interfaces', mod: 'net', n: 4, ic: 'wifi',
    title: 'Promíscuo, monitor, switches e permissões',
    lede: 'Hora de capturar ao vivo no seu notebook, com autorização do Bruno. Descubra por que capturar pede privilégio, por que o switch esconde o tráfego dos colegas (e como a porta SPAN resolve) e como o modo monitor do Wi-Fi enxerga quadros de qualquer rede.',
    min: 25, lvl: 'Intermediário',
    cmds: ['tcpdump -i eth0 -c 5', 'getcap', 'sudo setcap', 'tshark -i eth0 -c 10', 'ip link show', 'sudo ip link set eth0 promisc on', 'sudo tcpdump -i eth1 -nn -c 12', 'iw dev', 'sudo iw dev wlan0 set type monitor', 'submit'],
    cfg: {
      user: 'ana', host: 'nb-ana', sudo: true,
      users: { ana: { uid: 1000, groups: ['ana', 'sudo', 'wireshark'], home: '/home/ana' } },
      gids: { wireshark: 135 },
      dirs: { '/home/ana/rede': { owner: 'ana' } },
      files: {
        '/home/ana/rede/LEIA-ME.txt': `
Ana, pode capturar no seu notebook hoje (autorizado até as 12h). Placas:
  eth0   cabo na porta Gi1/0/5 do sw01 (sua porta normal)
  eth1   cabo na porta Gi1/0/24 do sw01, configurada como SPAN (espelho) das portas 1 a 23
  wlan0  Wi-Fi, conectada na rede Aurora-Corp

Montei um AP de teste no canal 6 só para o exercício de modo monitor.
Lembre: o Wi-Fi em modo monitor também pega quadros de redes vizinhas.
Olhe só o necessário e não guarde nada de terceiros.
Bruno
`,
        '/home/ana/rede/sw01-tabela-mac.txt': `
sw01# show mac address-table dynamic
          Mac Address Table
-------------------------------------------
Vlan    Mac Address       Type        Ports
----    -----------       --------    -----
  20    0216.3ea0.0001    DYNAMIC     Gi1/0/1
  20    0216.3ea0.0015    DYNAMIC     Gi1/0/5
  20    0216.3ea0.0031    DYNAMIC     Gi1/0/7
  20    0216.3ea0.0042    DYNAMIC     Gi1/0/9
  20    0216.3ea0.0053    DYNAMIC     Gi1/0/2
  20    0216.3ea0.0080    DYNAMIC     Gi1/0/3
  20    0216.3ea0.0090    DYNAMIC     Gi1/0/12
Total Mac Addresses for this criterion: 7

sw01# show monitor session 1
Session 1
---------
Type                   : Local Session
Source Ports           :
    Both               : Gi1/0/1-23
Destination Ports      : Gi1/0/24
`
      },
      ifaces: {
        eth0: { mac: '02:16:3e:a0:00:15', ip: '10.20.0.15/24', live: '@eth0' },
        eth1: { mac: '02:16:3e:a0:01:15', live: '@eth1' },
        wlan0: {
          mac: '02:16:3e:a0:02:15', ip: '10.30.0.15/24', dhcp: true, live: '@wlan0', wifi: { ssid: 'Aurora-Corp', ch: 6, freq: 2437 },
          mon: [
            `10:33:40.102400 1.0 Mb/s 2437 MHz 11g -41dBm signal antenna 1 Beacon (Aurora-Corp) ${B} ESS CH: 6, PRIVACY`,
            `10:33:40.104981 1.0 Mb/s 2437 MHz 11g -58dBm signal antenna 1 Beacon (Aurora-Visitantes) ${B} ESS CH: 6, PRIVACY`,
            '10:33:40.188213 1.0 Mb/s 2437 MHz 11g -66dBm signal antenna 1 Probe Request (Aurora-Corp) [1.0 2.0 5.5 11.0 Mbit]',
            `10:33:40.188902 1.0 Mb/s 2437 MHz 11g -41dBm signal antenna 1 Probe Response (Aurora-Corp) ${B} CH: 6, PRIVACY`,
            `10:33:40.204400 1.0 Mb/s 2437 MHz 11g -47dBm signal antenna 1 Beacon (CV{modo-monitor}) ${B} ESS CH: 6, PRIVACY`,
            '10:33:40.231775 24.0 Mb/s 2437 MHz 11g -52dBm signal antenna 1 Data IV:3a1 Pad 20 KeyID 0',
            '10:33:40.231801 24.0 Mb/s 2437 MHz 11g -41dBm signal antenna 1 Acknowledgment RA:02:16:3e:a0:02:44',
            `10:33:40.297120 1.0 Mb/s 2437 MHz 11g -74dBm signal antenna 1 Beacon (Vizinho-5G-2.4) ${B} ESS CH: 6, PRIVACY`
          ]
        }
      },
      caps: {
        '@eth0': {
          t0: 1796304667, seed: 'eth0', h: H,
          p: [
            { t: 0, s: 'bruno', d: 'impressora', arp: 'req' },
            { t: 0.4011, s: 'ana:46002', d: 'dns:53', dns: { id: 0x44e1, q: 'portal.aurora-tech.com' } },
            { t: 0.4030, s: 'dns:53', d: 'ana:46002', dns: { id: 0x44e1, q: 'portal.aurora-tech.com', a: ['203.0.113.10'] } },
            { t: 0.4036, s: A, d: P, f: 'S' },
            { t: 0.4219, s: P, d: A, f: 'SA' },
            { t: 0.4220, s: A, d: P, f: 'A' },
            { t: 0.4228, s: A, d: P, f: 'PA', tls: [{ ch: 'portal.aurora-tech.com' }] },
            { t: 0.4411, s: P, d: A, f: 'A' },
            { t: 0.4433, s: P, d: A, f: 'PA', tls: [{ sh: 13 }, { ccs: 1 }, { app: 1180 }] },
            { t: 0.4434, s: A, d: P, f: 'A' }
          ]
        },
        '@eth1': {
          dl: 'span-sw01', t0: 1796304700, seed: 'span', h: H,
          p: [
            { t: 0, s: 'bruno', d: 'impressora', arp: 'req' },
            { t: 0.00044, s: 'impressora', d: 'bruno', arp: 'rep' },
            { t: 0.0009, s: 'bruno:51022', d: 'impressora:9100', f: 'S' },
            { t: 0.0013, s: 'impressora:9100', d: 'bruno:51022', f: 'SA' },
            { t: 0.00135, s: 'bruno:51022', d: 'impressora:9100', f: 'A' },
            { t: 0.0021, s: 'bruno:51022', d: 'impressora:9100', f: 'PA', x: job },
            { t: 0.0029, s: 'impressora:9100', d: 'bruno:51022', f: 'A' },
            { t: 0.2104, s: 'carla:44871', d: 'dns:53', dns: { id: 0x91aa, q: 'chamados.aurora-tech.com' } },
            { t: 0.2121, s: 'dns:53', d: 'carla:44871', dns: { id: 0x91aa, q: 'chamados.aurora-tech.com', a: ['10.20.0.80'] } },
            { t: 0.2127, s: 'carla:52044', d: 'chamados:80', f: 'S' },
            { t: 0.2131, s: 'chamados:80', d: 'carla:52044', f: 'SA' },
            { t: 0.21315, s: 'carla:52044', d: 'chamados:80', f: 'A' },
            { t: 0.2135, s: 'carla:52044', d: 'chamados:80', f: 'PA', x: 'GET /status HTTP/1.1\r\nHost: chamados.aurora-tech.com\r\nUser-Agent: curl/8.5.0\r\nAccept: */*\r\n\r\n' },
            { t: 0.2149, s: 'chamados:80', d: 'carla:52044', f: 'PA', x: 'HTTP/1.1 200 OK\r\nServer: nginx/1.24.0 (Ubuntu)\r\nContent-Type: text/plain\r\nContent-Length: 3\r\n\r\nok\n' },
            { t: 0.21495, s: 'carla:52044', d: 'chamados:80', f: 'A' },
            { t: 0.5002, s: 'ana', d: 'gw', icmp: 'req', id: 3, seq: 1 },
            { t: 0.50071, s: 'gw', d: 'ana', icmp: 'rep', id: 3, seq: 1 }
          ]
        },
        '@wlan0': {
          t0: 1796304790, seed: 'wlan0', h: H,
          p: [
            { t: 0, s: 'anaw:39001', d: 'wgw:53', dns: { id: 0x2c3d, q: 'portal.aurora-tech.com' } },
            { t: 0.0042, s: 'wgw:53', d: 'anaw:39001', dns: { id: 0x2c3d, q: 'portal.aurora-tech.com', a: ['203.0.113.10'] } }
          ]
        }
      }
    },
    tasks: [
      { t: 'Capturar pede privilégio', sol: 'tcpdump -i eth0 -c 5',
        d: 'Capturar ao vivo é diferente de ler um arquivo: o programa precisa abrir um <i>socket</i> bruto na placa de rede e, às vezes, mudar o modo dela. No Linux isso exige <b>root</b> ou as <b>capabilities</b> certas. Tente como usuária comum: <code>tcpdump -i eth0 -c 5</code> (<code>-i</code> escolhe a interface; <code>-c 5</code> para depois de 5 pacotes).',
        hint: 'tcpdump -i eth0 -c 5',
        ok: c => /^(tcpdump|tshark)\b/.test(c.line) && /-i\s*eth0/.test(c.line) && /permission/i.test(c.err) },
      { t: 'Só a permissão necessária', sol: 'sudo setcap cap_net_raw,cap_net_admin=eip /usr/bin/dumpcap',
        d: 'Rodar o Wireshark inteiro como root é arriscado (são milhões de linhas interpretando dados que vêm da rede). O jeito certo: só o pequeno <code>dumpcap</code>, que faz a captura para o Wireshark e o tshark, recebe duas <b>capabilities</b>: <code>cap_net_raw</code> (capturar pacotes) e <code>cap_net_admin</code> (administrar a interface de rede, por exemplo para pôr o Wi-Fi em modo monitor). Veja que hoje ele não tem nenhuma (<code>getcap /usr/bin/dumpcap</code> não mostra nada) e dê as duas: <code>sudo setcap cap_net_raw,cap_net_admin=eip /usr/bin/dumpcap</code>. O <code>dumpcap</code> só pode ser executado por quem está no grupo <b>wireshark</b> (confira com <code>ls -l /usr/bin/dumpcap</code> e <code>id</code>). No Ubuntu, <code>sudo dpkg-reconfigure wireshark-common</code> faz isso tudo e <code>sudo usermod -aG wireshark ana</code> põe a pessoa no grupo.',
        hint: 'sudo setcap cap_net_raw,cap_net_admin=eip /usr/bin/dumpcap',
        ok: c => { const n = c.sh.node('/usr/bin/dumpcap'); return !!n && /cap_net_admin/.test(n.caps || '') && /cap_net_raw/.test(n.caps || ''); } },
      { t: 'Capturar sem ser root', sol: 'tshark -i eth0 -c 10',
        d: 'Confira com <code>getcap /usr/bin/dumpcap</code> e capture com o tshark, <b>sem sudo</b>: <code>tshark -i eth0 -c 10</code>. O tcpdump continuaria pedindo sudo: a capability foi dada só ao <code>dumpcap</code>. Olhe o que aparece: sua consulta DNS, sua conexão com o portal e um <b>ARP</b> do Bruno perguntando pela impressora.',
        hint: 'tshark -i eth0 -c 10',
        ok: c => c.ok && /^tshark\b/.test(c.line) && /-i\s*eth0/.test(c.line) && /ARP/.test(c.out) },
      { t: 'Cadê o tráfego dos outros?', sol: 'submit CV{switch}', flag: true, ans: true,
        d: 'O ARP do Bruno chegou até você porque é <b>broadcast</b> (vai para todas as portas). Mas a impressão que ele mandou logo depois, não: nenhum pacote entre o Bruno e a impressora apareceu. O equipamento da rede aprende em qual porta está cada MAC (veja <code>cat ~/rede/sw01-tabela-mac.txt</code>) e entrega cada quadro <b>só</b> na porta do destino. Que equipamento é esse? Responda <code>submit CV{nome}</code>. (O antigo <b>hub</b> repetia tudo em todas as portas; com ele, qualquer um via tudo.)',
        hint: 'É o equipamento de camada 2 com a "MAC address table".',
        ok: c => /^(switch|comutador|sw|switch de rede)$/.test(norm(c.flag)) },
      { t: 'Modo promíscuo', sol: ['sudo ip link set eth0 promisc on', 'ip link show eth0'],
        d: 'Normalmente a placa de rede descarta quadros cujo MAC de destino não é o dela. Em <b>modo promíscuo</b>, ela aceita todos os que chegam ao cabo. Ligue e confira: <code>sudo ip link set eth0 promisc on</code> e depois <code>ip link show eth0</code> (procure <code>PROMISC</code> entre os sinais). O tcpdump e o Wireshark já ligam o promíscuo sozinhos durante a captura (o <code>-p</code> desliga). Mas repare: num switch, os quadros dos outros <b>nem chegam</b> ao seu cabo, então o promíscuo sozinho não mostra o tráfego dos colegas.',
        hint: 'sudo ip link set eth0 promisc on   e depois   ip link show eth0',
        ok: c => /^(sudo )?ip\b/.test(c.line) && /eth0\b[^\n]*<[^>]*PROMISC/.test(c.out) },
      { t: 'A porta espelhada (SPAN)', sol: 'sudo tcpdump -i eth1 -nn -c 12',
        d: 'Para ver o tráfego dos outros num switch, quem administra a rede configura uma <b>porta SPAN</b> (espelhamento, <i>port mirroring</i>): o switch manda para ela uma cópia do que passa em outras portas. A <code>eth1</code> está ligada na porta espelho do sw01 (veja o fim de <code>~/rede/sw01-tabela-mac.txt</code>). Outra opção é um <b>TAP</b>, um aparelho no meio do cabo que copia tudo, inclusive erros, sem depender do switch. Capture: <code>sudo tcpdump -i eth1 -nn -c 12</code> (o <code>tshark -i eth1</code> sem sudo também funciona, graças à capability do <code>dumpcap</code>).',
        hint: 'sudo tcpdump -i eth1 -nn -c 12',
        ok: c => c.ok && /^(sudo )?(tcpdump|tshark)\b/.test(c.line) && /-i\s*eth1/.test(c.line) && /10\.20\.0\.90|impressora/.test(c.out) && /10\.20\.0\.31|nb-bruno/.test(c.out) },
      { t: 'Wi-Fi em modo monitor', sol: ['sudo ip link set wlan0 down', 'sudo iw dev wlan0 set type monitor', 'sudo ip link set wlan0 up', 'iw dev'],
        d: 'No Wi-Fi, o promíscuo não basta: a placa associada a uma rede só entrega quadros dessa rede, já traduzidos para Ethernet. O <b>modo monitor</b> faz a placa ouvir <b>tudo</b> no canal, de qualquer rede, sem se associar: quadros 802.11 crus (beacons, probes, dados cifrados). Veja o modo atual com <code>iw dev</code> (<code>type managed</code>) e troque (a interface precisa estar desligada): <code>sudo ip link set wlan0 down</code>, <code>sudo iw dev wlan0 set type monitor</code>, <code>sudo ip link set wlan0 up</code> e confira com <code>iw dev</code>. Atenção: em modo monitor a placa sai da rede (sem internet por ela). Na prática se usa também o <code>airmon-ng</code>, do pacote aircrack-ng, que faz esses passos.',
        hint: 'sudo ip link set wlan0 down ; sudo iw dev wlan0 set type monitor ; sudo ip link set wlan0 up ; iw dev',
        ok: c => { const x = c.sh.net && c.sh.net.ifs.wlan0; return !!x && x.type === 'monitor' && x.up && /^(sudo )?iw\b/.test(c.line) && /type monitor/.test(c.out); } },
      { t: 'O que o ar mostra', sol: 'sudo tcpdump -i wlan0 -c 8',
        d: 'Capture no Wi-Fi em modo monitor: <code>sudo tcpdump -i wlan0 -c 8</code>. Cada linha traz a taxa, a frequência (2437 MHz = canal 6), o sinal em dBm e o tipo de quadro: <b>Beacon</b> (o AP anunciando a rede), <b>Probe Request/Response</b> (aparelhos procurando redes), <b>Data</b> (dados, cifrados pelo WPA2/WPA3: só o cabeçalho é legível). Repare que aparece até a rede do vizinho: por isso a captura deve ser mínima e autorizada.',
        hint: 'sudo tcpdump -i wlan0 -c 8',
        ok: c => c.ok && /tcpdump\b/.test(c.line) && /-i\s*wlan0/.test(c.line) && /Beacon/.test(c.out) },
      { t: 'E no Windows?', sol: 'submit CV{npcap}', flag: true, ans: true,
        d: 'No Windows não existe <code>setcap</code>: o Wireshark captura por um <b>driver</b> instalado junto com ele, que se encaixa na pilha de rede do sistema. Na instalação há a opção <i>“Restrict Npcap driver\'s access to Administrators only”</i>: marcada, só quem roda como administrador captura (mais seguro em máquinas compartilhadas); desmarcada, qualquer usuário captura. O mesmo driver tem o suporte a modo monitor em placas compatíveis. Qual é o nome desse driver (o sucessor do antigo WinPcap)? Responda <code>submit CV{nome}</code>.',
        hint: 'Começa com N e termina com pcap.',
        ok: c => norm(c.flag) === 'npcap' },
      { t: 'Enviar a flag', sol: 'submit CV{modo-monitor}', flag: true,
        d: 'O AP de teste do Bruno anuncia uma rede cujo nome (SSID) é a flag. Ela apareceu num <b>Beacon</b> da captura do Wi-Fi. Envie com <code>submit CV{...}</code>.',
        hint: 'Procure Beacon (CV{...}) na saída do tcpdump -i wlan0.',
        ok: c => c.flag === 'CV{modo-monitor}' }
    ],
    end: 'Resumo do que decide o que você consegue capturar: <b>permissão</b> (root, ou <code>cap_net_raw</code> + <code>cap_net_admin</code> só no <code>dumpcap</code>, para quem está no grupo <code>wireshark</code>; no Windows, o driver <b>Npcap</b>, com ou sem restrição a administradores); <b>onde você está ligado</b> (num <b>switch</b> só chegam à sua porta os quadros para o seu MAC e os de broadcast; o <b>modo promíscuo</b> não muda isso; uma <b>porta SPAN</b> ou um <b>TAP</b> resolvem; num <b>hub</b>, todos viam tudo); e, no Wi-Fi, o <b>modo monitor</b>, que ouve quadros 802.11 de qualquer rede no canal sem se associar. Tudo isso só em rede própria ou autorizada, capturando o mínimo.' +
      '<br><br><b>Pratique no Wireshark de verdade:</b> baixe <a href="pcap/span-sw01.pcap" download>span-sw01.pcap</a>, o que a porta espelhada mostrou. Tente: <b>Statistics &gt; Conversations</b> e <b>Endpoints</b> para ver quantas máquinas aparecem; o filtro <code>arp</code> e o <code>eth.dst == ff:ff:ff:ff:ff:ff</code> (broadcast); <code>tcp.port == 9100</code> (impressão) e <b>Follow &gt; TCP Stream</b> no trabalho de impressão; e, no seu Wireshark, <b>Capture &gt; Options</b>: lá ficam as colunas <i>Promiscuous</i> e <i>Monitor Mode</i> de cada interface.'
  });
})();
