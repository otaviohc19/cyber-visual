/* Cyber Visual — data/lessons/pki.js
   Lição: PKI e certificados (HTTPS por dentro).
   De quem é esta chave? → certificado X.509 → cadeia de confiança → CSR/ACME → autoassinado num ataque
   → chave privada vazada → revogação (CRL/OCSP) → HSM, renovação automática e Certificate Transparency.
   Formato da cena e marcações do console: ver data/lessons/ransomware.js. */
(function () {
  const N = (id, o) => Object.assign({ id }, o || {});
  const B = (sx, sy, w, d, h, c, ic, lb) => ({ cx: (sx + sy) / 2, cy: (sy - sx) / 2, w, d, h, c, ic, lb });

  const PATH = [['ana', 'net'], ['net', 'loja']];
  const CHAIN = [['root', 'inter', 'mgmt'], ['inter', 'loja', 'mgmt'], ['store', 'root', 'mgmt'], ['ana', 'store']];
  const HELLO = { p: ['ana', 'net', 'loja'], d: 2.2 };
  const CERT = (w) => ({ p: ['loja', 'net', 'ana'], k: 'rest', d: 2.2, w: w == null ? 1.2 : w });

  const L = {
    id: 'pki',
    title: 'PKI e certificados (HTTPS por dentro)',
    lede: 'O cadeado do navegador esconde uma cadeia de confiança inteira. Veja como um certificado prova que o site é quem diz ser, e o que acontece quando algo dá errado.',
    min: 15, lvl: 'Iniciante',
    metrics: ['Certificado', 'Cadeia', 'Navegador', 'Risco'],
    legend: [['ok', 'conexão'], ['bad', 'ataque'], ['rest', 'certificado'], ['alert', 'assinatura / consulta']],

    pos: {
      store: B(-21, -9,  1.8, 1.8, 26, 'green',  'shield', 'Raízes confiáveis'),
      ana:   B(-22,  2,  2.2, 2.2, 30, 'slate',  'pc',     'Navegador da Ana'),
      net:   B(-10,  0,  2.2, 2.2, 28, 'slate',  'cloud',  'Internet'),
      atk:   B(-4,   8,  2,   2,   34, 'red',    'hood',   'Atacante no Wi-Fi'),
      root:  B(4,  -14,  2.2, 2.2, 44, 'violet', 'key',    'AC raiz'),
      inter: B(8,   -8,  2.2, 2.2, 40, 'violet', 'key',    'AC intermediária'),
      ocsp:  B(14,  -8,  2,   2,   32, 'violet', 'doc',    'OCSP / CRL'),
      ct:    B(22,  -4,  2,   2,   30, 'slate',  'eye',    'Logs de transparência'),
      loja:  B(12,   4,  2.4, 2.4, 46, 'blue',   'server', 'Servidor da loja'),
      hsm:   B(17,   8,  1.8, 1.8, 28, 'green',  'lock',   'HSM')
    },
    zones: [
      { id: 'cli', lb: 'NAVEGADOR',   c: 'green',  ids: ['store', 'ana'] },
      { id: 'cam', lb: 'CAMINHO',     c: 'red',    ids: ['net', 'atk'] },
      { id: 'ac',  lb: 'AUTORIDADE CERTIFICADORA', c: 'violet', ids: ['root', 'inter', 'ocsp'] },
      { id: 'ct',  lb: 'PÚBLICO',     c: 'blue',   ids: ['ct'], pad: 1.7 },
      { id: 'lj',  lb: 'LOJA',        c: 'blue',   ids: ['loja', 'hsm'] }
    ],

    learn: [
      { t: 'Entender por que só a chave pública não basta', at: 0 },
      { t: 'Ler os campos de um certificado X.509', at: 1 },
      { t: 'Seguir a cadeia de confiança até a raiz', at: 2 },
      { t: 'Emitir um certificado com CSR e ACME', at: 3 },
      { t: 'Reconhecer um certificado autoassinado', at: 4 },
      { t: 'Revogar com CRL e OCSP', at: 6 },
      { t: 'Proteger chaves com HSM e vigiar com Certificate Transparency', at: 7 }
    ],

    exam: {
      items: [
        'Um certificado no padrão <b>X.509</b> junta a chave pública, a identidade do dono (nos campos CN, o nome comum, e SAN, os nomes alternativos) e a validade, tudo <b>assinado por uma AC</b> (autoridade certificadora).',
        'A cadeia de confiança começa na <b>AC raiz</b>, que fica no repositório do sistema e é guardada offline. A raiz assina a <b>AC intermediária</b>, e a intermediária assina o certificado do site.',
        'O <b>CSR</b> (pedido de assinatura de certificado) leva a chave pública e o nome, e a chave privada nunca sai do servidor. O certificado <b>autoassinado</b> é assinado pela própria chave, sem uma AC confiável por trás, então o navegador mostra um alerta. Ele serve para testes e laboratório.',
        'Para revogar certificados, existe a <b>CRL</b> (lista de certificados revogados, publicada de tempos em tempos) e o <b>OCSP</b> (protocolo que consulta o status na hora). Com o <b>OCSP stapling</b>, o próprio servidor anexa a resposta do OCSP à conexão.',
        'O certificado <b>wildcard</b> (<code>*.dominio</code>) cobre subdomínios de um nível, e o certificado com <b>SAN</b> (nomes alternativos) lista vários nomes. O <b>key escrow</b> é uma cópia da chave guardada com um terceiro confiável.'
      ],
      terms: ['PKI', 'AC / CA', 'X.509', 'CN / SAN', 'AC raiz', 'AC intermediária', 'Cadeia de confiança', 'CSR', 'ACME', 'DV / OV / EV', 'Autoassinado', 'CRL', 'OCSP', 'OCSP stapling', 'Wildcard', 'Key escrow', 'HSM', 'Certificate Transparency']
    },

    termAll: [
      ['whoami', 'analista — infraestrutura da Aurora Tech'],
      ['date', 'ter 08 dez 2026 10:12:30 -03']
    ],

    steps: [
      /* 1 */ {
        k: 'con', short: 'O problema', t: 'De quem é esta chave pública?',
        body: [
          'Na lição de criptografia, a Ana cifrava com a <b>chave pública</b> do destinatário. Agora ela abre a loja e o servidor manda a chave pública dele. Mas como ela sabe que essa chave é mesmo da loja?',
          'Um atacante no caminho pode trocar a chave pela dele, e a Ana cifraria tudo para o atacante. Falta alguém confiável <b>garantir</b> que aquela chave pertence àquele nome. É esse o trabalho da <b>PKI</b> (infraestrutura de chaves públicas).'
        ],
        tip: ['key', 'Criptografia sem identidade não protege: cifrar perfeitamente para a pessoa errada continua sendo vazar.'],
        cap: 'A loja manda a chave pública (verde), mas nada prova que ela não foi trocada no caminho.',
        m: ['nenhum', '—', '?', 'Médio'],
        scene: {
          nodes: ['ana', 'net', 'loja', N('atk', { tag: ['e se a chave for minha?', 'amber'] })],
          links: PATH.concat([['atk', 'net', 'bad']]),
          packets: [HELLO, CERT()]
        },
        term: {
          chips: ['chave-publica loja.aurora-tech.com'],
          cmds: [
            ['chave-publica loja.aurora-tech.com', 'Recebido: chave pública ECDSA P-256\n04:8a:3f:1c:9e:…:b2\n[y]Pergunta: quem garante que esta chave é da loja, e não de quem está no meio?[/]']
          ]
        }
      },

      /* 2 */ {
        k: 'con', short: 'Certificado', t: 'Certificado: a identidade do site',
        body: [
          'Em vez de uma chave solta, o servidor envia um <b>certificado</b> (padrão <b>X.509</b>). Ele junta a chave pública, o nome do site (<b>CN</b> e a lista <b>SAN</b>), o período de validade e quem o emitiu.',
          'O mais importante: tudo isso vem <b>assinado</b> por uma <b>autoridade certificadora (AC)</b>. Se alguém mudar uma vírgula, a assinatura deixa de bater. É como uma carteira de identidade com o carimbo de quem a emitiu.'
        ],
        tip: ['key', 'O certificado é público: qualquer um pode copiá-lo. O que prova a identidade é ter a <b>chave privada</b> correspondente, que só o servidor possui.'],
        cap: 'A AC intermediária assina (violeta) o certificado que a loja apresenta à Ana.',
        chg: [['+', 'Certificado X.509 da loja'], ['+', 'Assinado pela AC intermediária']],
        cmd: 'openssl x509 -in loja.crt -noout -text',
        m: ['loja.aurora-tech.com', 'assinado pela AC', '?', 'Médio'],
        scene: {
          nodes: ['ana', 'net', N('loja', { tag: ['CN: loja.aurora-tech.com', 'blue'] }), 'atk', 'inter'],
          links: PATH.concat([['atk', 'net', 'bad'], ['inter', 'loja', 'mgmt']]),
          packets: [{ p: ['inter', 'loja'], k: 'alert', d: 1.4 }, HELLO, CERT(1.6)]
        },
        term: {
          chips: ['openssl x509 -in loja.crt -noout -text'],
          cmds: [
            ['openssl x509 -in loja.crt -noout -text', 'Certificate:\n  Version: 3\n  Serial Number: 04:7b:2e:…:91\n  Signature Algorithm: ecdsa-with-SHA256\n  Issuer:  [v]CN = AC Exemplo Intermediária R3[/]\n  Validity: Not Before: Nov 30 2026 · Not After: [y]Feb 28 2027[/]\n  Subject: [c]CN = loja.aurora-tech.com[/]\n  Public Key: ECDSA P-256\n  X509v3 Subject Alternative Name: [c]DNS:loja.aurora-tech.com, DNS:www.aurora-tech.com[/]\n  X509v3 Key Usage: Digital Signature\n[d](certificado de exemplo)[/]']
          ]
        }
      },

      /* 3 */ {
        k: 'con', short: 'Cadeia', t: 'A cadeia de confiança',
        body: [
          'E quem garante a AC intermediária? A <b>AC raiz</b>, que assinou o certificado dela. As raízes já vêm instaladas no sistema operacional e no navegador, no <b>repositório de raízes confiáveis</b>.',
          'O navegador da Ana sobe a cadeia: o certificado da loja foi assinado pela intermediária, a intermediária pela raiz, e a raiz está na lista confiável. Tudo confere: aparece o cadeado. A raiz fica <b>offline</b>, num cofre, e só assina intermediárias.'
        ],
        tip: ['key', 'Por que intermediária? Se uma intermediária for comprometida, revoga-se só ela. A raiz, guardada offline, continua intacta.'],
        cap: 'Raiz → intermediária → loja: o navegador confere cada assinatura até uma raiz confiável.',
        chg: [['+', 'AC raiz no repositório do navegador'], ['+', 'Cadeia raiz → intermediária → site']],
        cmd: 'openssl s_client -connect loja.aurora-tech.com:443',
        m: ['válido', 'raiz → intermediária → site', 'CONFIA', 'Baixo'],
        scene: {
          nodes: [N('ana', { bd: ['CADEADO', 'green'] }), 'store', 'net', 'loja', 'atk', N('root', { tag: ['offline, no cofre', 'violet'] }), 'inter'],
          links: PATH.concat(CHAIN, [['atk', 'net', 'bad']]),
          packets: [{ p: ['root', 'inter'], k: 'alert', d: 1.2 }, { p: ['inter', 'loja'], k: 'alert', d: 1.2, w: 0.7 }, CERT(1.4), { p: ['store', 'ana'], k: 'alert', d: 1, w: 2.4 }]
        },
        term: {
          chips: ['openssl s_client -connect loja.aurora-tech.com:443', 'trust list --filtro "AC Exemplo"'],
          cmds: [
            ['openssl s_client -connect loja.aurora-tech.com:443', 'depth=2 CN = [v]AC Exemplo Raiz[/]\nverify return:1\ndepth=1 CN = [v]AC Exemplo Intermediária R3[/]\nverify return:1\ndepth=0 CN = [c]loja.aurora-tech.com[/]\nverify return:1\nVerify return code: [g]0 (ok)[/]'],
            ['trust list --filtro "ac exemplo"', 'label: AC Exemplo Raiz\ntype:  [g]anchor (raiz confiável)[/]\nvalid: 2015 → 2040\n[d]Uma das ~150 raízes que vêm com o sistema.[/]']
          ]
        }
      },

      /* 4 */ {
        k: 'con', short: 'CSR', t: 'Emitindo um certificado: CSR e ACME',
        body: [
          'Para ter um certificado, a loja gera o próprio par de chaves e envia à AC um <b>CSR</b> (pedido de assinatura): a chave pública e o nome do site. A <b>chave privada nunca sai do servidor</b>.',
          'A AC confere que a loja controla o domínio (validação <b>DV</b>; há também OV e EV, que checam a empresa) e devolve o certificado assinado. Com o protocolo <b>ACME</b>, emissão e renovação são automáticas: o certificado vale 90 dias e é renovado antes de vencer.'
        ],
        tip: ['warn', 'Se alguém pede “me manda a chave privada para eu instalar o certificado”, algo está errado. A AC só precisa do CSR.'],
        cap: 'A loja envia o CSR (violeta) e recebe de volta o certificado assinado (verde).',
        chg: [['+', 'Par de chaves gerado no servidor'], ['+', 'CSR enviado à AC'], ['+', 'Renovação automática via ACME']],
        cmd: 'certbot certonly -d loja.aurora-tech.com',
        m: ['emitido (90 dias)', 'raiz → intermediária → site', 'CONFIA', 'Baixo'],
        scene: {
          nodes: ['ana', 'store', 'net', N('loja', { bd: ['CHAVE PRIVADA', 'violet'] }), 'root', N('inter', { tag: ['valida o domínio', 'violet'] })],
          links: PATH.concat(CHAIN),
          packets: [{ p: ['loja', 'inter'], k: 'alert', d: 1.6 }, { p: ['inter', 'loja'], k: 'rest', d: 1.6, w: 1.4 }]
        },
        term: {
          chips: ['openssl req -new -key loja.key -out loja.csr -subj "/CN=loja.aurora-tech.com"', 'certbot certonly -d loja.aurora-tech.com'],
          cmds: [
            ['openssl req -new -key loja.key -out loja.csr -subj "/cn=loja.aurora-tech.com"', '[g]loja.csr criado[/]\n[d]Contém a chave pública e o nome. A loja.key continua só no servidor.[/]'],
            ['certbot certonly -d loja.aurora-tech.com', 'Requesting a certificate for loja.aurora-tech.com\nPerforming the following challenges: [c]http-01[/] [d](prova de controle do domínio)[/]\n[g]Successfully received certificate.[/]\nThis certificate expires on [y]2027-03-08[/]. Renovação automática agendada.']
          ]
        }
      },

      /* 5 */ {
        k: 'atk', short: 'Autoassinado', t: 'O certificado falso: autoassinado',
        body: [
          'Num Wi-Fi público, o atacante se coloca no meio e apresenta à Ana um certificado para <code>loja.aurora-tech.com</code>. Mas nenhuma AC aceitaria assinar isso para ele, então ele mesmo assina: é um certificado <b>autoassinado</b>.',
          'O navegador sobe a cadeia e não encontra nenhuma raiz confiável. Mostra uma tela vermelha: <i>“Sua conexão não é particular”</i>. Se a Ana clicar em “continuar mesmo assim”, entrega tudo ao atacante.'
        ],
        tip: ['warn', 'Aviso de certificado em site conhecido não é “bug”: é o sinal de um possível ataque on-path. Não clique em continuar.'],
        cap: 'O atacante apresenta um certificado sem cadeia confiável e o navegador da Ana alerta.',
        chg: [['!', 'Certificado autoassinado no meio do caminho'], ['+', 'Navegador mostra alerta em vermelho']],
        cmd: 'openssl s_client -connect loja.aurora-tech.com:443',
        m: ['autoassinado', 'nenhuma', 'ALERTA', 'Alto'],
        scene: {
          nodes: [N('ana', { bd: ['ALERTA', 'amber'] }), 'store', 'net', 'loja', N('atk', { st: 'infected', tag: ['assinei eu mesmo', 'red'] }), 'root', 'inter'],
          links: [['ana', 'net'], ['net', 'loja', 'cut'], ['atk', 'net', 'bad']].concat(CHAIN),
          packets: [{ p: ['ana', 'net', 'atk'], k: 'bad', d: 2 }, { p: ['atk', 'net', 'ana'], k: 'bad', d: 2, w: 1.2, blk: true }]
        },
        term: {
          chips: ['openssl s_client -connect loja.aurora-tech.com:443'],
          cmds: [
            ['openssl s_client -connect loja.aurora-tech.com:443', 'depth=0 CN = loja.aurora-tech.com\n[r]verify error:num=18:self-signed certificate[/]\nIssuer: CN = loja.aurora-tech.com  [y]← emissor é o próprio site[/]\nVerify return code: [r]18 (self-signed certificate)[/]\n[d]No navegador: NET::ERR_CERT_AUTHORITY_INVALID[/]']
          ]
        }
      },

      /* 6 */ {
        k: 'imp', short: 'Chave vazou', t: 'Quando a chave privada vaza',
        body: [
          'Um backup do servidor foi parar num bucket público na nuvem, e dentro dele estava <code>loja.key</code>, a <b>chave privada</b> do certificado.',
          'Agora o atacante tem o certificado <b>e</b> a chave: consegue se passar pela loja e o navegador mostra o cadeado normalmente, porque o certificado continua válido. Trocar o certificado não basta: o antigo precisa ser declarado inválido antes do vencimento.'
        ],
        tip: ['warn', 'Cadeado verde significa “a conexão é com quem tem a chave privada deste certificado”. Se a chave vazou, o cadeado engana.'],
        cap: 'Com a chave roubada, o atacante se passa pela loja e o navegador confia nele.',
        chg: [['!', 'Chave privada exposta num backup público'], ['!', 'Atacante com certificado válido + chave']],
        cmd: 'ls -la /bucket-publico/backup-loja/',
        m: ['válido, mas comprometido', 'raiz → intermediária → site', 'CONFIA (!)', 'Crítico'],
        scene: {
          nodes: [N('ana', { bd: ['CADEADO… NO ATACANTE', 'red'] }), 'store', 'net', N('loja', { st: 'infected', tag: ['chave privada vazou', 'red'] }), N('atk', { bd: ['CERT + CHAVE', 'red'] }), 'root', 'inter'],
          links: [['ana', 'net'], ['net', 'loja', 'cut'], ['atk', 'net', 'bad'], ['loja', 'atk', 'bad']].concat(CHAIN),
          packets: [{ p: ['loja', 'atk'], k: 'bad', d: 1.8 }, { p: ['ana', 'net', 'atk'], k: 'bad', d: 2, w: 1.2 }]
        },
        term: {
          chips: ['ls -la /bucket-publico/backup-loja/'],
          cmds: [
            ['ls -la /bucket-publico/backup-loja/', '-rw-r--r--  site.tar.gz\n-rw-r--r--  [r]loja.key[/]   [y]← chave privada, legível por qualquer um[/]\n-rw-r--r--  loja.crt\n[d]Bucket configurado como público por engano.[/]']
          ]
        }
      },

      /* 7 */ {
        k: 'def', short: 'Revogação', t: 'Revogação: CRL e OCSP',
        body: [
          'A loja gera uma chave nova, pede outro certificado e solicita à AC a <b>revogação</b> do antigo, com o motivo “chave comprometida”. A AC publica o número de série numa <b>CRL</b> (lista de certificados revogados) e responde consultas via <b>OCSP</b>.',
          'Quando o atacante apresenta o certificado antigo, o navegador consulta o OCSP, recebe “revogado” e recusa a conexão. Com <b>OCSP stapling</b>, o próprio servidor anexa uma resposta OCSP recente e o navegador nem precisa perguntar.'
        ],
        tip: ['key', 'Certificados de vida curta (90 dias ou menos) reduzem a janela de estrago quando a revogação falha ou demora a se propagar.'],
        cap: 'O navegador consulta o OCSP (violeta), descobre que o certificado foi revogado e recusa o atacante.',
        chg: [['+', 'Chave nova e certificado reemitido'], ['+', 'Certificado antigo revogado'], ['+', 'OCSP stapling no servidor']],
        cmd: 'openssl ocsp -issuer inter.crt -cert loja_antigo.crt -url http://ocsp.ac-exemplo.example',
        m: ['revogado e reemitido', 'raiz → intermediária → site', 'RECUSA O ANTIGO', 'Baixo'],
        scene: {
          nodes: ['ana', 'store', 'net', N('loja', { bd: ['CERT NOVO', 'green'] }), N('atk', { tag: ['cert revogado', 'amber'] }), 'root', 'inter', N('ocsp', { tag: ['REVOGADO', 'red'] })],
          links: PATH.concat(CHAIN, [['atk', 'net', 'bad'], ['inter', 'ocsp', 'mgmt'], ['ana', 'ocsp', 'mgmt']]),
          packets: [{ p: ['atk', 'net', 'ana'], k: 'bad', d: 2, blk: true }, { p: ['ana', 'ocsp'], k: 'alert', d: 2.2, w: 0.8 }, CERT(2.2)]
        },
        term: {
          chips: ['openssl ocsp -issuer inter.crt -cert loja_antigo.crt -url http://ocsp.ac-exemplo.example', 'crl verificar 04:7b:2e:91'],
          cmds: [
            ['openssl ocsp -issuer inter.crt -cert loja_antigo.crt -url http://ocsp.ac-exemplo.example', 'Response verify OK\nloja_antigo.crt: [r]revoked[/]\n    Reason: [r]keyCompromise[/]\n    Revocation Time: Dec  8 10:40:00 2026 GMT'],
            ['crl verificar 04:7b:2e:91', 'CRL da AC Exemplo Intermediária R3 (atualizada 10:45)\nSerial 04:7b:2e:…:91  [r]REVOGADO[/]  motivo: keyCompromise']
          ]
        }
      },

      /* 8 */ {
        k: 'def', short: 'Boas práticas', t: 'Boas práticas: HSM, automação e transparência',
        body: [
          'A nova chave privada fica num <b>HSM</b>, um equipamento que faz as assinaturas sem nunca deixar a chave sair. A renovação é automática (ACME), então ninguém esquece um certificado vencendo, e o inventário mostra onde cada um está instalado.',
          'Toda AC pública registra o que emite em <b>logs de Certificate Transparency</b>. A Aurora Tech monitora esses logs e recebe alerta se alguém conseguir um certificado para o domínio dela sem ter pedido.'
        ],
        tip: ['key', '<b>Wildcard</b> (<code>*.aurora-tech.com</code>) é prático, mas se a chave vazar, todos os subdomínios ficam expostos. Prefira certificados específicos com SAN para os sistemas críticos.'],
        cap: 'Chave no HSM, renovação automática e o domínio vigiado nos logs públicos de emissão.',
        chg: [['+', 'Chave privada no HSM'], ['+', 'Renovação automática antes dos 90 dias'], ['+', 'Monitoramento de Certificate Transparency']],
        cmd: 'ct buscar aurora-tech.com',
        m: ['90 dias, automático', 'raiz → intermediária → site', 'CONFIA', 'Baixo'],
        scene: {
          nodes: ['ana', 'store', 'net', N('loja', { bd: ['ACME', 'green'] }), N('hsm', { tag: ['a chave nunca sai', 'green'] }), 'root', 'inter', 'ocsp', N('ct', { tag: ['monitorado', 'blue'] })],
          links: PATH.concat(CHAIN, [['loja', 'hsm'], ['inter', 'ct', 'mgmt']]),
          packets: [HELLO, CERT(), { p: ['hsm', 'loja'], k: 'alert', d: 1, w: 0.4 }, { p: ['inter', 'ct'], k: 'alert', d: 1.6, w: 2 }]
        },
        term: {
          chips: ['ct buscar aurora-tech.com', 'hsm status'],
          cmds: [
            ['ct buscar aurora-tech.com', '[b]EMITIDO EM   NOME                      EMISSOR                     PEDIDO POR NÓS?[/]\n2026-12-08   loja.aurora-tech.com      AC Exemplo Intermediária R3  [g]sim[/]\n2026-11-30   loja.aurora-tech.com      AC Exemplo Intermediária R3  [g]sim (revogado)[/]\n2026-10-02   [r]login.aurora-tech.com[/]     [r]AC Desconhecida[/]            [r]NÃO → investigar[/]'],
            ['hsm status', 'partição loja-tls · chaves: 1 (ECDSA P-256)\nexportável: [g]não[/] · assinaturas hoje: 182.430\n[d]O servidor pede a assinatura; a chave fica dentro do HSM.[/]']
          ]
        }
      },

      /* 9 */ {
        k: 'sum', short: 'Resumo', t: 'Resumo: o cadeado por dentro',
        body: [
          'Um <b>certificado</b> liga uma chave pública a um nome e vem assinado por uma <b>AC</b>. O navegador confia porque consegue subir a <b>cadeia</b> até uma <b>raiz</b> instalada no sistema. Emite-se por <b>CSR</b> (hoje, quase sempre via ACME).',
          'Quando algo dá errado: <b>autoassinado</b> gera alerta; <b>chave vazada</b> exige <b>revogação</b> (CRL, OCSP). E a prevenção vem com <b>HSM</b>, certificados de vida curta e <b>Certificate Transparency</b>.'
        ],
        tip: ['key', 'Na prova: “lista de certificados revogados” → CRL; “consulta em tempo real” → OCSP; “o servidor anexa a resposta” → OCSP stapling; “pedido enviado à AC” → CSR.'],
        cap: 'Cadeia íntegra, chave no HSM, revogação funcionando e emissões monitoradas.',
        chg: [['+', 'Identidade → certificado assinado pela AC'], ['+', 'Confiança → cadeia até a raiz'], ['+', 'Chave vazada → revogação (CRL/OCSP)'], ['+', 'Prevenção → HSM, ACME e CT']],
        cmd: 'pki resumo',
        m: ['válido (90 dias)', 'raiz → intermediária → site', 'CONFIA', 'Baixo'],
        scene: {
          nodes: [N('ana', { bd: ['CADEADO', 'green'] }), 'store', 'net', 'atk', N('loja', { bd: ['ACME', 'green'] }), 'hsm', 'root', 'inter', 'ocsp', 'ct'],
          links: PATH.concat(CHAIN, [['atk', 'net', 'bad'], ['loja', 'hsm'], ['inter', 'ocsp', 'mgmt'], ['inter', 'ct', 'mgmt']]),
          packets: [HELLO, CERT(), { p: ['atk', 'net', 'ana'], k: 'bad', d: 2, w: 0.6, blk: true }]
        },
        term: {
          chips: ['pki resumo'],
          cmds: [
            ['pki resumo', '[b]PEÇA                  PAPEL[/]\n[v]AC raiz[/]               âncora de confiança, offline\n[v]AC intermediária[/]      assina os certificados dos sites\n[c]Certificado X.509[/]     chave pública + nome + validade + assinatura\n[c]CSR[/]                   pedido com chave pública; a privada fica no servidor\n[r]CRL / OCSP[/]            avisam quais certificados foram revogados\n[g]HSM[/]                   guarda a chave privada sem deixá-la sair\n[g]Certificate Transparency[/] registro público de tudo que foi emitido']
          ]
        }
      }
    ]
  };

  window.LESSONS[L.id] = L;
})();
