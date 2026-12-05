/* Cyber Visual — data/lessons/cripto.js
   Lição: Criptografia — hash, simétrica e assimétrica.
   Ana manda um contrato para o parceiro Bruno; Eva escuta a internet.
   Simétrica → problema da chave → assimétrica → híbrida (TLS) → hash → sal e alongamento → disco cifrado.
   Hashes e a saída do openssl foram gerados de verdade, para o aluno conseguir reproduzir.
   Formato da cena e marcações do console: ver data/lessons/ransomware.js. */
(function () {
  const N = (id, o) => Object.assign({ id }, o || {});
  const B = (sx, sy, w, d, h, c, ic, lb) => ({ cx: (sx + sy) / 2, cy: (sy - sx) / 2, w, d, h, c, ic, lb });

  const LINKS = [['ana', 'net'], ['net', 'bruno'], ['net', 'eva', 'bad']];
  const SEND = (k, w) => ({ p: ['ana', 'net', 'bruno'], k: k || 'ok', d: 2.6, w: w || 0 });
  const COPY = (k, w) => ({ p: ['ana', 'net', 'eva'], k: k || 'bad', d: 2, w: w == null ? 0.4 : w });
  const KEY_K = ['CHAVE K', 'amber'];

  const L = {
    id: 'cripto',
    title: 'Criptografia: hash, simétrica e assimétrica',
    lede: 'Uma chave ou duas? Cifrar ou só fazer hash? Veja por que a internet usa as três ideias juntas para proteger um contrato, uma senha e um notebook.',
    min: 16, lvl: 'Iniciante',
    metrics: ['Algoritmo', 'Chave', 'Eva consegue ler?', 'Velocidade'],
    legend: [['ok', 'texto claro'], ['bad', 'Eva (atacante)'], ['rest', 'cifrado'], ['alert', 'troca de chaves']],

    pos: {
      ana:   B(-22,  0,  2.2, 2.2, 32, 'slate',  'pc',     'Ana'),
      db:    B(-17, -6,  2.2, 2.2, 44, 'blue',   'db',     'Banco de senhas'),
      nb:    B(-17,  6,  2,   2,   24, 'slate',  'pc',     'Notebook da Ana'),
      net:   B(1,   -2,  2.4, 2.4, 30, 'slate',  'cloud',  'Internet'),
      eva:   B(6,    7,  2.2, 2.2, 36, 'red',    'hood',   'Eva'),
      bruno: B(14,   0,  2.2, 2.2, 32, 'slate',  'pc',     'Bruno (parceiro)')
    },
    zones: [
      { id: 'aur', lb: 'AURORA TECH', c: 'blue',   ids: ['ana', 'db', 'nb'] },
      { id: 'net', lb: 'INTERNET',    c: 'red',    ids: ['net', 'eva'] },
      { id: 'par', lb: 'PARCEIRO',    c: 'green',  ids: ['bruno'] }
    ],

    learn: [
      { t: 'Diferenciar texto claro, texto cifrado, algoritmo e chave', at: 0 },
      { t: 'Explicar a cifra simétrica e o problema de entregar a chave', at: 2 },
      { t: 'Usar a chave pública e a privada do jeito certo', at: 3 },
      { t: 'Entender a criptografia híbrida do TLS', at: 4 },
      { t: 'Guardar senhas com hash, sal e alongamento', at: 6 },
      { t: 'Proteger dados em repouso com disco cifrado e TPM', at: 7 }
    ],

    exam: {
      items: [
        'Na criptografia <b>simétrica</b>, a mesma chave cifra e decifra. Ela é rápida, mas o problema é entregar a chave à outra parte com segurança. Os exemplos atuais são <b>AES</b> e ChaCha20, enquanto DES e 3DES já são obsoletos.',
        'Na criptografia <b>assimétrica</b>, existe um par de chaves, uma pública e uma privada. Ela é lenta, mas resolve o problema de distribuir a chave. Os exemplos são <b>RSA</b> e <b>ECC</b> (criptografia de curvas elípticas), e o <b>Diffie-Hellman</b> serve para duas partes combinarem uma chave em comum.',
        'Para garantir <b>sigilo</b>, cifre com a chave <b>pública do destinatário</b>. Para <b>assinar</b>, use a chave <b>privada do remetente</b>.',
        'O <b>hash</b> é de mão única e sempre tem tamanho fixo. O SHA-256 é considerado seguro, enquanto o <b>MD5</b> e o <b>SHA-1</b> têm colisões conhecidas, ou seja, duas entradas diferentes que geram o mesmo hash.',
        'Para guardar senhas, use hash com <b>sal</b> (um valor aleatório diferente para cada senha) e <b>alongamento</b> (deixar o cálculo propositalmente lento), como fazem o bcrypt, o PBKDF2 e o Argon2.',
        'As chaves podem ficar guardadas no <b>TPM</b> (módulo de plataforma confiável, um chip no próprio computador), num <b>HSM</b> (módulo de segurança de hardware, um equipamento dedicado), num <b>KMS</b> (serviço de gerenciamento de chaves na nuvem) ou num enclave seguro.',
        'A <b>criptografia pós-quântica</b> resiste a computadores quânticos, que, se forem grandes o bastante, quebrariam RSA e curvas elípticas. Em 2024, o NIST (instituto de padrões dos Estados Unidos) padronizou os substitutos: <b>ML-KEM</b> para troca de chaves, e <b>ML-DSA</b> e <b>SLH-DSA</b> para assinaturas.',
        'Na criptografia simétrica, basta usar uma chave maior, como no AES-256. O risco quântico já existe hoje por causa do <b>“colete agora, decifre depois”</b>: o atacante guarda dados cifrados agora para decifrá-los quando tiver um computador quântico.'
      ],
      terms: ['Texto claro', 'Texto cifrado', 'AES', 'RSA', 'ECC', 'Diffie-Hellman', 'ECDHE', 'Chave de sessão', 'Forward secrecy', 'Hash', 'Sal', 'Key stretching', 'Rainbow table', 'FDE', 'TPM', 'HSM', 'Pós-quântica', 'ML-KEM', 'ML-DSA', 'Colete agora, decifre depois']
    },

    termAll: [
      ['whoami', 'ana — financeiro da Aurora Tech'],
      ['date', 'qui 03 dez 2026 10:05:37 -03']
    ],

    steps: [
      /* 1 */ {
        k: 'con', short: 'O problema', t: 'O problema: a internet é um lugar público',
        body: [
          'A Ana precisa mandar ao parceiro Bruno um contrato com o preço negociado. O caminho passa pela internet, e a Eva consegue copiar o que passa por ali.',
          'O conteúdo original se chama <b>texto claro</b>. Criptografar é transformá-lo em <b>texto cifrado</b> usando um <b>algoritmo</b> (a receita, que é pública) e uma <b>chave</b> (o segredo). A segurança está na chave, não em esconder a receita.'
        ],
        tip: ['key', 'Esconder como algo funciona não é criptografia: é <b>obscuridade</b>. Os bons algoritmos são públicos e testados por todo mundo.'],
        cap: 'O contrato vai em texto claro: o Bruno recebe, mas a Eva também lê uma cópia.',
        m: ['nenhum', '—', 'SIM', '—'],
        scene: {
          nodes: ['ana', 'net', N('eva', { tag: ['lê tudo', 'red'] }), 'bruno'],
          links: LINKS, packets: [SEND(), COPY()]
        },
        term: {
          chips: ['cat contrato.txt', 'tcpdump -A host bruno.parceiro.com'],
          cmds: [
            ['cat contrato.txt', 'Contrato de fornecimento · Aurora Tech × Parceiro\nValor: [y]R$ 480.000[/] · prazo 12 meses'],
            ['tcpdump -a host bruno.parceiro.com', '[d]10:06:02 IP 10.0.1.21 > 198.51.100.40: tcp 58[/]\nContrato de fornecimento · Aurora Tech × Parceiro\nValor: [r]R$ 480.000[/] · prazo 12 meses\n[d]É isso que a Eva vê: o texto inteiro.[/]']
          ]
        }
      },

      /* 2 */ {
        k: 'def', short: 'Simétrica', t: 'Simétrica: uma chave para trancar e abrir',
        body: [
          'A Ana e o Bruno combinam uma chave secreta <b>K</b>. A Ana cifra o contrato com <b>AES-256</b> usando K; o Bruno decifra com a <b>mesma</b> K. Isso é criptografia <b>simétrica</b>.',
          'É muito rápida, mesmo para arquivos enormes. A Eva continua copiando, mas só vê bytes embaralhados: sem K, não há o que ler.'
        ],
        tip: ['key', 'AES é o padrão simétrico de hoje, com chaves de 128, 192 ou 256 bits. Quanto maior a chave, mais difícil testar todas as possibilidades.'],
        cap: 'Contrato cifrado com AES (verde). Os dois lados têm a mesma chave K; a Eva não tem.',
        chg: [['+', 'Chave secreta K nos dois lados'], ['+', 'Contrato cifrado com AES-256']],
        cmd: 'openssl enc -aes-256-cbc -pbkdf2 -in contrato.txt -out contrato.enc',
        m: ['AES-256', '1 secreta, compartilhada', 'NÃO', 'RÁPIDA'],
        scene: {
          nodes: [N('ana', { bd: KEY_K }), 'net', N('eva', { tag: ['só bytes embaralhados', 'amber'] }), N('bruno', { bd: KEY_K })],
          links: LINKS, packets: [SEND('rest'), COPY('rest')]
        },
        term: {
          chips: ['openssl enc -aes-256-cbc -pbkdf2 -in contrato.txt -out contrato.enc', 'xxd contrato.enc | head -3'],
          cmds: [
            ['openssl enc -aes-256-cbc -pbkdf2 -in contrato.txt -out contrato.enc', 'enter AES-256-CBC encryption password: ********\nVerifying - enter AES-256-CBC encryption password: ********\n[g]contrato.enc criado.[/]'],
            ['xxd contrato.enc | head -3', '00000000: 5361 6c74 6564 5f5f e3d4 d281 3bad 3e6e  Salted__....;.>n\n00000010: a7d8 898d 9aca f5f9 aa01 c9ff 3124 5769  ............1$Wi\n00000020: b54b bfc4 a88a d79d a3d6 0c31 ad6a c3ba  .K.........1.j..\n[d]O valor do contrato sumiu: só sobrou ruído.[/]']
          ]
        }
      },

      /* 3 */ {
        k: 'atk', short: 'Entregar a chave', t: 'O problema da simétrica: entregar a chave',
        body: [
          'Mas como a Ana faz a chave K chegar ao Bruno? Se ela mandar K por e-mail, pela mesma internet, a Eva copia a chave junto e decifra tudo o que vier depois.',
          'E a conta cresce rápido: cada par de pessoas precisa de uma chave própria. Com 10 pessoas são 45 chaves; com 100, quase 5 mil. Esse é o <b>problema da distribuição de chaves</b>.'
        ],
        tip: ['warn', 'Chave mandada pelo mesmo canal que os dados é como deixar a chave de casa colada na porta.'],
        cap: 'A chave K viaja pela internet (violeta) e a Eva pega uma cópia. A cifra perde o sentido.',
        chg: [['!', 'Chave K enviada pela rede'], ['!', 'Eva consegue decifrar tudo']],
        cmd: 'chaves --pessoas 100',
        m: ['AES-256', 'enviada pela rede', 'SIM', 'RÁPIDA'],
        scene: {
          nodes: [N('ana', { bd: KEY_K }), 'net', N('eva', { st: 'infected', tag: ['pegou a chave K', 'red'] }), N('bruno', { bd: KEY_K })],
          links: LINKS, packets: [SEND('alert'), COPY('alert', 0.4), SEND('rest', 1.6)]
        },
        term: {
          chips: ['chaves --pessoas 10', 'chaves --pessoas 100'],
          cmds: [
            ['chaves --pessoas 10', 'Chaves simétricas necessárias = n × (n − 1) ÷ 2\n10 × 9 ÷ 2 = [y]45 chaves[/]'],
            ['chaves --pessoas 100', 'Chaves simétricas necessárias = n × (n − 1) ÷ 2\n100 × 99 ÷ 2 = [r]4.950 chaves[/]\n[d]Cada uma precisa ser entregue em segredo. Não escala.[/]']
          ]
        }
      },

      /* 4 */ {
        k: 'def', short: 'Assimétrica', t: 'Assimétrica: um par de chaves',
        body: [
          'O Bruno gera um <b>par de chaves</b>: uma <b>pública</b>, que ele pode mostrar para o mundo, e uma <b>privada</b>, que nunca sai do computador dele. O que uma cifra, só a outra decifra.',
          'A Ana cifra com a chave <b>pública do Bruno</b>, e só a <b>privada do Bruno</b> consegue abrir. A Eva pode ter a chave pública à vontade: ela não serve para decifrar. O custo é a velocidade: RSA e ECC são muito mais lentos que AES.'
        ],
        tip: ['key', 'Para <b>sigilo</b>: cifre com a pública de quem <b>recebe</b>. Para <b>assinar</b>: use a privada de quem <b>envia</b>.'],
        cap: 'O Bruno publica a chave pública (violeta); a Ana cifra com ela e só a privada do Bruno abre.',
        chg: [['+', 'Par de chaves do Bruno (RSA 3072)'], ['+', 'Chave pública divulgada'], ['~', 'Chave privada nunca sai do Bruno']],
        cmd: 'openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out bruno_priv.pem',
        m: ['RSA / ECC', 'pública + privada', 'NÃO', 'LENTA'],
        scene: {
          nodes: [N('ana', { bd: ['PÚB. BRUNO', 'violet'] }), 'net', N('eva', { tag: ['tem a pública, e daí?', 'amber'] }), N('bruno', { bd: ['PRIV. BRUNO', 'violet'] })],
          links: LINKS,
          packets: [{ p: ['bruno', 'net', 'ana'], k: 'alert', d: 2.4 }, { p: ['bruno', 'net', 'eva'], k: 'alert', d: 2, w: 0.3 }, SEND('rest', 1.8)]
        },
        term: {
          chips: ['openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out bruno_priv.pem', 'openssl pkey -in bruno_priv.pem -pubout -out bruno_pub.pem', 'openssl speed aes rsa'],
          cmds: [
            ['openssl genpkey -algorithm rsa -pkeyopt rsa_keygen_bits:3072 -out bruno_priv.pem', '..........+++++\n[g]bruno_priv.pem criado[/] [d](guarde a sete chaves: é a chave privada)[/]'],
            ['openssl pkey -in bruno_priv.pem -pubout -out bruno_pub.pem', '[g]bruno_pub.pem criado[/] [d](esta pode ir para o site, e-mail, qualquer lugar)[/]'],
            ['openssl speed aes rsa', '[b]ALGORITMO          VELOCIDADE (ilustrativa, 1 núcleo)[/]\nAES-256-GCM        [g]~3 GB/s[/]\nRSA-3072 decifrar  [r]~600 operações/s[/] (poucos KB/s)\n[d]Por isso ninguém cifra um arquivo grande inteiro com RSA.[/]']
          ]
        }
      },

      /* 5 */ {
        k: 'def', short: 'Híbrida (TLS)', t: 'Híbrida: o melhor dos dois mundos',
        body: [
          'Na prática, junta-se tudo. No <b>TLS 1.3</b> (o cadeado do navegador), os dois lados usam <b>ECDHE</b>, uma troca de chaves Diffie-Hellman, para combinar uma <b>chave de sessão</b> sem que ela jamais passe pela rede. O certificado, com assimétrica, prova quem é o servidor.',
          'Combinada a chave, todo o conteúdo vai em <b>AES</b>, rápido. A Eva vê a troca acontecendo, mas não consegue calcular a chave de sessão a partir do que viu.'
        ],
        tip: ['key', 'As chaves de sessão do ECDHE são descartáveis: mesmo que a chave privada do servidor vaze no futuro, as conversas antigas continuam seguras. Isso é <b>forward secrecy</b>.'],
        cap: 'Primeiro a troca de chaves (violeta), depois todo o contrato em AES (verde).',
        chg: [['+', 'Troca de chaves ECDHE'], ['+', 'Chave de sessão descartável'], ['+', 'Dados em AES-256-GCM']],
        cmd: 'curl -v https://bruno.parceiro.com',
        m: ['ECDHE + AES', 'de sessão, nunca trafega', 'NÃO', 'RÁPIDA'],
        scene: {
          nodes: [N('ana', { bd: ['SESSÃO', 'green'] }), 'net', N('eva', { tag: ['vê a troca, não a chave', 'amber'] }), N('bruno', { bd: ['SESSÃO', 'green'] })],
          links: LINKS,
          packets: [{ p: ['ana', 'net', 'bruno'], k: 'alert', d: 2 }, { p: ['bruno', 'net', 'ana'], k: 'alert', d: 2, w: 0.9 }, SEND('rest', 2.2), COPY('rest', 2.5)]
        },
        term: {
          chips: ['curl -v https://bruno.parceiro.com', 'tls grupos --pos-quantico'],
          cmds: [
            ['tls grupos --pos-quantico', '[b]TROCA DE CHAVES NO TLS 1.3            SITUAÇÃO[/]\nX25519 (curva elíptica)                 [y]segura hoje; vulnerável a computador quântico grande[/]\n[c]X25519MLKEM768[/] (híbrida)              [g]curva elíptica + ML-KEM juntas[/]\n[d]Híbrida: se uma das duas falhar, a outra ainda protege. Navegadores e CDNs já oferecem essa opção.\nMotivo da pressa: quem grava o tráfego hoje pode tentar decifrá-lo no futuro.[/]'],
            ['curl -v https://bruno.parceiro.com', '* Connected to bruno.parceiro.com (198.51.100.40) port 443\n* TLS handshake: troca de chaves [v]X25519 (ECDHE)[/]\n* Server certificate: CN=bruno.parceiro.com · verificado [g]ok[/]\n* SSL connection using [g]TLSv1.3 / TLS_AES_256_GCM_SHA384[/]\n[d]Assimétrica para combinar a chave e provar identidade; simétrica para os dados.[/]']
          ]
        }
      },

      /* 6 */ {
        k: 'con', short: 'Hash', t: 'Hash: mão única, sem chave',
        body: [
          'Senhas são outra história: o sistema não precisa <b>ler</b> a senha da Ana, só <b>conferir</b>. Por isso guarda o <b>hash</b> dela: um resumo de tamanho fixo que não dá para desfazer.',
          'No login, o sistema calcula o hash do que a Ana digitou e compara com o guardado. Mesma entrada, mesmo hash; qualquer diferença, hash totalmente outro. Não existe chave e não existe “decifrar” um hash.'
        ],
        tip: ['warn', 'Hash não é cifragem: a cifragem tem volta (com a chave), o hash não tem. É uma das pegadinhas mais comuns da prova.'],
        cap: 'No login, só o hash da senha viaja até o banco e é comparado com o hash guardado.',
        chg: [['+', 'Banco guarda hashes, nunca senhas']],
        cmd: 'printf "Cafe@2026" | sha256sum',
        m: ['SHA-256', 'sem chave', 'SÓ O HASH', 'RÁPIDA'],
        scene: {
          nodes: ['ana', N('db', { tag: ['guarda hashes', 'green'] }), 'net', 'eva', 'bruno'],
          links: LINKS.concat([['ana', 'db']]),
          packets: [{ p: ['ana', 'db'], k: 'rest', d: 1.4 }]
        },
        term: {
          chips: ['printf "Cafe@2026" | sha256sum', 'printf "Cafe@2027" | sha256sum'],
          cmds: [
            ['printf "cafe@2026" | sha256sum', '256b030197c26a66b7c1ee1cd89583fd18bff7cacfa803a49b132f976184a826  -'],
            ['printf "cafe@2027" | sha256sum', 'ebad55c64ffb67972c8844360068c29e021ef961b6d9d4831a401a94cdaea28e  -\n[y]Mudou um dígito → hash completamente diferente (efeito avalanche).[/]']
          ]
        }
      },

      /* 7 */ {
        k: 'def', short: 'Sal', t: 'Sal e alongamento: hash para senha',
        body: [
          'A Eva invade e leva o banco de hashes. Ela não “decifra”: compara com tabelas pré-calculadas, como as <b>rainbow tables</b>, que ligam hashes às senhas comuns que os geram. O hash de <code>123456</code> é sempre o mesmo, então cai na hora.',
          'A defesa: um <b>sal</b>, valor aleatório diferente para cada usuário, misturado à senha antes do hash. Senhas iguais viram hashes diferentes e as tabelas prontas param de servir. E um algoritmo <b>lento de propósito</b> (Argon2, bcrypt, PBKDF2), o <b>alongamento de chave</b>, faz cada tentativa custar caro.'
        ],
        tip: ['key', 'SHA-256 é ótimo para arquivos, mas rápido demais para senhas: placas de vídeo testam bilhões por segundo. Para senha, use algoritmo feito para senha.'],
        cap: 'A Eva leva o banco (vermelho), mas com sal e Argon2 as tabelas prontas não funcionam.',
        chg: [['!', 'Banco de hashes vazado'], ['+', 'Sal único por usuário'], ['+', 'Argon2id no lugar de SHA-256']],
        cmd: 'cat usuarios.db',
        m: ['Argon2id', 'sal por usuário', 'NÃO', 'LENTA, DE PROPÓSITO'],
        scene: {
          nodes: ['ana', N('db', { tag: ['sal + Argon2', 'green'] }), 'net', N('eva', { tag: ['rainbow table falhou', 'amber'] }), 'bruno'],
          links: [['ana', 'net'], ['net', 'bruno'], ['db', 'net', 'bad'], ['net', 'eva', 'bad']],
          packets: [{ p: ['db', 'net', 'eva'], k: 'bad', d: 2.4 }]
        },
        term: {
          chips: ['printf "123456" | sha256sum', 'cat usuarios.db', 'hashcat --benchmark'],
          cmds: [
            ['printf "123456" | sha256sum', '8d969eef6ecad3c29a3a629280e686cf0c3f5d5a86aff3ca12020c923adc6c92  -\n[r]Esse hash está em qualquer rainbow table: sem sal, 123456 é descoberta na hora.[/]'],
            ['cat usuarios.db', '[b]USUÁRIO  SAL        HASH (Argon2id)[/]\nana      [c]x9Qf2Lr8[/]   $argon2id$v=19$m=65536,t=3,p=4$eDlRZjJMcjg$Hk3c…\nbruno    [c]T4mZ0aPe[/]   $argon2id$v=19$m=65536,t=3,p=4$VDRtWjBhUGU$9Qe1…\ncaio     [c]Lw7Rb2Kd[/]   $argon2id$v=19$m=65536,t=3,p=4$THc3UmIyS2Q$Zp0s…\n[d]Mesmo que dois usuários usem a mesma senha, os hashes saem diferentes.[/]'],
            ['hashcat --benchmark', '[b]ALGORITMO   TENTATIVAS POR SEGUNDO (ilustrativo, 1 GPU)[/]\nSHA-256     [r]~20 bilhões[/]\nbcrypt      [y]~180 mil[/]\nArgon2id    [g]algumas centenas[/]\n[d]Alongamento: a senha certa ainda abre em milissegundos, mas testar milhões vira inviável.[/]']
          ]
        }
      },

      /* 8 */ {
        k: 'def', short: 'Em repouso', t: 'Dados em repouso: disco cifrado',
        body: [
          'No aeroporto, o notebook da Ana é roubado. Sem proteção, bastaria tirar o disco e ligar em outro computador para ler tudo.',
          'Mas o disco inteiro está cifrado (<b>FDE</b>, como BitLocker ou LUKS), com AES. A chave fica guardada no <b>TPM</b>, um chip do próprio notebook, e só é liberada com o PIN da Ana. Para a Eva, o disco é ruído.'
        ],
        tip: ['key', 'Criptografia em <b>trânsito</b> (TLS) protege o caminho; em <b>repouso</b> (FDE, banco cifrado) protege o que está guardado. Na prova, identifique qual dos dois o cenário pede.'],
        cap: 'O notebook roubado chega à Eva, mas o disco cifrado não revela nada sem o PIN.',
        chg: [['!', 'Notebook roubado'], ['+', 'Disco inteiro cifrado (AES-XTS)'], ['+', 'Chave protegida no TPM + PIN']],
        cmd: 'cryptsetup status disco',
        m: ['AES-XTS (FDE)', 'no TPM, liberada por PIN', 'NÃO', 'RÁPIDA'],
        scene: {
          nodes: ['ana', 'db', N('nb', { tag: ['roubado', 'red'], bd: ['FDE + TPM', 'green'] }), 'net', N('eva', { tag: ['disco ilegível', 'amber'] }), 'bruno'],
          links: [['ana', 'net'], ['net', 'bruno'], ['nb', 'eva', 'bad']],
          packets: [{ p: ['nb', 'eva'], k: 'rest', d: 2.4 }]
        },
        term: {
          chips: ['cryptsetup status disco', 'strings /dev/sdb | head -3'],
          cmds: [
            ['cryptsetup status disco', '/dev/mapper/disco is [g]active[/]\n  type:    LUKS2\n  cipher:  [g]aes-xts-plain64[/]\n  keysize: 512 bits [d](XTS usa duas chaves de 256)[/]\n  device:  /dev/nvme0n1p3'],
            ['strings /dev/sdb | head -3', '[d]# o que a Eva vê ao ligar o disco em outro computador[/]\nLUKS\n[r]%k#9vQ@^m`[/]\n[r]t3$Lz&!Xw0[/]\n[d]Cabeçalho do LUKS e depois só ruído.[/]']
          ]
        }
      },

      /* 9 */ {
        k: 'sum', short: 'Resumo', t: 'Resumo: quando usar cada uma',
        body: [
          '<b>Simétrica</b> (AES) cifra volume com rapidez, mas exige entregar a chave. <b>Assimétrica</b> (RSA, ECC) resolve a entrega e a identidade, mas é lenta. A <b>híbrida</b> (TLS) usa as duas.',
          '<b>Hash</b> (SHA-256) confere integridade sem chave e sem volta; para senhas, com <b>sal</b> e <b>alongamento</b>. E dado guardado também se cifra: disco, banco e backup.'
        ],
        tip: ['key', 'Pergunta-chave para a prova: “precisa <b>ler de volta</b>?” Sim → criptografia. Não, só conferir → hash.'],
        cap: 'Contrato em TLS, senhas com sal e Argon2, notebook com disco cifrado.',
        chg: [['+', 'Contrato → TLS (ECDHE + AES)'], ['+', 'Senhas → sal + Argon2id'], ['+', 'Notebook → FDE + TPM']],
        cmd: 'cripto resumo',
        m: ['AES + ECDHE + Argon2', 'cada uma no seu lugar', 'NÃO', 'RÁPIDA'],
        scene: {
          nodes: [N('ana', { bd: ['SESSÃO', 'green'] }), N('db', { bd: ['ARGON2', 'green'] }), N('nb', { bd: ['FDE', 'green'] }), 'net', N('eva', { tag: ['nada legível', 'amber'] }), N('bruno', { bd: ['SESSÃO', 'green'] })],
          links: LINKS.concat([['ana', 'db']]),
          packets: [SEND('rest'), COPY('rest', 0.5), { p: ['ana', 'db'], k: 'rest', d: 1.4, w: 1.2 }]
        },
        term: {
          chips: ['cripto resumo'],
          cmds: [
            ['cripto resumo', '[b]TÉCNICA      CHAVE(S)               USO TÍPICO                  EXEMPLOS[/]\n[c]Simétrica[/]    1 secreta              cifrar volume de dados      AES, ChaCha20\n[v]Assimétrica[/]  pública + privada      troca de chave, assinatura  RSA, ECC, DH\n[g]Híbrida[/]      sessão via assimétrica dados na rede               TLS 1.3\n[y]Hash[/]         nenhuma                integridade, senhas         SHA-256; Argon2']
          ]
        }
      }
    ]
  };

  window.LESSONS[L.id] = L;
})();
