/* Cyber Visual — data/lessons/zerotrust.js
   Lição: Nuvem e zero trust.
   IaaS/PaaS/SaaS → responsabilidade compartilhada → bucket público → CSPM e IaC
   → VPN com confiança implícita → zero trust → PE/PA/PEP → ZTNA e SASE.
   Formato da cena e marcações do console: ver data/lessons/ransomware.js. */
(function () {
  const N = (id, o) => Object.assign({ id }, o || {});
  const B = (sx, sy, w, d, h, c, ic, lb) => ({ cx: (sx + sy) / 2, cy: (sy - sx) / 2, w, d, h, c, ic, lb });

  const CLOUD = ['vm', 'db', 'bucket', 'saas'];
  const DIRECT = [['ana', 'vm'], ['bruno', 'saas'], ['vm', 'db'], ['vm', 'bucket']];
  const ZT = [['ana', 'pep'], ['bruno', 'pep'], ['pep', 'vm'], ['pep', 'saas'], ['pep', 'erp'], ['vm', 'db'], ['vm', 'bucket']];
  const MODELS = { vm: ['IaaS', 'blue'], db: ['PaaS', 'violet'], saas: ['SaaS', 'green'] };
  const BD = id => N(id, { bd: MODELS[id] });
  const Z_NO_CP = ['usr', 'atk', 'lan', 'nuvem'];

  const L = {
    id: 'zerotrust',
    title: 'Nuvem e zero trust',
    lede: 'Na nuvem, parte da segurança é do provedor e parte é sua. E quando não existe mais “dentro” e “fora”, a regra passa a ser: nunca confiar, sempre verificar.',
    min: 15, lvl: 'Iniciante',
    metrics: ['Modelo', 'Em quem se confia', 'Exposição', 'Risco'],
    legend: [['ok', 'acesso'], ['bad', 'ataque'], ['alert', 'decisão / verificação']],

    pos: {
      ana:    B(-22, -4,  2,   2,   30, 'slate',  'pc',     'Ana (escritório)'),
      bruno:  B(-20,  4,  2,   2,   30, 'slate',  'pc',     'Bruno (em casa)'),
      atk:    B(-14, -12, 2.2, 2.2, 36, 'red',    'hood',   'Atacante'),
      pe:     B(0,  -12, 2.2, 2.2, 38, 'violet', 'key',    'Motor de política'),
      pep:    B(-8,   0,  2.2, 2.2, 40, 'green',  'shield', 'Ponto de controle'),
      vpn:    B(-2,   6,  2,   2,   34, 'amber',  'lock',   'VPN'),
      erp:    B(6,    9,  2.2, 2.2, 42, 'blue',   'server', 'ERP (interno)'),
      vm:     B(8,   -4,  2.2, 2.2, 42, 'blue',   'server', 'VM do site'),
      db:     B(14,   2,  2.2, 2.2, 42, 'blue',   'db',     'Banco gerenciado'),
      bucket: B(15, -13,  2.2, 2.2, 36, 'amber',  'db',     'Bucket de arquivos'),
      saas:   B(22,  -9,  2.2, 2.2, 38, 'blue',   'mail',   'E-mail (SaaS)'),
      cspm:   B(23,   3,  2,   2,   32, 'violet', 'eye',    'CSPM')
    },
    zones: [
      { id: 'usr',   lb: 'USUÁRIOS',            c: 'green',  ids: ['ana', 'bruno'] },
      { id: 'atk',   lb: 'INTERNET',            c: 'red',    ids: ['atk'] },
      { id: 'cp',    lb: 'PLANO DE CONTROLE',   c: 'violet', ids: ['pe'], pad: 1.7 },
      { id: 'lan',   lb: 'REDE DA EMPRESA',     c: 'amber',  ids: ['vpn', 'erp'] },
      { id: 'nuvem', lb: 'PROVEDOR DE NUVEM',   c: 'blue',   ids: CLOUD.concat(['cspm']) }
    ],

    learn: [
      { t: 'Diferenciar IaaS, PaaS e SaaS', at: 0 },
      { t: 'Aplicar o modelo de responsabilidade compartilhada', at: 1 },
      { t: 'Evitar erro de configuração com CSPM e IaC', at: 3 },
      { t: 'Entender o problema da confiança implícita', at: 4 },
      { t: 'Explicar os princípios de zero trust', at: 5 },
      { t: 'Separar plano de controle (PE/PA) e plano de dados (PEP)', at: 6 },
      { t: 'Reconhecer ZTNA e SASE', at: 7 }
    ],

    exam: {
      items: [
        'No <b>IaaS</b> (infraestrutura como serviço), você cuida do sistema operacional para cima. No <b>PaaS</b> (plataforma como serviço), cuida do app e dos dados, e no <b>SaaS</b> (software como serviço), cuida das contas e dos dados. Em todos eles, <b>dados e acessos são sempre responsabilidade do cliente</b>.',
        'Na <b>responsabilidade compartilhada</b>, o provedor protege <i>a</i> nuvem, e o cliente protege o que coloca <i>nela</i>. Erro de configuração é a principal causa de vazamento em nuvem.',
        'A <b>IaC</b> (infraestrutura como código) e o <b>CSPM</b> (gerenciamento da postura de segurança na nuvem) evitam e detectam configurações erradas. O <b>CASB</b> (agente de segurança de acesso à nuvem) dá visibilidade e controle sobre o uso de aplicativos SaaS.',
        'O <b>zero trust</b> segue três ideias: verificar sempre, dar o menor privilégio a cada sessão e assumir que já houve violação. No plano de controle ficam o <b>Policy Engine</b> e o <b>Policy Administrator</b>, e no plano de dados fica o <b>Policy Enforcement Point</b>.',
        'O <b>ZTNA</b> (acesso à rede com zero trust) libera aplicações específicas, e não a rede inteira como a VPN tradicional. O <b>SASE</b> (borda de serviço de acesso seguro) entrega rede e segurança a partir da nuvem, incluindo ZTNA, SWG (gateway web seguro), CASB e firewall.',
        'Os modelos de implantação são nuvem <b>pública</b>, <b>privada</b>, <b>híbrida</b> e <b>comunitária</b>, e o <b>multicloud</b> usa mais de um provedor. No <b>serverless</b>, você roda funções sem ter servidor para administrar, e nos <b>microsserviços</b> a aplicação é dividida em partes pequenas.',
        'A <b>soberania de dados</b> diz que os dados seguem as leis do país onde estão. O <b>SSE</b> (borda de serviço de segurança) é a parte de segurança do SASE.'
      ],
      terms: ['IaaS', 'PaaS', 'SaaS', 'Responsabilidade compartilhada', 'Erro de configuração', 'IaC', 'CSPM', 'CASB', 'Confiança implícita', 'Zero trust', 'Identidade adaptativa', 'Policy Engine', 'Policy Administrator', 'Policy Enforcement Point', 'ZTNA', 'SASE', 'Nuvem pública', 'Nuvem privada', 'Nuvem híbrida', 'Nuvem comunitária', 'Multicloud', 'Serverless', 'Microsserviços', 'Soberania de dados', 'SSE']
    },

    termAll: [
      ['whoami', 'analista — arquitetura de segurança da Aurora Tech'],
      ['date', 'qua 09 dez 2026 16:10:58 -03']
    ],

    steps: [
      /* 1 */ {
        k: 'con', short: 'Modelos', t: 'A empresa vai para a nuvem',
        body: [
          'A Aurora Tech migrou: o site roda numa máquina virtual alugada (<b>IaaS</b>), o banco é um serviço gerenciado (<b>PaaS</b>) e o e-mail é um software pronto (<b>SaaS</b>). Os arquivos ficam num <b>bucket</b> de armazenamento.',
          'A diferença entre os modelos é <b>quanto fica com você</b>. No IaaS, você cuida do sistema operacional, das atualizações e do firewall da máquina. No PaaS, só do aplicativo e dos dados. No SaaS, das contas e dos dados.'
        ],
        tip: ['key', 'Atalho: IaaS = alugar o computador; PaaS = alugar a plataforma pronta para rodar seu código; SaaS = usar o programa pronto.'],
        cap: 'A Ana usa o site na VM (IaaS); o Bruno usa o e-mail (SaaS); por trás, banco (PaaS) e bucket.',
        m: ['IaaS + PaaS + SaaS', '—', '—', 'Médio'],
        scene: {
          zones: ['usr', 'nuvem'],
          nodes: ['ana', 'bruno', BD('vm'), BD('db'), 'bucket', BD('saas')],
          links: DIRECT,
          packets: [{ p: ['ana', 'vm', 'db'], d: 2.4 }, { p: ['bruno', 'saas'], d: 2.4, w: 1 }]
        },
        term: {
          chips: ['nuvem inventario', 'nuvem modelos'],
          cmds: [
            ['nuvem modelos', '[b]MODELO        O QUE É                                    NA AURORA[/]\nPública       infraestrutura de um provedor, compartilhada site, bucket, e-mail\nPrivada       nuvem só da empresa                        ERP (datacenter próprio)\nHíbrida       pública + privada integradas               [c]o conjunto atual[/]\nComunitária   compartilhada por um setor                 —\nMulticloud    mais de um provedor público                e-mail em outro provedor\n[d]Serverless: a função de frete roda sob demanda. Soberania: dados de clientes em região do Brasil.[/]'],
            ['nuvem inventario', '[b]RECURSO              MODELO   O QUE A EMPRESA GERENCIA[/]\nvm-site              [c]IaaS[/]     SO, patches, app, firewall da VM, dados\nbanco-clientes       [v]PaaS[/]     esquema, acessos, dados\nemail-corporativo    [g]SaaS[/]     contas, permissões, dados\nbucket aurora-files  armazen.  políticas de acesso, criptografia, dados']
          ]
        }
      },

      /* 2 */ {
        k: 'con', short: 'Responsabilidade', t: 'Responsabilidade compartilhada',
        body: [
          'O provedor protege <b>a nuvem</b>: prédios, energia, servidores físicos, a rede deles e o software de virtualização. O cliente protege <b>o que coloca na nuvem</b>: configurações, contas, permissões e dados.',
          'Na VM, aplicar patches no sistema é com a Aurora Tech. No banco gerenciado, o provedor atualiza o motor, mas quem decide quem acessa é a empresa. E no SaaS, se uma conta sem MFA é invadida, a culpa não é do provedor.'
        ],
        tip: ['warn', 'Em qualquer modelo, <b>dados e identidades</b> são sempre responsabilidade do cliente. Nenhum contrato de nuvem transfere isso.'],
        cap: 'Cada serviço mostra o que continua sendo responsabilidade da Aurora Tech.',
        chg: [['~', 'Provedor: físico, rede e virtualização'], ['~', 'Cliente: configuração, contas e dados']],
        cmd: 'responsabilidade matriz',
        m: ['responsabilidade compartilhada', '—', '—', 'Médio'],
        scene: {
          zones: ['usr', 'nuvem'],
          nodes: ['ana', 'bruno', N('vm', { bd: MODELS.vm, tag: ['você: SO e patches', 'blue'] }), N('db', { bd: MODELS.db, tag: ['você: acessos', 'violet'] }), 'bucket', N('saas', { bd: MODELS.saas, tag: ['você: contas', 'green'] })],
          links: DIRECT,
          packets: [{ p: ['ana', 'vm', 'db'], d: 2.4 }, { p: ['bruno', 'saas'], d: 2.4, w: 1 }]
        },
        term: {
          chips: ['responsabilidade matriz'],
          cmds: [
            ['responsabilidade matriz', '[b]CAMADA                    IaaS        PaaS        SaaS[/]\nprédio, hardware, rede    provedor    provedor    provedor\nvirtualização             provedor    provedor    provedor\nsistema operacional       [y]cliente[/]     provedor    provedor\naplicação                 [y]cliente[/]     [y]cliente[/]     provedor\n[r]dados e acessos[/]           [y]cliente[/]     [y]cliente[/]     [y]cliente[/]']
          ]
        }
      },

      /* 3 */ {
        k: 'atk', short: 'Bucket público', t: 'O bucket esquecido aberto',
        body: [
          'Para mandar um arquivo grande a um parceiro, alguém mudou o bucket para <b>acesso público</b> “só por um dia”. Ficou assim por meses. Dentro dele, um backup com dados de clientes.',
          'Robôs varrem a internet atrás de buckets abertos o tempo todo. O atacante baixa tudo sem invadir nada: bastou um <b>erro de configuração</b>, a causa mais comum de vazamento em nuvem. O provedor fez a parte dele; a configuração era da empresa.'
        ],
        tip: ['warn', 'Nuvem não é insegura por natureza, mas é fácil de configurar errado: um clique muda um recurso de privado para público.'],
        cap: 'O atacante baixa os arquivos do bucket público (vermelho) direto da internet.',
        chg: [['!', 'Bucket com acesso público de leitura'], ['!', 'Backup com dados de clientes exposto']],
        cmd: 'bucket politica aurora-files',
        m: ['nuvem', '—', 'bucket aberto ao mundo', 'Crítico'],
        scene: {
          zones: ['usr', 'atk', 'nuvem'],
          nodes: ['ana', 'bruno', 'atk', BD('vm'), BD('db'), N('bucket', { st: 'infected', tag: ['público: qualquer um lê', 'red'] }), BD('saas')],
          links: DIRECT.concat([['atk', 'bucket', 'bad']]),
          packets: [{ p: ['atk', 'bucket'], k: 'bad', d: 2 }, { p: ['bucket', 'atk'], k: 'bad', d: 2, w: 1.2 }]
        },
        term: {
          chips: ['bucket politica aurora-files', 'curl -s https://aurora-files.storage.example/'],
          cmds: [
            ['bucket politica aurora-files', 'Bucket: aurora-files\nBloqueio de acesso público: [r]DESATIVADO[/]\nPermissão: [r]todos os usuários (anônimos) → leitura[/]\nAlterado em: 14/05/2026 por joao.ti  [d]“liberar para o parceiro, só hoje”[/]'],
            ['curl -s https://aurora-files.storage.example/', '<ListBucketResult>\n  <Key>marketing/catalogo.pdf</Key>\n  <Key>[r]backups/clientes_2026-05.csv.gz[/]</Key>\n  <Key>[r]backups/contratos.zip[/]</Key>\n</ListBucketResult>']
          ]
        }
      },

      /* 4 */ {
        k: 'def', short: 'CSPM + IaC', t: 'CSPM e infraestrutura como código',
        body: [
          'Um <b>CSPM</b> (gestão de postura de segurança em nuvem) passa a vigiar todas as contas da empresa: avisa na hora quando algo fica público, sem criptografia ou com permissões largas demais.',
          'E a infraestrutura passa a ser criada por <b>código</b> (<b>IaC</b>): o bucket nasce de um modelo revisado, com bloqueio de acesso público e criptografia com chave gerenciada. Mudança manual no console vira exceção registrada, não rotina.'
        ],
        tip: ['key', 'Para SaaS, o equivalente é o <b>CASB</b>: mostra quais serviços de nuvem os funcionários usam e aplica regras sobre eles.'],
        cap: 'O CSPM verifica o bucket (violeta), que agora é privado e cifrado; o download anônimo falha.',
        chg: [['+', 'CSPM vigiando as contas de nuvem'], ['+', 'Buckets criados por IaC revisado'], ['+', 'Bloqueio de acesso público + criptografia']],
        cmd: 'cspm achados',
        m: ['nuvem + CSPM', '—', 'nenhum recurso público', 'Baixo'],
        scene: {
          zones: ['usr', 'atk', 'nuvem'],
          nodes: ['ana', 'bruno', 'atk', BD('vm'), BD('db'), N('bucket', { bd: ['PRIVADO + CIFRADO', 'green'] }), BD('saas'), N('cspm', { tag: ['vigiando a configuração', 'violet'] })],
          links: DIRECT.concat([['atk', 'bucket', 'bad'], ['cspm', 'bucket', 'mgmt'], ['cspm', 'vm', 'mgmt']]),
          packets: [{ p: ['atk', 'bucket'], k: 'bad', d: 2, blk: true }, { p: ['cspm', 'bucket'], k: 'alert', d: 1.6, w: 0.8 }, { p: ['ana', 'vm', 'db'], d: 2.4, w: 1.4 }]
        },
        term: {
          chips: ['cspm achados', 'cat bucket.tf'],
          cmds: [
            ['cspm achados', '[b]RECURSO          REGRA                              STATUS[/]\naurora-files     bucket não pode ser público        [g]OK[/] (corrigido 09/12)\nvm-site          porta 22 aberta para 0.0.0.0/0     [r]FALHA[/] → abrir só para o jump\nbanco-clientes   criptografia em repouso            [g]OK[/]\nconta-raiz       MFA obrigatório                    [g]OK[/]'],
            ['cat bucket.tf', 'resource "storage_bucket" "aurora_files" {\n  name                 = "aurora-files"\n  [g]block_public_access  = true[/]\n  [g]encryption_key       = kms.chave_arquivos.id[/]\n  versioning           = true\n}\n[d]Qualquer mudança passa por revisão de código antes de ir para produção.[/]']
          ]
        }
      },

      /* 5 */ {
        k: 'atk', short: 'VPN', t: 'O perímetro que sumiu: a VPN',
        body: [
          'O ERP antigo ainda roda na rede da empresa. Quem trabalha de casa entra por <b>VPN</b>, e a regra sempre foi: conectou na VPN, está “dentro”, e quem está dentro é confiável. Isso é <b>confiança implícita</b>.',
          'O atacante compra num fórum a senha de VPN do Bruno, que vazou. Conectado, ele ganha o mesmo que o Bruno: a rede inteira. Varre servidores, chega ao ERP e ninguém estranha, porque “veio de dentro”.'
        ],
        tip: ['warn', 'O modelo “castelo e fosso” supõe que o perigo está fora dos muros. Com nuvem, trabalho remoto e senhas vazadas, os muros não existem mais.'],
        cap: 'Com a senha vazada, o atacante entra pela VPN e alcança o ERP como se fosse o Bruno.',
        chg: [['!', 'Senha de VPN do Bruno vazada'], ['!', 'VPN dá acesso à rede inteira']],
        cmd: 'vpn sessoes bruno.lima',
        m: ['perímetro + VPN', 'quem está “dentro”', 'a rede inteira', 'Alto'],
        scene: {
          zones: ['usr', 'atk', 'lan', 'nuvem'],
          nodes: ['ana', 'bruno', 'atk', N('vpn', { tag: ['dentro = confiável', 'amber'] }), N('erp', { st: 'infected', tag: ['acessado pelo atacante', 'red'] }), BD('vm'), BD('db'), 'bucket', BD('saas')],
          links: DIRECT.concat([['bruno', 'vpn'], ['vpn', 'erp'], ['atk', 'vpn', 'bad']]),
          packets: [{ p: ['bruno', 'vpn', 'erp'], d: 2.2 }, { p: ['atk', 'vpn', 'erp'], k: 'bad', d: 2.4, w: 1.2 }]
        },
        term: {
          chips: ['vpn sessoes bruno.lima', 'tail -n 2 rede-interna.log'],
          cmds: [
            ['vpn sessoes bruno.lima', '[b]INÍCIO   ORIGEM              IP NA REDE    APARELHO[/]\n08:02    São Paulo (casa)    10.8.0.21     notebook-bruno\n[r]08:15    Lituânia            10.8.0.22     desconhecido[/]   [y]← mesma conta, duas sessões[/]\nPermissões da VPN: [r]10.0.0.0/8 (toda a rede)[/]'],
            ['tail -n 2 rede-interna.log', '08:16:02  10.8.0.22 → 10.0.0.0/16  varredura de portas  [r]permitido (VPN = interno)[/]\n08:19:40  10.8.0.22 → erp:443      login bruno.lima      [r]permitido[/]']
          ]
        }
      },

      /* 6 */ {
        k: 'con', short: 'Zero trust', t: 'Zero trust: nunca confiar, sempre verificar',
        body: [
          '<b>Zero trust</b> abandona a ideia de “dentro é seguro”. Cada pedido de acesso, venha de onde vier, é verificado: <b>quem</b> é (identidade com MFA), <b>de onde</b> e <b>com qual aparelho</b>, e <b>para qual aplicação</b>.',
          'Três princípios: verificar explicitamente, conceder o <b>menor privilégio por sessão</b> (um app de cada vez, por tempo limitado) e <b>assumir que já houve violação</b>, limitando o estrago de qualquer conta. Tudo passa por um ponto de controle.'
        ],
        tip: ['key', 'Zero trust não é um produto que se compra: é um jeito de projetar acessos. Identidade forte, aparelhos gerenciados e segmentação são as peças.'],
        cap: 'Cada pedido passa pelo ponto de controle, que libera só a aplicação pedida.',
        chg: [['-', 'Acesso “de dentro” confiável por padrão'], ['+', 'Ponto de controle em cada acesso'], ['+', 'Um app por vez, por sessão']],
        cmd: 'zt principios',
        m: ['zero trust', 'ninguém, por padrão', 'um app por vez', 'Baixo'],
        scene: {
          zones: Z_NO_CP,
          nodes: ['ana', 'bruno', N('pep', { tag: ['verifica cada pedido', 'green'] }), 'erp', BD('vm'), BD('db'), 'bucket', BD('saas')],
          links: ZT,
          packets: [{ p: ['ana', 'pep', 'vm'], d: 2.2 }, { p: ['bruno', 'pep', 'erp'], d: 2.2, w: 0.9 }, { p: ['bruno', 'pep', 'saas'], d: 2.2, w: 1.8 }]
        },
        term: {
          chips: ['zt principios'],
          cmds: [
            ['zt principios', '[b]PRINCÍPIO                  NA PRÁTICA[/]\n[c]Verificar explicitamente[/]   identidade + MFA + aparelho + local + risco, em todo pedido\n[c]Menor privilégio[/]           acesso a um app, por sessão, com tempo limitado\n[c]Assumir violação[/]           segmentar, registrar tudo, limitar o raio de impacto']
          ]
        }
      },

      /* 7 */ {
        k: 'con', short: 'PE / PA / PEP', t: 'Quem decide e quem aplica',
        body: [
          'O zero trust separa dois planos. No <b>plano de controle</b>, o <b>Policy Engine</b> (PE) decide se o pedido é aceito, olhando identidade, aparelho, risco e políticas; o <b>Policy Administrator</b> (PA) transforma a decisão em ordem e a envia.',
          'No <b>plano de dados</b>, o <b>Policy Enforcement Point</b> (PEP) é quem fica no caminho e abre ou fecha a conexão entre o <b>sujeito</b> (Ana) e o <b>recurso</b> (o ERP). O PEP não decide: ele obedece ao PA.'
        ],
        tip: ['key', 'Termos que caem: <b>identidade adaptativa</b> (a exigência muda com o risco), <b>redução do escopo de ameaça</b> (menor privilégio) e <b>controle de acesso por política</b>.'],
        cap: 'O motor de política decide (violeta) e o ponto de controle aplica a decisão no caminho.',
        chg: [['+', 'Policy Engine + Policy Administrator'], ['+', 'Policy Enforcement Point no caminho']],
        cmd: 'zt decisao --pedido 8812',
        m: ['zero trust', 'decisão a cada pedido', 'um app por vez', 'Baixo'],
        scene: {
          zones: Z_NO_CP.concat(['cp']),
          nodes: [N('ana', { tag: ['sujeito', 'blue'] }), 'bruno', N('pe', { tag: ['decide (PE) e instrui (PA)', 'violet'] }), N('pep', { tag: ['aplica (PEP)', 'green'] }), N('erp', { tag: ['recurso', 'blue'] }), BD('vm'), BD('db'), 'bucket', BD('saas')],
          links: ZT.concat([['pe', 'pep', 'mgmt']]),
          packets: [{ p: ['ana', 'pep'], d: 1.4 }, { p: ['pep', 'pe'], k: 'alert', d: 1.2, w: 1.2 }, { p: ['pe', 'pep'], k: 'alert', d: 1.2, w: 2.2 }, { p: ['pep', 'erp'], d: 1.4, w: 3.2 }]
        },
        term: {
          chips: ['zt decisao --pedido 8812'],
          cmds: [
            ['zt decisao --pedido 8812', 'sujeito:    ana.souza (MFA FIDO2 há 2 h)\naparelho:   notebook-ana · gerenciado · disco cifrado · atualizado\nlocal:      escritório São Paulo · risco [g]baixo[/]\nrecurso:    ERP · ação: leitura\n[v]PE[/]: [g]PERMITIR[/] por 30 min\n[v]PA[/]: instrui o PEP a abrir sessão ana → erp:443\n[g]PEP[/]: sessão aberta · registrada']
          ]
        }
      },

      /* 8 */ {
        k: 'def', short: 'ZTNA / SASE', t: 'ZTNA e SASE na prática',
        body: [
          'A VPN é desligada. No lugar dela, <b>ZTNA</b> (acesso à rede com zero trust): o Bruno, de casa, não entra “na rede”; ele recebe acesso só ao ERP e ao e-mail, depois de provar identidade e aparelho.',
          'O atacante, com a senha vazada, tenta de novo: a senha confere, mas o aparelho é desconhecido e não tem a chave do Bruno. Negado. Com <b>SASE</b>, esse ponto de controle e outros serviços (filtro web, CASB, firewall) rodam na nuvem, perto de onde cada pessoa está.'
        ],
        tip: ['key', 'VPN tradicional: “entrou, está na rede”. ZTNA: “provou quem é, ganha só aquele app”. Por isso ZTNA reduz o movimento lateral.'],
        cap: 'O Bruno chega só às aplicações dele; o atacante, mesmo com a senha, é barrado pelo aparelho.',
        chg: [['-', 'VPN com acesso à rede inteira'], ['+', 'ZTNA por aplicação'], ['+', 'Checagem de aparelho em todo acesso'], ['+', 'Serviços SASE na nuvem']],
        cmd: 'zt log --negados',
        m: ['ZTNA / SASE', 'identidade + aparelho + contexto', 'um app por vez', 'Baixo'],
        scene: {
          zones: ['usr', 'atk', 'cp', 'lan', 'nuvem'],
          nodes: ['ana', N('bruno', { bd: ['APARELHO OK', 'green'] }), N('atk', { tag: ['senha certa, aparelho não', 'amber'] }), 'pe', N('pep', { bd: ['ZTNA / SASE', 'green'] }), 'erp', BD('vm'), BD('db'), 'bucket', BD('saas')],
          links: ZT.concat([['pe', 'pep', 'mgmt'], ['atk', 'pep', 'bad']]),
          packets: [{ p: ['atk', 'pep'], k: 'bad', d: 1.8, blk: true }, { p: ['bruno', 'pep', 'erp'], d: 2.2, w: 0.8 }, { p: ['pep', 'pe'], k: 'alert', d: 1.2, w: 0.3 }]
        },
        term: {
          chips: ['zt log --negados', 'sase servicos'],
          cmds: [
            ['zt log --negados', '08:15:22  bruno.lima  [r]NEGADO[/]\n          senha: [g]correta[/] · MFA: [r]sem chave FIDO2[/] · aparelho: [r]não gerenciado[/] · local: [r]Lituânia[/]\n          risco: [r]alto[/] → alerta enviado ao SOC'],
            ['sase servicos', '[b]SERVIÇO   O QUE FAZ[/]\n[c]ZTNA[/]      acesso por aplicação, com zero trust\n[c]SWG[/]       filtro de navegação (proxy na nuvem)\n[c]CASB[/]      controle do uso de SaaS\n[c]FWaaS[/]     firewall como serviço\n[d]Tudo entregue a partir da nuvem, perto do usuário.[/]']
          ]
        }
      },

      /* 9 */ {
        k: 'sum', short: 'Resumo', t: 'Resumo: nuvem com zero trust',
        body: [
          'Na nuvem, o provedor protege a infraestrutura e o cliente protege configuração, contas e dados: <b>responsabilidade compartilhada</b>. Erros de configuração são evitados com <b>IaC</b> e vigiados com <b>CSPM</b>.',
          'Sem perímetro, vale o <b>zero trust</b>: cada pedido é verificado pelo plano de controle (PE e PA) e aplicado pelo PEP. Na prática, <b>ZTNA</b> no lugar da VPN e <b>SASE</b> entregando a segurança perto de cada usuário.'
        ],
        tip: ['key', 'Na prova: “quem aplica o patch na VM?” → o cliente (IaaS). “Decide o acesso” → Policy Engine. “Fica no caminho e aplica” → PEP. “Acesso por aplicação em vez de rede” → ZTNA.'],
        cap: 'Nuvem bem configurada e cada acesso verificado pelo ponto de controle.',
        chg: [['+', 'Modelos → saber o que é seu'], ['+', 'Erro de configuração → IaC + CSPM'], ['+', 'Confiança implícita → zero trust'], ['+', 'VPN → ZTNA / SASE']],
        cmd: 'nuvem-zt resumo',
        m: ['nuvem + zero trust', 'ninguém, por padrão', 'mínima', 'Baixo'],
        scene: {
          zones: ['usr', 'atk', 'cp', 'lan', 'nuvem'],
          nodes: ['ana', N('bruno', { bd: ['APARELHO OK', 'green'] }), 'atk', 'pe', N('pep', { bd: ['ZTNA / SASE', 'green'] }), 'erp', BD('vm'), BD('db'), N('bucket', { bd: ['PRIVADO + CIFRADO', 'green'] }), BD('saas'), 'cspm'],
          links: ZT.concat([['pe', 'pep', 'mgmt'], ['atk', 'pep', 'bad'], ['cspm', 'bucket', 'mgmt']]),
          packets: [{ p: ['ana', 'pep', 'vm', 'db'], d: 2.6 }, { p: ['atk', 'pep'], k: 'bad', d: 1.8, w: 0.6, blk: true }, { p: ['bruno', 'pep', 'saas'], d: 2.2, w: 1.6 }]
        },
        term: {
          chips: ['nuvem-zt resumo'],
          cmds: [
            ['nuvem-zt resumo', '[b]PROBLEMA                     RESPOSTA[/]\n[c]O que é meu na nuvem?[/]        responsabilidade compartilhada (dados e acessos: sempre seus)\n[c]Configuração errada[/]          IaC revisado + CSPM\n[c]Uso de SaaS sem controle[/]     CASB\n[c]“Dentro” = confiável[/]         zero trust: PE + PA decidem, PEP aplica\n[c]VPN abre a rede toda[/]         ZTNA por aplicação, entregue via SASE']
          ]
        }
      }
    ]
  };

  window.LESSONS[L.id] = L;
})();
