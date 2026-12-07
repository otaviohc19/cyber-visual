/* Cyber Visual — data/lessons/nuvem.js
   Lição: Segurança em nuvem na prática (IAM, chaves, armazenamento, KMS, logs e regiões).
   Responsabilidade compartilhada → IAM e menor privilégio → bucket público (plano de dados)
   → chave de acesso vazada usada na API (plano de controle) → contenção e credenciais temporárias
   → armazenamento fechado e cifrado com KMS → trilha de auditoria, CSPM e CASB → multi-região.
   Complementa a lição "zerotrust" (IaaS/PaaS/SaaS, CSPM, IaC, ZTNA e SASE).
   Os comandos do console seguem a CLI da AWS como exemplo; no Azure e no Google Cloud a ideia é a mesma.
   Formato da cena e marcações do console: ver data/lessons/ransomware.js. */
(function () {
  const N = (id, o) => Object.assign({ id }, o || {});
  const B = (sx, sy, w, d, h, c, ic, lb) => ({ cx: (sx + sy) / 2, cy: (sy - sx) / 2, w, d, h, c, ic, lb });

  const R1 = ['api', 'iam', 'vm', 'bkt', 'kms'];
  const LINKS = [['dev', 'api'], ['api', 'iam'], ['api', 'vm'], ['api', 'bkt'], ['api', 'kms'], ['vm', 'bkt']];
  const ATK = [['atk', 'api', 'bad']];
  const NORMAL = [{ p: ['dev', 'api', 'vm'], d: 2.4 }, { p: ['vm', 'bkt'], d: 1.4, w: 1.2 }];
  const LOGS = [['api', 'log', 'mgmt']];

  const L = {
    id: 'nuvem',
    title: 'Segurança em nuvem: identidade, chaves e logs',
    lede: 'Na nuvem, quase todo ataque começa numa permissão larga demais, numa chave esquecida ou num armazenamento aberto. Veja como o atacante usa cada um e como IAM, KMS, logs e várias regiões fecham o caminho.',
    min: 16, lvl: 'Intermediário',
    metrics: ['Em foco', 'Quem responde', 'Risco', 'Situação'],
    legend: [['ok', 'uso normal'], ['bad', 'ataque'], ['alert', 'log / verificação'], ['rest', 'réplica / failover']],

    pos: {
      atk:  B(-26, -8,  2.2, 2.2, 36, 'red',    'hood',   'Atacante'),
      dev:  B(-25,  6,  2.2, 2.2, 30, 'slate',  'pc',     'PC Bruno (dev)'),
      ana:  B(-22, 17,  2.2, 2.2, 30, 'slate',  'pc',     'PC Ana'),
      casb: B(-10, 22,  2,   2,   34, 'green',  'filter', 'CASB'),
      saas: B(1,   27,  2.2, 2.2, 34, 'amber',  'cloud',  'SaaS não aprovado'),
      api:  B(-11, -2,  2.4, 2.4, 40, 'slate',  'cloud',  'API da nuvem'),
      iam:  B(-8, -10,  2.2, 2.2, 38, 'amber',  'key',    'IAM'),
      vm:   B(0,   -4,  2.2, 2.2, 42, 'blue',   'server', 'VM do site'),
      bkt:  B(-1,   8,  2.4, 2.4, 40, 'blue',   'db',     'Bucket de arquivos'),
      kms:  B(6,  -12,  2,   2,   34, 'green',  'lock',   'KMS'),
      log:  B(19, -14,  2.2, 2.2, 36, 'violet', 'eye',    'Trilha de auditoria'),
      cspm: B(28,  -9,  2.2, 2.2, 34, 'violet', 'shield', 'CSPM'),
      vm2:  B(17,   6,  2.2, 2.2, 42, 'green',  'server', 'VM (região 2)'),
      bkt2: B(23,  14,  2.4, 2.4, 40, 'green',  'db',     'Réplica (região 2)')
    },
    zones: [
      { id: 'inet', lb: 'INTERNET',              c: 'red',    ids: ['atk'] },
      { id: 'emp',  lb: 'EMPRESA',               c: 'green',  ids: ['dev', 'ana'] },
      { id: 'saas', lb: 'SAAS',                  c: 'amber',  ids: ['saas'] },
      { id: 'r1',   lb: 'NUVEM · REGIÃO 1',      c: 'blue',   ids: R1 },
      { id: 'sec',  lb: 'SEGURANÇA',             c: 'violet', ids: ['log', 'cspm'] },
      { id: 'r2',   lb: 'REGIÃO 2',              c: 'green',  ids: ['vm2', 'bkt2'] }
    ],

    learn: [
      { t: 'Aplicar a responsabilidade compartilhada a cada serviço', at: 0 },
      { t: 'Escrever permissões de IAM com menor privilégio', at: 1 },
      { t: 'Reconhecer armazenamento exposto e chave vazada', at: 3 },
      { t: 'Trocar chaves fixas por credenciais temporárias', at: 4 },
      { t: 'Proteger dados com bloqueio público e KMS', at: 5 },
      { t: 'Investigar com a trilha de auditoria, CSPM e CASB', at: 6 },
      { t: 'Planejar zonas de disponibilidade e regiões', at: 7 }
    ],

    exam: {
      items: [
        'No modelo de <b>responsabilidade compartilhada</b>, o provedor sempre cuida da estrutura física, da rede dele e da virtualização. O cliente sempre cuida dos dados, das identidades e das permissões. O que fica no meio depende do modelo: no <b>IaaS</b> (infraestrutura como serviço) o sistema operacional é do cliente, no <b>PaaS</b> (plataforma como serviço) é do provedor, e no <b>SaaS</b> (software como serviço) quase tudo é do provedor, menos as contas, os dados e as configurações de acesso.',
        'O <b>IAM</b> (gerenciamento de identidade e acesso) da nuvem nega tudo por padrão, e uma negação explícita sempre vence uma permissão. O <b>menor privilégio</b> significa dar a cada identidade só as ações e os recursos de que ela precisa. A <b>conta raiz</b>, que tem poder total, deve ter MFA (autenticação multifator) forte e não deve ser usada no dia a dia.',
        'Uma <b>chave de acesso</b> de longa duração que vaza, por exemplo num repositório público ou num arquivo exposto, dá ao atacante tudo o que aquela identidade pode fazer, sem precisar de senha nem de MFA. A resposta é desativar a chave, revisar a trilha de auditoria e passar a usar <b>credenciais temporárias</b>, obtidas por meio de funções (<i>roles</i>), e um cofre de segredos.',
        'A causa mais comum de vazamento em nuvem é <b>erro de configuração</b>, como um bucket de armazenamento com acesso público. O <b>bloqueio de acesso público</b> no nível da conta impede esse erro, e para compartilhar um arquivo com alguém de fora o certo é usar uma <b>URL pré-assinada</b>, que expira.',
        'O <b>KMS</b> (serviço de gerenciamento de chaves) guarda as chaves mestras em HSMs (módulos de segurança de hardware) e usa <b>criptografia de envelope</b>: cada dado é cifrado com uma chave de dados, e a chave de dados é cifrada pela chave mestra. Com uma chave gerenciada pelo cliente, ler o dado exige também permissão de uso da chave, e apagar a chave torna os dados ilegíveis (<b>cripto-shredding</b>).',
        'A <b>trilha de auditoria</b> do provedor, como o AWS CloudTrail ou o Azure Activity Log, registra as chamadas à API: quem fez o quê, quando, de onde e com qual credencial. Ela deve ser enviada a uma conta separada e protegida, e desligar o registro é um alerta grave.',
        'O <b>CSPM</b> (gerenciamento da postura de segurança na nuvem) vigia a configuração das contas de nuvem, enquanto o <b>CASB</b> (agente de segurança de acesso à nuvem) dá visibilidade e controle sobre o uso de aplicativos SaaS pelos funcionários, incluindo a <b>shadow IT</b> (TI paralela, sem aprovação).',
        'Uma <b>zona de disponibilidade</b> é um ou mais datacenters isolados dentro de uma <b>região</b>. Espalhar a aplicação por várias zonas protege contra a queda de um datacenter, e replicar para outra região protege contra a perda da região inteira, levando em conta onde a lei permite guardar os dados.'
      ],
      terms: ['Plano de controle', 'Plano de dados', 'Política de IAM', 'Negação explícita', 'Conta raiz', 'Chave de acesso', 'Função (role)', 'Credenciais temporárias', 'Federação de cargas de trabalho', 'Cofre de segredos', 'Política de bucket', 'Bloqueio de acesso público', 'URL pré-assinada', 'KMS', 'Criptografia de envelope', 'Chave gerenciada pelo cliente', 'BYOK', 'Cripto-shredding', 'Trilha de auditoria', 'Shadow IT', 'Guardrail', 'Zona de disponibilidade', 'Região']
    },

    termAll: [
      ['whoami', 'analista — segurança em nuvem da Aurora Tech'],
      ['date', 'ter 15 dez 2026 09:10:00 -03'],
      ['aws --version', 'aws-cli/2.x  [d](exemplo com a CLI da AWS; no Azure, o equivalente é a CLI az)[/]']
    ],

    steps: [
      /* 1 */ {
        k: 'con', short: 'Quem cuida', t: 'Responsabilidade compartilhada, serviço por serviço',
        body: [
          'A loja da Aurora Tech roda numa conta de nuvem: o site numa <b>VM</b> (IaaS), os arquivos num <b>bucket</b> de armazenamento de objetos, as chaves no <b>KMS</b> e as permissões no <b>IAM</b>. Tudo é criado e alterado por uma <b>API</b>: o console web, a linha de comando e os scripts falam com ela.',
          'O provedor responde pelos prédios, servidores, rede e virtualização. A Aurora Tech responde pelo que configura: o sistema operacional da VM, quem pode fazer o quê no IAM, se o bucket é público, se os dados estão cifrados e se os logs estão ligados. Quanto mais gerenciado o serviço, menos fica com o cliente, mas <b>dados, identidades e permissões são sempre do cliente</b>.'
        ],
        tip: ['key', 'Separe dois caminhos. O <b>plano de controle</b> é a API que cria e configura recursos (criar VM, mudar permissão). O <b>plano de dados</b> é o uso do recurso em si (baixar um arquivo do bucket, acessar o site). Ataques e logs aparecem nos dois.'],
        cap: 'Bruno administra a conta pela API da nuvem; a VM do site lê e grava arquivos no bucket.',
        m: ['conta de nuvem', 'provedor + cliente', 'médio', 'ok'],
        scene: {
          nodes: ['dev', N('api', { bd: ['plano de controle', 'violet'] }), 'iam', N('vm', { bd: ['IaaS', 'blue'] }), N('bkt', { bd: ['armazenamento', 'blue'] }), 'kms'],
          links: LINKS, packets: NORMAL
        },
        term: {
          chips: ['responsabilidade matriz'],
          cmds: [
            ['responsabilidade matriz', '[b]CAMADA                     IaaS (VM)   PaaS (banco)   SaaS (e-mail)[/]\nprédio, energia, hardware  provedor    provedor       provedor\nvirtualização e rede deles provedor    provedor       provedor\nsistema operacional        [y]cliente[/]     provedor       provedor\naplicação                  [y]cliente[/]     [y]cliente[/]        provedor\nconfiguração e exposição   [y]cliente[/]     [y]cliente[/]        [y]cliente[/]\ncontas e permissões (IAM)  [y]cliente[/]     [y]cliente[/]        [y]cliente[/]\ndados                      [y]cliente[/]     [y]cliente[/]        [y]cliente[/]\n[d]As três últimas linhas nunca mudam de dono.[/]']
          ]
        }
      },

      /* 2 */ {
        k: 'con', short: 'IAM', t: 'IAM: quem pode fazer o quê, em qual recurso',
        body: [
          'No IAM, cada <b>identidade</b> (pessoa, aplicação ou serviço) recebe <b>políticas</b>: documentos que dizem quais <b>ações</b> ela pode executar em quais <b>recursos</b>. Sem política, nada é permitido. E se uma política disser “negar”, essa <b>negação explícita</b> vence qualquer permissão.',
          'O problema da Aurora Tech: para “não travar o trabalho”, o usuário do Bruno recebeu a política de administrador, e ele criou uma <b>chave de acesso</b> fixa para um script de deploy. Essa chave não expira e não pede MFA. Quem tiver o texto dela age como o Bruno, com poder total na conta.'
        ],
        tip: ['warn', 'A <b>conta raiz</b> (o dono da conta) pode tudo e não pode ser limitada pelo IAM comum. Ela deve ter MFA forte, nenhuma chave de acesso e ficar guardada para emergências.'],
        cap: 'O IAM avalia cada chamada do Bruno à API: a política de administrador libera tudo.',
        chg: [['!', 'Usuário bruno.dev com AdministratorAccess'], ['!', 'Chave de acesso fixa, criada há 400 dias']],
        cmd: 'aws iam list-attached-user-policies --user-name bruno.dev',
        m: ['IAM', 'cliente', 'alto', 'aberta'],
        scene: {
          nodes: ['dev', 'api', N('iam', { tag: ['bruno.dev: administrador', 'red'] }), 'vm', 'bkt', 'kms'],
          links: LINKS,
          packets: [{ p: ['dev', 'api', 'iam'], k: 'alert', d: 2 }, { p: ['iam', 'api', 'vm'], d: 2, w: 2 }]
        },
        term: {
          chips: ['aws iam list-attached-user-policies --user-name bruno.dev', 'aws iam list-access-keys --user-name bruno.dev', 'cat politica-minima.json'],
          cmds: [
            ['aws iam list-attached-user-policies --user-name bruno.dev', '{\n  "AttachedPolicies": [\n    { "PolicyName": "[r]AdministratorAccess[/]",\n      "PolicyArn": "arn:aws:iam::aws:policy/AdministratorAccess" }\n  ]\n}\n[d]Ação "*" em recurso "*": tudo, em tudo.[/]'],
            ['aws iam list-access-keys --user-name bruno.dev', '{\n  "AccessKeyMetadata": [\n    { "UserName": "bruno.dev",\n      "AccessKeyId": "AKIAIOSFODNN7EXAMPLE",\n      "Status": "Active",\n      "CreateDate": "[y]2025-11-10T14:02:11Z[/]" }\n  ]\n}\n[y]Chave fixa com mais de um ano, nunca trocada.[/]'],
            ['cat politica-minima.json', '{\n  "Version": "2012-10-17",\n  "Statement": [\n    { "Effect": "Allow",\n      "Action": ["s3:GetObject", "s3:PutObject"],\n      "Resource": "arn:aws:s3:::aurora-site-arquivos/*" },\n    { "Effect": "Deny",\n      "Action": "s3:DeleteBucket",\n      "Resource": "*" }\n  ]\n}\n[g]O que o deploy realmente precisa: ler e gravar arquivos de um bucket.[/]\n[d]O Deny explícito vence qualquer Allow, mesmo de outra política.[/]']
          ]
        }
      },

      /* 3 */ {
        k: 'atk', short: 'Bucket aberto', t: 'O bucket aberto: vazamento sem invasão',
        body: [
          'Meses atrás, para mandar um relatório a um parceiro, alguém pôs uma <b>política de bucket</b> com <code>"Principal": "*"</code>: qualquer pessoa na internet pode listar e baixar. Robôs testam nomes de buckets o tempo todo, e um deles achou o <code>aurora-site-arquivos</code>.',
          'O atacante não usa senha nem explora falha: faz um pedido anônimo, pelo <b>plano de dados</b>, e o armazenamento entrega. Entre os arquivos, um backup de clientes e um <code>deploy.env</code> com a chave de acesso do Bruno. O provedor fez a parte dele; a permissão errada era da Aurora Tech.'
        ],
        tip: ['warn', 'Desde 2023, os novos objetos na AWS já são cifrados por padrão com chave do provedor. Isso não ajuda aqui: o próprio serviço decifra para quem tem permissão de leitura, e “qualquer pessoa” tem. Criptografia em repouso protege contra roubo de disco, não contra permissão errada.'],
        cap: 'O atacante baixa os arquivos direto do bucket, sem passar pela API de administração nem pelo IAM do Bruno.',
        chg: [['!', 'Política de bucket com Principal "*"'], ['!', 'Backup de clientes e deploy.env expostos']],
        cmd: 'aws s3 ls s3://aurora-site-arquivos --no-sign-request',
        m: ['bucket', 'cliente', 'crítico', 'exposto'],
        scene: {
          nodes: ['atk', 'dev', 'api', 'iam', 'vm', N('bkt', { st: 'infected', tag: ['público: Principal *', 'red'] }), 'kms'],
          links: LINKS.concat([['atk', 'bkt', 'bad']]),
          packets: [{ p: ['atk', 'bkt'], k: 'bad', d: 2.2 }, { p: ['bkt', 'atk'], k: 'bad', d: 2.2, w: 1.4 }]
        },
        term: {
          chips: ['aws s3 ls s3://aurora-site-arquivos --no-sign-request', 'aws s3api get-bucket-policy --bucket aurora-site-arquivos'],
          cmds: [
            ['aws s3 ls s3://aurora-site-arquivos --no-sign-request', '[d]--no-sign-request: pedido anônimo, sem credencial nenhuma[/]\n2026-03-02 10:11:40      18342 parceiro/relatorio-fev.pdf\n2026-06-30 23:00:02  [r]412883021 backup/clientes-2026-06.sql.gz[/]\n2026-09-14 16:20:55        311 [r]deploy/deploy.env[/]\n2026-12-01 08:00:00     920114 site/imagens.zip\n[r]Listou sem pedir identidade: o bucket é público.[/]'],
            ['aws s3api get-bucket-policy --bucket aurora-site-arquivos', '{ "Statement": [ {\n    "Sid": "CompartilharComParceiro",\n    "Effect": "Allow",\n    "Principal": "[r]*[/]",\n    "Action": ["s3:GetObject", "s3:ListBucket"],\n    "Resource": ["arn:aws:s3:::aurora-site-arquivos", "arn:aws:s3:::aurora-site-arquivos/*"] } ] }\n[y]Principal "*" significa qualquer pessoa, autenticada ou não.[/]']
          ]
        }
      },

      /* 4 */ {
        k: 'atk', short: 'Chave vazada', t: 'A chave vazada vira o administrador',
        body: [
          'Com o <code>deploy.env</code>, o atacante configura a chave do Bruno e pergunta à API “quem sou eu?”. A resposta: <code>bruno.dev</code>, administrador. Agora ele está no <b>plano de controle</b>: cria 40 VMs com GPU numa região que a empresa nem usa, para minerar criptomoeda, e cria uma chave nova para si, para manter o acesso.',
          'Por último, desliga a trilha de auditoria para esconder o que vier depois. Só que o próprio pedido de desligar fica registrado. Tudo isso com uma credencial válida: nenhum firewall barra, porque a API da nuvem é pública por natureza. A mesma coisa acontece quando a chave vaza num <b>repositório de código público</b>, o caminho mais comum.'
        ],
        tip: ['key', 'Uma chave de acesso de longa duração é uma senha que <b>não pede MFA e não expira</b>. Ferramentas de varredura de segredos nos repositórios e no pipeline pegam a maioria antes de ela sair da empresa.'],
        cap: 'Com a chave do Bruno, o atacante chama a API como administrador: cria máquinas e desliga a trilha de auditoria.',
        chg: [['!', '40 VMs criadas numa região sem uso'], ['!', 'Nova chave de acesso para o atacante'], ['!', 'Trilha de auditoria desligada (StopLogging)']],
        cmd: 'aws sts get-caller-identity',
        m: ['API da nuvem', 'cliente', 'crítico', 'explorada'],
        scene: {
          nodes: ['atk', 'dev', N('api', { st: 'infected', tag: ['chave AKIA…MPLE em uso', 'red'] }), N('iam', { st: 'infected' }), 'vm', N('bkt', { st: 'infected' }), 'kms', 'log'],
          links: LINKS.concat(ATK, LOGS),
          packets: [{ p: ['atk', 'api', 'iam'], k: 'bad', d: 2.4 }, { p: ['atk', 'api', 'vm'], k: 'bad', d: 2.4, w: 1 }, { p: ['api', 'log'], k: 'alert', d: 1.8, w: 2 }]
        },
        term: {
          chips: ['aws sts get-caller-identity', 'atividade suspeita'],
          cmds: [
            ['aws sts get-caller-identity', '{\n  "UserId": "AIDAEXAMPLEUSERID1234",\n  "Account": "111122223333",\n  "Arn": "arn:aws:iam::111122223333:user/[r]bruno.dev[/]"\n}\n[r]A API aceita: quem tem a chave É o Bruno, para a nuvem.[/]'],
            ['atividade suspeita', '[b]HORA (UTC)  AÇÃO                 ORIGEM           DETALHE[/]\n03:12:40    GetCallerIdentity    [r]203.0.113.66[/]     chave AKIAIOSFODNN7EXAMPLE\n03:14:02    RunInstances         [r]203.0.113.66[/]     [r]40 × VM com GPU em região sem uso[/]\n03:15:31    CreateAccessKey      [r]203.0.113.66[/]     [r]nova chave para bruno.dev[/]\n03:16:05    StopLogging          [r]203.0.113.66[/]     [r]trilha desligada (o pedido em si ficou registrado)[/]\n[d]Nenhuma senha, nenhum MFA: só a chave.[/]']
          ]
        }
      },

      /* 5 */ {
        k: 'def', short: 'Credenciais', t: 'Conter e trocar chaves fixas por credenciais temporárias',
        body: [
          'Contenção primeiro: as duas chaves do <code>bruno.dev</code> são <b>desativadas</b>, as VMs do atacante são derrubadas e a trilha de auditoria é revisada para achar tudo o que aquela chave fez. Depois, a causa: o deploy deixa de usar chave fixa e passa a assumir uma <b>função</b> (<i>role</i>), que entrega <b>credenciais temporárias</b> que expiram em uma hora.',
          'O pipeline de CI prova quem é por <b>federação</b> (um token OIDC emitido pelo próprio pipeline), sem segredo guardado em lugar nenhum. A função só pode ler e gravar no bucket do site: <b>menor privilégio</b>. Pessoas entram por login com MFA, e uma regra da organização (<b>guardrail</b>) proíbe regiões que a empresa não usa e impede desligar os logs.'
        ],
        tip: ['key', 'Se um segredo não pode ser eliminado, ele vai para um <b>cofre de segredos</b> (como o AWS Secrets Manager ou o Azure Key Vault), com rotação automática, e nunca para arquivos de configuração ou para o código.'],
        cap: 'As chaves vazadas são desativadas; o deploy passa a assumir uma função com permissão mínima e credenciais de 1 hora.',
        chg: [['-', 'Chaves de acesso fixas do bruno.dev'], ['+', 'Função de deploy com credenciais temporárias'], ['+', 'Federação OIDC do pipeline'], ['+', 'Guardrail: regiões permitidas e logs obrigatórios']],
        cmd: 'aws iam update-access-key --user-name bruno.dev --access-key-id AKIAIOSFODNN7EXAMPLE --status Inactive',
        m: ['IAM', 'cliente', 'médio', 'contido'],
        scene: {
          nodes: ['atk', 'dev', 'api', N('iam', { bd: ['função: 1 h', 'green'] }), 'vm', 'bkt', 'kms', 'log'],
          links: LINKS.concat(ATK, LOGS),
          packets: [{ p: ['atk', 'api'], k: 'bad', d: 1.8, blk: true }, { p: ['dev', 'api', 'iam'], d: 2.2, w: 0.6 }, { p: ['iam', 'api', 'bkt'], d: 2.2, w: 2 }]
        },
        term: {
          chips: ['aws iam update-access-key --user-name bruno.dev --access-key-id AKIAIOSFODNN7EXAMPLE --status Inactive', 'aws sts assume-role --role-arn arn:aws:iam::111122223333:role/deploy-site --role-session-name pipeline'],
          cmds: [
            ['aws iam update-access-key --user-name bruno.dev --access-key-id AKIAIOSFODNN7EXAMPLE --status Inactive', '[g](sem saída: chave desativada)[/]\n[d]Desativar primeiro, apagar depois da investigação: a chave ainda serve de evidência.[/]'],
            ['aws sts assume-role --role-arn arn:aws:iam::111122223333:role/deploy-site --role-session-name pipeline', '{\n  "Credentials": {\n    "AccessKeyId": "[g]ASIA[/]EXAMPLETEMPKEY01",\n    "SecretAccessKey": "(oculto)",\n    "SessionToken": "(oculto)",\n    "Expiration": "[g]2026-12-15T13:10:00Z[/]"\n  },\n  "AssumedRoleUser": { "Arn": "arn:aws:sts::111122223333:assumed-role/deploy-site/pipeline" }\n}\n[d]ASIA… é credencial temporária: vazou, expira em 1 hora.[/]']
          ]
        }
      },

      /* 6 */ {
        k: 'def', short: 'Bucket e KMS', t: 'Armazenamento fechado e cifrado com chave própria',
        body: [
          'O <b>bloqueio de acesso público</b> é ligado no nível da conta: nenhuma política ou ACL consegue mais tornar um bucket público. Para o parceiro, o arquivo vai por <b>URL pré-assinada</b>, um link que carrega uma assinatura e expira em poucas horas. O versionamento guarda as versões anteriores contra exclusão.',
          'Os dados passam a ser cifrados com uma <b>chave gerenciada pelo cliente</b> no <b>KMS</b>. Funciona por <b>envelope</b>: cada objeto é cifrado com uma chave de dados, e a chave de dados é cifrada pela chave mestra, que nunca sai do HSM do KMS. Para ler um objeto, agora é preciso permissão no bucket <b>e</b> permissão de usar a chave. Mesmo que o bucket volte a ficar público por engano, um pedido anônimo não consegue decifrar.'
        ],
        tip: ['key', 'A chave gerenciada pelo cliente tem política própria, rotação e registro de cada uso. Com <b>BYOK</b> (traga sua própria chave), o material da chave é gerado fora e importado. E apagar a chave torna os dados ilegíveis para sempre (<b>cripto-shredding</b>): ótimo para descarte, perigoso por engano.'],
        cap: 'O pedido anônimo é recusado no bucket; a VM lê os arquivos porque tem permissão no bucket e na chave do KMS.',
        chg: [['+', 'Bloqueio de acesso público na conta'], ['+', 'URL pré-assinada para o parceiro'], ['+', 'SSE-KMS com chave gerenciada pelo cliente'], ['-', 'Política com Principal "*"']],
        cmd: 'aws s3 presign s3://aurora-parceiros/relatorio-dez.pdf --expires-in 14400',
        m: ['bucket', 'cliente', 'baixo', 'protegida'],
        scene: {
          nodes: ['atk', 'dev', 'api', 'iam', 'vm', N('bkt', { bd: ['sem acesso público', 'green'] }), N('kms', { tag: ['chave do cliente', 'green'] })],
          links: LINKS.concat([['atk', 'bkt', 'bad'], ['vm', 'kms', 'mgmt']]),
          packets: [{ p: ['atk', 'bkt'], k: 'bad', d: 2, blk: true }, { p: ['vm', 'bkt'], d: 1.6, w: 0.6 }, { p: ['vm', 'kms'], k: 'alert', d: 1.6, w: 1.4 }]
        },
        term: {
          chips: ['aws s3 ls s3://aurora-site-arquivos --no-sign-request', 'aws s3control get-public-access-block --account-id 111122223333', 'aws s3 presign s3://aurora-parceiros/relatorio-dez.pdf --expires-in 14400'],
          cmds: [
            ['aws s3 ls s3://aurora-site-arquivos --no-sign-request', '[g]An error occurred (AccessDenied) when calling the ListObjectsV2 operation: Access Denied[/]'],
            ['aws s3control get-public-access-block --account-id 111122223333', '{ "PublicAccessBlockConfiguration": {\n    "BlockPublicAcls": [g]true[/],\n    "IgnorePublicAcls": [g]true[/],\n    "BlockPublicPolicy": [g]true[/],\n    "RestrictPublicBuckets": [g]true[/] } }\n[d]Vale para todos os buckets da conta, inclusive os que ainda não existem.[/]'],
            ['aws s3 presign s3://aurora-parceiros/relatorio-dez.pdf --expires-in 14400', 'https://aurora-parceiros.s3.sa-east-1.amazonaws.com/relatorio-dez.pdf?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=…&X-Amz-Expires=[g]14400[/]&X-Amz-Signature=…\n[d]Assinado com a credencial de quem gerou; vale 4 horas e só para este arquivo.[/]']
          ]
        }
      },

      /* 7 */ {
        k: 'def', short: 'Logs, CSPM, CASB', t: 'Enxergar tudo: trilha de auditoria, CSPM e CASB',
        body: [
          'A <b>trilha de auditoria</b> registra cada chamada à API: quem, o quê, quando, de qual IP e com qual credencial. Na AWS é o <b>CloudTrail</b>; no Azure, o <b>Activity Log</b>. Por padrão eles guardam o histórico de administração por 90 dias, e a leitura de cada arquivo (evento de dados) normalmente precisa ser ligada à parte. A Aurora Tech manda tudo para uma <b>conta de segurança separada</b>, onde nem o administrador da produção apaga, e alerta para <code>StopLogging</code>, login da conta raiz, chave nova e região incomum.',
          'O <b>CSPM</b> confere a configuração o tempo todo, contra boas práticas e normas: teria avisado do bucket público no mesmo dia. Já o <b>CASB</b> olha o outro lado, o SaaS: mostra que a Ana envia planilhas de clientes a um drive pessoal não aprovado (<b>shadow IT</b>) e bloqueia o envio de dados classificados.'
        ],
        tip: ['key', 'CSPM olha a <b>configuração</b> das suas contas de nuvem (IaaS e PaaS). CASB olha o <b>uso</b> de aplicativos SaaS pelas pessoas. A trilha de auditoria registra as <b>ações</b> na API.'],
        cap: 'Cada chamada à API vira log na conta de segurança; o CSPM confere a configuração e o CASB barra o envio da Ana ao SaaS não aprovado.',
        chg: [['+', 'Trilha de auditoria em todas as regiões, numa conta separada'], ['+', 'Eventos de dados ligados no bucket de clientes'], ['+', 'CSPM avaliando as contas'], ['+', 'CASB para o uso de SaaS']],
        cmd: 'aws cloudtrail lookup-events --lookup-attributes AttributeKey=AccessKeyId,AttributeValue=AKIAIOSFODNN7EXAMPLE',
        m: ['logs e postura', 'cliente', 'baixo', 'detectado'],
        scene: {
          nodes: ['dev', N('ana', { tag: ['planilha de clientes', 'amber'] }), N('casb', { bd: ['bloqueia dado sensível', 'green'] }), 'saas', 'api', 'iam', 'vm', 'bkt', 'kms', N('log', { tag: ['StopLogging = alerta', 'violet'] }), 'cspm'],
          links: LINKS.concat(LOGS, [['cspm', 'api', 'mgmt'], ['ana', 'casb'], ['casb', 'saas']]),
          packets: [{ p: ['dev', 'api', 'vm'], d: 2.2 }, { p: ['api', 'log'], k: 'alert', d: 2, w: 0.8 }, { p: ['cspm', 'api'], k: 'alert', d: 2, w: 1.6 }, { p: ['ana', 'casb'], k: 'bad', d: 1.6, w: 0.4, blk: true }]
        },
        term: {
          chips: ['aws cloudtrail lookup-events --lookup-attributes AttributeKey=AccessKeyId,AttributeValue=AKIAIOSFODNN7EXAMPLE', 'cspm achados', 'casb relatorio'],
          cmds: [
            ['aws cloudtrail lookup-events --lookup-attributes AttributeKey=AccessKeyId,AttributeValue=AKIAIOSFODNN7EXAMPLE', '{ "Events": [\n  { "EventName": "[r]StopLogging[/]",     "EventTime": "2026-12-15T03:16:05Z", "Username": "bruno.dev" },\n  { "EventName": "CreateAccessKey", "EventTime": "2026-12-15T03:15:31Z", "Username": "bruno.dev" },\n  { "EventName": "RunInstances",    "EventTime": "2026-12-15T03:14:02Z", "Username": "bruno.dev" },\n  { "EventName": "GetCallerIdentity", "EventTime": "2026-12-15T03:12:40Z", "Username": "bruno.dev" } ] }\n[d]Cada evento completo traz também o IP de origem (203.0.113.66), a região e o resultado. No Azure, a mesma pergunta vai ao Activity Log (az monitor activity-log list).[/]'],
            ['cspm achados', '[b]SEVERIDADE  RECURSO                   ACHADO[/]\n[r]crítica[/]     aurora-site-arquivos      política de bucket permite acesso público\n[r]alta[/]        usuário bruno.dev         chave de acesso com mais de 90 dias\n[r]alta[/]        conta raiz                sem MFA de hardware\n[y]média[/]       VM do site                porta 22 aberta para 0.0.0.0/0\n[y]média[/]       trilha de auditoria       eventos de dados desligados no bucket de clientes'],
            ['casb relatorio', '[b]APP                     USUÁRIOS  STATUS        DADOS ENVIADOS[/]\nE-mail corporativo      312       aprovado      —\n[y]Drive pessoal gratuito[/]  14        [y]não aprovado[/]  2,3 GB\n[y]Conversor de PDF online[/] 9         [y]não aprovado[/]  140 MB\n[r]Bloqueado hoje: ana.souza enviando clientes.xlsx (rótulo: confidencial) ao drive pessoal[/]']
          ]
        }
      },

      /* 8 */ {
        k: 'def', short: 'Regiões', t: 'Disponibilidade: zonas e regiões',
        body: [
          'Uma <b>região</b> é uma área geográfica do provedor, como São Paulo, e cada região tem várias <b>zonas de disponibilidade</b>: datacenters separados, com energia e rede próprias. A VM do site passa a rodar em duas zonas atrás de um balanceador: se um datacenter cai, a outra zona continua atendendo.',
          'Para sobreviver à perda da região inteira, o bucket é <b>replicado para uma segunda região</b>, e uma cópia da VM fica pronta lá. Um dia, um problema no serviço do provedor derruba a região 1 por horas: o DNS aponta para a região 2 e a loja continua no ar. A escolha da segunda região também passa pela lei: onde os dados de clientes podem ficar e quais regras de transferência internacional se aplicam.'
        ],
        tip: ['warn', 'Replicação copia tudo, inclusive o erro: um arquivo apagado ou cifrado por ransomware também é replicado. Réplica entre regiões é para <b>disponibilidade</b>; contra exclusão e corrupção você precisa de versionamento e backup.'],
        cap: 'A região 1 cai; o tráfego passa para a VM e para a réplica do bucket na região 2.',
        chg: [['+', 'VM em duas zonas de disponibilidade'], ['+', 'Replicação do bucket para a região 2'], ['+', 'Failover de DNS entre regiões']],
        cmd: 'regioes status',
        m: ['região 2', 'cliente', 'baixo', 'ok'],
        scene: {
          nodes: ['dev', N('api', { st: 'isolated' }), N('iam', { st: 'isolated' }), N('vm', { st: 'isolated', tag: ['região 1 fora do ar', 'red'] }), N('bkt', { st: 'isolated' }), N('kms', { st: 'isolated' }), N('vm2', { bd: ['ativa', 'green'] }), N('bkt2', { bd: ['réplica', 'green'] })],
          links: LINKS.concat([['bkt', 'bkt2', 'mgmt'], ['dev', 'vm2'], ['vm2', 'bkt2']]),
          packets: [{ p: ['dev', 'vm2'], k: 'rest', d: 2.6 }, { p: ['vm2', 'bkt2'], k: 'rest', d: 1.4, w: 1.4 }]
        },
        term: {
          chips: ['regioes status'],
          cmds: [
            ['regioes status', '[b]LOCAL                     ESTADO        PAPEL[/]\nregião 1 · zona a         [r]indisponível[/]  principal\nregião 1 · zona b         [r]indisponível[/]  principal\nregião 2 · zona a         [g]saudável[/]      [g]assumiu o tráfego (failover de DNS)[/]\nréplica do bucket         [g]atraso de 4 min[/]\n[d]Várias zonas protegem contra a queda de um datacenter; várias regiões, contra a queda da região.[/]']
          ]
        }
      },

      /* 9 */ {
        k: 'sum', short: 'Resumo', t: 'Resumo: o que é sempre seu na nuvem',
        body: [
          'O provedor cuida da estrutura; a Aurora Tech cuida de identidades, permissões, configuração e dados. O incidente juntou dois erros do cliente: um <b>bucket público</b> e uma <b>chave fixa de administrador</b>. A correção atacou os dois: bloqueio de acesso público, URL pré-assinada, KMS com chave própria, funções com <b>credenciais temporárias</b> e menor privilégio.',
          'Para enxergar e reagir, a <b>trilha de auditoria</b> fica numa conta separada, o <b>CSPM</b> vigia a configuração e o <b>CASB</b> controla o SaaS. Para continuar no ar, zonas de disponibilidade e uma segunda região, sem esquecer que réplica não é backup.'
        ],
        tip: ['key', 'Na prova, quando a pergunta disser que a configuração da nuvem expôs dados, a responsabilidade é do cliente. Quando falar de chave de acesso vazada, pense em desativar a chave, revisar os logs e usar credenciais temporárias. E quando falar de uso de SaaS sem aprovação, a resposta costuma ser CASB.'],
        cap: 'Conta fechada: sem acesso público, chaves temporárias, dados cifrados com KMS, logs na conta de segurança e cópia em outra região.',
        chg: [['+', 'Identidade: funções, MFA e menor privilégio'], ['+', 'Dados: bloqueio público, URL pré-assinada e KMS'], ['+', 'Visibilidade: trilha de auditoria, CSPM e CASB'], ['+', 'Disponibilidade: zonas e regiões']],
        cmd: 'nuvem resumo',
        m: ['conta inteira', 'provedor + cliente', 'baixo', 'protegida'],
        scene: {
          nodes: ['atk', 'dev', 'ana', 'casb', 'saas', 'api', N('iam', { bd: ['menor privilégio', 'green'] }), 'vm', N('bkt', { bd: ['privado + KMS', 'green'] }), 'kms', 'log', 'cspm', 'vm2', 'bkt2'],
          links: LINKS.concat(ATK, LOGS, [['cspm', 'api', 'mgmt'], ['ana', 'casb'], ['casb', 'saas'], ['bkt', 'bkt2', 'mgmt']]),
          packets: [{ p: ['dev', 'api', 'vm'], d: 2.4 }, { p: ['atk', 'api'], k: 'bad', d: 1.8, blk: true }, { p: ['api', 'log'], k: 'alert', d: 2, w: 1 }, { p: ['bkt', 'bkt2'], k: 'rest', d: 2.2, w: 1.6 }]
        },
        term: {
          chips: ['nuvem resumo'],
          cmds: [
            ['nuvem resumo', '[b]PROBLEMA                       CONTROLE[/]\nbucket público                 [g]bloqueio de acesso público + URL pré-assinada[/]\ndado legível por quem lê       [g]KMS com chave do cliente (envelope)[/]\nchave fixa de administrador    [g]função + credenciais temporárias + OIDC[/]\npermissão larga                [g]menor privilégio + guardrail da organização[/]\nquem fez o quê                 [g]trilha de auditoria em conta separada[/]\nconfiguração errada            [g]CSPM[/]\nSaaS sem aprovação             [g]CASB[/]\nqueda de datacenter / região   [g]zonas de disponibilidade / segunda região[/]']
          ]
        }
      }
    ]
  };

  window.LESSONS[L.id] = L;
})();
