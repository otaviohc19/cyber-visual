/* Cyber Visual — data/labs/web-idor.js
   Segurança web (OWASP Top 10), lab 3: IDOR e controle de acesso. O log da API da loja mostra um
   cliente logado lendo /api/pedidos/<id> de outros clientes em sequência. O aluno acha o usuário,
   conta os pedidos alheios (comparando com a tabela de donos) e revisa o código da rota, que consulta
   o banco com parâmetro (sem SQL injection) mas não confere o dono. Formato: ver data/labs/escopo.js. */
(function () {
  const norm = s => String(s || '').toLowerCase().replace(/^cv\{|\}$/g, '').trim();
  /* clientes e pedidos 10401..10430 (o rafael.dias é dono só do 10417 e do 10423) */
  const CLI = ['carla.mendes', 'joao.pires', 'lia.tavares', 'marcos.reis', 'paula.nunes', 'tiago.lopes', 'vera.campos', 'igor.sales'];
  const FIXO = { 10404: 'carla.mendes', 10412: 'joao.pires', 10406: 'vera.campos', 10417: 'rafael.dias', 10423: 'rafael.dias' };
  const dono = id => FIXO[id] || CLI[id % CLI.length];
  const PED = ['id;cliente;data;total'];
  for (let id = 10401; id <= 10430; id++) PED.push(`${id};${dono(id)};2026-12-${String(1 + ((id - 10401) % 9)).padStart(2, '0')};${(89.9 + ((id * 37) % 900)).toFixed(2)}`);
  /* log da API: data, usuário autenticado, IP, método, rota, status, bytes */
  const L = [];
  const add = (t, u, ip, m, r, st, b) => L.push(`2026-12-10T${t}-03:00 usuario=${u} ip=${ip} metodo=${m} rota=${r} status=${st} bytes=${b}`);
  const sec = s => { const h = 14 + Math.floor(s / 3600), m = Math.floor(s / 60) % 60, x = s % 60; return [h, m, x].map(v => String(v).padStart(2, '0')).join(':'); };
  add(sec(130), 'carla.mendes', '192.0.2.31', 'GET', '/api/perfil', 200, 412);
  add(sec(131), 'carla.mendes', '192.0.2.31', 'GET', '/api/pedidos', 200, 1290);
  add(sec(140), 'carla.mendes', '192.0.2.31', 'GET', '/api/pedidos/10404', 200, 1873);
  add(sec(422), 'joao.pires', '198.51.100.12', 'GET', '/api/perfil', 200, 398);
  add(sec(425), 'joao.pires', '198.51.100.12', 'GET', '/api/pedidos', 200, 902);
  add(sec(470), 'joao.pires', '198.51.100.12', 'GET', '/api/pedidos/10412', 200, 1655);
  add(sec(601), 'rafael.dias', '203.0.113.58', 'GET', '/api/perfil', 200, 405);
  add(sec(603), 'rafael.dias', '203.0.113.58', 'GET', '/api/pedidos', 200, 744);
  add(sec(611), 'rafael.dias', '203.0.113.58', 'GET', '/api/pedidos/10417', 200, 1702);
  add(sec(700), 'lia.tavares', '192.0.2.77', 'GET', '/api/enderecos/3381', 200, 388);
  add(sec(702), 'lia.tavares', '192.0.2.77', 'GET', '/api/enderecos/3390', 404, 41);
  let s = 905;
  for (let id = 10401; id <= 10433; id++) {
    if (id === 10417) continue;
    add(sec(s), 'rafael.dias', '203.0.113.58', 'GET', '/api/pedidos/' + id, id > 10430 ? 404 : 200, id > 10430 ? 41 : 1500 + ((id * 53) % 500));
    s += 2;
    if (id === 10409) { add(sec(s), 'marcos.reis', '192.0.2.140', 'GET', '/api/pedidos', 200, 1118); s += 1; }
    if (id === 10421) { add(sec(s), 'paula.nunes', '198.51.100.90', 'POST', '/api/carrinho', 201, 233); s += 1; }
  }
  add(sec(1300), 'rafael.dias', '203.0.113.58', 'GET', '/api/enderecos/3375', 404, 41);
  add(sec(1302), 'rafael.dias', '203.0.113.58', 'GET', '/api/enderecos/3376', 404, 41);
  add(sec(1304), 'rafael.dias', '203.0.113.58', 'GET', '/api/enderecos/3377', 404, 41);
  add(sec(1500), 'vera.campos', '192.0.2.18', 'GET', '/api/pedidos/10406', 200, 1544);
  const LOG = L.join('\n') + '\n';

  const PEDIDOS_JS = [
    "// rotas/pedidos.js - detalhe de um pedido do cliente logado",
    "const router = require('express').Router();",
    "const db = require('../db');",
    "const { autenticado } = require('../auth');",
    "",
    "// GET /api/pedidos/:id",
    "router.get('/api/pedidos/:id', autenticado, async (req, res) => {",
    "  const pedido = await db.umaLinha(",
    "    'SELECT id, cliente_id, itens, endereco, total FROM pedidos WHERE id = $1',",
    "    [req.params.id]",
    "  );",
    "  if (!pedido) return res.status(404).json({ erro: 'pedido não encontrado' });",
    "  res.json(pedido);",
    "});",
    "",
    "module.exports = router;",
    ""
  ].join('\n');
  const ENDERECOS_JS = [
    "// rotas/enderecos.js - endereço de entrega do cliente logado",
    "const router = require('express').Router();",
    "const db = require('../db');",
    "const { autenticado } = require('../auth');",
    "",
    "// GET /api/enderecos/:id",
    "router.get('/api/enderecos/:id', autenticado, async (req, res) => {",
    "  const end = await db.umaLinha(",
    "    'SELECT id, rua, numero, cep FROM enderecos WHERE id = $1 AND cliente_id = $2',",
    "    [req.params.id, req.usuario.id]",
    "  );",
    "  // 404 também quando o endereço é de outro cliente: não revela que ele existe",
    "  if (!end) return res.status(404).json({ erro: 'endereço não encontrado' });",
    "  res.json(end);",
    "});",
    "",
    "module.exports = router;",
    ""
  ].join('\n');

  window.LABS = window.LABS || [];
  window.LABS.push({
    id: 'web-idor', mod: 'web', n: 3, ic: 'users',
    title: 'IDOR: o cliente que lia pedidos alheios',
    lede: 'Uma cliente ligou para o suporte: alguém sabia o endereço e os itens do pedido dela. A API da loja exige login, então não foi um invasor anônimo. Leia o log da API, descubra qual cliente logado leu pedidos de outros, quantos foram, e encontre no código a checagem que falta.',
    min: 20, lvl: 'Intermediário',
    cmds: ['head -n 12', "awk '{print $2}'", 'sort | uniq -c | sort -rn', 'grep', 'grep -c', 'cat', 'grep -n', 'submit'],
    cfg: {
      user: 'ana', host: 'api-loja', sudo: false,
      users: { ana: { uid: 1000, groups: ['ana', 'adm', 'devs'], home: '/home/ana' }, lojaapi: { uid: 998, groups: ['lojaapi'], home: '/srv/loja-api' } },
      dirs: { '/var/log/loja-api': { owner: 'lojaapi', group: 'adm', mode: '750' }, '/srv/loja-api': { owner: 'lojaapi', group: 'devs', mode: '755' }, '/srv/loja-api/rotas': { owner: 'lojaapi', group: 'devs', mode: '755' }, '/srv/loja-api/dados': { owner: 'lojaapi', group: 'devs', mode: '750' } },
      files: {
        '/var/log/loja-api/acesso.log': { c: LOG, owner: 'lojaapi', group: 'adm', mode: '640', mt: 'Dec 10 14:25' },
        '/srv/loja-api/rotas/pedidos.js': { c: PEDIDOS_JS, owner: 'lojaapi', group: 'devs', mt: 'Nov 18 16:40' },
        '/srv/loja-api/rotas/enderecos.js': { c: ENDERECOS_JS, owner: 'lojaapi', group: 'devs', mt: 'Nov 25 11:02' },
        '/srv/loja-api/dados/pedidos.csv': { c: PED.join('\n') + '\n', owner: 'lojaapi', group: 'devs', mode: '640', mt: 'Dec 10 14:00' },
        '/home/ana/chamado.txt': 'Chamado 9188 - cliente viu dados de pedido vazados\nCliente: Carla Mendes (pedido 10404)\n\nAlguém mandou mensagem à cliente citando o endereço e os itens do pedido 10404.\nA API exige login (token de sessão). Log: /var/log/loja-api/acesso.log\nCódigo da API: /srv/loja-api/rotas/   Extrato dos pedidos: /srv/loja-api/dados/pedidos.csv\n'
      }
    },
    tasks: [
      { t: 'O log da API', sol: 'head -n 12 /var/log/loja-api/acesso.log',
        d: 'Diferente do log do nginx, este é o log da <b>própria aplicação</b>, e por isso sabe <b>quem</b> estava logado. Cada linha traz campos <code>nome=valor</code>: data, <code>usuario</code>, <code>ip</code>, <code>metodo</code>, <code>rota</code>, <code>status</code> e <code>bytes</code>. Repare que os pedidos têm <b>números sequenciais</b> na rota (<code>/api/pedidos/10404</code>): quem vê o próprio número consegue imaginar o do vizinho. Veja o começo: <code>head -n 12 /var/log/loja-api/acesso.log</code>.',
        hint: 'head -n 12 /var/log/loja-api/acesso.log',
        ok: c => c.ok && /^head\b/.test(c.line) && /acesso\.log/.test(c.line) && /usuario=carla\.mendes/.test(c.out) },
      { t: 'Quem fez mais pedidos à API', sol: "awk '{print $2}' /var/log/loja-api/acesso.log | sort | uniq -c | sort -rn",
        d: 'Os campos são separados por espaço, então o usuário é a 2ª coluna. Conte as requisições de cada um, do maior para o menor: <code>awk \'{print $2}\' /var/log/loja-api/acesso.log | sort | uniq -c | sort -rn</code>. Um cliente comum abre o perfil, a lista dos próprios pedidos e um ou dois detalhes. Fique de olho em quem foge muito disso.',
        hint: "awk '{print $2}' /var/log/loja-api/acesso.log | sort | uniq -c | sort -rn",
        ok: c => c.ok && /uniq\s+-c/.test(c.line) && /^\s*38 usuario=rafael\.dias$/m.test(c.out) },
      { t: 'Qual usuário?', sol: 'submit CV{rafael.dias}', flag: true, ans: true,
        d: 'Qual é o nome do usuário que fez muito mais requisições que os outros? Responda só o nome, sem o <code>usuario=</code>: <code>submit CV{nome}</code>.',
        hint: 'É o primeiro da lista ordenada.',
        ok: c => ['rafael.dias', 'usuario=rafael.dias'].includes(norm(c.flag)) },
      { t: 'O padrão da enumeração', sol: "grep usuario=rafael.dias /var/log/loja-api/acesso.log | awk '{print $1, $5, $6}'",
        d: 'Veja só as requisições dele, com a data (<code>$1</code>), a rota (<code>$5</code>) e o status (<code>$6</code>): <code>grep usuario=rafael.dias /var/log/loja-api/acesso.log | awk \'{print $1, $5, $6}\'</code>. Os números sobem de um em um, a cada 2 segundos: é um script percorrendo os IDs, a <b>enumeração</b>. Os 404 no fim são números que ainda não existem. Esse é o retrato de um <b>IDOR</b> (<i>Insecure Direct Object Reference</i>): a aplicação usa o ID que veio na URL para buscar o registro e não confere se ele pertence a quem pediu.',
        hint: "grep usuario=rafael.dias /var/log/loja-api/acesso.log | awk '{print $1, $5, $6}'",
        ok: c => c.ok && /\bawk\b/.test(c.line) && /rafael\.dias/.test(c.line) && /rota=\/api\/pedidos\/10430 status=200/.test(c.out) && /rota=\/api\/pedidos\/10433 status=404/.test(c.out) },
      { t: 'Quais pedidos são dele de verdade', sol: 'grep rafael.dias /srv/loja-api/dados/pedidos.csv',
        d: 'Para separar o acesso legítimo do indevido, compare com o <b>dono</b> de cada pedido. O extrato do banco está em <code>/srv/loja-api/dados/pedidos.csv</code>, com os campos separados por ponto e vírgula. Veja quais são do rafael.dias: <code>grep rafael.dias /srv/loja-api/dados/pedidos.csv</code>.',
        hint: 'grep rafael.dias /srv/loja-api/dados/pedidos.csv',
        ok: c => c.ok && /pedidos\.csv/.test(c.line) && /10417;rafael\.dias/.test(c.out) && /10423;rafael\.dias/.test(c.out) },
      { t: 'Quantos detalhes de pedido ele leu', sol: 'grep usuario=rafael.dias /var/log/loja-api/acesso.log | grep rota=/api/pedidos/ | grep -c status=200',
        d: 'Agora conte quantos <b>detalhes de pedido</b> ele conseguiu abrir. Encadeie filtros: só as linhas dele, só as rotas de detalhe (com a barra depois de <code>pedidos</code>, para não contar a lista <code>/api/pedidos</code>) e conte as que deram 200: <code>grep usuario=rafael.dias /var/log/loja-api/acesso.log | grep rota=/api/pedidos/ | grep -c status=200</code>.',
        hint: 'grep usuario=rafael.dias /var/log/loja-api/acesso.log | grep rota=/api/pedidos/ | grep -c status=200',
        ok: c => c.ok && /grep\s+-\w*c/.test(c.line) && c.out.trim() === '30' },
      { t: 'Quantos eram de outros clientes?', sol: 'submit CV{28}', flag: true, ans: true,
        d: 'Desses detalhes abertos com sucesso, quantos eram de <b>outros</b> clientes? Desconte os pedidos que são dele, que você viu no extrato. Responda: <code>submit CV{número}</code>. Esse número vai para o relatório e para a avaliação da LGPD: cada pedido traz nome, endereço e itens comprados de um cliente (e um mesmo cliente pode ter vários pedidos, então confira também quantas pessoas foram afetadas no extrato).',
        hint: 'O total com status 200 menos os 2 pedidos que pertencem a ele.',
        ok: c => norm(c.flag) === '28' },
      { t: 'Revisar o código das rotas', sol: "grep -n 'WHERE' /srv/loja-api/rotas/pedidos.js /srv/loja-api/rotas/enderecos.js",
        d: 'Ele tentou o mesmo com <code>/api/enderecos/</code> e recebeu 404. Por quê? Compare a consulta ao banco das duas rotas: <code>grep -n \'WHERE\' /srv/loja-api/rotas/*.js</code> (se quiser o arquivo inteiro, use <code>cat</code>). Repare que as <b>duas</b> usam <b>consulta parametrizada</b> (o <code>$1</code> e a lista de valores ao lado): o ID é enviado ao banco como dado, nunca colado no texto do SQL, então não há SQL injection. Mas estar livre de injeção não é ter <b>controle de acesso</b>: uma das rotas busca o registro só pelo ID.',
        hint: "grep -n 'WHERE' /srv/loja-api/rotas/*.js",
        ok: c => c.ok && /\bgrep\b/.test(c.line) && /pedidos\.js:\d+:.*WHERE id = \$1'/.test(c.out) && /enderecos\.js:\d+:.*cliente_id = \$2/.test(c.out) },
      { t: 'Onde falta a checagem do dono?', sol: 'submit CV{pedidos.js}', flag: true, ans: true,
        d: 'Qual arquivo busca o registro sem conferir o <code>cliente_id</code> do usuário logado? Responda com o nome do arquivo: <code>submit CV{arquivo}</code>. A correção é copiar o padrão da outra rota: <code>WHERE id = $1 AND cliente_id = $2</code>, com <code>req.usuario.id</code> (que vem do token de sessão, nunca de um parâmetro que o cliente controla), e responder <b>404</b> quando o pedido é de outro, para não confirmar que ele existe.',
        hint: 'É o arquivo cujo WHERE só tem o id.',
        ok: c => ['pedidos.js', 'rotas/pedidos.js', '/srv/loja-api/rotas/pedidos.js'].includes(norm(c.flag)) },
      { t: 'Enviar a flag', sol: 'submit CV{A01}', flag: true,
        d: 'O IDOR é o exemplo clássico da categoria que lidera o OWASP Top 10 2021, <i>Broken Access Control</i>: o usuário está autenticado (sabemos quem ele é), mas a aplicação não confere o que ele <b>pode</b> acessar. Qual é o código dessa categoria? Envie: <code>submit CV{Axx}</code>.',
        hint: 'É a primeira categoria da lista de 2021.',
        ok: c => ['a01', 'a01:2021', 'a01-broken access control', 'a01 broken access control'].includes(norm(c.flag)) }
    ],
    end: 'Seu laudo: o cliente <b>rafael.dias</b>, logado com a própria conta a partir de 203.0.113.58, percorreu os pedidos de 10401 a 10433 com um script, um a cada 2 segundos, e abriu <b>28 pedidos de outros clientes</b> (nome, endereço e itens), que pertencem a <b>8 clientes</b> diferentes (o extrato mostra que cada um tem vários pedidos). A causa é um <b>IDOR</b> na rota <code>/api/pedidos/:id</code>: a consulta é parametrizada (sem SQL injection), mas busca só pelo ID, sem <code>AND cliente_id = $2</code>. A rota de endereços faz a checagem certa, e por isso as tentativas nela deram 404. Categoria <b>A01: Broken Access Control</b>. Correção: filtrar pelo dono em <b>toda</b> rota que recebe um ID, com o usuário vindo da sessão; responder 404 para registros alheios; ter um teste automatizado que tenta ler o pedido de outro usuário. IDs aleatórios (UUID) dificultam a enumeração, mas não substituem a checagem. Detecção: alertar quando um usuário lê muitos IDs diferentes em pouco tempo. E, como houve acesso a dados pessoais de 8 clientes (em 28 pedidos), o caso vai para o encarregado de dados avaliar a comunicação à ANPD.'
  });
})();
