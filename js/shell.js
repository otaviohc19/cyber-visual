/* Cyber Visual — js/shell.js
   Terminal Linux simulado para os laboratórios (aba Labs). Não executa nada de verdade:
   mantém na memória um sistema de arquivos, usuários, permissões, processos e conexões,
   definidos por cada lab (data/labs/<id>.js), e imita os comandos mais usados em segurança.
   As mensagens de erro ficam em inglês, como num Linux real; a explicação em português fica na missão.
   Sem DOM: o mesmo código roda no navegador (js/labs.js) e no validador (scripts/validate.mjs).

   new CVShell(cfg).exec(linha) → { line, argv: [[...], ...], out, err, code }
   Suporta: pipes (|), ; e &&, aspas, curingas (* ?), 2>/dev/null e sudo. */
(function (G) {
  'use strict';
  const DIR_A = '\u0001', DIR_B = '\u0002'; /* marcam nomes de pasta (o terminal pinta de azul) */
  const strip = s => s.replace(/[\u0001\u0002]/g, '');
  const pad = (s, n, left) => { s = String(s); return s.length >= n ? s : left ? ' '.repeat(n - s.length) + s : s + ' '.repeat(n - s.length); };
  const globRe = g => new RegExp('^' + g.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.') + '$');
  const DATE = 'Dec  3 09:14';
  const MON = 'JanFebMarAprMayJunJulAugSepOctNovDec';
  const mtNum = s => { const m = /^(\w{3})\s+(\d+)\s+(\d+):(\d+)/.exec(s || ''); return m ? ((MON.indexOf(m[1]) / 3) * 31 + +m[2]) * 1440 + +m[3] * 60 + +m[4] : 0; };
  /* SHA-256 em JavaScript puro (síncrono), sobre o texto em UTF-8. */
  function sha256(str) {
    const K = [], H = [];
    const isP = n => { for (let f = 2; f * f <= n; f++) if (n % f === 0) return false; return true; };
    for (let n = 2, k = 0; k < 64; n++) if (isP(n)) { if (k < 8) H[k] = (Math.pow(n, 1 / 2) * 2 ** 32) | 0; K[k++] = (Math.pow(n, 1 / 3) * 2 ** 32) | 0; }
    const b = Array.from(new TextEncoder().encode(str)), L = b.length * 8;
    b.push(0x80); while (b.length % 64 !== 56) b.push(0);
    for (let i = 7; i >= 0; i--) b.push(i > 3 ? 0 : (L >>> (i * 8)) & 255);
    const r = (x, n) => (x >>> n) | (x << (32 - n));
    for (let o = 0; o < b.length; o += 64) {
      const w = [];
      for (let i = 0; i < 16; i++) w[i] = (b[o + i * 4] << 24) | (b[o + i * 4 + 1] << 16) | (b[o + i * 4 + 2] << 8) | b[o + i * 4 + 3];
      for (let i = 16; i < 64; i++) { const s0 = r(w[i - 15], 7) ^ r(w[i - 15], 18) ^ (w[i - 15] >>> 3), s1 = r(w[i - 2], 17) ^ r(w[i - 2], 19) ^ (w[i - 2] >>> 10); w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0; }
      let [a, bb, c, d, e, f, g, h] = H;
      for (let i = 0; i < 64; i++) {
        const t1 = (h + (r(e, 6) ^ r(e, 11) ^ r(e, 25)) + ((e & f) ^ (~e & g)) + K[i] + w[i]) | 0, t2 = ((r(a, 2) ^ r(a, 13) ^ r(a, 22)) + ((a & bb) ^ (a & c) ^ (bb & c))) | 0;
        h = g; g = f; f = e; e = (d + t1) | 0; d = c; c = bb; bb = a; a = (t1 + t2) | 0;
      }
      [a, bb, c, d, e, f, g, h].forEach((v, i) => { H[i] = (H[i] + v) | 0; });
    }
    return H.map(v => (v >>> 0).toString(16).padStart(8, '0')).join('');
  }

  const HELP = {
    pwd: 'mostra a pasta atual', ls: 'lista arquivos (-l detalhes, -a ocultos)', cd: 'entra numa pasta (cd .. volta, cd ~ vai para a home)',
    cat: 'mostra o conteúdo de um arquivo', less: 'igual ao cat aqui', head: 'primeiras linhas (-n N)', tail: 'últimas linhas (-n N)',
    wc: 'conta linhas (-l), palavras (-w) e bytes (-c)', grep: 'filtra linhas que contêm um padrão (-i, -v, -c, -n, -o, -E, -r)',
    find: 'procura arquivos (-name, -type, -perm, -user)', sort: 'ordena linhas (-n numérico, -r invertido)', uniq: 'junta linhas repetidas seguidas (-c conta)',
    cut: 'recorta colunas (-d separador -f campo)', awk: "imprime colunas: awk '{print $1}'", echo: 'escreve um texto', whoami: 'mostra o usuário atual',
    id: 'mostra usuário, grupos e IDs', hostname: 'nome da máquina', uname: 'sistema (-a tudo)', date: 'data e hora', history: 'comandos digitados',
    chmod: 'muda permissões (755, u+x, o-w)', chown: 'muda o dono (precisa de root)', sudo: 'roda um comando como root (sudo -l mostra o que pode)',
    rm: 'apaga arquivos (-r pastas, -f sem perguntar)', touch: 'cria um arquivo vazio', mkdir: 'cria uma pasta', ps: 'lista processos (ps aux)',
    kill: 'encerra um processo (kill -9 PID)', ss: 'conexões e portas (ss -tulpn)', netstat: 'conexões e portas (netstat -tulpn)', crontab: 'tarefas agendadas do usuário (crontab -l)',
    last: 'últimos logins', sha256sum: 'calcula o hash SHA-256 de um arquivo', base64: 'codifica em Base64 (-d decodifica); Base64 não é criptografia', file: 'diz o tipo de um arquivo', xxd: 'mostra bytes em hexadecimal (-p só o hex; -r -p converte hex de volta para texto)', strings: 'mostra o texto legível de um arquivo',
    sed: "troca ou apaga linhas: sed 's/velho/novo/' ou sed '/padrão/d' (-i grava no arquivo)", ufw: 'firewall do Ubuntu (status, insert 1 deny from IP, delete N)',
    passwd: 'senhas (-l trava a conta, -S mostra o estado)', usermod: 'altera um usuário (-L trava a senha, --expiredate 1 expira a conta)', userdel: 'apaga um usuário (-f força)', systemctl: 'serviços (status, stop, disable --now, list-unit-files)', sshd: 'servidor SSH (sshd -t testa a configuração)', su: 'troca de usuário (aqui, use sudo antes de cada comando)', man: 'ajuda de um comando', clear: 'limpa a tela', help: 'lista os comandos'
  };

  function Shell(cfg) {
    this.cfg = cfg;
    this.user = cfg.user || 'ana';
    this.host = cfg.host || 'srv';
    this.users = Object.assign({ root: { uid: 0, groups: ['root'], home: '/root' } }, cfg.users || {});
    this.root = this.mk('d', 0o755, 'root', 'root');
    this.hist = [];
    this.procs = (cfg.procs || []).map(p => Object.assign({ tty: '?', stat: 'S', start: '08:00', time: '0:00', vsz: 10240, rss: 4096 }, p));
    this.socks = (cfg.socks || []).slice();
    ['/bin', '/etc', '/home', '/opt', '/root', '/tmp', '/usr', '/usr/bin', '/var', '/var/log', '/var/tmp'].forEach(d => this.mkdirp(d, 'root'));
    this.node('/root').mode = 0o700;
    this.node('/tmp').mode = 0o1777; this.node('/var/tmp').mode = 0o1777;
    Object.entries(this.users).forEach(([n, u]) => { if (n !== 'root' && u.home && !this.node(u.home)) { this.mkdirp(u.home, n); this.node(u.home).mode = 0o750; } });
    Object.entries(cfg.dirs || {}).forEach(([p, o]) => { this.mkdirp(p, o.owner || 'root'); Object.assign(this.node(p), this.perm(o)); });
    Object.entries(cfg.files || {}).forEach(([p, f]) => this.addFile(p, f));
    /* {{sha256:/caminho}} no conteúdo de um arquivo vira o hash real de outro (listas de IOCs). */
    const fix = n => { if (n.t === 'd') Object.values(n.ch).forEach(fix); else if (n.c.includes('{{sha256:')) n.c = n.c.replace(/\{\{sha256:([^}]+)\}\}/g, (m, p) => { const x = this.node(p); return x ? sha256(x.c) : m; }); };
    fix(this.root);
    this.cwd = cfg.cwd || this.users[this.user].home;
    /* extensões (ex.: js/netcap.js) preparam o próprio estado; os comandos delas ficam em Shell.prototype.c_<nome>
       e só existem nesta máquina se a extensão os puser em this.cmds (nome → ajuda, usado também pelo Tab) */
    Shell.plugins.forEach(f => f.call(this, cfg));
  }
  const P = Shell.prototype;

  /* ---------- sistema de arquivos ---------- */
  P.mk = function (t, mode, owner, group) { return { t, mode, owner, group: group || owner, ch: t === 'd' ? {} : null, c: '', mt: DATE }; };
  P.perm = function (o) {
    const r = {};
    if (o.mode != null) r.mode = typeof o.mode === 'string' ? parseInt(o.mode, 8) : o.mode;
    if (o.owner) r.owner = o.owner;
    if (o.group || o.owner) r.group = o.group || o.owner;
    if (o.mt) r.mt = o.mt;
    if (o.size != null) r.sz = o.size; /* tamanho em bytes mostrado pelo ls (ex.: binários cujo conteúdo é só um resumo) */
    return r;
  };
  P.split = function (p) { return p.split('/').filter(Boolean); };
  P.mkdirp = function (p, owner) {
    let n = this.root;
    for (const s of this.split(p)) { if (!n.ch[s]) n.ch[s] = this.mk('d', 0o755, owner, owner); n = n.ch[s]; }
    return n;
  };
  P.addFile = function (p, f) {
    if (typeof f === 'string') f = { c: f };
    const parts = this.split(p), name = parts.pop();
    const dir = this.mkdirp('/' + parts.join('/'), f.owner || 'root');
    const owner = f.owner || (p.startsWith('/home/') ? parts[1] : 'root');
    const n = this.mk('f', 0o644, owner, f.group || owner);
    Object.assign(n, this.perm(f));
    n.c = (f.c || '').replace(/^\n/, '');
    dir.ch[name] = n;
  };
  /* Caminho absoluto e normalizado (resolve ~, ., ..). */
  P.abs = function (p) {
    if (p === '~' || p.startsWith('~/')) p = this.users[this.user].home + p.slice(1);
    const full = p.startsWith('/') ? p : this.cwd + '/' + p;
    const out = [];
    for (const s of full.split('/')) { if (!s || s === '.') continue; if (s === '..') out.pop(); else out.push(s); }
    return '/' + out.join('/');
  };
  P.node = function (p) {
    let n = this.root;
    for (const s of this.split(this.abs(p))) { if (!n || n.t !== 'd') return null; n = n.ch[s]; }
    return n || null;
  };
  P.exists = function (p) { return !!this.node(p); };
  P.parent = function (p) { const a = this.abs(p); return this.node(a.slice(0, a.lastIndexOf('/')) || '/'); };
  P.base = function (p) { const a = this.abs(p); return a.slice(a.lastIndexOf('/') + 1); };
  /* Permissão do usuário efetivo: bit 4 = ler, 2 = escrever, 1 = executar/entrar. */
  P.can = function (n, bit) {
    if (this.euid === 'root') return true;
    const u = this.users[this.euid] || { groups: [] };
    if (n.owner === this.euid) return !!((n.mode >> 6) & bit);
    if ((u.groups || []).includes(n.group)) return !!((n.mode >> 3) & bit);
    return !!(n.mode & bit);
  };
  /* Acha o nó conferindo a permissão de entrar (x) em cada pasta do caminho. */
  P.walk = function (p) {
    let n = this.root;
    const parts = this.split(this.abs(p));
    for (let i = 0; i < parts.length; i++) {
      if (n.t !== 'd') return { err: 'Not a directory' };
      if (!this.can(n, 1)) return { err: 'Permission denied' };
      n = n.ch[parts[i]];
      if (!n) return { err: 'No such file or directory' };
    }
    return { n };
  };
  P.modeStr = function (n) {
    const m = n.mode, b = (v, ch) => (m & v ? ch : '-');
    let s = (n.t === 'd' ? 'd' : '-') + b(0o400, 'r') + b(0o200, 'w') + (m & 0o4000 ? (m & 0o100 ? 's' : 'S') : b(0o100, 'x')) +
      b(0o40, 'r') + b(0o20, 'w') + (m & 0o2000 ? (m & 0o10 ? 's' : 'S') : b(0o10, 'x')) +
      b(0o4, 'r') + b(0o2, 'w') + (m & 0o1000 ? (m & 0o1 ? 't' : 'T') : b(0o1, 'x'));
    return s;
  };
  P.size = function (n) { return n.t === 'd' ? 4096 : n.sz != null ? n.sz : new TextEncoder().encode(n.c).length; };
  /* Nome curto do processo (o "comm" do kernel), como ps e ss mostram: '-bash' → bash, 'sshd: ana@pts/0' → sshd. */
  const comm = p => p.comm || p.cmd.split(' ')[0].split('/').pop().replace(/^-/, '').replace(/:$/, '');
  /* Tempo de CPU no formato do ps -ef (HH:MM:SS), a partir do formato do ps aux (M:SS). */
  const hms = t => { const [m, s] = String(t).split(':').map(Number); return [m / 60 | 0, m % 60, s || 0].map(v => String(v).padStart(2, '0')).join(':'); };

  /* ---------- linha de comando ---------- */
  /* Separa em comandos: [{ op: ';'|'&&'|'|', words: [{ v, q }], redir }]. */
  P.parse = function (line) {
    const cmds = []; let words = [], w = null, q = false, i = 0, redir = {};
    const push = () => { if (w !== null) { words.push({ v: w, q }); w = null; q = false; } };
    const end = op => { push(); cmds.push({ words, redir, op }); words = []; redir = {}; };
    while (i < line.length) {
      const ch = line[i];
      if (ch === "'") { const j = line.indexOf("'", i + 1); if (j < 0) throw new Error('unexpected EOF while looking for matching `\''); w = (w || '') + line.slice(i + 1, j); q = true; i = j + 1; continue; }
      if (ch === '"') {
        let j = i + 1, s = '';
        while (j < line.length && line[j] !== '"') { if (line[j] === '\\' && j + 1 < line.length) { s += line[j + 1]; j += 2; } else s += line[j++]; }
        if (j >= line.length) throw new Error('unexpected EOF while looking for matching `"\'');
        w = (w || '') + s; q = true; i = j + 1; continue;
      }
      if (ch === '\\' && i + 1 < line.length) { w = (w || '') + line[i + 1]; i += 2; continue; }
      if (/\s/.test(ch)) { push(); i++; continue; }
      if (ch === '|' && line[i + 1] !== '|') { end('|'); i++; continue; }
      if (ch === ';') { end(';'); i++; continue; }
      if (ch === '&' && line[i + 1] === '&') { end('&&'); i += 2; continue; }
      if ((ch === '2' && line[i + 1] === '>' && w === null) || ch === '>') {
        push();
        const fd2 = ch === '2'; i += fd2 ? 2 : 1;
        const app = line[i] === '>'; if (app) i++;
        while (line[i] === ' ') i++;
        let t = ''; while (i < line.length && !/[\s|;&]/.test(line[i])) t += line[i++];
        if (fd2) redir.err = t; else { redir.out = t; redir.app = app; }
        continue;
      }
      w = (w || '') + ch; i++;
    }
    end(null);
    return cmds.filter(c => c.words.length || c.redir.out || c.redir.err);
  };
  /* Expande o til e os curingas sem aspas (ex.: ~/revisao/*.http, /var/log/*.log). Como no bash, o ~ ou ~/ no
     começo de uma palavra sem aspas vira a home antes do curinga, e o programa recebe o caminho já expandido. */
  P.expand = function (words) {
    const out = [], home = (this.users[this.user] || {}).home;
    for (const w0 of words) {
      const q = w0.q, v = !q && home ? w0.v.replace(/^~(?=\/|$)/, home) : w0.v;
      if (q || !/[*?]/.test(v)) { out.push(v); continue; }
      const a = v.startsWith('/') ? '' : null;
      const slash = v.lastIndexOf('/'), dirPart = slash >= 0 ? v.slice(0, slash) || '/' : '.', pat = v.slice(slash + 1);
      const d = this.node(dirPart);
      if (!d || d.t !== 'd' || /[*?]/.test(dirPart)) { out.push(v); continue; }
      const re = globRe(pat);
      const m = Object.keys(d.ch).filter(n => re.test(n) && (pat.startsWith('.') || !n.startsWith('.'))).sort();
      if (!m.length) { out.push(v); continue; }
      m.forEach(n => out.push(slash >= 0 ? (dirPart === '/' ? '/' : dirPart + '/') + n : n));
      void a;
    }
    return out;
  };

  P.prompt = function () {
    const h = this.users[this.user].home;
    const d = this.cwd === h ? '~' : this.cwd.startsWith(h + '/') ? '~' + this.cwd.slice(h.length) : this.cwd;
    return `${this.user}@${this.host}:${d}$`;
  };

  P.exec = function (line) {
    const res = { line: line.trim().replace(/\s+/g, ' '), argv: [], out: '', err: '', code: 0 };
    if (!res.line) return res;
    this.hist.push(line.trim());
    let cmds;
    try { cmds = this.parse(line); } catch (e) { res.err = 'bash: ' + e.message; res.code = 2; return res; }
    let outs = [], errs = [], stdin = null, last = 0, skip = false;
    for (let k = 0; k < cmds.length; k++) {
      const c = cmds[k], prevOp = k ? cmds[k - 1].op : null;
      if (prevOp === '&&' && last !== 0) skip = true;
      if (prevOp === ';' || prevOp === null) skip = false;
      if (skip) { if (c.op !== '|') stdin = null; continue; }
      const argv = this.expand(c.words);
      res.argv.push(argv);
      const tty = c.op !== '|';
      let r;
      /* > e >>: só nas máquinas cuja extensão define this.redirect (ex.: js/forense.js) */
      if (c.redir.out) r = (this.redirect && this.redirect(argv, stdin, tty, c.redir)) || { o: '', e: 'bash: redirecionar a saída para arquivo (>) não é suportado neste simulador.', c: 1 };
      else r = this.run(argv, stdin, tty);
      if (c.redir.err !== '/dev/null' && r.e) errs.push(r.e);
      last = r.c;
      if (r.clear) res.clear = true;
      if (r.wire) res.wire = r.wire; /* wireshark: abre o visualizador de pacotes (js/netcap.js e js/pktview.js) */
      if (c.op === '|') stdin = strip(r.o || '');
      else { if (r.o) outs.push(r.o); stdin = null; }
    }
    res.out = outs.join('\n'); res.err = errs.join('\n'); res.code = last;
    return res;
  };

  /* ---------- comandos ---------- */
  P.run = function (argv, stdin, tty) {
    let [cmd, ...a] = argv;
    if (!cmd) return { o: '', c: 0 };
    this.euid = this.user;
    if (cmd === 'sudo') {
      /* cfg.sudo: true = pode tudo (ALL); lista = só esses comandos, sem senha (NOPASSWD). */
      const lim = Array.isArray(this.cfg.sudo) ? this.cfg.sudo : null;
      if (a[0] === '-l') return { o: this.cfg.sudo ? `Matching Defaults entries for ${this.user} on ${this.host}:\n    env_reset, secure_path=/usr/local/sbin\\:/usr/local/bin\\:/usr/sbin\\:/usr/bin\\:/sbin\\:/bin\n\nUser ${this.user} may run the following commands on ${this.host}:\n    ` + (lim ? `(root) NOPASSWD: ${lim.join(', ')}` : '(ALL : ALL) ALL') : `Sorry, user ${this.user} may not run sudo on ${this.host}.`, c: this.cfg.sudo ? 0 : 1 };
      if (lim && a.length && !/^-/.test(a[0]) && !lim.some(x => x === a[0] || x.split('/').pop() === a[0] && !a[0].includes('/'))) return { e: `Sorry, user ${this.user} is not allowed to execute '${a.join(' ')}' as root on ${this.host}.`, c: 1 };
      if (lim && a.length && lim.includes(a[0]) && !this['c_' + a[0].split('/').pop()]) return { e: `sudo: este simulador não executa scripts. Num pentest, o achado é registrado com a evidência (sudo -l e ls -l), sem precisar rodar.`, c: 1 };
      if (!a.length) return { e: 'usage: sudo command', c: 1 };
      if (a[0] === '-i' || a[0] === '-s') return this.c_su();
      if (!this.cfg.sudo) return { e: `${this.user} is not in the sudoers file.  This incident will be reported.`, c: 1 };
      this.euid = 'root'; [cmd, ...a] = a;
    }
    const f = this['c_' + cmd];
    if (cmd === 'll') return this.c_ls(['-l'].concat(a), stdin, tty);
    if (cmd === 'more') return this.c_cat(a, stdin, tty);
    if (!f || !(HELP[cmd] || (this.cmds && this.cmds[cmd]))) return { e: `${cmd}: command not found`, c: 127 };
    try { return f.call(this, a, stdin, tty); } catch (e) { return { e: cmd + ': ' + e.message, c: 1 }; }
  };
  /* Separa opções curtas (-la → l, a) dos argumentos. */
  const opts = (a, withVal) => {
    const o = {}, rest = []; withVal = withVal || '';
    for (let i = 0; i < a.length; i++) {
      const x = a[i];
      if (/^-\d+$/.test(x)) { o.n = x.slice(1); continue; }
      if (x.startsWith('--') && x.length > 2) { o[x.slice(2)] = true; continue; }
      if (x.startsWith('-') && x.length > 1) {
        for (let j = 1; j < x.length; j++) {
          const ch = x[j];
          if (withVal.includes(ch)) { o[ch] = x.slice(j + 1) || a[++i]; break; }
          o[ch] = true;
        }
      } else rest.push(x);
    }
    return { o, rest };
  };
  /* Lê um arquivo conferindo existência e permissão. */
  P.read = function (cmd, p) {
    const w = this.walk(p);
    if (w.err) return { err: `${cmd}: ${p}: ${w.err}` };
    if (w.n.t === 'd') return { err: `${cmd}: ${p}: Is a directory` };
    if (!this.can(w.n, 4)) return { err: `${cmd}: ${p}: Permission denied` };
    return { c: w.n.c };
  };
  /* Junta a entrada: arquivos (com cabeçalho quando são vários) ou o que veio do pipe. */
  P.inputs = function (cmd, files, stdin) {
    if (!files.length) return { list: [{ name: null, c: stdin == null ? '' : stdin }], errs: [] };
    const list = [], errs = [];
    files.forEach(p => { const r = this.read(cmd, p); if (r.err) errs.push(r.err); else list.push({ name: p, c: r.c }); });
    return { list, errs };
  };
  const lines = s => (s === '' ? [] : s.replace(/\n$/, '').split('\n'));
  /* Regex básica do grep/sed (BRE) para JavaScript: \( \) \| \+ \? \{ \} são especiais; sem a barra, são literais. */
  /* Como no GNU grep: na BRE, $ só é âncora no fim do padrão (ou antes de \) e \|) e ^ só no começo (ou depois
     de \( e \|); em outro lugar são caracteres comuns ('$_GET' acha o texto $_GET). Colchetes ficam como estão. */
  const breAnchors = p => {
    let o = '';
    for (let i = 0; i < p.length; i++) {
      const c = p[i];
      if (c === '\\') { o += c + (p[i + 1] || ''); i++; continue; }
      if (c === '[') { let j = i + 1; if (p[j] === '^') j++; if (p[j] === ']') j++; while (j < p.length && p[j] !== ']') j++; o += p.slice(i, j + 1); i = j; continue; }
      if (c === '$' && !(i === p.length - 1 || /^\\[)|]/.test(p.slice(i + 1, i + 3)))) { o += '\\$'; continue; }
      if (c === '^' && !(i === 0 || /\\[(|]$/.test(p.slice(Math.max(0, i - 2), i)))) { o += '\\^'; continue; }
      o += c;
    }
    return o;
  };
  const bre = p => breAnchors(p).replace(/\\([|+?(){}])/g, '\u0000$1').replace(/([|+?(){}])/g, '\\$1').replace(/\u0000\\?/g, '');

  P.c_help = function () {
    const H = Object.assign({}, HELP, this.cmds);
    return { o: 'Comandos deste terminal simulado:\n' + Object.keys(H).map(k => '  ' + pad(k, 9) + H[k]).join('\n') + '\n\nDica: ↑ e ↓ repetem comandos; Tab completa nomes; | liga um comando no outro.', c: 0 };
  };
  P.c_man = function (a) {
    if (!a[0]) return { e: 'What manual page do you want?', c: 1 };
    const h = HELP[a[0]] || (this.cmds && this.cmds[a[0]]);
    return h ? { o: `${a[0]}: ${h}`, c: 0 } : { e: `No manual entry for ${a[0]}`, c: 16 };
  };
  P.c_clear = function () { return { o: '', c: 0, clear: true }; };
  P.c_pwd = function () { return { o: this.cwd, c: 0 }; };
  P.c_whoami = function () { return { o: this.euid, c: 0 }; };
  P.c_hostname = function () { return { o: this.host, c: 0 }; };
  P.c_date = function () { return { o: this.cfg.date || 'Thu Dec  3 09:14:07 -03 2026', c: 0 }; };
  P.c_uname = function (a) { return { o: a.includes('-a') ? `Linux ${this.host} 6.8.0-49-generic #49-Ubuntu SMP x86_64 GNU/Linux` : 'Linux', c: 0 }; };
  P.c_echo = function (a) { return { o: a.join(' '), c: 0 }; };
  P.c_history = function () { return { o: this.hist.map((h, i) => pad(i + 1, 5, true) + '  ' + h).join('\n'), c: 0 }; };
  P.c_id = function (a) {
    const n = a[0] || this.euid, u = this.users[n];
    if (!u) return { e: `id: '${n}': no such user`, c: 1 };
    const GID = Object.assign({ root: 0, adm: 4, sudo: 27, www: 33, 'www-data': 33, shadow: 42, users: 100 }, this.cfg.gids || {});
    const gid = g => GID[g] != null ? GID[g] : g === n ? u.uid : 100;
    const un = Object.keys(this.users).find(k => this.users[k].uid === u.uid) || n;
    return { o: `uid=${u.uid}(${un}) gid=${gid(u.groups[0])}(${u.groups[0]}) groups=` + u.groups.map(g => `${gid(g)}(${g})`).join(','), c: 0 };
  };

  P.c_cd = function (a) {
    const p = a[0] || '~', w = this.walk(p);
    if (w.err) return { e: `bash: cd: ${p}: ${w.err}`, c: 1 };
    if (w.n.t !== 'd') return { e: `bash: cd: ${p}: Not a directory`, c: 1 };
    if (!this.can(w.n, 1)) return { e: `bash: cd: ${p}: Permission denied`, c: 1 };
    this.cwd = this.abs(p);
    return { o: '', c: 0 };
  };

  P.c_ls = function (a, stdin, tty) {
    const { o, rest } = opts(a);
    const all = o.a, long = o.l, paths = rest.length ? rest : ['.'];
    const out = [], errs = []; let code = 0;
    const nm = (name, n) => (tty && n.t === 'd' ? DIR_A + name + DIR_B : name);
    /* Como no GNU ls, cada coluna do -l tem a largura do maior valor do bloco listado. */
    const links = n => (n.t === 'd' ? 2 + Object.values(n.ch).filter(x => x.t === 'd').length : 1);
    let W = [1, 1, 1, 1];
    const widths = ns => { W = [0, 0, 0, 0]; ns.forEach(n => [links(n), n.owner, n.group, sz(n)].forEach((v, i) => { W[i] = Math.max(W[i], String(v).length); })); };
    /* -h: tamanhos legíveis como no GNU ls (arredonda para cima: 48211904 -> 46M, 4096 -> 4.0K). */
    const hs = b => { if (!o.h || b < 1024) return b; let i = 0, v = b; while (v >= 1024 && i < 4) { v /= 1024; i++; } return (v < 10 ? (Math.ceil(v * 10) / 10).toFixed(1) : Math.ceil(v)) + 'KMGT'[i - 1]; };
    const sz = n => hs(this.size(n));
    const row = (name, n) => long
      ? `${this.modeStr(n)} ${pad(links(n), W[0], true)} ${pad(n.owner, W[1])} ${pad(n.group, W[2])} ${pad(sz(n), W[3], true)} ${n.mt} ${nm(name, n)}`
      : nm(name, n);
    const files = [], dirs = [];
    paths.forEach(p => {
      const w = this.walk(p);
      if (w.err) { errs.push(`ls: cannot access '${p}': ${w.err}`); code = 2; return; }
      (w.n.t === 'd' && !o.d ? dirs : files).push([p, w.n]);
    });
    widths(files.map(([, n]) => n));
    files.forEach(([p, n]) => out.push(row(p, n)));
    dirs.forEach(([p, n], k) => {
      if (!this.can(n, 4)) { errs.push(`ls: cannot open directory '${p}': Permission denied`); code = 2; return; }
      if (paths.length > 1) out.push((out.length ? '\n' : '') + p + ':');
      const key = s => s.replace(/^\.+/, '').toLowerCase();
      let names = Object.keys(n.ch).filter(x => all || !x.startsWith('.')).sort((x, y) => key(x) < key(y) ? -1 : key(x) > key(y) ? 1 : 0);
      const ent = names.map(x => [x, n.ch[x]]);
      if (o.t) ent.sort((x, y) => mtNum(y[1].mt) - mtNum(x[1].mt));
      if (o.r) ent.reverse();
      if (all) { ent.unshift(['..', this.node(this.abs(p) + '/..') || n]); ent.unshift(['.', n]); }
      if (long) { const t = ent.reduce((t, [, x]) => t + Math.ceil(this.size(x) / 4096) * 4, 0); out.push('total ' + (o.h ? hs(t * 1024) : t)); }
      widths(ent.map(([, m]) => m));
      if (long) ent.forEach(([x, m]) => out.push(row(x, m)));
      else if (ent.length) out.push(ent.map(([x, m]) => row(x, m)).join(tty ? '  ' : '\n'));
      void k;
    });
    return { o: out.join('\n'), e: errs.join('\n'), c: code };
  };

  P.c_cat = function (a, stdin) {
    const { list, errs } = this.inputs('cat', a.filter(x => x !== '-n'), stdin);
    let o = list.map(x => x.c.replace(/\n$/, '')).join('\n');
    if (a.includes('-n')) o = lines(o).map((l, i) => pad(i + 1, 6, true) + '\t' + l).join('\n');
    return { o, e: errs.join('\n'), c: errs.length ? 1 : 0 };
  };
  P.c_less = P.c_cat;
  P.headTail = function (cmd, a, stdin) {
    const { o, rest } = opts(a, 'n');
    const n = parseInt(o.n || 10, 10);
    if (isNaN(n)) return { e: `${cmd}: invalid number of lines: '${o.n}'`, c: 1 };
    const { list, errs } = this.inputs(cmd, rest, stdin);
    const out = list.map(x => {
      const L = lines(x.c), part = cmd === 'head' ? L.slice(0, n) : L.slice(Math.max(0, L.length - n));
      return (list.length > 1 ? `==> ${x.name} <==\n` : '') + part.join('\n');
    });
    return { o: out.join('\n\n'), e: errs.join('\n'), c: errs.length ? 1 : 0 };
  };
  P.c_head = function (a, s) { return this.headTail('head', a, s); };
  P.c_tail = function (a, s) { return this.headTail('tail', a, s); };
  P.c_wc = function (a, stdin) {
    const { o, rest } = opts(a);
    const { list, errs } = this.inputs('wc', rest, stdin);
    const any = o.l || o.w || o.c;
    const rows = list.map(x => {
      const v = [];
      if (!any || o.l) v.push((x.c.match(/\n/g) || []).length + (x.c && !x.c.endsWith('\n') ? 1 : 0));
      if (!any || o.w) v.push((x.c.match(/\S+/g) || []).length);
      if (!any || o.c) v.push(new TextEncoder().encode(x.c).length + (x.c && !x.c.endsWith('\n') ? 1 : 0));
      return (v.length === 1 && !x.name ? String(v[0]) : v.map(n => pad(n, any ? 1 : 7, true)).join(' ')) + (x.name ? ' ' + x.name : '');
    });
    return { o: rows.join('\n'), e: errs.join('\n'), c: errs.length ? 1 : 0 };
  };

  P.c_grep = function (a, stdin) {
    const { o, rest } = opts(a, 'efABC');
    if (o.color || o['color=auto']) void 0;
    const reEsc = x => x.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    let pat = o.e != null ? o.e : o.f != null ? null : rest.shift();
    if (o.f != null) {
      const r = o.f === '-' ? { c: stdin || '' } : this.read('grep', o.f);
      if (r.err) return { e: r.err, c: 2 };
      pat = lines(r.c).filter(Boolean).map(x => o.F ? reEsc(x) : x).join('|'); o.E = true;
    } else if (pat != null && o.F) { pat = reEsc(pat); o.E = true; }
    if (pat == null) return { e: 'Usage: grep [OPTION]... PATTERNS [FILE]...', c: 2 };
    if (!(o.E || o['extended-regexp'])) pat = bre(pat);
    let re;
    try { re = new RegExp(o.w ? '\\b(?:' + pat + ')\\b' : pat, (o.i ? 'i' : '') + 'g'); } catch (e) { return { e: 'grep: Invalid regular expression', c: 2 }; }
    let files = rest;
    const errs = [];
    if (o.r || o.R) {
      const seed = files.length ? files : ['.'];
      files = [];
      seed.forEach(p => this.walkTree(p, (path, n, err) => { if (err) errs.push(`grep: ${path}: ${err}`); else if (n.t === 'f') files.push(path); }));
    }
    const { list, errs: e2 } = this.inputs('grep', files, stdin);
    errs.push(...e2);
    const multi = list.length > 1 || o.r || o.R;
    const out = []; let hits = 0;
    list.forEach(x => {
      const L = lines(x.c); let cnt = 0, any = false;
      /* -A N / -B N / -C N: linhas de contexto depois/antes, com "--" entre blocos separados (como o GNU grep) */
      const nA = +(o.A || o.C || 0), nB = +(o.B || o.C || 0), ctx = (nA || nB) && !o.c && !o.l && !o.o;
      const show = new Map();
      L.forEach((l, i) => {
        re.lastIndex = 0;
        const m = re.test(l);
        if (m === !!o.v) return;
        cnt++; hits++; any = true;
        if (o.c || o.l) return;
        const pre = (multi ? x.name + ':' : '') + (o.n ? (i + 1) + ':' : '');
        if (ctx) { for (let k = Math.max(0, i - nB); k <= Math.min(L.length - 1, i + nA); k++) if (!show.has(k) || k === i) show.set(k, k === i); return; }
        if (o.o && !o.v) { re.lastIndex = 0; (l.match(re) || []).forEach(s => out.push(pre + s)); }
        else out.push(pre + l);
      });
      if (ctx) {
        let last = null;
        [...show.keys()].sort((p, q) => p - q).forEach(k => {
          if (last != null && k > last + 1) out.push('--');
          out.push((multi ? x.name + (show.get(k) ? ':' : '-') : '') + (o.n ? (k + 1) + (show.get(k) ? ':' : '-') : '') + L[k]);
          last = k;
        });
      }
      if (o.c) out.push((multi ? x.name + ':' : '') + cnt);
      if (o.l && any) out.push(x.name || '(standard input)');
    });
    return { o: out.join('\n'), e: errs.join('\n'), c: errs.length && !hits ? 2 : hits ? 0 : 1 };
  };
  /* Percorre uma pasta (para find e grep -r), avisando onde não tem permissão. */
  P.walkTree = function (p, fn) {
    const w = this.walk(p);
    if (w.err) { fn(p, null, w.err); return; }
    const rec = (path, n) => {
      fn(path, n);
      if (n.t !== 'd') return;
      if (!this.can(n, 4) || !this.can(n, 1)) { fn(path, null, 'Permission denied'); return; }
      Object.keys(n.ch).sort().forEach(k => rec((path === '/' ? '' : path.replace(/\/$/, '')) + '/' + k, n.ch[k]));
    };
    rec(p, w.n);
  };
  P.c_find = function (a) {
    const paths = []; let i = 0;
    while (i < a.length && !a[i].startsWith('-')) paths.push(a[i++]);
    if (!paths.length) paths.push('.');
    const tests = [];
    const symb = s => { const m = /^([ugoa]*)([+=])([rwxst]+)$/.exec(s); if (!m) return null; let v = 0; const who = m[1] || 'a'; for (const ch of m[3]) for (const w of who === 'a' ? 'ugo' : who) v |= ch === 's' ? (w === 'u' ? 0o4000 : w === 'g' ? 0o2000 : 0) : ch === 't' ? 0o1000 : ({ r: 4, w: 2, x: 1 }[ch] << ({ u: 6, g: 3, o: 0 }[w])); return v; };
    for (; i < a.length; i++) {
      const t = a[i], v = a[i + 1];
      if (t === '-name' || t === '-iname') { const re = new RegExp(globRe(v).source, t === '-iname' ? 'i' : ''); tests.push((p, n, name) => re.test(name)); i++; }
      else if (t === '-type') { tests.push((p, n) => n.t === v); i++; }
      else if (t === '-user') { tests.push((p, n) => n.owner === v); i++; }
      else if (t === '-group') { tests.push((p, n) => n.group === v); i++; }
      else if (t === '-perm') {
        const m = /^([-/]?)(.+)$/.exec(v), want = /^[0-7]+$/.test(m[2]) ? parseInt(m[2], 8) : symb(m[2]);
        if (want == null) return { e: `find: invalid mode ‘${v}’`, c: 1 };
        tests.push((p, n) => m[1] === '-' ? (n.mode & want) === want : m[1] === '/' ? (n.mode & want) !== 0 : (n.mode & 0o7777) === want); i++;
      }
      else if (t === '-maxdepth' || t === '-mtime' || t === '-size') { i++; }
      else if (t === '-print' || t === '-ls') { /* padrão */ }
      else return { e: `find: unknown predicate \`${t}'`, c: 1 };
    }
    const out = [], errs = [];
    paths.forEach(root => this.walkTree(root, (p, n, err) => {
      if (err) { errs.push(`find: ‘${p}’: ${err}`); return; }
      const name = p === root ? this.base(p) : p.slice(p.lastIndexOf('/') + 1);
      if (tests.every(f => f(p, n, name))) out.push(p);
    }));
    return { o: out.join('\n'), e: errs.join('\n'), c: errs.length ? 1 : 0 };
  };

  P.c_sort = function (a, stdin) {
    const { o, rest } = opts(a, 'tk');
    const { list, errs } = this.inputs('sort', rest, stdin);
    let L = list.flatMap(x => lines(x.c));
    const num = s => { const m = /^\s*(-?\d+(\.\d+)?)/.exec(s); return m ? parseFloat(m[1]) : 0; };
    /* -t separador e -k campo (ex.: sort -t';' -k3 -rn); o n/r grudado no -k também vale (-k3nr). */
    const km = o.k ? /^(\d+)(?:,\d+)?([nr]*)$/.exec(o.k) : null;
    if (o.k && !km) return { e: `sort: invalid number at field start: invalid count at start of '${o.k}'`, c: 2 };
    if (km) { if (km[2].includes('n')) o.n = true; if (km[2].includes('r')) o.r = true; }
    const key = l => { if (!km) return l; const f = o.t != null ? l.split(o.t) : l.trim().split(/\s+/); return f[+km[1] - 1] || ''; };
    L.sort((x, y) => { const X = key(x), Y = key(y); return o.n ? num(X) - num(Y) || (x < y ? -1 : x > y ? 1 : 0) : X.localeCompare(Y, 'en') || x.localeCompare(y, 'en'); });
    if (o.r) L.reverse();
    if (o.u) L = L.filter((x, i) => i === 0 || x !== L[i - 1]);
    return { o: L.join('\n'), e: errs.join('\n'), c: errs.length ? 2 : 0 };
  };
  P.c_uniq = function (a, stdin) {
    const { o, rest } = opts(a);
    const { list, errs } = this.inputs('uniq', rest, stdin);
    const L = list.flatMap(x => lines(x.c)), out = [];
    L.forEach((l, i) => { if (i && l === L[i - 1]) out[out.length - 1][1]++; else out.push([l, 1]); });
    return { o: out.filter(([, c]) => !o.d || c > 1).map(([l, c]) => o.c ? pad(c, 7, true) + ' ' + l : l).join('\n'), e: errs.join('\n'), c: 0 };
  };
  P.c_cut = function (a, stdin) {
    const { o, rest } = opts(a, 'df');
    if (!o.f) return { e: 'cut: you must specify a list of bytes, characters, or fields', c: 1 };
    const d = o.d == null ? '\t' : o.d, fs = o.f.split(',').map(Number);
    const { list, errs } = this.inputs('cut', rest, stdin);
    const out = list.flatMap(x => lines(x.c)).map(l => { const p = l.split(d); return p.length === 1 ? l : fs.map(f => p[f - 1]).filter(v => v != null).join(d); });
    return { o: out.join('\n'), e: errs.join('\n'), c: errs.length ? 1 : 0 };
  };
  P.c_awk = function (a, stdin) {
    const { o, rest } = opts(a, 'F');
    const prog = rest.shift();
    if (!prog) return { e: 'usage: awk [-F fs] \'program\' [file ...]', c: 2 };
    const m = /^\s*(?:\/(.*)\/|(\$\d+|\$NF)\s*(==|!=|>=|<=|>|<)\s*("[^"]*"|-?\d+(?:\.\d+)?))?\s*(?:\{\s*print\s*(.*?)\s*;?\s*\})?\s*$/.exec(prog);
    if (!m || (!m[1] && !m[2] && m[5] === undefined && !/print/.test(prog))) return { e: 'awk: este simulador entende programas como \'{print $1, $3}\', \'/padrão/ {print $1}\' ou \'$3 == 0 {print $1}\'.', c: 2 };
    const filt = m[1] ? new RegExp(m[1]) : null;
    const exprs = m[5] ? m[5].split(/\s*,\s*/) : ['$0'];
    const cond = m[2] ? { f: m[2], op: m[3], v: m[4] } : null;
    const { list, errs } = this.inputs('awk', rest, stdin);
    const out = [];
    list.flatMap(x => lines(x.c)).forEach(l => {
      if (filt && !filt.test(l)) return;
      const F = o.F == null ? l.trim().split(/\s+/) : l.split(o.F);
      const NF = F.length;
      if (cond) {
        const k = cond.f === '$NF' ? NF : +cond.f.slice(1), x = k === 0 ? l : F[k - 1] || '';
        /* Como no awk de verdade: só compara como número se o campo parecer número; senão, compara como texto
           (por isso um cabeçalho como "cvss" passa em '$3 >= 7'). */
        const numLike = /^\s*[-+]?(\d+\.?\d*|\.\d+)([eE][-+]?\d+)?\s*$/.test(x);
        const str = /^"/.test(cond.v) || (x !== '' && !numLike);
        const v = /^"/.test(cond.v) ? cond.v.slice(1, -1) : (str ? cond.v : +cond.v), xv = str ? x : (x === '' ? 0 : +x);
        const pass = { '==': xv === v, '!=': xv !== v, '>': xv > v, '<': xv < v, '>=': xv >= v, '<=': xv <= v }[cond.op];
        if (!pass) return;
      }
      const val = e => {
        let k;
        if (e === '$0') return l;
        if (e === 'NF') return String(NF);
        if (/^\$\d+$/.test(e)) k = +e.slice(1);
        else if (e === '$NF') k = NF;
        else { const r = /^\$\(NF-(\d+)\)$/.exec(e); if (r) k = NF - +r[1]; else if (/^"(.*)"$/.test(e)) return e.slice(1, -1); else return ''; }
        return k === 0 ? l : F[k - 1] || '';
      };
      out.push(exprs.map(val).join(' '));
    });
    return { o: out.join('\n'), e: errs.join('\n'), c: errs.length ? 2 : 0 };
  };

  /* ---------- mudanças no sistema ---------- */
  P.c_chmod = function (a) {
    const rest = a.filter(x => x !== '-R' && x !== '-v');
    const mode = rest.shift();
    if (!mode || !rest.length) return { e: 'chmod: missing operand', c: 1 };
    const errs = [];
    rest.forEach(p => {
      const w = this.walk(p);
      if (w.err) { errs.push(`chmod: cannot access '${p}': ${w.err}`); return; }
      const n = w.n;
      if (this.euid !== 'root' && n.owner !== this.euid) { errs.push(`chmod: changing permissions of '${p}': Operation not permitted`); return; }
      if (/^[0-7]{3,4}$/.test(mode)) { n.mode = parseInt(mode, 8); return; }
      for (const part of mode.split(',')) {
        const m = /^([ugoa]*)([+\-=])([rwxst]*)$/.exec(part);
        if (!m) { errs.push(`chmod: invalid mode: '${mode}'`); return; }
        const who = m[1] || 'a', ws = who.includes('a') ? 'ugo' : who;
        let bits = 0, mask = 0;
        for (const w of ws) {
          const sh = { u: 6, g: 3, o: 0 }[w];
          mask |= 7 << sh;
          for (const ch of m[3]) bits |= ch === 's' ? (w === 'u' ? 0o4000 : w === 'g' ? 0o2000 : 0) : ch === 't' ? 0o1000 : ({ r: 4, w: 2, x: 1 }[ch] << sh);
        }
        if (m[2] === '+') n.mode |= bits; else if (m[2] === '-') n.mode &= ~bits; else n.mode = (n.mode & ~mask) | bits;
      }
    });
    return { o: '', e: errs.join('\n'), c: errs.length ? 1 : 0 };
  };
  P.c_chown = function (a) {
    const rest = a.filter(x => x !== '-R');
    const spec = rest.shift();
    if (!spec || !rest.length) return { e: 'chown: missing operand', c: 1 };
    const [u, g] = spec.split(':');
    if (u && !this.users[u]) return { e: `chown: invalid user: '${spec}'`, c: 1 };
    const errs = [];
    rest.forEach(p => {
      const w = this.walk(p);
      if (w.err) { errs.push(`chown: cannot access '${p}': ${w.err}`); return; }
      if (this.euid !== 'root') { errs.push(`chown: changing ownership of '${p}': Operation not permitted`); return; }
      if (u) w.n.owner = u; if (g) w.n.group = g;
    });
    return { o: '', e: errs.join('\n'), c: errs.length ? 1 : 0 };
  };
  P.c_rm = function (a) {
    const { o, rest } = opts(a);
    if (!rest.length) return { e: 'rm: missing operand', c: 1 };
    const errs = [];
    rest.forEach(p => {
      const w = this.walk(p);
      if (w.err) { if (!o.f) errs.push(`rm: cannot remove '${p}': ${w.err}`); return; }
      if (w.n.t === 'd' && !(o.r || o.R)) { errs.push(`rm: cannot remove '${p}': Is a directory`); return; }
      const dir = this.parent(p);
      if (!this.can(dir, 2) || ((dir.mode & 0o1000) && this.euid !== 'root' && w.n.owner !== this.euid && dir.owner !== this.euid)) { errs.push(`rm: cannot remove '${p}': Permission denied`); return; }
      delete dir.ch[this.base(p)];
    });
    return { o: '', e: errs.join('\n'), c: errs.length ? 1 : 0 };
  };
  P.c_touch = function (a) {
    const errs = [];
    a.forEach(p => {
      if (this.node(p)) return;
      const dir = this.parent(p);
      if (!dir) { errs.push(`touch: cannot touch '${p}': No such file or directory`); return; }
      if (!this.can(dir, 2)) { errs.push(`touch: cannot touch '${p}': Permission denied`); return; }
      dir.ch[this.base(p)] = this.mk('f', 0o644, this.euid, (this.users[this.euid].groups || [this.euid])[0]);
    });
    return { o: '', e: errs.join('\n'), c: errs.length ? 1 : 0 };
  };
  P.c_mkdir = function (a) {
    const { o, rest } = opts(a);
    const errs = [];
    rest.forEach(p => {
      if (this.node(p)) { if (!o.p) errs.push(`mkdir: cannot create directory ‘${p}’: File exists`); return; }
      const dir = this.parent(p);
      if (!dir && !o.p) { errs.push(`mkdir: cannot create directory ‘${p}’: No such file or directory`); return; }
      if (dir && !this.can(dir, 2)) { errs.push(`mkdir: cannot create directory ‘${p}’: Permission denied`); return; }
      this.mkdirp(this.abs(p), this.euid);
    });
    return { o: '', e: errs.join('\n'), c: errs.length ? 1 : 0 };
  };

  /* ---------- processos, rede e agendamentos ---------- */
  P.c_ps = function (a) {
    const full = a.some(x => /a|e/.test(x.replace(/^-/, '')));
    const ps = full ? this.procs : this.procs.filter(p => p.user === this.user && p.tty !== '?');
    if (a.some(x => x === '-ef' || x === '-e' || x === '-f')) {
      return { o: 'UID          PID    PPID  C STIME TTY          TIME CMD\n' + ps.map(p => `${pad(p.user, 8)} ${pad(p.pid, 7, true)} ${pad(p.ppid != null ? p.ppid : p.pid === 1 ? 0 : 1, 7, true)} ${pad(Math.min(99, Math.round(p.cpu || 0)), 2, true)} ${pad(p.start, 5)} ${pad(p.tty, 8)} ${hms(p.time)} ${p.cmd}`).join('\n'), c: 0 };
    }
    if (!full) return { o: '    PID TTY          TIME CMD\n' + ps.map(p => `${pad(p.pid, 7, true)} ${pad(p.tty, 8)} ${hms(p.time)} ${comm(p)}`).join('\n'), c: 0 };
    return { o: 'USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\n' + ps.map(p => `${pad(p.user, 8)} ${pad(p.pid, 7, true)} ${pad((p.cpu || 0).toFixed(1), 4, true)} ${pad((p.mem || 0).toFixed(1), 4, true)} ${pad(p.vsz, 6, true)} ${pad(p.rss, 5, true)} ${pad(p.tty, 8)} ${pad(p.stat, 4)} ${pad(p.start, 5)} ${pad(p.time, 6, true)} ${p.cmd}`).join('\n'), c: 0 };
  };
  P.c_kill = function (a) {
    const pids = a.filter(x => !x.startsWith('-'));
    if (!pids.length) return { e: 'kill: usage: kill [-s sigspec | -n signum | -sigspec] pid | jobspec ... or kill -l [sigspec]', c: 2 };
    const errs = [];
    pids.forEach(id => {
      const p = this.procs.find(x => String(x.pid) === id);
      if (!p) { errs.push(`bash: kill: (${id}) - No such process`); return; }
      if (this.euid !== 'root' && p.user !== this.euid) { errs.push(`bash: kill: (${id}) - Operation not permitted`); return; }
      this.procs = this.procs.filter(x => x !== p);
      this.socks = this.socks.filter(s => s.pid !== p.pid);
    });
    return { o: '', e: errs.join('\n'), c: errs.length ? 1 : 0 };
  };
  P.c_ss = function (a) {
    const f = a.join('');
    const tcp = /t/.test(f) || !/u/.test(f), udp = /u/.test(f), listen = /l/.test(f), all = /a/.test(f), proc = /p/.test(f);
    const rows = this.socks.filter(s => (s.p === 'tcp' ? tcp : udp) && (all || (listen ? s.st === 'LISTEN' || s.p === 'udp' : s.st !== 'LISTEN')));
    const pr = s => {
      if (!proc || !s.pid) return '';
      const p = this.procs.find(x => x.pid === s.pid);
      if (!p || (this.euid !== 'root' && p.user !== this.euid)) return '';
      return `users:(("${comm(p)}",pid=${p.pid},fd=${s.fd || 3}))`;
    };
    return { o: 'Netid State      Recv-Q Send-Q   Local Address:Port      Peer Address:Port  Process\n' + rows.map(s => `${pad(s.p, 5)} ${pad(s.p === 'udp' ? 'UNCONN' : s.st, 10)} 0      ${pad(s.st === 'LISTEN' ? 128 : 0, 6)} ${pad(s.l, 20, true)} ${pad(s.r || '0.0.0.0:*', 22, true)}  ${pr(s)}`).join('\n'), c: 0 };
  };
  P.c_netstat = function (a) {
    const r = this.c_ss(a);
    return { o: r.o.replace(/^Netid.*\n?/, 'Proto Recv-Q Send-Q Local Address           Foreign Address         State       PID/Program name\n').replace(/^(tcp|udp)\s+(\S+)\s+0\s+\d+\s+(\S+)\s+(\S+)\s*(.*)$/gm, (m, p, st, l, r, pr) => `${pad(p, 5)} 0      0      ${pad(l, 23)} ${pad(r, 23)} ${pad(p === 'udp' ? '' : st, 11)} ${(/pid=(\d+)/.exec(pr) || [])[1] ? /pid=(\d+)/.exec(pr)[1] + '/' + /"([^"]+)"/.exec(pr)[1] : '-'}`), c: 0 };
  };
  P.c_crontab = function (a) {
    const u = a.includes('-u') ? a[a.indexOf('-u') + 1] : this.euid;
    if (u !== this.euid && this.euid !== 'root') return { e: 'crontab: must be privileged to use -u', c: 1 };
    const tabs = this.cfg.crontabs || (this.cfg.crontabs = {});
    if (a.includes('-r')) {
      if (!tabs[u]) return { e: `no crontab for ${u}`, c: 1 };
      delete tabs[u];
      const d = this.node('/var/spool/cron/crontabs'); if (d && d.ch) delete d.ch[u];
      return { o: '', c: 0 };
    }
    if (a.includes('-e')) return { e: 'crontab: editar (-e) não está disponível neste simulador; use crontab -l para ver.', c: 1 };
    return tabs[u] ? { o: tabs[u].replace(/\n$/, ''), c: 0 } : { e: `no crontab for ${u}`, c: 1 };
  };
  P.c_su = function () {
    return { e: 'su: abrir um shell de root não é suportado neste simulador; use sudo antes de cada comando (ex.: sudo cat /etc/shadow).', c: 1 };
  };
  /* ---------- análise de arquivos ---------- */
  P.c_sha256sum = function (a, stdin) {
    const { list, errs } = this.inputs('sha256sum', a.filter(x => !x.startsWith('-')), stdin);
    return { o: list.map(x => sha256(x.c) + '  ' + (x.name || '-')).join('\n'), e: errs.join('\n'), c: errs.length ? 1 : 0 };
  };
  /* base64: codifica ou decodifica (-d), do arquivo ou do pipe. Como o echo deste simulador não põe o \n
     final no pipe, "echo texto | base64" codifica só o texto. */
  const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  P.c_base64 = function (a, stdin) {
    const dec = a.some(x => x === '-d' || x === '--decode' || x === '-D');
    const bad = a.find(x => x.startsWith('-') && !/^(-d|--decode|-D)$/.test(x));
    if (bad) return { e: `base64: invalid option -- '${bad.replace(/^-+/, '')}'\nTry 'base64 --help' for more information.`, c: 1 };
    const { list, errs } = this.inputs('base64', a.filter(x => !x.startsWith('-')), stdin);
    if (errs.length) return { e: errs.join('\n'), c: 1 };
    const txt = list.map(x => x.c).join('');
    if (!dec) {
      const b = Array.from(new TextEncoder().encode(txt));
      let o = '';
      for (let i = 0; i < b.length; i += 3) {
        const n = (b[i] << 16) | ((b[i + 1] || 0) << 8) | (b[i + 2] || 0);
        o += B64[n >> 18 & 63] + B64[n >> 12 & 63] + (i + 1 < b.length ? B64[n >> 6 & 63] : '=') + (i + 2 < b.length ? B64[n & 63] : '=');
      }
      return { o: o.replace(/(.{76})/g, '$1\n').replace(/\n$/, ''), c: 0 };
    }
    const clean = txt.replace(/\s+/g, '');
    if (/[^A-Za-z0-9+/=]/.test(clean)) return { e: 'base64: invalid input', c: 1 };
    const out = []; let buf = 0, bits = 0;
    for (const ch of clean.replace(/=+$/, '')) { buf = (buf << 6) | B64.indexOf(ch); bits += 6; if (bits >= 8) { bits -= 8; out.push((buf >> bits) & 255); } }
    let s; try { s = decodeURIComponent(out.map(x => '%' + x.toString(16).padStart(2, '0')).join('')); } catch (e) { s = String.fromCharCode.apply(null, out); }
    return { o: s, c: 0 };
  };
  P.c_file = function (a) {
    const out = [], errs = [];
    a.forEach(p => {
      const w = this.walk(p);
      if (w.err) { out.push(`${p}: cannot open \`${p}' (${w.err})`); return; }
      const n = w.n, c = n.c || '';
      let t;
      if (n.t === 'd') t = 'directory';
      else if (!this.can(n, 4)) t = `regular file, no read permission`;
      else if (/^ELF/.test(c)) t = 'ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2, for GNU/Linux 3.2.0, stripped';
      else if (/^#!.*\b(ba)?sh\b/.test(c)) t = 'POSIX shell script, ASCII text executable';
      else if (/^#!.*python/.test(c)) t = 'Python script, ASCII text executable';
      else if (/^<\?php/.test(c)) t = 'PHP script, ASCII text';
      else if (/^\x89PNG|^PNG/.test(c)) t = 'PNG image data, 512 x 512, 8-bit/color RGBA, non-interlaced';
      else if (/^JFIF|^\xff\xd8/.test(c)) t = 'JPEG image data, JFIF standard 1.01';
      else if (!c) t = 'empty';
      else t = /[^\x00-\x7f]/.test(c) ? 'Unicode text, UTF-8 text' : 'ASCII text';
      out.push(`${p}: ${t}`);
    });
    return { o: out.join('\n'), e: errs.join('\n'), c: 0 };
  };
  /* xxd: dump hexadecimal; -p só os dígitos; -r -p faz o caminho de volta (hex → bytes) */
  P.c_xxd = function (a, stdin) {
    let rev = false, plain = false; const files = [];
    for (const x of a) {
      if (/^-[rp]+$/.test(x)) { if (x.includes('r')) rev = true; if (x.includes('p')) plain = true; }
      else if (x === '-ps' || x === '-plain' || x === '-postscript') plain = true;
      else if (x.startsWith('-') && x !== '-') return { e: `xxd: invalid option -- '${x.replace(/^-+/, '')}'\nUsage:\n       xxd [options] [infile [outfile]]`, c: 1 };
      else files.push(x);
    }
    if (files.length > 1) return { e: 'xxd: neste simulador, use só um arquivo (o xxd de verdade grava a saída no segundo).', c: 1 };
    const { list, errs } = this.inputs('xxd', files, stdin);
    if (errs.length) return { e: errs.map(x => x.replace(/^xxd: (.*): No such file or directory$/, 'xxd: $1: No such file or directory')).join('\n'), c: 2 };
    const txt = list[0].c;
    const hex2 = v => v.toString(16).padStart(2, '0');
    if (rev) {
      if (!plain) return { e: 'xxd: neste simulador, use -r junto com -p (hexadecimal puro): xxd -r -p', c: 1 };
      const out = []; let cur = null;
      for (const ch of txt) {
        if (/\s/.test(ch)) continue;
        if (!/[0-9a-f]/i.test(ch)) break;
        if (cur == null) cur = ch; else { out.push(parseInt(cur + ch, 16)); cur = null; }
      }
      let o; try { o = decodeURIComponent(out.map(v => '%' + hex2(v)).join('')); } catch (e) { o = String.fromCharCode.apply(null, out); }
      return { o: o.replace(/\n$/, ''), c: 0 };
    }
    const b = Array.from(new TextEncoder().encode(txt));
    if (plain) { const L = []; for (let i = 0; i < b.length; i += 30) L.push(b.slice(i, i + 30).map(hex2).join('')); return { o: L.join('\n'), c: 0 }; }
    const L = [];
    for (let i = 0; i < b.length; i += 16) {
      const row = b.slice(i, i + 16); let h = '';
      for (let k = 0; k < 16; k += 2) h += (k < row.length ? hex2(row[k]) + (k + 1 < row.length ? hex2(row[k + 1]) : '  ') : '    ') + ' ';
      L.push(`${i.toString(16).padStart(8, '0')}: ${h} ${row.map(c => c >= 32 && c < 127 ? String.fromCharCode(c) : '.').join('')}`);
    }
    return { o: L.join('\n'), c: 0 };
  };
  P.c_strings = function (a, stdin) {
    const { list, errs } = this.inputs('strings', a.filter(x => !x.startsWith('-')), stdin);
    return { o: list.flatMap(x => lines(x.c)).filter(l => l.trim().length >= 4).join('\n'), e: errs.join('\n'), c: errs.length ? 1 : 0 };
  };
  P.c_sed = function (a, stdin) {
    let inplace = false, suf = '', ere = false, prog = null;
    const rest = [];
    for (let i = 0; i < a.length; i++) {
      const x = a[i];
      if (x === '-i' || x === '--in-place') inplace = true;
      else if (/^-i.+/.test(x)) { inplace = true; suf = x.slice(2); }
      else if (x === '-E' || x === '-r') ere = true;
      else if (x === '-e') prog = a[++i];
      else if (x.startsWith('-') && x.length > 1) { /* outras opções: ignoradas */ }
      else if (prog == null) prog = x;
      else rest.push(x);
    }
    if (!prog) return { e: 'Usage: sed [OPTION]... {script-only-if-no-other-script} [input-file]...', c: 1 };
    const rx = p => (ere ? p : bre(p));
    let fn;
    try {
      if (/^s./.test(prog)) {
        /* s<d>padrão<d>troca<d>flags, respeitando \<d> dentro das partes */
        const d = prog[1], parts = ['']; let k = 2;
        for (; k < prog.length && parts.length < 4; k++) {
          if (prog[k] === '\\' && prog[k + 1] === d) { parts[parts.length - 1] += d === '/' ? '\\/' : d; k++; }
          else if (prog[k] === '\\' && k + 1 < prog.length) { parts[parts.length - 1] += prog[k] + prog[k + 1]; k++; }
          else if (prog[k] === d) parts.push('');
          else parts[parts.length - 1] += prog[k];
        }
        if (parts.length < 3 || (parts.length === 3 && k >= prog.length && !prog.endsWith(d))) return { e: `sed: -e expression #1, char ${prog.length}: unterminated \`s' command`, c: 1 };
        const flags = parts[3] || '';
        if (/[^gIi]/.test(flags)) return { e: `sed: -e expression #1, char ${prog.length}: unknown option to \`s'`, c: 1 };
        const re = new RegExp(rx(parts[0]), (flags.includes('g') ? 'g' : '') + (/[Ii]/.test(flags) ? 'i' : ''));
        /* troca do sed → JavaScript: & = tudo o que casou, \1 = grupo 1 */
        const repl = parts[1].replace(/\$/g, '$$$$').replace(/\\(\d)|\\(.)|&/g, (m, n, ch) => n ? '$' + n : ch != null ? (ch === 'n' ? '\n' : ch) : '$&');
        fn = L => L.map(l => l.replace(re, repl));
      } else {
        const dm = /^\/(.*)\/(I?)d$/.exec(prog);
        if (!dm) return { e: `sed: este simulador entende só 's/velho/novo/' e '/padrão/d'.`, c: 1 };
        const re = new RegExp(rx(dm[1]), dm[2] ? 'i' : '');
        fn = L => L.filter(l => !re.test(l));
      }
    } catch (e) { return { e: 'sed: -e expression #1, char 1: Invalid preceding regular expression', c: 1 }; }
    if (!inplace) {
      const { list, errs } = this.inputs('sed', rest, stdin);
      return { o: fn(list.flatMap(x => lines(x.c))).join('\n'), e: errs.map(x => x.replace(/^sed: (.*): ([^:]+)$/, "sed: can't read $1: $2")).join('\n'), c: errs.length ? 2 : 0 };
    }
    if (!rest.length) return { e: 'sed: no input files', c: 1 };
    const errs = [];
    rest.forEach(p => {
      const w = this.walk(p);
      if (w.err) { errs.push(`sed: can't read ${p}: ${w.err}`); return; }
      if (!this.can(w.n, 4)) { errs.push(`sed: couldn't open file ${p}: Permission denied`); return; }
      if (!this.can(this.parent(p), 2)) { errs.push(`sed: couldn't open temporary file ${this.abs(p).replace(/[^/]*$/, '')}sedAbC12: Permission denied`); return; }
      if (suf) { const dir = this.parent(p), b = Object.assign({}, w.n); dir.ch[this.base(p) + suf] = b; }
      const end = w.n.c.endsWith('\n');
      w.n.c = fn(lines(w.n.c)).join('\n') + (end ? '\n' : '');
      w.n.mt = DATE; w.n.sz = null;
    });
    return { o: '', e: errs.join('\n'), c: errs.length ? 4 : 0 };
  };

  /* ---------- contas, firewall e serviços ---------- */
  /* Linha de um usuário no /etc/shadow: [nome, hash, últimaTroca, min, max, aviso, inativo, expira, ...]. */
  P.shadow = function (u, edit) {
    const n = this.node('/etc/shadow');
    if (!n) return null;
    const L = n.c.split('\n'), i = L.findIndex(l => l.startsWith(u + ':'));
    if (i < 0) return null;
    const f = L[i].split(':');
    if (edit) { edit(f); L[i] = f.join(':'); n.c = L.join('\n'); n.mt = DATE; }
    return f;
  };
  P.lock = function (u, on) {
    this.users[u].locked = on;
    this.shadow(u, f => { f[1] = on ? (f[1].startsWith('!') ? f[1] : '!' + f[1]) : f[1].replace(/^!/, ''); });
  };
  P.c_passwd = function (a) {
    const { o, rest } = opts(a);
    const u = rest[0] || this.euid;
    if (!this.users[u]) return { e: `passwd: user '${u}' does not exist`, c: 1 };
    if (this.euid !== 'root' && u !== this.euid) return { e: `passwd: You may not view or modify password information for ${u}.`, c: 1 };
    if (o.S) {
      const f = this.shadow(u) || [];
      const day = f[2] && /^\d+$/.test(f[2]) ? new Date(+f[2] * 864e5).toISOString().slice(0, 10) : '2026-12-03';
      const st = this.users[u].locked || /^!/.test(f[1] || '') ? 'L' : f[1] === '' ? 'NP' : 'P';
      return { o: `${u} ${st} ${day} ${f[3] || 0} ${f[4] || 99999} ${f[5] || 7} ${f[6] || -1}`, c: 0 };
    }
    if (o.l || o.u) { if (this.euid !== 'root') return { e: 'passwd: Permission denied.', c: 1 }; this.lock(u, !!o.l); return { o: 'passwd: password changed.', c: 0 }; }
    return { e: 'passwd: trocar a senha pede digitação interativa, que este simulador não tem. Use passwd -l para travar ou passwd -S para ver o estado.', c: 1 };
  };
  P.c_usermod = function (a) {
    let L = false, U = false, exp = null; const rest = [];
    for (let i = 0; i < a.length; i++) {
      const x = a[i];
      if (x === '-L' || x === '--lock') L = true;
      else if (x === '-U' || x === '--unlock') U = true;
      else if (x === '-e' || x === '--expiredate') exp = a[++i];
      else if (/^--expiredate=/.test(x)) exp = x.slice(13);
      else rest.push(x);
    }
    const u = rest[rest.length - 1];
    if (!u || !this.users[u]) return { e: `usermod: user '${u || ''}' does not exist`, c: 6 };
    if (this.euid !== 'root') return { e: 'usermod: Permission denied.\nusermod: cannot lock /etc/passwd; try again later.', c: 1 };
    if (!L && !U && exp == null) return { e: 'usermod: este simulador entende -L (travar), -U (destravar) e -e/--expiredate (expirar a conta).', c: 2 };
    if (L || U) this.lock(u, L);
    if (exp != null) {
      const d = /^\d+$/.test(exp) ? exp : /^\d{4}-\d{2}-\d{2}$/.test(exp) ? String(Math.round(Date.parse(exp + 'T00:00:00Z') / 864e5)) : exp === '' || exp === '-1' ? '' : null;
      if (d == null) return { e: `usermod: invalid date '${exp}'`, c: 3 };
      this.users[u].expired = d !== '' && +d < 20790;
      this.shadow(u, f => { f[7] = d; });
    }
    return { o: '', c: 0 };
  };
  P.c_userdel = function (a) {
    const { o, rest } = opts(a);
    const force = o.f || o.force, rem = o.r || o.remove;
    const u = rest[0];
    if (!u) return { e: 'Usage: userdel [options] LOGIN', c: 2 };
    if (this.euid !== 'root') return { e: 'userdel: Permission denied.\nuserdel: cannot lock /etc/passwd; try again later.', c: 1 };
    const pw = (this.node('/etc/passwd') || { c: '' }).c.split('\n').find(l => l.startsWith(u + ':'));
    if (!this.users[u] && !pw) return { e: `userdel: user '${u}' does not exist`, c: 6 };
    if (u === 'root') return { e: 'userdel: user root is currently used by process 1', c: 8 };
    const info = this.users[u] || { uid: pw ? +pw.split(':')[2] : -1, home: pw ? pw.split(':')[5] : '' };
    /* Como o userdel real: confere se algum processo roda com o mesmo UID. Com UID 0 sempre há (o PID 1 é do root). */
    const sameUid = Object.keys(this.users).filter(k => this.users[k].uid === info.uid);
    const busy = info.uid === 0 ? { pid: 1 } : this.procs.find(p => sameUid.includes(p.user));
    const errs = [];
    if (busy) { errs.push(`userdel: user ${u} is currently used by process ${busy.pid}`); if (!force) return { e: errs[0], c: 8 }; }
    let code = 0;
    if (rem && info.home) {
      const other = Object.keys(this.users).find(k => k !== u && this.users[k].home && (this.users[k].home === info.home || this.users[k].home.startsWith(info.home + '/')));
      if (other) { errs.push(`userdel: not removing directory ${info.home} (would remove home of user ${other})`); code = 12; }
      else if (this.node(info.home) && info.home !== '/') { const d = this.parent(info.home); if (d) delete d.ch[this.base(info.home)]; }
    }
    delete this.users[u];
    if (this.cfg.crontabs) delete this.cfg.crontabs[u];
    ['/etc/passwd', '/etc/shadow'].forEach(f => { const n = this.node(f); if (n) { n.c = n.c.split('\n').filter(l => !l.startsWith(u + ':')).join('\n'); n.mt = DATE; } });
    return { o: '', e: errs.join('\n'), c: code };
  };
  /* ufw: regras IPv4 primeiro, depois as cópias IPv6 que o ufw cria sozinho para regras sem IP. */
  const isIP = s => /^\d{1,3}(\.\d{1,3}){3}(\/\d{1,2})?$/.test(s);
  P.c_ufw = function (a) {
    const fw = this.cfg.ufw || (this.cfg.ufw = { on: false, rules: [] });
    if (this.euid !== 'root') return { e: 'ERROR: You need to be root to run this script', c: 1 };
    const twin = r => !isIP(r.from) && !isIP(r.to);
    if (!fw.norm) { fw.rules = fw.rules.concat(fw.rules.filter(r => !r.v6 && twin(r)).map(r => Object.assign({}, r, { v6: true }))); fw.norm = true; }
    const same = (x, y) => x.act === y.act && x.from === y.from && x.to === y.to && (x.dir || 'in') === (y.dir || 'in') && !!x.v6 === !!y.v6;
    const v4 = () => fw.rules.filter(r => !r.v6), v6 = () => fw.rules.filter(r => r.v6);
    const cmd = a[0];
    if (cmd === 'status') {
      if (!fw.on) return { o: 'Status: inactive', c: 0 };
      const num = a[1] === 'numbered', verb = a[1] === 'verbose';
      const show = (r, k) => {
        const out = r.dir === 'out', s6 = x => (r.v6 ? (x === 'Anywhere' ? 'Anywhere (v6)' : x + ' (v6)') : x);
        const act = r.act + (out ? ' OUT' : num || verb ? ' IN' : '');
        return (num ? `[${pad(k + 1, 2, true)}] ` : '') + pad(s6(r.to), 27) + pad(act, 12) + s6(r.from) + (out ? ' (out)' : '');
      };
      const head = num ? '     To                         Action      From\n     --                         ------      ----\n' : 'To                         Action      From\n--                         ------      ----\n';
      const top = verb ? 'Status: active\nLogging: on (low)\nDefault: deny (incoming), allow (outgoing), deny (routed)\nNew profiles: skip\n\n' : 'Status: active\n\n';
      return { o: top + head + v4().concat(v6()).map(show).join('\n') + (num || verb ? '\n' : ''), c: 0 };
    }
    if (cmd === 'enable') { fw.on = true; return { o: 'Firewall is active and enabled on system startup', c: 0 }; }
    if (cmd === 'disable') { fw.on = false; return { o: 'Firewall stopped and disabled on system startup', c: 0 }; }
    if (cmd === 'reload') return { o: fw.on ? 'Firewall reloaded' : 'Firewall not enabled (skipping reload)', c: 0 };
    /* Monta a regra: [in|out] [from X] [to Y] [port P] [proto tcp|udp] ou só a porta (22, 22/tcp). */
    const parse = b => {
      const act = (b[0] || '').toUpperCase();
      if (!/^(ALLOW|DENY|REJECT|LIMIT)$/.test(act)) return null;
      let i = 1, dir = 'in', from = 'Anywhere', to = 'Anywhere', port = null, proto = null;
      if (b[i] === 'in' || b[i] === 'out') dir = b[i++];
      if (b.length === i + 1 && b[i] !== 'from' && b[i] !== 'to') return { act, dir, from, to: b[i] };
      while (i < b.length) {
        const k = b[i], v = b[i + 1];
        if (v == null) return null;
        if (k === 'from') from = v === 'any' ? 'Anywhere' : v;
        else if (k === 'to') to = v === 'any' ? 'Anywhere' : v;
        else if (k === 'port') port = v;
        else if (k === 'proto') proto = v;
        else return null;
        i += 2;
      }
      if ((from !== 'Anywhere' && !isIP(from)) || (to !== 'Anywhere' && !isIP(to))) return 'ip';
      if (port) { const pp = port + (proto ? '/' + proto : ''); to = to === 'Anywhere' ? pp : `${to} ${pp}`; }
      return { act, dir, from, to };
    };
    const add = (r, pos) => {
      const msgs = [], list4 = v4(), list6 = v6();
      const put = (list, rule, tag, at) => {
        if (list.some(x => same(x, rule))) { msgs.push(`Skipping ${at != null ? 'inserting' : 'adding'} existing rule${tag}`); return; }
        if (at != null) list.splice(at, 0, rule); else list.push(rule);
        msgs.push(`Rule ${at != null ? 'inserted' : 'added'}${tag}`);
      };
      put(list4, r, '', pos);
      if (twin(r)) put(list6, Object.assign({}, r, { v6: true }), ' (v6)', pos != null ? 0 : null);
      fw.rules = list4.concat(list6);
      return { o: msgs.join('\n'), c: 0 };
    };
    if (cmd === 'insert') {
      const n = +a[1], r = parse(a.slice(2));
      if (!/^\d+$/.test(a[1] || '') || !r) return { e: 'ERROR: Invalid syntax', c: 1 };
      if (r === 'ip') return { e: 'ERROR: Bad source address', c: 1 };
      if (n < 1 || n > v4().length) return { e: `ERROR: Invalid position '${a[1]}'`, c: 1 };
      return add(r, n - 1);
    }
    if (cmd === 'delete') {
      if (/^\d+$/.test(a[1] || '')) {
        const all = v4().concat(v6()), r = all[+a[1] - 1];
        if (!r) return { e: 'ERROR: Could not find rule \'' + a[1] + '\'', c: 1 };
        fw.rules = fw.rules.filter(x => x !== r);
        return { o: 'Rule deleted' + (r.v6 ? ' (v6)' : ''), c: 0 };
      }
      const r = parse(a.slice(1));
      if (!r || r === 'ip') return { e: 'ERROR: Invalid syntax', c: 1 };
      const before = fw.rules.length;
      fw.rules = fw.rules.filter(x => !(same(x, r) || same(x, Object.assign({}, r, { v6: true }))));
      if (fw.rules.length === before) return { o: 'Could not delete non-existent rule' + (twin(r) ? '\nCould not delete non-existent rule (v6)' : ''), c: 0 };
      return { o: 'Rule deleted' + (twin(r) ? '\nRule deleted (v6)' : ''), c: 0 };
    }
    if (/^(allow|deny|reject|limit)$/.test(cmd)) {
      const r = parse(a);
      if (!r) return { e: 'ERROR: Wrong number of arguments', c: 1 };
      if (r === 'ip') return { e: 'ERROR: Bad source address', c: 1 };
      return add(r, null);
    }
    return { e: `ERROR: Invalid syntax\n\nUsage: ufw COMMAND (ex.: ufw status, ufw insert 1 deny from 203.0.113.45, ufw delete 3)`, c: 1 };
  };
  P.c_systemctl = function (a) {
    const sv = this.cfg.services || (this.cfg.services = {});
    const { o, rest } = opts(a);
    const cmd = rest[0];
    let name = (rest[1] || '').replace(/\.service$/, '');
    /* No Ubuntu, sshd.service é um apelido (Alias=) de ssh.service. */
    if (!sv[name] && name === 'sshd' && sv.ssh) name = 'ssh';
    if (cmd === 'list-unit-files' || cmd === 'list-units') {
      const st = (a.find(x => x.startsWith('--state=')) || '').slice(8);
      const names = Object.keys(sv).sort().filter(n => cmd === 'list-units' ? sv[n].act : !st || (st === 'enabled' ? sv[n].en : !sv[n].en));
      if (cmd === 'list-units') return { o: '  UNIT' + ' '.repeat(28) + 'LOAD   ACTIVE SUB     DESCRIPTION\n' + names.map(n => `  ${pad(n + '.service', 32)}loaded active running ${sv[n].d}`).join('\n') + `\n\nLegend: LOAD   → Reflects whether the unit definition was properly loaded.\n        ACTIVE → The high-level unit activation state, i.e. generalization of SUB.\n        SUB    → The low-level unit activation state, values depend on unit type.\n\n${names.length} loaded units listed.`, c: 0 };
      const W = Math.max(5, ...names.map(n => (sv[n].en ? 7 : 8)));
      const UW = Math.max(9, ...names.map(n => n.length + 8));
      return { o: pad('UNIT FILE', UW) + ' ' + pad('STATE', W) + ' PRESET\n' + names.map(n => `${pad(n + '.service', UW)} ${pad(sv[n].en ? 'enabled' : 'disabled', W)} enabled`).join('\n') + `\n\n${names.length} unit files listed.`, c: 0 };
    }
    if (!cmd) return { e: 'systemctl: este simulador entende status, start, stop, restart, enable, disable e list-unit-files.', c: 1 };
    const s = sv[name];
    if (!s) return { e: `Unit ${name || '?'}.service could not be found.`, c: 4 };
    if (cmd === 'status') {
      const p = s.pid && this.procs.find(x => x.pid === s.pid);
      return { o: `${s.act ? '●' : '○'} ${name}.service - ${s.d}\n     Loaded: loaded (${s.unit || '/usr/lib/systemd/system/' + name + '.service'}; ${s.en ? 'enabled' : 'disabled'}; preset: enabled)\n     Active: ${s.act ? `active (running) since ${s.since || 'Thu 2026-12-03 01:12:04 -03; 8h ago'}` : 'inactive (dead)' + (s.stopped ? ' since ' + s.stopped : '')}` + (s.act && s.pid ? `\n   Main PID: ${s.pid} (${p ? comm(p) : (s.exec || name).split(' ')[0].split('/').pop()})` : '') + (s.act && s.exec ? `\n     CGroup: /system.slice/${name}.service\n             └─${s.pid || ''} ${s.exec}` : ''), c: s.act ? 0 : 3 };
    }
    const verb = { stop: 'stop', start: 'start', restart: 'restart', reload: 'reload', enable: 'enable', disable: 'disable' }[cmd];
    if (!verb) return { e: `Unknown command verb '${cmd}'.`, c: 1 };
    if (this.euid !== 'root') return { e: `Failed to ${verb} ${name}.service: Interactive authentication required.\nSee system logs and 'systemctl status ${name}.service' for details.`, c: 1 };
    const NOW = 'Thu 2026-12-03 09:14:07 -03; 2s ago';
    const stop = () => { if (s.act) s.stopped = NOW; s.act = false; if (s.pid) { this.procs = this.procs.filter(p => p.pid !== s.pid); this.socks = this.socks.filter(k => k.pid !== s.pid); } };
    const start = () => { if (!s.act) s.since = NOW; s.act = true; };
    let out = '';
    if (verb === 'stop') stop();
    else if (verb === 'start') start();
    else if (verb === 'restart' || verb === 'reload') { if (verb === 'restart') s.since = NOW; s.act = true; s.restarted = (s.restarted || 0) + 1; }
    else if (verb === 'enable') { if (!s.en) out = `Created symlink /etc/systemd/system/multi-user.target.wants/${name}.service → ${s.unit || '/usr/lib/systemd/system/' + name + '.service'}.`; s.en = true; if (o.now) start(); }
    else if (verb === 'disable') { if (s.en) out = `Removed "/etc/systemd/system/multi-user.target.wants/${name}.service".`; s.en = false; if (o.now) stop(); }
    return { o: out, c: 0 };
  };
  /* sshd -t: testa a configuração do SSH antes de reiniciar o serviço (sem saída = tudo certo). */
  const SSHD_KEYS = 'include port addressfamily listenaddress hostkey permitrootlogin pubkeyauthentication authorizedkeysfile passwordauthentication permitemptypasswords kbdinteractiveauthentication challengeresponseauthentication usepam x11forwarding printmotd acceptenv subsystem allowusers allowgroups denyusers denygroups maxauthtries logingracetime clientaliveinterval clientalivecountmax loglevel syslogfacility banner allowtcpforwarding usedns'.split(' ');
  const SSHD_YN = 'pubkeyauthentication passwordauthentication permitemptypasswords kbdinteractiveauthentication challengeresponseauthentication usepam x11forwarding printmotd allowtcpforwarding usedns'.split(' ');
  P.c_sshd = function (a) {
    if (!a.includes('-t') && !a.includes('-T')) return { e: 'sshd: este simulador só testa a configuração: use sudo sshd -t', c: 1 };
    if (this.euid !== 'root') return { e: 'sshd: no hostkeys available -- exiting.', c: 1 };
    const f = '/etc/ssh/sshd_config', n = this.node(f);
    if (!n) return { e: `${f}: No such file or directory`, c: 255 };
    const bad = [];
    n.c.split('\n').forEach((l, i) => {
      const m = /^\s*(\S+)\s*(.*)$/.exec(l);
      if (!m || m[1].startsWith('#')) return;
      const k = m[1].toLowerCase(), v = m[2].trim();
      if (!SSHD_KEYS.includes(k)) bad.push(`${f}: line ${i + 1}: Bad configuration option: ${m[1]}`);
      else if (!v) bad.push(`${f} line ${i + 1}: missing argument.`);
      else if (SSHD_YN.includes(k) && !/^(yes|no)$/.test(v)) bad.push(`${f} line ${i + 1}: unsupported option "${v}".`);
    });
    if (bad.length) return { e: bad.join('\n') + `\n${f}: terminating, ${bad.length} bad configuration options`, c: 255 };
    return { o: '', c: 0 };
  };

  P.c_last = function () { return { o: (this.cfg.last || 'wtmp begins Mon Nov  2 00:00:01 2026').replace(/\n$/, ''), c: 0 }; };

  Shell.HELP = HELP;
  Shell.plugins = [];
  Shell.opts = opts;
  Shell.sha256 = sha256;
  Shell.strip = strip;
  G.CVShell = Shell;
})(typeof window !== 'undefined' ? window : globalThis);
