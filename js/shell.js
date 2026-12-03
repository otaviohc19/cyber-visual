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
    last: 'últimos logins', su: 'troca de usuário (aqui, use sudo antes de cada comando)', man: 'ajuda de um comando', clear: 'limpa a tela', help: 'lista os comandos'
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
    Object.entries(this.users).forEach(([n, u]) => { if (n !== 'root' && u.home) { this.mkdirp(u.home, n); this.node(u.home).mode = 0o750; } });
    Object.entries(cfg.dirs || {}).forEach(([p, o]) => { this.mkdirp(p, o.owner || 'root'); Object.assign(this.node(p), this.perm(o)); });
    Object.entries(cfg.files || {}).forEach(([p, f]) => this.addFile(p, f));
    this.cwd = cfg.cwd || this.users[this.user].home;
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
        if (fd2) redir.err = t; else redir.out = t;
        continue;
      }
      w = (w || '') + ch; i++;
    }
    end(null);
    return cmds.filter(c => c.words.length || c.redir.out || c.redir.err);
  };
  /* Expande curingas sem aspas (ex.: /var/log/*.log). */
  P.expand = function (words) {
    const out = [];
    for (const { v, q } of words) {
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
      if (c.redir.out) r = { o: '', e: 'bash: redirecionar a saída para arquivo (>) não é suportado neste simulador.', c: 1 };
      else r = this.run(argv, stdin, tty);
      if (c.redir.err !== '/dev/null' && r.e) errs.push(r.e);
      last = r.c;
      if (r.clear) res.clear = true;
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
      if (a[0] === '-l') return { o: this.cfg.sudo ? `Matching Defaults entries for ${this.user} on ${this.host}:\n    env_reset, secure_path=/usr/local/sbin\\:/usr/local/bin\\:/usr/sbin\\:/usr/bin\\:/sbin\\:/bin\n\nUser ${this.user} may run the following commands on ${this.host}:\n    (ALL : ALL) ALL` : `Sorry, user ${this.user} may not run sudo on ${this.host}.`, c: this.cfg.sudo ? 0 : 1 };
      if (!a.length) return { e: 'usage: sudo command', c: 1 };
      if (a[0] === '-i' || a[0] === '-s') return this.c_su();
      if (!this.cfg.sudo) return { e: `${this.user} is not in the sudoers file.  This incident will be reported.`, c: 1 };
      this.euid = 'root'; [cmd, ...a] = a;
    }
    const f = this['c_' + cmd];
    if (cmd === 'll') return this.c_ls(['-l'].concat(a), stdin, tty);
    if (cmd === 'more') return this.c_cat(a, stdin, tty);
    if (!f || !HELP[cmd]) return { e: `${cmd}: command not found`, c: 127 };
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

  P.c_help = function () {
    return { o: 'Comandos deste terminal simulado:\n' + Object.keys(HELP).map(k => '  ' + pad(k, 9) + HELP[k]).join('\n') + '\n\nDica: ↑ e ↓ repetem comandos; Tab completa nomes; | liga um comando no outro.', c: 0 };
  };
  P.c_man = function (a) {
    if (!a[0]) return { e: 'What manual page do you want?', c: 1 };
    return HELP[a[0]] ? { o: `${a[0]}: ${HELP[a[0]]}`, c: 0 } : { e: `No manual entry for ${a[0]}`, c: 16 };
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
    return { o: `uid=${u.uid}(${n}) gid=${gid(u.groups[0])}(${u.groups[0]}) groups=` + u.groups.map(g => `${gid(g)}(${g})`).join(','), c: 0 };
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
    const widths = ns => { W = [0, 0, 0, 0]; ns.forEach(n => [links(n), n.owner, n.group, this.size(n)].forEach((v, i) => { W[i] = Math.max(W[i], String(v).length); })); };
    const row = (name, n) => long
      ? `${this.modeStr(n)} ${pad(links(n), W[0], true)} ${pad(n.owner, W[1])} ${pad(n.group, W[2])} ${pad(this.size(n), W[3], true)} ${n.mt} ${nm(name, n)}`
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
      if (all) { ent.unshift(['..', this.node(this.abs(p) + '/..') || n]); ent.unshift(['.', n]); }
      if (long) out.push('total ' + ent.reduce((t, [, x]) => t + Math.ceil(this.size(x) / 4096) * 4, 0));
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
    const { o, rest } = opts(a, 'e');
    if (o.color || o['color=auto']) void 0;
    let pat = o.e != null ? o.e : rest.shift();
    if (pat == null) return { e: 'Usage: grep [OPTION]... PATTERNS [FILE]...', c: 2 };
    if (!(o.E || o['extended-regexp'])) pat = pat.replace(/\\([|+?(){}])/g, '\u0000$1').replace(/([|+?(){}])/g, '\\$1').replace(/\u0000\\?/g, '');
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
      L.forEach((l, i) => {
        re.lastIndex = 0;
        const m = re.test(l);
        if (m === !!o.v) return;
        cnt++; hits++; any = true;
        if (o.c || o.l) return;
        const pre = (multi ? x.name + ':' : '') + (o.n ? (i + 1) + ':' : '');
        if (o.o && !o.v) { re.lastIndex = 0; (l.match(re) || []).forEach(s => out.push(pre + s)); }
        else out.push(pre + l);
      });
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
    const { o, rest } = opts(a);
    const { list, errs } = this.inputs('sort', rest, stdin);
    let L = list.flatMap(x => lines(x.c));
    const num = s => { const m = /^\s*(-?\d+(\.\d+)?)/.exec(s); return m ? parseFloat(m[1]) : 0; };
    L.sort((x, y) => o.n ? num(x) - num(y) || (x < y ? -1 : x > y ? 1 : 0) : x.localeCompare(y, 'en'));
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
    const m = /^\s*(?:\/(.*)\/\s*)?\{\s*print\s*(.*?)\s*;?\s*\}\s*$/.exec(prog);
    if (!m) return { e: 'awk: este simulador entende só programas no formato \'{print $1, $3}\' ou \'/padrão/ {print $1}\'.', c: 2 };
    const filt = m[1] ? new RegExp(m[1]) : null;
    const exprs = m[2] ? m[2].split(/\s*,\s*/) : ['$0'];
    const { list, errs } = this.inputs('awk', rest, stdin);
    const out = [];
    list.flatMap(x => lines(x.c)).forEach(l => {
      if (filt && !filt.test(l)) return;
      const F = o.F == null ? l.trim().split(/\s+/) : l.split(o.F);
      const NF = F.length;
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
    if (a.includes('-r')) { delete tabs[u]; return { o: '', c: 0 }; }
    if (a.includes('-e')) return { e: 'crontab: editar (-e) não está disponível neste simulador; use crontab -l para ver.', c: 1 };
    return tabs[u] ? { o: tabs[u].replace(/\n$/, ''), c: 0 } : { e: `no crontab for ${u}`, c: 1 };
  };
  P.c_su = function () {
    return { e: 'su: abrir um shell de root não é suportado neste simulador; use sudo antes de cada comando (ex.: sudo cat /etc/shadow).', c: 1 };
  };
  P.c_last = function () { return { o: (this.cfg.last || 'wtmp begins Mon Nov  2 00:00:01 2026').replace(/\n$/, ''), c: 0 }; };

  Shell.HELP = HELP;
  Shell.strip = strip;
  G.CVShell = Shell;
})(typeof window !== 'undefined' ? window : globalThis);
