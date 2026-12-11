/* Cyber Visual — js/kql.js
   Console KQL simulado (Kusto Query Language, a linguagem de consulta do Microsoft Sentinel e da
   caça avançada do Defender XDR) para os laboratórios. Não consulta nada de verdade: as tabelas vêm
   do cfg de cada lab (data/labs/kql-*.js) e o motor imita um subconjunto da linguagem.
   As mensagens de erro ficam em inglês, como no portal real; a explicação em português fica na missão.
   Sem DOM: o mesmo código roda no navegador (js/labs.js) e no validador (scripts/validate.mjs).

   cfg = { user, host, prompt?, now: 'ISO' (o "agora" de ago()), tables: { Nome: { d: 'descrição',
           cols: { Coluna: 'datetime'|'string'|'int'|'long'|'real'|'bool' }, rows: [ { Coluna: valor } ] } } }
   new CVKql(cfg).exec(linha) → { line, argv, out, err, code, rows, cols }   (rows/cols: o resultado completo)
   Uma consulta por linha; os operadores vêm depois de |. */
(function (G) {
  'use strict';
  const MAXROWS = 30, MAXCELL = 54;
  const pad = (s, n, left) => { s = String(s); return s.length >= n ? s : left ? ' '.repeat(n - s.length) + s : s + ' '.repeat(n - s.length); };

  /* ---------- valores: datetime e timespan ---------- */
  function DT(ms) { this.ms = ms; }
  DT.prototype.valueOf = function () { return this.ms; };
  DT.prototype.toString = function () { return isNaN(this.ms) ? '' : new Date(this.ms).toISOString().replace(/\.000Z$/, 'Z'); };
  function TS(ms) { this.ms = ms; }
  TS.prototype.valueOf = function () { return this.ms; };
  TS.prototype.toString = function () {
    let s = Math.abs(this.ms) / 1000 | 0; const neg = this.ms < 0 ? '-' : '';
    const d = s / 86400 | 0; s %= 86400;
    const two = n => String(n).padStart(2, '0');
    return neg + (d ? d + '.' : '') + two(s / 3600 | 0) + ':' + two((s % 3600) / 60 | 0) + ':' + two(s % 60);
  };
  const UNIT = { d: 864e5, day: 864e5, days: 864e5, h: 36e5, hr: 36e5, hrs: 36e5, hour: 36e5, hours: 36e5, m: 6e4, min: 6e4, minute: 6e4, minutes: 6e4, s: 1e3, sec: 1e3, second: 1e3, seconds: 1e3, ms: 1, millisecond: 1, milliseconds: 1 };
  const parseDT = s => { const v = Date.parse(String(s).trim().replace(/^(\d{4}-\d\d-\d\d)$/, '$1T00:00:00Z').replace(/^(\d{4}-\d\d-\d\d[ T]\d\d:\d\d(:\d\d(\.\d+)?)?)$/, '$1Z').replace(' ', 'T')); return new DT(v); };

  function KErr(msg) { this.message = msg; }

  /* ---------- ajuda (Tab e help) ---------- */
  const HELP = {
    SigninLogs: 'entradas (logins) no Microsoft Entra ID: quem, de onde, se deu certo (ResultType "0" = sucesso; a coluna é texto)',
    SecurityEvent: 'eventos de segurança do Windows (4624 logon, 4625 falha, 4688 processo, 4720 conta criada, 4732 grupo)',
    Syslog: 'logs de servidores Linux (sshd, sudo, cron...) enviados pelo agente',
    DeviceNetworkEvents: 'conexões de rede vistas pelo Defender for Endpoint em cada dispositivo',
    ThreatIntelligenceIndicator: 'indicadores de inteligência de ameaças (IPs, domínios) conhecidos como maliciosos',
    AuditLogs: 'auditoria do Microsoft Entra ID: quem mudou o quê (métodos de MFA, consentimento a apps, senhas, grupos)',
    OfficeActivity: 'atividade no Microsoft 365 (Exchange, SharePoint): regras de caixa de correio, acesso a e-mails',
    where: 'filtra linhas: | where IPAddress == "203.0.113.45"',
    project: 'escolhe (e renomeia) colunas: | project TimeGenerated, IP = IPAddress',
    'project-away': 'tira colunas do resultado: | project-away Location',
    'project-rename': 'renomeia colunas: | project-rename IP = IPAddress',
    extend: 'cria uma coluna calculada: | extend Hora = bin(TimeGenerated, 1h)',
    summarize: 'agrupa e conta: | summarize Tentativas = count() by IPAddress',
    sort: 'ordena: | sort by TimeGenerated desc (order by é o mesmo)',
    order: 'o mesmo que sort: | order by count_ desc',
    top: 'as N primeiras por uma coluna: | top 5 by Tentativas desc',
    take: 'mostra só N linhas: | take 10 (limit é o mesmo)',
    limit: 'o mesmo que take: | limit 10',
    distinct: 'valores sem repetição: | distinct IPAddress',
    'mv-expand': 'abre uma lista (coluna dynamic) em várias linhas, uma por item: | mv-expand ConditionalAccessPolicies',
    count: 'conta as linhas do resultado: | count',
    getschema: 'mostra as colunas e os tipos da tabela: SigninLogs | getschema',
    render: 'desenha um gráfico simples: | render columnchart (ou timechart, barchart)',
    search: 'procura um texto em todas as tabelas: search "203.0.113.45" (search * pega todas as linhas)',
    union: 'junta tabelas: union withsource=Tabela SigninLogs, AuditLogs (ou union withsource=Tabela * | distinct Tabela)',
    'count()': 'agregação: número de linhas de cada grupo (dentro de summarize)',
    'dcount()': 'agregação: quantos valores diferentes (dcount(UserPrincipalName))',
    'countif()': 'agregação: conta só as linhas em que a condição é verdadeira',
    'min()': 'agregação: menor valor (o primeiro horário, com min(TimeGenerated))',
    'max()': 'agregação: maior valor (o último horário, com max(TimeGenerated))',
    'make_set()': 'agregação: lista dos valores diferentes',
    'ago()': 'agora menos um intervalo: where TimeGenerated > ago(1d)',
    'bin()': 'arredonda para baixo em faixas: bin(TimeGenerated, 1h)',
    'strcat()': 'junta textos: strcat(Computer, " - ", Account)',
    'isnotempty()': 'verdadeiro se o valor não está vazio',
    'tostring()': 'transforma em texto (útil com campos dynamic: tostring(InitiatedBy.user.userPrincipalName))',
    'array_length()': 'número de itens de uma lista dynamic',
    'parse_json()': 'lê um texto JSON como dynamic: extend P = parse_json(Parameters) | mv-expand P (todynamic() é o mesmo)',
    '.campo': 'lê um campo de uma coluna dynamic: LocationDetails.city, TargetResources[0].displayName',
    'search * | distinct $table': 'lista as tabelas do workspace que têm dados (tables é um atalho deste simulador)',
    help: 'esta ajuda (help where mostra um item)', clear: 'limpa a tela'
  };
  const OPS = ['where', 'project', 'project-away', 'project-rename', 'extend', 'summarize', 'sort', 'order', 'top', 'take', 'limit', 'distinct', 'mv-expand', 'count', 'getschema', 'render'];
  const SOON = { join: 'join', parse: 'parse', lookup: 'lookup', 'make-series': 'make-series', evaluate: 'evaluate', let: 'let', 'as': 'as', invoke: 'invoke', serialize: 'serialize', sample: 'sample', facet: 'facet', fork: 'fork' };
  const FUNCS = ['ago', 'now', 'bin', 'floor', 'strcat', 'tolower', 'toupper', 'tostring', 'toint', 'tolong', 'todatetime', 'datetime', 'isempty', 'isnotempty', 'isnull', 'isnotnull', 'strlen', 'iff', 'iif', 'not', 'startofday', 'substring', 'datetime_diff', 'hourofday', 'array_length', 'parse_json', 'todynamic'];
  const AGGS = ['count', 'countif', 'dcount', 'min', 'max', 'sum', 'avg', 'make_set', 'make_list', 'take_any', 'any', 'arg_max', 'arg_min'];
  const STROPS = ['has', 'contains', 'startswith', 'endswith', 'has_cs', 'contains_cs', 'startswith_cs', 'endswith_cs'];

  /* ---------- tokens ---------- */
  function lex(s) {
    const T = []; let i = 0;
    while (i < s.length) {
      const ch = s[i], rest = s.slice(i);
      let m;
      if (/\s/.test(ch)) { i++; continue; }
      if (rest.startsWith('//')) break;
      if (ch === '"' || ch === "'" || (ch === '@' && (s[i + 1] === '"' || s[i + 1] === "'"))) {
        const verb = ch === '@'; if (verb) i++;
        const q = s[i]; let j = i + 1, v = '';
        while (j < s.length && s[j] !== q) { if (s[j] === '\\' && !verb && j + 1 < s.length) { j++; v += { n: '\n', t: '\t' }[s[j]] || s[j]; } else v += s[j]; j++; }
        if (j >= s.length) throw new KErr(`Syntax error: unterminated string literal (faltou fechar as aspas ${q})`);
        T.push({ t: 'str', v }); i = j + 1; continue;
      }
      if ((m = /^\d+\.\d+\.\d+\.\d+/.exec(rest))) throw new KErr(`Syntax error: unexpected '${m[0]}'. Texto (como um IP) vai entre aspas: "${m[0]}"`);
      if ((m = /^(\d+(?:\.\d+)?)(milliseconds|millisecond|minutes|minute|seconds|second|hours|hour|days|day|min|sec|hrs|hr|ms|d|h|m|s)(?![\w])/.exec(rest))) { T.push({ t: 'ts', v: new TS(parseFloat(m[1]) * UNIT[m[2]]), raw: m[0] }); i += m[0].length; continue; }
      if ((m = /^\d+[A-Za-z_]\w*/.exec(rest)) && !/^\d+e[+-]?\d+$/i.test(m[0])) throw new KErr(`Syntax error: invalid literal '${m[0]}'. Intervalos de tempo: 1d (dia), 2h (horas), 30m (minutos), 10s (segundos)`);
      if ((m = /^\d+(\.\d+)?(e[+-]?\d+)?(?![\w])/i.exec(rest))) { T.push({ t: 'num', v: parseFloat(m[0]), raw: m[0] }); i += m[0].length; continue; }
      if ((m = /^(datetime|todatetime)\s*\(\s*([^)"']*?)\s*\)/.exec(rest)) && m[2]) {
        if (/^now$/i.test(m[2])) { T.push({ t: 'id', v: 'now' }, { t: 'op', v: '(' }, { t: 'op', v: ')' }); i += m[0].length; continue; }
        const d = parseDT(m[2]); if (isNaN(d.ms)) throw new KErr(`Syntax error: invalid datetime literal '${m[2]}' (use datetime(2026-12-03T08:00:00Z))`);
        T.push({ t: 'lit', v: d, raw: m[0] }); i += m[0].length; continue;
      }
      if ((m = /^![A-Za-z_]+/.exec(rest))) { T.push({ t: 'op', v: m[0] }); i += m[0].length; continue; }
      if ((m = /^[A-Za-z_$][\w$]*(-[a-z]+)*/.exec(rest))) {
        /* nomes com hífen só para operadores (project-away); em expressões, a-b é subtração */
        let w = m[0];
        if (w.includes('-') && !OPS.includes(w) && !SOON[w]) w = w.split('-')[0];
        if (w === 'in' && s[i + w.length] === '~') { T.push({ t: 'id', v: 'in~' }); i += 3; continue; }
        T.push({ t: 'id', v: w }); i += w.length; continue;
      }
      if ((m = /^(==|!=|=~|!~|>=|<=|\.\.|[=<>()+\-*/%,.|;\[\]{}:])/.exec(rest))) { T.push({ t: 'op', v: m[0] }); i += m[0].length; continue; }
      throw new KErr(`Syntax error: unexpected character '${ch}'`);
    }
    return T;
  }
  /* divide a consulta nos | que estão fora de aspas e parênteses */
  function splitPipes(T) {
    const segs = [[]]; let depth = 0;
    T.forEach(t => {
      if (t.t === 'op' && t.v === '(') depth++;
      if (t.t === 'op' && t.v === ')') depth--;
      if (t.t === 'op' && t.v === '|' && depth <= 0) segs.push([]); else segs[segs.length - 1].push(t);
    });
    return segs;
  }

  /* ---------- comparações ---------- */
  const isNum = v => typeof v === 'number' || (typeof v === 'string' && /^-?\d+(\.\d+)?$/.test(v.trim()));
  const empty = v => v == null || v === '' || (typeof v === 'number' && isNaN(v));
  function eq(a, b) {
    if (a == null || b == null) return false;
    if (a instanceof DT || b instanceof DT) { const x = a instanceof DT ? a : parseDT(a), y = b instanceof DT ? b : parseDT(b); return x.ms === y.ms; }
    if (a instanceof TS || b instanceof TS) return +a === +b;
    if (typeof a === 'boolean' || typeof b === 'boolean') return String(a).toLowerCase() === String(b).toLowerCase();
    if (isDyn(a) || isDyn(b)) return sval(a) === sval(b);
    if (typeof a === 'number' && typeof b === 'number') return a === b;
    if ((typeof a === 'number' || typeof b === 'number') && isNum(a) && isNum(b)) return +a === +b;
    return String(a) === String(b);
  }
  function cmp(a, b) {
    if (a == null && b == null) return 0; if (a == null) return -1; if (b == null) return 1;
    if (a instanceof DT || b instanceof DT) { const x = a instanceof DT ? a.ms : parseDT(a).ms, y = b instanceof DT ? b.ms : parseDT(b).ms; return x - y; }
    if (a instanceof TS || b instanceof TS) return +a - +b;
    if (isNum(a) && isNum(b) && (typeof a === 'number' || typeof b === 'number')) return +a - +b;
    if (typeof a === 'number' && typeof b === 'number') return a - b;
    const x = String(a), y = String(b); return x < y ? -1 : x > y ? 1 : 0;
  }
  const hasTerm = (hay, term, cs) => {
    let h = sval(hay), t = sval(term);
    if (!cs) { h = h.toLowerCase(); t = t.toLowerCase(); }
    if (!t) return true;
    const w = c => !!c && /[\p{L}\p{N}_]/u.test(c);
    for (let i = h.indexOf(t); i >= 0; i = h.indexOf(t, i + 1)) {
      if ((!w(t[0]) || !w(h[i - 1])) && (!w(t[t.length - 1]) || !w(h[i + t.length]))) return true;
    }
    return false;
  };
  /* dynamic (listas e objetos JSON, como ConditionalAccessPolicies e InitiatedBy) vira texto JSON, como no Kusto */
  const isDyn = v => v != null && typeof v === 'object' && !(v instanceof DT) && !(v instanceof TS);
  const sval = v => v == null ? '' : isDyn(v) ? JSON.stringify(v) : String(v);
  const STRF = {
    has: (a, b) => hasTerm(a, b), has_cs: (a, b) => hasTerm(a, b, true),
    contains: (a, b) => sval(a).toLowerCase().includes(sval(b).toLowerCase()), contains_cs: (a, b) => sval(a).includes(sval(b)),
    startswith: (a, b) => sval(a).toLowerCase().startsWith(sval(b).toLowerCase()), startswith_cs: (a, b) => sval(a).startsWith(sval(b)),
    endswith: (a, b) => sval(a).toLowerCase().endsWith(sval(b).toLowerCase()), endswith_cs: (a, b) => sval(a).endsWith(sval(b))
  };
  const typeOf = v => v instanceof DT ? 'datetime' : v instanceof TS ? 'timespan' : typeof v === 'number' ? (Number.isInteger(v) ? 'long' : 'real') : typeof v === 'boolean' ? 'bool' : isDyn(v) ? 'dynamic' : 'string';

  /* ---------- parser de expressões ----------
     P(tokens, cols, ctx) devolve funções row => valor. cols: [{ n, t }] da etapa atual. */
  function Parser(T, cols, ctx) { this.T = T; this.i = 0; this.cols = cols; this.ctx = ctx; }
  const PP = Parser.prototype;
  PP.peek = function (k) { return this.T[this.i + (k || 0)]; };
  PP.is = function (v, k) { const t = this.peek(k); return !!t && (t.t === 'op' || t.t === 'id') && t.v === v; };
  PP.next = function () { return this.T[this.i++]; };
  PP.end = function () { return this.i >= this.T.length; };
  PP.want = function (v, what) {
    if (this.is(v)) return this.next();
    const t = this.peek();
    throw new KErr(`Syntax error: expected '${v}'${what ? ' ' + what : ''} but found ${t ? `'${t.raw || t.v}'` : 'end of query'}`);
  };
  PP.ident = function (what) {
    const t = this.peek();
    if (!t || t.t !== 'id') throw new KErr(`Syntax error: expected ${what || 'a column name'} but found ${t ? `'${t.raw || t.v}'` : 'end of query'}`);
    this.i++; return t.v;
  };
  PP.colIx = function (name) {
    const k = this.cols.findIndex(c => c.n === name);
    if (k >= 0) return k;
    const ci = this.cols.find(c => c.n.toLowerCase() === name.toLowerCase());
    throw new KErr(`'${this.ctx}' operator: Failed to resolve scalar expression named '${name}'` + (ci ? `. Did you mean '${ci.n}'? Column names are case-sensitive.` : `. Use getschema to list the columns.`));
  };
  PP.expr = function () { return this.or(); };
  PP.or = function () {
    let l = this.and();
    while (this.is('or')) { this.next(); const a = l, b = this.and(); l = r => !!a(r) || !!b(r); }
    return l;
  };
  PP.and = function () {
    let l = this.cmp();
    while (this.is('and')) { this.next(); const a = l, b = this.cmp(); l = r => !!a(r) && !!b(r); }
    return l;
  };
  PP.list = function () {
    this.want('(', "after 'in'");
    const xs = [];
    if (!this.is(')')) { do { xs.push(this.add()); } while (this.is(',') && this.next()); }
    this.want(')', 'to close the list');
    return xs;
  };
  PP.cmp = function () {
    const l = this.add();
    const t = this.peek();
    if (!t) return l;
    const v = t.v;
    if (t.t === 'op' && v === '=') throw new KErr(`Syntax error: unexpected '='. To compare values use '==' (dois sinais de igual).`);
    const neg = typeof v === 'string' && v[0] === '!' && v.length > 2 && /[a-z]/.test(v[1]);
    const base = neg ? v.slice(1) : v;
    if (t.t === 'op' && ['==', '!=', '=~', '!~', '<', '>', '<=', '>='].includes(v)) {
      this.next(); const r = this.add();
      const F = {
        '==': (a, b) => eq(a, b), '!=': (a, b) => a != null && b != null && !eq(a, b),
        '=~': (a, b) => sval(a).toLowerCase() === sval(b).toLowerCase(), '!~': (a, b) => sval(a).toLowerCase() !== sval(b).toLowerCase(),
        '<': (a, b) => a != null && b != null && cmp(a, b) < 0, '>': (a, b) => a != null && b != null && cmp(a, b) > 0,
        '<=': (a, b) => a != null && b != null && cmp(a, b) <= 0, '>=': (a, b) => a != null && b != null && cmp(a, b) >= 0
      }[v];
      return row => F(l(row), r(row));
    }
    if (STRF[base] && (t.t === 'id' || neg)) {
      this.next(); const r = this.add(), f = STRF[base];
      return neg ? row => !f(l(row), r(row)) : row => f(l(row), r(row));
    }
    if ((t.t === 'id' && (v === 'in' || v === 'in~' || v === 'has_any')) || (neg && (base === 'in' || base === 'in~'))) {
      this.next();
      const xs = this.list(), ci = base === 'in~';
      let f;
      if (base === 'has_any') f = row => { const a = l(row); return xs.some(x => hasTerm(a, x(row))); };
      else f = row => { const a = l(row); if (a == null) return false; return xs.some(x => ci ? sval(a).toLowerCase() === sval(x(row)).toLowerCase() : eq(a, x(row))); };
      return neg ? row => !f(row) : f;
    }
    if (t.t === 'id' && v === 'between') {
      this.next(); this.want('(');
      const a = this.add(); this.want('..', "inside between(a .. b)"); const b = this.add(); this.want(')');
      return row => { const x = l(row); return x != null && cmp(x, a(row)) >= 0 && cmp(x, b(row)) <= 0; };
    }
    return l;
  };
  function arith(op, a, b) {
    if (a == null || b == null) return null;
    if (op === '+' || op === '-') {
      const s = op === '+' ? 1 : -1;
      if (a instanceof DT && b instanceof TS) return new DT(a.ms + s * b.ms);
      if (a instanceof TS && b instanceof DT && s > 0) return new DT(a.ms + b.ms);
      if (a instanceof DT && b instanceof DT && s < 0) return new TS(a.ms - b.ms);
      if (a instanceof TS && b instanceof TS) return new TS(a.ms + s * b.ms);
      if (typeof a === 'number' && typeof b === 'number') return a + s * b;
    }
    if (typeof a === 'number' && typeof b === 'number') return op === '*' ? a * b : op === '/' ? (b ? a / b : null) : op === '%' ? (b ? a % b : null) : null;
    if (a instanceof TS && typeof b === 'number') return op === '*' ? new TS(a.ms * b) : op === '/' ? new TS(a.ms / b) : null;
    if (a instanceof TS && b instanceof TS && op === '/') return a.ms / b.ms;
    throw new KErr(`Semantic error: operator '${op}' cannot be applied to ${typeOf(a)} and ${typeOf(b)} (para juntar textos use strcat())`);
  }
  PP.add = function () {
    let l = this.mul();
    while (this.is('+') || this.is('-')) { const op = this.next().v, a = l, b = this.mul(); l = r => arith(op, a(r), b(r)); }
    return l;
  };
  PP.mul = function () {
    let l = this.unary();
    while (this.is('*') || this.is('/') || this.is('%')) { const op = this.next().v, a = l, b = this.unary(); l = r => arith(op, a(r), b(r)); }
    return l;
  };
  PP.unary = function () {
    if (this.is('-')) { this.next(); const a = this.unary(); return r => { const v = a(r); return v instanceof TS ? new TS(-v.ms) : v == null ? null : -v; }; }
    return this.prim();
  };
  PP.prim = function () {
    const t = this.next();
    if (!t) throw new KErr(`Syntax error: the expression is incomplete (faltou algo depois de '${(this.T[this.i - 2] || {}).v || this.ctx}')`);
    if (t.t === 'str' || t.t === 'num' || t.t === 'ts' || t.t === 'lit') return () => t.v;
    if (t.t === 'op' && t.v === '(') { const e = this.expr(); this.want(')', 'to close the parenthesis'); return this.path(e); }
    if (t.t === 'op') throw new KErr(`Syntax error: unexpected '${t.v}'`);
    const name = t.v;
    if (name === 'true' || name === 'false') return () => name === 'true';
    if (this.is('(')) return this.path(this.call(name));
    if (OPS.includes(name) && name !== 'count') throw new KErr(`Syntax error: '${name}' is a query operator; it must come after a pipe ( | ${name} ... )`);
    const k = this.colIx(name);
    return this.path(row => row[k]);
  };
  /* acesso a campos de dynamic: Coluna.campo, Coluna["campo"], Coluna[0] (campo que não existe dá vazio) */
  PP.path = function (f) {
    for (;;) {
      if (this.is('.') && this.peek(1) && this.peek(1).t === 'id') {
        this.next(); const key = this.next().v, g = f;
        f = row => { const v = g(row); return v != null && typeof v === 'object' && !Array.isArray(v) && !(v instanceof DT) && !(v instanceof TS) && Object.prototype.hasOwnProperty.call(v, key) ? v[key] : null; };
      } else if (this.is('[')) {
        this.next(); const kf = this.add(); this.want(']', "to close the index"); const g = f;
        f = row => {
          const v = g(row), key = kf(row);
          if (Array.isArray(v) && typeof key === 'number') { const i = key < 0 ? v.length + key : key; return i >= 0 && i < v.length ? v[i] : null; }
          return v != null && typeof v === 'object' && !Array.isArray(v) && typeof key === 'string' && Object.prototype.hasOwnProperty.call(v, key) ? v[key] : null;
        };
      } else return f;
    }
  };
  PP.args = function () {
    this.want('(');
    const xs = [];
    if (!this.is(')')) { do { xs.push(this.expr()); } while (this.is(',') && this.next()); }
    this.want(')', 'to close the function call');
    return xs;
  };
  PP.call = function (name) {
    const now = this.ctx_now;
    if (AGGS.includes(name)) throw new KErr(`Semantic error: '${name}()' is an aggregation function and can only be used inside summarize (ex.: | summarize ${name === 'count' ? 'count()' : name + '(Coluna)'} by Coluna)`);
    const a = this.args();
    const n = (min, max) => { if (a.length < min || a.length > (max == null ? min : max)) throw new KErr(`Semantic error: function '${name}' expects ${min === max || max == null ? min : min + '-' + max} argument(s)`); };
    switch (name) {
      case 'ago': n(1); return r => { const x = a[0](r); return x instanceof TS ? new DT(now - x.ms) : null; };
      case 'now': n(0, 1); return r => new DT(now + (a[0] ? +a[0](r) : 0));
      case 'bin': case 'floor': n(2); return r => {
        const x = a[0](r), s = a[1](r);
        if (x == null || !s) return null;
        if (x instanceof DT) return new DT(Math.floor(x.ms / +s) * +s);
        if (x instanceof TS) return new TS(Math.floor(x.ms / +s) * +s);
        return Math.floor(+x / +s) * +s;
      };
      case 'startofday': n(1); return r => { const x = a[0](r); return x instanceof DT ? new DT(Math.floor(x.ms / 864e5) * 864e5) : null; };
      case 'hourofday': n(1); return r => { const x = a[0](r); return x instanceof DT ? new Date(x.ms).getUTCHours() : null; };
      case 'strcat': if (!a.length) n(1, 64); return r => a.map(f => sval(f(r))).join('');
      case 'tolower': n(1); return r => sval(a[0](r)).toLowerCase();
      case 'toupper': n(1); return r => sval(a[0](r)).toUpperCase();
      case 'tostring': n(1); return r => { const v = a[0](r); return v == null ? '' : sval(v); };
      /* texto JSON → dynamic, como no Kusto: dynamic fica como está; texto que não é JSON válido volta como texto */
      case 'parse_json': case 'todynamic': n(1); return r => {
        const v = a[0](r);
        if (v == null || typeof v !== 'string') return v == null ? null : v;
        try { return JSON.parse(v); } catch (e) { return v; }
      };
      case 'array_length': n(1); return r => { const v = a[0](r); return Array.isArray(v) ? v.length : null; };
      case 'strlen': n(1); return r => sval(a[0](r)).length;
      case 'substring': n(2, 3); return r => { const s = sval(a[0](r)), b = +a[1](r); return a[2] ? s.substr(b, +a[2](r)) : s.slice(b); };
      case 'toint': case 'tolong': n(1); return r => { const v = parseInt(sval(a[0](r)), 10); return isNaN(v) ? null : v; };
      case 'todatetime': case 'datetime': n(1); return r => { const v = a[0](r); return v instanceof DT ? v : parseDT(v); };
      case 'isempty': n(1); return r => empty(a[0](r));
      case 'isnotempty': n(1); return r => !empty(a[0](r));
      case 'isnull': n(1); return r => a[0](r) == null;
      case 'isnotnull': n(1); return r => a[0](r) != null;
      case 'not': n(1); return r => !a[0](r);
      case 'iff': case 'iif': n(3); return r => a[0](r) ? a[1](r) : a[2](r);
      case 'datetime_diff': n(3); return r => {
        const u = sval(a[0](r)).toLowerCase(), x = a[1](r), y = a[2](r);
        if (!(x instanceof DT) || !(y instanceof DT)) return null;
        const per = { day: 864e5, hour: 36e5, minute: 6e4, second: 1e3 }[u];
        return per ? Math.round((x.ms - y.ms) / per) : null;
      };
    }
    const ci = FUNCS.concat(AGGS).find(f => f.toLowerCase() === name.toLowerCase());
    throw new KErr(`Semantic error: unknown function '${name}'` + (ci ? `. Did you mean '${ci}'? Function names are case-sensitive.` : ''));
  };

  /* ---------- formatação ---------- */
  const show = v => v == null ? '' : Array.isArray(v) ? JSON.stringify(v.map(x => x instanceof DT || x instanceof TS ? String(x) : x)) : isDyn(v) ? JSON.stringify(v) : typeof v === 'number' ? (Number.isInteger(v) ? String(v) : String(Math.round(v * 1000) / 1000)) : String(v);
  const cut = (s, n) => { n = n || MAXCELL; return s.length > n ? s.slice(0, n - 1) + '…' : s; };
  function table(cols, rows, max) {
    const shown = rows.slice(0, max == null ? MAXROWS : max);
    const cells = shown.map(r => cols.map((c, k) => cut(show(r[k]).replace(/\n/g, ' '), k === cols.length - 1 ? 200 : MAXCELL)));
    const w = cols.map((c, k) => Math.max(c.n.length, ...cells.map(x => x[k].length)));
    const num = cols.map((c, k) => shown.length > 0 && shown.every(r => r[k] == null || typeof r[k] === 'number'));
    const line = xs => xs.map((x, k) => pad(x, w[k], num[k])).join('  ').replace(/\s+$/, '');
    const out = [line(cols.map(c => c.n)), w.map(n => '-'.repeat(n)).join('  ')].concat(cells.map(line));
    return out.join('\n');
  }
  const nreg = n => n === 1 ? '1 registro' : `${n} registros`;

  /* ---------- o console ---------- */
  function Kql(cfg) {
    this.cfg = cfg || {};
    this.user = this.cfg.user || 'analista';
    this.host = this.cfg.host || 'sentinel';
    this.now = this.cfg.now ? parseDT(this.cfg.now).ms : Date.UTC(2026, 11, 3, 12, 0, 0);
    this.hist = [];
    this.tables = {};
    Object.entries(this.cfg.tables || {}).forEach(([name, tb]) => {
      const cols = Object.entries(tb.cols || {}).map(([n, t]) => ({ n, t }));
      const rows = (tb.rows || []).map(o => cols.map(c => {
        const v = o[c.n];
        if (c.t === 'datetime') return v == null || v === '' ? null : parseDT(v);
        if (c.t === 'string') return v == null ? '' : String(v);
        if (c.t === 'bool') return v == null ? null : !!v;
        if (['int', 'long', 'real'].includes(c.t)) return v == null || v === '' ? null : +v;
        return v == null ? null : v;
      }));
      this.tables[name] = { d: tb.d || HELP[name] || '', cols, rows };
    });
  }
  const K = Kql.prototype;

  K.prompt = function () { return this.cfg.prompt || 'KQL>'; };

  K.exec = function (line) {
    const res = { line: String(line).trim().replace(/\s+/g, ' '), argv: [], out: '', err: '', code: 0, rows: [], cols: [] };
    if (!res.line) return res;
    this.hist.push(String(line).trim());
    try {
      const r = this.run(res.line);
      Object.assign(res, r);
    } catch (e) {
      res.err = e instanceof KErr ? e.message : `Erro interno do simulador (${e && e.message}). Simplifique a consulta e tente de novo.`;
      res.code = 1;
    }
    return res;
  };

  K.listTables = function () {
    const names = Object.keys(this.tables);
    const w = Math.max(...names.map(n => n.length), 9);
    return 'Tabelas deste workspace (Log Analytics):\n' + names.map(n => '  ' + pad(n, w) + '  ' + pad(this.tables[n].rows.length + ' linhas', 11) + ' ' + this.tables[n].d).join('\n') +
      '\n\nComece com o nome de uma tabela, por exemplo: ' + (names[0] || 'SigninLogs') + ' | take 10';
  };

  K.help = function (what) {
    if (what) {
      const k = what.replace(/^\|\s*/, '');
      const hit = HELP[k] != null ? k : HELP[k + '()'] != null ? k + '()' : Object.keys(HELP).find(x => x.toLowerCase() === k.toLowerCase());
      if (hit) return { out: `${hit}: ${HELP[hit]}` };
      if (this.tables[k]) return { out: `${k}: ${this.tables[k].d}\nColunas: ${this.tables[k].cols.map(c => c.n).join(', ')}` };
      return { out: `Nada na ajuda sobre "${k}". Digite help para ver tudo.` };
    }
    const op = OPS.map(o => '  ' + pad(o, 15) + HELP[o]).join('\n');
    const fn = Object.keys(HELP).filter(k => k.endsWith('()')).map(o => '  ' + pad(o, 15) + HELP[o]).join('\n');
    return { out: this.listTables() + '\n\nOperadores (depois de |):\n' + op + '\n\nFunções:\n' + fn +
      '\n\nComparações: ==  !=  =~ (ignora maiúsculas)  >  <  >=  <=  has  contains  startswith  in (...)  and  or' +
      '\nOutros comandos: search "texto", search * | distinct $table, union withsource=Tabela *, help <item>, clear, submit CV{...}' +
      '\nDica: ↑ e ↓ repetem consultas; Tab completa nomes de tabelas, operadores e colunas.' };
  };

  K.run = function (q) {
    q = q.replace(/;\s*$/, '');
    if (/^help\b/i.test(q)) return this.help(q.slice(4).trim());
    if (/^tables$/i.test(q)) return { out: this.listTables() };
    /* comandos de gerenciamento (.show, .create...) são do Azure Data Explorer; o Log Analytics só aceita consultas */
    if (/^\.|^show\s+tables$/i.test(q)) throw new KErr(`Syntax error: Query could not be parsed at '${q[0] === '.' ? '.' : 'show'}' on line [1,0]` +
      `\n'.show tables' e os outros comandos que começam com ponto são de gerenciamento do Azure Data Explorer (ADX) e não rodam no Log Analytics nem no Sentinel.` +
      ` Para listar as tabelas: search * | distinct $table  (ou: union withsource=Tabela * | distinct Tabela)`);
    if (/^(clear|cls)$/i.test(q)) return { clear: true };
    const T = lex(q);
    if (!T.length) return { out: '' };
    const segs = splitPipes(T);
    /* fonte: tabela ou search */
    let cur = this.source(segs[0]);
    let chart = null;
    for (let k = 1; k < segs.length; k++) {
      const s = segs[k];
      if (!s.length) throw new KErr(k === segs.length - 1 ? `Syntax error: the query ends with '|'. Escreva um operador depois do pipe (ex.: | take 10)` : `Syntax error: empty pipe segment ('| |')`);
      if (chart) throw new KErr(`Syntax error: render must be the last operator`);
      const r = this.op(s, cur);
      if (r.chart) chart = r.chart; else cur = r;
    }
    const total = cur.rows.length;
    let out;
    if (chart) out = this.chart(cur, chart);
    else if (!cur.cols.length) out = 'A consulta não devolveu colunas.';
    else if (!total) out = table(cur.cols, []) + '\n\nNenhum registro encontrado (0 registros). Confira os filtros: nomes, aspas e maiúsculas.';
    else {
      out = table(cur.cols, cur.rows) + '\n\n' + nreg(total);
      if (total > MAXROWS) out += ` (mostrando os ${MAXROWS} primeiros; use where, take ou summarize para reduzir)`;
    }
    /* rows para conferência: objetos { Coluna: valor } com datas em texto ISO */
    const rows = cur.rows.map(r => { const o = {}; cur.cols.forEach((c, k) => { const v = r[k]; o[c.n] = v instanceof DT || v instanceof TS ? String(v) : v; }); return o; });
    return { out, rows, cols: cur.cols.map(c => c.n) };
  };

  K.source = function (S) {
    const t = S[0];
    if (!t) throw new KErr(`Syntax error: a query must start with a table name, not with '|' (ex.: SigninLogs | take 10). Para ver as tabelas: search * | distinct $table`);
    if (t.t !== 'id') throw new KErr(`Syntax error: a query must start with a table name (ex.: SigninLogs | take 10). Para ver as tabelas: search * | distinct $table`);
    if (t.v === 'search') return this.search(S.slice(1));
    if (t.v === 'union') return this.union(S.slice(1));
    if (t.v === 'print') throw new KErr(`print: não é suportado neste simulador. Comece pela tabela (ex.: SigninLogs | take 10).`);
    if (SOON[t.v]) throw new KErr(`${t.v}: este simulador ainda não suporta '${t.v}'. Faça uma consulta por tabela e cruze os resultados pelo valor em comum (IP, usuário, horário).`);
    const tb = this.tables[t.v];
    if (!tb) {
      const ci = Object.keys(this.tables).find(n => n.toLowerCase() === t.v.toLowerCase());
      if (OPS.includes(t.v)) throw new KErr(`Syntax error: '${t.v}' must come after a table and a pipe (ex.: ${Object.keys(this.tables)[0] || 'SigninLogs'} | ${t.v} ...)`);
      throw new KErr(`'${t.v}': Failed to resolve table or column expression named '${t.v}'` + (ci ? `. Did you mean '${ci}'? Table names are case-sensitive.` : '. Para ver as tabelas: search * | distinct $table'));
    }
    if (S.length > 1) {
      const n = S[1];
      throw new KErr(`Syntax error: unexpected '${n.raw || n.v}' after '${t.v}'. Separe os operadores com | (ex.: ${t.v} | ${OPS.includes(n.v) ? n.v : 'where'} ...)`);
    }
    return { cols: tb.cols.slice(), rows: tb.rows.slice() };
  };

  K.search = function (S) {
    let names = Object.keys(this.tables), i = 0;
    if (S[0] && S[0].t === 'id' && S[0].v === 'in') {
      i = 1;
      if (!S[1] || S[1].v !== '(') throw new KErr(`Syntax error: expected '(' after 'search in'`);
      names = []; i = 2;
      while (S[i] && S[i].v !== ')') { if (S[i].t === 'id') { if (!this.tables[S[i].v]) throw new KErr(`'${S[i].v}': Failed to resolve table or column expression named '${S[i].v}'`); names.push(S[i].v); } i++; }
      i++;
    }
    const term = S[i], all = !!term && term.t === 'op' && term.v === '*';
    if (!term || (term.t !== 'str' && !all) || S.length > i + 1) throw new KErr(`Syntax error: use search "texto" (o termo entre aspas), por exemplo: search "203.0.113.45", ou search * para todas as linhas`);
    const cols = [{ n: '$table', t: 'string' }];
    names.forEach(n => this.tables[n].cols.forEach(c => { if (!cols.some(x => x.n === c.n)) cols.push({ n: c.n, t: c.t }); }));
    const rows = [];
    names.forEach(n => {
      const tb = this.tables[n];
      const map = tb.cols.map(c => cols.findIndex(x => x.n === c.n));
      tb.rows.forEach(r => {
        if (!all && !r.some(v => hasTerm(show(v), term.v))) return;
        const o = new Array(cols.length).fill(null); o[0] = n; r.forEach((v, k) => { o[map[k]] = v; });
        rows.push(o);
      });
    });
    /* como no portal, cada linha só preenche as colunas da sua tabela; aqui some com as que ficaram vazias */
    const keep = cols.map((c, k) => k).filter(k => !k || rows.some(r => r[k] != null && r[k] !== ''));
    return { cols: keep.map(k => cols[k]), rows: rows.map(r => keep.map(k => r[k])) };
  };

  /* union [kind=outer] [withsource=Coluna] [isfuzzy=true] Tabela1, Tabela2 | Prefixo* | *
     As colunas são a união das colunas das tabelas (kind=outer, o padrão); com withsource, a primeira coluna diz de
     qual tabela veio cada linha. Sem withsource não há essa coluna, como no Kusto. */
  K.union = function (S) {
    let i = 0, src = null;
    const ex = 'union withsource=Tabela SigninLogs, AuditLogs  (ou union withsource=Tabela * | distinct Tabela)';
    while (S[i] && S[i].t === 'id' && S[i + 1] && S[i + 1].t === 'op' && S[i + 1].v === '=' && ['kind', 'withsource', 'isfuzzy'].includes(S[i].v.toLowerCase())) {
      const k = S[i].v.toLowerCase(), v = S[i + 2];
      if (!v || (v.t !== 'id' && v.t !== 'lit')) throw new KErr(`Syntax error: expected a value after '${S[i].v}=' (ex.: ${ex})`);
      if (k === 'withsource') src = v.v;
      else if (k === 'kind' && !['outer', 'inner'].includes(String(v.v))) throw new KErr(`Syntax error: union kind must be outer or inner`);
      else if (k === 'kind' && v.v === 'inner') throw new KErr(`union: este simulador só faz kind=outer (o padrão), que junta todas as colunas`);
      i += 3;
    }
    const all = Object.keys(this.tables), names = [];
    for (;;) {
      const t = S[i];
      if (!t) throw new KErr(`Syntax error: union needs at least one table (ex.: ${ex})`);
      if (t.t === 'op' && t.v === '(') throw new KErr(`union: este simulador não aceita subconsultas entre parênteses; use nomes de tabelas (ex.: ${ex})`);
      let hit;
      if (t.t === 'op' && t.v === '*') { hit = all; i++; }
      else if (t.t === 'id' && S[i + 1] && S[i + 1].t === 'op' && S[i + 1].v === '*') { hit = all.filter(n => n.startsWith(t.v)); i += 2; }
      else if (t.t === 'id') {
        if (!this.tables[t.v]) throw new KErr(`'${t.v}': Failed to resolve table or column expression named '${t.v}'`);
        hit = [t.v]; i++;
      } else throw new KErr(`Syntax error: unexpected '${t.raw || t.v}' in 'union' (ex.: ${ex})`);
      hit.forEach(n => { if (!names.includes(n)) names.push(n); });
      if (S[i] && S[i].t === 'op' && S[i].v === ',') { i++; continue; }
      if (S[i]) throw new KErr(`Syntax error: unexpected '${S[i].raw || S[i].v}' in 'union'. Separe as tabelas com vírgula.`);
      break;
    }
    const cols = src ? [{ n: src, t: 'string' }] : [];
    names.forEach(n => this.tables[n].cols.forEach(c => { if (!cols.some(x => x.n === c.n)) cols.push({ n: c.n, t: c.t }); }));
    const rows = [];
    names.forEach(n => {
      const tb = this.tables[n], map = tb.cols.map(c => cols.findIndex(x => x.n === c.n));
      tb.rows.forEach(r => { const o = new Array(cols.length).fill(null); if (src) o[0] = n; r.forEach((v, k) => { o[map[k]] = v; }); rows.push(o); });
    });
    return { cols, rows };
  };

  /* lista "a, b = expr, ..." para project, extend, summarize by */
  K.items = function (p, opName, named) {
    const out = [];
    let auto = 0;
    do {
      let name = null;
      const t0 = p.peek(), t1 = p.peek(1);
      if (t0 && t0.t === 'id' && t1 && t1.t === 'op' && t1.v === '=') { name = t0.v; p.i += 2; }
      const start = p.i;
      const f = p.expr();
      const one = p.i === start + 1 && p.T[start].t === 'id' ? p.T[start].v : null;
      /* Coluna.campo.sub sem nome vira Coluna_campo_sub, como no Kusto */
      const seg = p.T.slice(start, p.i), dotted = !one && seg.length >= 3 && seg.every((t, j) => (j % 2 ? t.t === 'op' && t.v === '.' : t.t === 'id')) ? seg.filter(t => t.t === 'id').map(t => t.v).join('_') : null;
      if (!name) {
        if (one) name = one;
        else if (dotted) name = dotted;
        else if (named && p.T[start].t === 'id' && p.T[start].v === 'bin' && p.T[start + 2] && p.T[start + 2].t === 'id') name = p.T[start + 2].v;
        else name = 'Column' + (++auto);
      }
      out.push({ name, f, src: one });
    } while (p.is(',') && p.next());
    if (!p.end()) { const t = p.peek(); throw new KErr(`Syntax error: unexpected '${t.raw || t.v}' in '${opName}'` + (t.v === '=' ? '' : '. Separe as colunas com vírgula.')); }
    return out;
  };

  K.op = function (S, cur) {
    const name = S[0].v;
    const p = new Parser(S.slice(1), cur.cols, name);
    p.ctx_now = this.now;
    const typed = (rows, k, t) => t || (rows.find(r => r[k] != null) ? typeOf(rows.find(r => r[k] != null)[k]) : 'string');
    if (S[0].t !== 'id') throw new KErr(`Syntax error: expected a query operator after '|' but found '${S[0].raw || S[0].v}'`);
    switch (name) {
      case 'where': case 'filter': {
        if (p.end()) throw new KErr(`Syntax error: 'where' needs a condition (ex.: | where ResultType == "0")`);
        const f = p.expr();
        if (!p.end()) { const t = p.peek(); throw new KErr(`Syntax error: unexpected '${t.raw || t.v}' in 'where'. Para juntar condições use and / or.`); }
        return { cols: cur.cols, rows: cur.rows.filter(r => !!f(r)) };
      }
      case 'take': case 'limit': {
        const t = p.next();
        if (!t || t.t !== 'num' || !p.end()) throw new KErr(`Syntax error: '${name}' needs a number (ex.: | ${name} 10)`);
        return { cols: cur.cols, rows: cur.rows.slice(0, Math.max(0, t.v | 0)) };
      }
      case 'count': {
        if (!p.end()) throw new KErr(`Syntax error: '| count' takes no arguments. Para contar por grupo use | summarize count() by Coluna`);
        return { cols: [{ n: 'Count', t: 'long' }], rows: [[cur.rows.length]] };
      }
      case 'getschema': {
        return { cols: [{ n: 'ColumnName', t: 'string' }, { n: 'ColumnOrdinal', t: 'int' }, { n: 'ColumnType', t: 'string' }], rows: cur.cols.map((c, k) => [c.n, k, c.t || typed(cur.rows, k)]) };
      }
      case 'project': case 'extend': {
        if (p.end()) throw new KErr(`Syntax error: '${name}' needs at least one column (ex.: | ${name === 'project' ? 'project TimeGenerated, IPAddress' : 'extend Hora = bin(TimeGenerated, 1h)'})`);
        const it = this.items(p, name);
        if (name === 'project') {
          const rows = cur.rows.map(r => it.map(x => x.f(r)));
          return { cols: it.map((x, k) => ({ n: x.name, t: x.src && cur.cols.find(c => c.n === x.src) ? cur.cols.find(c => c.n === x.src).t : typed(rows, k) })), rows };
        }
        const cols = cur.cols.slice(), idx = it.map(x => { let k = cols.findIndex(c => c.n === x.name); if (k < 0) { cols.push({ n: x.name, t: null }); k = cols.length - 1; } return k; });
        const rows = cur.rows.map(r => { const o = r.slice(); it.forEach((x, j) => { o[idx[j]] = x.f(r); }); return o; });
        idx.forEach(k => { if (!cols[k].t || it.some(x => x.name === cols[k].n)) cols[k] = { n: cols[k].n, t: typed(rows, k) }; });
        return { cols, rows };
      }
      case 'project-away': {
        const ks = [];
        do { ks.push(p.colIx(p.ident('a column name'))); } while (p.is(',') && p.next());
        if (!p.end()) throw new KErr(`Syntax error: unexpected '${p.peek().v}' in 'project-away'`);
        const keep = cur.cols.map((c, k) => k).filter(k => !ks.includes(k));
        return { cols: keep.map(k => cur.cols[k]), rows: cur.rows.map(r => keep.map(k => r[k])) };
      }
      case 'project-rename': {
        const cols = cur.cols.slice();
        do { const nn = p.ident('a new column name'); p.want('=', "(project-rename Novo = Antigo)"); const k = p.colIx(p.ident('a column name')); cols[k] = { n: nn, t: cols[k].t }; } while (p.is(',') && p.next());
        return { cols, rows: cur.rows };
      }
      case 'distinct': {
        if (p.end()) throw new KErr(`Syntax error: 'distinct' needs a column (ex.: | distinct IPAddress)`);
        let ks;
        if (p.is('*')) { p.next(); ks = cur.cols.map((c, k) => k); } else { ks = []; do { ks.push(p.colIx(p.ident())); } while (p.is(',') && p.next()); }
        if (!p.end()) throw new KErr(`Syntax error: unexpected '${p.peek().v}' in 'distinct'. Separe as colunas com vírgula.`);
        const seen = new Set(), rows = [];
        cur.rows.forEach(r => { const v = ks.map(k => r[k]), key = JSON.stringify(v.map(x => x instanceof DT ? x.ms : x)); if (!seen.has(key)) { seen.add(key); rows.push(v); } });
        return { cols: ks.map(k => cur.cols[k]), rows };
      }
      case 'sort': case 'order': case 'top': {
        let n = null;
        if (name === 'top') { const t = p.next(); if (!t || t.t !== 'num') throw new KErr(`Syntax error: 'top' needs a number and a column (ex.: | top 5 by count_ desc)`); n = t.v | 0; }
        if (!p.is('by')) throw new KErr(`Syntax error: expected 'by' after '${name}' (ex.: | ${name === 'top' ? 'top ' + n : name} by TimeGenerated desc)`);
        p.next();
        const keys = [];
        do {
          const f = p.add();
          let dir = -1;
          if (p.is('desc')) p.next(); else if (p.is('asc')) { p.next(); dir = 1; }
          if (p.is('nulls')) { p.next(); p.next(); }
          keys.push({ f, dir });
        } while (p.is(',') && p.next());
        if (!p.end()) { const t = p.peek(); throw new KErr(`Syntax error: unexpected '${t.raw || t.v}' in '${name}'. Use asc ou desc depois da coluna.`); }
        const rows = cur.rows.map((r, i) => ({ r, i, v: keys.map(k => k.f(r)) }));
        rows.sort((a, b) => { for (let j = 0; j < keys.length; j++) { const x = a.v[j], y = b.v[j]; if (x == null && y == null) continue; if (x == null) return 1; if (y == null) return -1; const c = cmp(x, y); if (c) return c * keys[j].dir; } return a.i - b.i; });
        const out = rows.map(x => x.r);
        return { cols: cur.cols, rows: n == null ? out : out.slice(0, n) };
      }
      case 'mv-expand': {
        /* uma linha por item da lista; linhas com lista vazia (ou sem valor) saem do resultado, como no Kusto */
        if (p.end()) throw new KErr(`Syntax error: 'mv-expand' needs a dynamic column (ex.: | mv-expand ConditionalAccessPolicies)`);
        let nn = null;
        if (p.peek(1) && p.peek(1).t === 'op' && p.peek(1).v === '=') { nn = p.ident('a new column name'); p.next(); }
        /* mv-expand Coluna, ou mv-expand Nome = expressão (ex.: P = parse_json(Parameters)), que cria a coluna Nome */
        const single = p.peek() && p.peek().t === 'id' && p.T.length - p.i === 1;
        let k, get;
        if (single) { const src = p.ident('a dynamic column'); k = p.colIx(src); get = r => r[k]; }
        else { if (!nn) throw new KErr(`Syntax error: to expand an expression give it a name (ex.: | mv-expand P = parse_json(Parameters))`); const f = p.expr(); get = f; k = -1; }
        if (!p.end()) { const t = p.peek(); throw new KErr(`Syntax error: unexpected '${t.raw || t.v}' in 'mv-expand'. Este simulador expande uma coluna por vez.`); }
        const cols = cur.cols.slice(), rows = [];
        if (k < 0) { k = cols.findIndex(c => c.n === nn); if (k < 0) { cols.push({ n: nn, t: 'dynamic' }); k = cols.length - 1; } else cols[k] = { n: nn, t: 'dynamic' }; }
        else if (nn && nn !== cols[k].n) cols[k] = { n: nn, t: 'dynamic' };
        cur.rows.forEach(r0 => {
          const v = get(r0), r = r0.slice(); while (r.length < cols.length) r.push(null);
          const items = Array.isArray(v) ? v : isDyn(v) ? Object.keys(v).map(x => ({ [x]: v[x] })) : v == null || v === '' ? [] : [v];
          items.forEach(x => { const o = r.slice(); o[k] = x; rows.push(o); });
        });
        return { cols, rows };
      }
      case 'summarize': return this.summarize(p, cur);
      case 'render': {
        const t = p.next();
        const kinds = ['timechart', 'columnchart', 'barchart', 'piechart', 'linechart', 'areachart', 'table'];
        if (!t || !kinds.includes(t.v)) throw new KErr(`Syntax error: render needs a chart type: ${kinds.join(', ')}`);
        return { chart: t.v };
      }
    }
    if (SOON[name]) throw new KErr(`${name}: este simulador ainda não suporta '${name}'. Faça uma consulta por tabela e cruze os resultados pelo valor em comum (IP, usuário, horário).`);
    const ci = OPS.find(o => o.toLowerCase() === String(name).toLowerCase());
    throw new KErr(`Syntax error: unknown query operator '${name}'` + (ci ? `. Did you mean '${ci}'? KQL operators are lowercase.` : '. Digite help para ver os operadores.'));
  };

  K.summarize = function (p, cur) {
    const aggs = [];
    const parseAgg = () => {
      let name = null;
      if (p.peek() && p.peek().t === 'id' && p.is('=', 1)) { name = p.next().v; p.next(); }
      const t = p.peek();
      if (!t || t.t !== 'id' || !p.is('(', 1)) throw new KErr(`Syntax error: summarize needs an aggregation like count(), dcount(Coluna), min(TimeGenerated) (ex.: | summarize Tentativas = count() by IPAddress)`);
      const fn = p.next().v;
      if (!AGGS.includes(fn)) {
        const ci = AGGS.find(a => a.toLowerCase() === fn.toLowerCase());
        throw new KErr(`Semantic error: '${fn}' is not an aggregation function` + (ci ? `. Did you mean '${ci}()'?` : '. Use count(), dcount(), countif(), min(), max(), sum(), avg() ou make_set().'));
      }
      p.want('(');
      const args = [];
      if (!p.is(')')) { do { const st = p.i, f = p.expr(); args.push({ f, src: p.i === st + 1 && p.T[st].t === 'id' ? p.T[st].v : null }); } while (p.is(',') && p.next()); }
      p.want(')', `to close ${fn}(`);
      const need = { count: 0, countif: 1, dcount: 1, min: 1, max: 1, sum: 1, avg: 1, make_set: 1, make_list: 1, take_any: 1, any: 1, arg_max: 2, arg_min: 2 }[fn];
      if (fn === 'count' && args.length) throw new KErr(`Semantic error: count() takes no arguments here. Para contar valores diferentes use dcount(${args[0].src || 'Coluna'})`);
      if (fn !== 'count' && args.length < need) throw new KErr(`Semantic error: ${fn}() needs ${need === 1 ? 'a column' : need + ' arguments'} (ex.: ${fn}(${fn === 'countif' ? 'ResultType != "0"' : 'TimeGenerated'}))`);
      if (fn === 'arg_max' || fn === 'arg_min') throw new KErr(`${fn}: este simulador não suporta ${fn}(). Use max()/min() ou sort + take.`);
      const src = args[0] && args[0].src;
      const def = { count: 'count_', countif: 'countif_', dcount: 'dcount_' + (src || ''), min: 'min_' + (src || ''), max: 'max_' + (src || ''), sum: 'sum_' + (src || ''), avg: 'avg_' + (src || ''), make_set: 'set_' + (src || ''), make_list: 'list_' + (src || ''), take_any: src || 'any_', any: src || 'any_' }[fn];
      aggs.push({ name: name || def, fn, args });
    };
    if (!p.is('by')) { do { parseAgg(); } while (p.is(',') && p.next()); }
    let keys = [];
    if (p.is('by')) {
      p.next();
      if (p.end()) throw new KErr(`Syntax error: expected a column after 'by' (ex.: by IPAddress)`);
      keys = this.items(p, 'summarize', true);
    } else if (!p.end()) { const t = p.peek(); throw new KErr(`Syntax error: unexpected '${t.raw || t.v}' in 'summarize'. Use: | summarize count() by Coluna`); }
    if (!aggs.length && !keys.length) throw new KErr(`Syntax error: summarize needs an aggregation or 'by' (ex.: | summarize count() by IPAddress)`);
    const groups = new Map();
    cur.rows.forEach(r => {
      const kv = keys.map(k => k.f(r));
      const key = JSON.stringify(kv.map(x => x instanceof DT || x instanceof TS ? x.ms : x));
      if (!groups.has(key)) groups.set(key, { kv, rows: [] });
      groups.get(key).rows.push(r);
    });
    if (!keys.length && !groups.size) groups.set('[]', { kv: [], rows: [] });
    const rows = [];
    groups.forEach(g => {
      const vals = aggs.map(a => {
        const f = a.args[0] && a.args[0].f, vs = f ? g.rows.map(f) : [];
        switch (a.fn) {
          case 'count': return g.rows.length;
          case 'countif': return vs.filter(Boolean).length;
          case 'dcount': return new Set(vs.filter(v => v != null && v !== '').map(v => v instanceof DT ? v.ms : String(v))).size;
          case 'min': case 'max': { const xs = vs.filter(v => v != null && v !== ''); if (!xs.length) return null; return xs.reduce((m, v) => (a.fn === 'min' ? cmp(v, m) < 0 : cmp(v, m) > 0) ? v : m); }
          case 'sum': return vs.reduce((s, v) => s + (+v || 0), 0);
          case 'avg': { const xs = vs.filter(v => v != null && v !== ''); return xs.length ? xs.reduce((s, v) => s + +v, 0) / xs.length : null; }
          case 'make_set': { const seen = new Set(), o = []; vs.forEach(v => { const k = String(v); if (v != null && v !== '' && !seen.has(k)) { seen.add(k); o.push(v); } }); return o; }
          case 'make_list': return vs.slice();
          default: return vs.find(v => v != null && v !== '');
        }
      });
      rows.push(g.kv.concat(vals));
    });
    const tOf = k => { const r = rows.find(x => x[k] != null); return r ? typeOf(r[k]) : 'string'; };
    const cols = keys.map(k => k.name).concat(aggs.map(a => a.name)).map((n, k) => ({ n, t: tOf(k) }));
    const dup = cols.find((c, k) => cols.findIndex(x => x.n === c.n) !== k);
    if (dup) throw new KErr(`Semantic error: column '${dup.n}' appears twice in summarize. Dê nomes diferentes (Nome = count()).`);
    return { cols, rows };
  };

  /* gráfico em texto: rótulo (colunas não numéricas) e barra (última coluna numérica) */
  K.chart = function (cur, kind) {
    if (kind === 'table') return table(cur.cols, cur.rows) + '\n\n' + nreg(cur.rows.length);
    const nk = cur.cols.map((c, k) => k).filter(k => cur.rows.length && cur.rows.every(r => r[k] == null || typeof r[k] === 'number'));
    if (!nk.length || !cur.rows.length) throw new KErr(`render: nada para desenhar. O gráfico precisa de uma coluna numérica, por exemplo: | summarize count() by bin(TimeGenerated, 1h) | render ${kind}`);
    const vk = nk[nk.length - 1], lk = cur.cols.map((c, k) => k).filter(k => k !== vk && !nk.includes(k));
    let rows = cur.rows.slice(0, 40);
    if (kind === 'timechart' || kind === 'linechart' || kind === 'areachart') {
      const dk = lk.find(k => rows.some(r => r[k] instanceof DT));
      if (dk != null) rows = rows.slice().sort((a, b) => cmp(a[dk], b[dk]));
    }
    const lab = r => lk.map(k => cut(show(r[k]))).join(' · ') || '(total)';
    const w = Math.max(...rows.map(r => lab(r).length)), max = Math.max(...rows.map(r => +r[vk] || 0), 1), tot = rows.reduce((s, r) => s + (+r[vk] || 0), 0);
    const bar = v => { const n = Math.round((+v || 0) / max * 36); return '█'.repeat(n) || (v ? '▏' : ''); };
    const body = rows.map(r => pad(lab(r), w) + ' │' + bar(r[vk]) + ' ' + show(r[vk]) + (kind === 'piechart' && tot ? ` (${Math.round(r[vk] / tot * 100)}%)` : '')).join('\n');
    return `${kind}: ${cur.cols[vk].n} por ${lk.map(k => cur.cols[k].n).join(', ') || 'total'}\n\n` + body + '\n\n' + nreg(cur.rows.length) + (cur.rows.length > 40 ? ' (o gráfico mostra os 40 primeiros)' : '');
  };

  /* Tab: tabelas no começo; operadores depois de |; colunas e funções no resto */
  K.complete = function (w, before) {
    const m = /^(.*?)([\w$-]*)$/.exec(w), lead = m[1], pre = m[2];
    const pick = (xs, suf) => {
      let o = xs.filter(x => x.startsWith(pre));
      if (!o.length) o = xs.filter(x => x.toLowerCase().startsWith(pre.toLowerCase()));
      return [...new Set(o)].sort().map(x => lead + x + (typeof suf === 'function' ? suf(x) : suf));
    };
    const line = before + lead;
    if (!line.trim()) return pick(Object.keys(this.tables).concat(['search', 'union', 'help', 'submit', 'clear']), ' ');
    if (/\|\s*$/.test(line)) return pick(OPS, ' ');
    const t0 = /^\s*([\w$]+)/.exec(before);
    const tb = t0 && this.tables[t0[1]];
    let cols = tb ? tb.cols.map(c => c.n) : [].concat(...Object.values(this.tables).map(x => x.cols.map(c => c.n)));
    (before.match(/([A-Za-z_]\w*)\s*=(?![=~])/g) || []).forEach(x => cols.push(x.replace(/\s*=$/, '')));
    const kw = ['by', 'desc', 'asc', 'and', 'or', 'has', 'contains', 'startswith', 'in'];
    const fx = FUNCS.concat(AGGS);
    return pick(cols.concat(kw), ' ').concat(pick(fx, '('));
  };

  Kql.HELP = HELP;
  Kql.DT = DT; Kql.TS = TS;
  G.CVKql = Kql;
})(typeof window !== 'undefined' ? window : globalThis);
