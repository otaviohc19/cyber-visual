/* Cyber Visual — js/pwsh.js
   PowerShell simulado para os labs de Windows (lab.shell = 'pwsh'). Como o js/shell.js, não executa nada de verdade:
   guarda na memória um Windows de mentira e imita os cmdlets mais usados em segurança, no formato do PowerShell 7.
   As mensagens de erro ficam em inglês, como num Windows real; a explicação em português fica na missão.
   Sem DOM: o mesmo código roda no navegador (js/labs.js) e no validador (scripts/validate.mjs).

   new CVPwsh(cfg).exec(linha) → { line, argv: [], out, err, code }   (code 0 = sem erro)
   Suporta: pipeline de objetos (|), ; e &&, aspas '...' e "...", @{ } (hashtable), { $_.X -eq 'y' } (scriptblock),
   (subexpressão).Propriedade, $true/$false/$null/$env:X, apelidos (ls, dir, cat, gc, ...) e nomes sem diferença de maiúsculas.

   cfg (JSON puro):
     user, host, domain?        conta da analista, nome da máquina (e domínio, se houver)
     admin: true|false          console "Executar como administrador"? Sem ele, ler o log Security e mudar
                                contas, serviços, tarefas, HKLM e processos de outros usuários dá "Access is denied".
     cwd?, ip?, now?            pasta inicial (padrão: C:\Users\<user>), IP do servidor, "agora" (ISO)
     files: { 'C:\\caminho': 'texto' | { c, mt, hidden, size } }   ({{sha256:C:\\caminho}} vira o hash real)
     dirs:  { 'C:\\caminho': { hidden, mt } }
     users: [{ name, rid, enabled, desc, full, lastLogon, pwdSet }]        (as contas nativas já existem)
     groups: { Administrators: ['Administrator', 'ana'], 'Remote Desktop Users': [...] }
     services: [{ name, disp, status, start, path, pid, user, desc }]     (somam-se aos serviços padrão)
     procs: [{ id, name, user, path, cmd, cpu, ws, si, start }]
     conns: [{ la, lp, ra, rp, state, pid }]
     tasks: [{ path, name, state, author, desc, exec, args, trigger }]
     reg: { 'HKLM:\\SOFTWARE\\...\\Run': { Nome: 'valor' } }
     events: [{ log, id, t, ...campos }]   campos por Id: 4624/4625 user, type, ip, ws, sub; 4672 user;
             4720/4722/4725 by, user; 4732/4733 by, member, group; 4698 by, task, cmd; 7045 svc, path; ou msg. */
(function (G) {
  'use strict';
  const DIR_A = '\u0001', DIR_B = '\u0002'; /* marcam nomes de pasta (o terminal pinta de azul) */
  const pad = (s, n, left) => { s = String(s); return s.length >= n ? s : left ? ' '.repeat(n - s.length) + s : s + ' '.repeat(n - s.length); };
  const lc = s => String(s == null ? '' : s).toLowerCase();
  const isArr = Array.isArray;
  const flat = v => v == null ? [] : isArr(v) ? [].concat(...v.map(x => isArr(x) ? x : [x])) : [v];
  const wild = g => new RegExp('^' + String(g).replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.') + '$', 'i');
  const hasWild = s => /[*?]/.test(s);
  const bytes = s => new TextEncoder().encode(s).length;
  const z2 = n => String(n).padStart(2, '0');
  class PErr extends Error { constructor(m, raw) { super(m); this.raw = !!raw; } }
  const hid = (o, k, v) => Object.defineProperty(o, k, { value: v, enumerable: false, writable: true, configurable: true });
  const mk = (t, props, extra) => { hid(props, '_t', t); if (extra) Object.keys(extra).forEach(k => hid(props, k, extra[k])); return props; };

  /* SHA-256 em JavaScript puro (o mesmo do js/shell.js). */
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

  /* ---------- datas (formato en-US, como num Windows em inglês) ---------- */
  const MONTHS = ['January', 'February', 'March', 'April', 'May', 'June', 'July', 'August', 'September', 'October', 'November', 'December'];
  const WD = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'];
  function D(iso) { this.iso = iso; }
  D.prototype.p = function () { return this.iso.split(/[-T:]/).map(Number); };
  D.prototype.d = function () { const [y, m, d] = this.p(); return `${m}/${d}/${y}`; };
  D.prototype.tm = function (sec) { const [, , , h, mi, s] = this.p(); return `${h % 12 || 12}:${z2(mi)}${sec ? ':' + z2(s) : ''} ${h < 12 ? 'AM' : 'PM'}`; };
  D.prototype.toString = function () { return this.d() + ' ' + this.tm(true); };
  D.prototype.long = function () { const [y, m, d] = this.p(); return `${WD[new Date(Date.UTC(y, m - 1, d)).getUTCDay()]}, ${MONTHS[m - 1]} ${d}, ${y} ${this.tm(true)}`; };
  /* aritmética de datas: D <-> milissegundos (as datas do simulador não têm fuso) */
  const dMs = d => { const [y, m, dd, h, mi, se] = d.p(); return Date.UTC(y, m - 1, dd, h, mi, se); };
  const msD = ms => new D(new Date(ms).toISOString().slice(0, 19));
  /* DateTime.ToString(formato) e Get-Date -Format: os formatos-padrão mais usados e os personalizados simples */
  function fmtDate(d, f) {
    const [y, m, dd, h, mi, se] = d.p(), wd = new Date(Date.UTC(y, m - 1, dd)).getUTCDay();
    const STD = { d: 'M/d/yyyy', D: 'dddd, MMMM d, yyyy', t: 'h:mm tt', T: 'h:mm:ss tt', g: 'M/d/yyyy h:mm tt', G: 'M/d/yyyy h:mm:ss tt', s: "yyyy-MM-dd'T'HH:mm:ss", u: "yyyy-MM-dd HH:mm:ss'Z'", o: "yyyy-MM-dd'T'HH:mm:ss.fffffff" };
    if (f == null || f === '') f = 'G';
    if (f.length === 1) { if (!STD[f]) throw new PErr('Exception calling "ToString" with "1" argument(s): "Input string was not in a correct format."', true); f = STD[f]; }
    const T = { yyyy: String(y), yy: z2(y % 100), MMMM: MONTHS[m - 1], MMM: MONTHS[m - 1].slice(0, 3), MM: z2(m), M: String(m), dddd: WD[wd], ddd: WD[wd].slice(0, 3), dd: z2(dd), d: String(dd),
      HH: z2(h), H: String(h), hh: z2(h % 12 || 12), h: String(h % 12 || 12), mm: z2(mi), m: String(mi), ss: z2(se), s: String(se), tt: h < 12 ? 'AM' : 'PM', fffffff: '0000000', fff: '000' };
    return f.replace(/'([^']*)'|yyyy|yy|MMMM|MMM|MM|M|dddd|ddd|dd|d|HH|H|hh|h|mm|m|ss|s|tt|fffffff|fff/g, (x, lit) => (lit != null ? lit : T[x]));
  }
  function toD(v, now) {
    if (v instanceof D) return v;
    if (v == null) return null;
    const s = String(v).trim(); let m;
    if ((m = /^(\d{4})-(\d{1,2})-(\d{1,2})(?:[T ](\d{1,2}):(\d{2})(?::(\d{2}))?)?$/.exec(s))) return new D(`${m[1]}-${z2(m[2])}-${z2(m[3])}T${z2(m[4] || 0)}:${z2(m[5] || 0)}:${z2(m[6] || 0)}`);
    if ((m = /^(\d{1,2})\/(\d{1,2})\/(\d{4})(?:\s+(\d{1,2}):(\d{2})(?::(\d{2}))?\s*(AM|PM)?)?$/i.exec(s))) {
      let h = +(m[4] || 0);
      if (m[7]) h = h % 12 + (/pm/i.test(m[7]) ? 12 : 0);
      return new D(`${m[3]}-${z2(m[1])}-${z2(m[2])}T${z2(h)}:${z2(m[5] || 0)}:${z2(m[6] || 0)}`);
    }
    if ((m = /^(\d{1,2}):(\d{2})(?::(\d{2}))?$/.exec(s)) && now) return new D(now.iso.slice(0, 11) + `${z2(m[1])}:${m[2]}:${z2(m[3] || 0)}`);
    return null;
  }

  /* ---------- tipos de objeto: nome .NET, apelidos de propriedade e texto curto ---------- */
  const TFULL = {
    File: 'System.IO.FileInfo', Dir: 'System.IO.DirectoryInfo', Process: 'System.Diagnostics.Process', Service: 'System.ServiceProcess.ServiceController',
    LocalUser: 'Microsoft.PowerShell.Commands.LocalUser', LocalGroup: 'Microsoft.PowerShell.Commands.LocalGroup', GroupMember: 'Microsoft.PowerShell.Commands.LocalPrincipal',
    Event: 'System.Diagnostics.Eventing.Reader.EventLogRecord', EventProperty: 'System.Diagnostics.Eventing.Reader.EventProperty',
    Task: 'Microsoft.Management.Infrastructure.CimInstance#Root/Microsoft/Windows/TaskScheduler/MSFT_ScheduledTask',
    TaskAction: 'Microsoft.Management.Infrastructure.CimInstance#Root/Microsoft/Windows/TaskScheduler/MSFT_TaskExecAction',
    TaskTrigger: 'Microsoft.Management.Infrastructure.CimInstance#Root/Microsoft/Windows/TaskScheduler/MSFT_TaskTrigger',
    TCP: 'Microsoft.Management.Infrastructure.CimInstance#ROOT/StandardCimv2/MSFT_NetTCPConnection', FileHash: 'Microsoft.PowerShell.Commands.FileHashInfo',
    MatchInfo: 'Microsoft.PowerShell.Commands.MatchInfo', GroupInfo: 'Microsoft.PowerShell.Commands.GroupInfo', Measure: 'Microsoft.PowerShell.Commands.GenericMeasureInfo',
    TextMeasure: 'Microsoft.PowerShell.Commands.TextMeasureInfo', PathInfo: 'System.Management.Automation.PathInfo', RegKey: 'System.Management.Automation.PSCustomObject',
    RegItem: 'Microsoft.Win32.RegistryKey', CmdInfo: 'System.Management.Automation.CmdletInfo', History: 'Microsoft.PowerShell.Commands.HistoryInfo', Hashtable: 'System.Collections.Hashtable',
    ADUser: 'Microsoft.ActiveDirectory.Management.ADUser', ADGroup: 'Microsoft.ActiveDirectory.Management.ADGroup', ADComputer: 'Microsoft.ActiveDirectory.Management.ADComputer',
    ADPrincipal: 'Microsoft.ActiveDirectory.Management.ADPrincipal', ADAccount: 'Microsoft.ActiveDirectory.Management.ADAccount'
  };
  const TSHORT = { TaskAction: 'MSFT_TaskExecAction', TaskTrigger: 'MSFT_TaskTimeTrigger', EventProperty: 'System.Diagnostics.Eventing.Reader.EventProperty' };
  const PALIAS = { Process: { name: 'ProcessName' }, Service: { servicename: 'Name', startuptype: 'StartType' }, Event: {}, File: {}, Dir: {} };

  function SB(src) { this.src = src; }
  function str(v) {
    if (v == null) return '';
    if (typeof v === 'boolean') return v ? 'True' : 'False';
    if (v instanceof D) return v.toString();
    if (v instanceof SB) return v.src;
    if (isArr(v)) return v.map(str).join(' ');
    if (typeof v === 'object') return objStr(v);
    return String(v);
  }
  function objStr(o) {
    switch (o._t) {
      case 'File': case 'Dir': return o.FullName;
      case 'MatchInfo': return o._s;
      case 'Process': return `System.Diagnostics.Process (${o.ProcessName})`;
      case 'LocalUser': case 'GroupMember': case 'LocalGroup': return o.Name;
      case 'PathInfo': return o.Path;
      case 'ADUser': case 'ADGroup': case 'ADComputer': case 'ADPrincipal': case 'ADAccount': return getProp(o, 'DistinguishedName');
      case 'EventProperty': return TFULL.EventProperty;
      default: if (TFULL[o._t] && o._t !== 'RegKey' && o._t !== 'Hashtable') return TFULL[o._t];
        return '@{' + Object.keys(o).map(k => k + '=' + str(o[k])).join('; ') + '}';
    }
  }
  const isObj = v => v != null && typeof v === 'object' && !isArr(v) && !(v instanceof D) && !(v instanceof SB);
  function cell(v, multi) {
    if (v == null) return '';
    if (isArr(v)) return '{' + v.map(x => isObj(x) ? (TSHORT[x._t] || objStr(x)) : str(x)).join(', ') + '}';
    if (typeof v === 'number' && !Number.isInteger(v)) return v.toFixed(2);
    if (isObj(v)) return TSHORT[v._t] || objStr(v);
    const s = str(v);
    if (multi) return s;
    const i = s.indexOf('\n');
    return i < 0 ? s : s.slice(0, i).replace(/\s+$/, '') + '…';
  }
  function getProp(o, n) {
    if (!isObj(o)) return member(o, n);
    const l = lc(n), k = Object.keys(o).find(x => lc(x) === l);
    if (k) return o[k];
    const al = PALIAS[o._t] && PALIAS[o._t][l];
    if (al) return o[al];
    if (l === 'pstypenames') return [TFULL[o._t] || 'System.Management.Automation.PSCustomObject'];
    return null;
  }
  const propKey = (o, n) => { if (!isObj(o)) return null; const l = lc(n); const k = Object.keys(o).find(x => lc(x) === l); if (k) return k; const al = PALIAS[o._t] && PALIAS[o._t][l]; return al || null; };
  function member(v, n) {
    const l = lc(n);
    if (isArr(v)) {
      if (l === 'count' || l === 'length') return v.length;
      const r = flat(v.map(x => member(x, n))).filter(x => x != null);
      return r.length === 1 ? r[0] : r;
    }
    if (v == null) return null;
    if (typeof v === 'string') return l === 'length' ? v.length : l === 'count' ? 1 : null;
    if (v instanceof D) {
      const [y, mo, d, h, mi, s] = v.p();
      if (l === 'date') return new D(v.iso.slice(0, 11) + '00:00:00');
      if (l === 'dayofweek') return WD[new Date(Date.UTC(y, mo - 1, d)).getUTCDay()];
      if (l === 'dayofyear') return Math.round((Date.UTC(y, mo - 1, d) - Date.UTC(y, 0, 1)) / 864e5) + 1;
      return { year: y, month: mo, day: d, hour: h, minute: mi, second: s, millisecond: 0 }[l] ?? null;
    }
    if (isObj(v)) { const r = getProp(v, n); return r == null && l === 'count' ? 1 : r; }
    return l === 'count' ? 1 : null;
  }
  function callM(v, n, a) {
    const l = lc(n), s = str(v);
    if (v instanceof D) {
      const num = () => { const x = Number(str(a[0])); if (a.length !== 1 || isNaN(x)) throw new PErr(`Cannot find an overload for "${n}" and the argument count: "${a.length}".`, true); return x; };
      const addMon = k => { const [y, m, d] = v.p(), t = new Date(Date.UTC(y, m - 1 + k, 1)), last = new Date(Date.UTC(t.getUTCFullYear(), t.getUTCMonth() + 1, 0)).getUTCDate(); t.setUTCDate(Math.min(d, last)); return new D(t.toISOString().slice(0, 11) + v.iso.slice(11)); };
      switch (l) {
        case 'adddays': return msD(dMs(v) + num() * 864e5);
        case 'addhours': return msD(dMs(v) + num() * 36e5);
        case 'addminutes': return msD(dMs(v) + num() * 6e4);
        case 'addseconds': return msD(dMs(v) + num() * 1e3);
        case 'addmonths': return addMon(Math.trunc(num()));
        case 'addyears': return addMon(12 * Math.trunc(num()));
        case 'tostring': return a.length ? fmtDate(v, str(a[0])) : s;
        case 'toshortdatestring': return v.d();
        case 'tolongdatestring': return fmtDate(v, 'D');
        case 'toshorttimestring': return v.tm(false);
        case 'tolongtimestring': return v.tm(true);
      }
      throw new PErr(`Method invocation failed because [System.DateTime] does not contain a method named '${n}'.`, true);
    }
    switch (l) {
      case 'tolower': return s.toLowerCase();
      case 'toupper': return s.toUpperCase();
      case 'trim': return s.trim();
      case 'tostring': return s;
      case 'startswith': return s.startsWith(str(a[0]));
      case 'endswith': return s.endsWith(str(a[0]));
      case 'contains': return isArr(v) ? v.some(x => cmp(x, a[0]) === 0) : s.includes(str(a[0]));
      case 'replace': return s.split(str(a[0])).join(str(a[1]));
      case 'split': return s.split(str(a[0] == null ? ' ' : a[0]));
      case 'substring': return a.length > 1 ? s.substr(+a[0], +a[1]) : s.slice(+a[0]);
      case 'indexof': return s.indexOf(str(a[0]));
    }
    throw new PErr(`Method invocation failed because [${typeof v === 'string' ? 'System.String' : TFULL[v && v._t] || 'System.Object'}] does not contain a method named '${n}'.`, true);
  }
  const truthy = v => v == null ? false : typeof v === 'boolean' ? v : typeof v === 'number' ? v !== 0 : typeof v === 'string' ? v.length > 0 : isArr(v) ? v.length > 0 && (v.length > 1 || truthy(v[0])) : true;
  /* comparação sem diferença de maiúsculas (padrão do PowerShell); número com número, data com data */
  function cmp(a, b, cs) {
    if (a instanceof D || b instanceof D) { const x = toD(a), y = toD(b); if (x && y) return x.iso < y.iso ? -1 : x.iso > y.iso ? 1 : 0; }
    if (typeof a === 'number' || typeof b === 'number') { const x = Number(a), y = Number(b); if (a !== '' && b !== '' && a != null && b != null && !isNaN(x) && !isNaN(y)) return x < y ? -1 : x > y ? 1 : 0; }
    if (typeof a === 'boolean' || typeof b === 'boolean') { const t = v => typeof v === 'boolean' ? v : /^(true|1)$/i.test(str(v)); return t(a) === t(b) ? 0 : t(a) ? 1 : -1; }
    if (a == null && b == null) return 0;
    if (a == null) return -1;
    if (b == null) return 1;
    const x = cs ? str(a) : lc(str(a)), y = cs ? str(b) : lc(str(b));
    return x < y ? -1 : x > y ? 1 : 0;
  }
  const OPS = ['eq', 'ne', 'gt', 'ge', 'lt', 'le', 'like', 'notlike', 'match', 'notmatch', 'contains', 'notcontains', 'in', 'notin'];
  const opName = n => { n = lc(n); if (OPS.includes(n)) return { o: n, cs: false }; if (/^[ci]/.test(n) && OPS.includes(n.slice(1))) return { o: n.slice(1), cs: n[0] === 'c' }; return null; };
  function regex(p, cs) { try { return new RegExp(str(p), cs ? '' : 'i'); } catch (e) { throw new PErr(`The regular expression pattern ${str(p)} is not valid.`, true); } }
  function test(op, a, b, cs) {
    if (isArr(a) && !['contains', 'notcontains'].includes(op)) return op.startsWith('not') || op === 'ne' ? a.every(x => test(op, x, b, cs)) : a.some(x => test(op, x, b, cs));
    switch (op) {
      case 'eq': return cmp(a, b, cs) === 0;
      case 'ne': return cmp(a, b, cs) !== 0;
      case 'gt': return cmp(a, b, cs) > 0;
      case 'ge': return cmp(a, b, cs) >= 0;
      case 'lt': return cmp(a, b, cs) < 0;
      case 'le': return cmp(a, b, cs) <= 0;
      case 'like': return new RegExp(wild(str(b)).source, cs ? '' : 'i').test(str(a));
      case 'notlike': return !test('like', a, b, cs);
      case 'match': return regex(b, cs).test(str(a));
      case 'notmatch': return !regex(b, cs).test(str(a));
      case 'contains': return flat(a).some(x => cmp(x, b, cs) === 0);
      case 'notcontains': return !flat(a).some(x => cmp(x, b, cs) === 0);
      case 'in': return flat(b).some(x => cmp(a, x, cs) === 0);
      case 'notin': return !flat(b).some(x => cmp(a, x, cs) === 0);
    }
    return false;
  }

  /* ---------- analisador (tokens) ---------- */
  const STOPW = ' \t|;,(){}';
  function lex(s) {
    const T = [], n = s.length;
    let i = 0;
    const perr = m => { throw new PErr('ParserError: ' + m, true); };
    function balanced(open, close) {
      let d = 0, q = null;
      for (let j = i; j < n; j++) {
        const c = s[j];
        if (q) { if (c === q) q = null; else if (c === '`' && q === '"') j++; continue; }
        if (c === "'" || c === '"') q = c;
        else if (c === open) d++;
        else if (c === close && --d === 0) { const r = s.slice(i + 1, j); i = j + 1; return r; }
      }
      return perr(close === '}' ? "Missing closing '}' in statement block or type definition." : close === ']' ? "Missing ']' after array index expression." : "Missing closing ')' in expression.");
    }
    function members() {
      const m = [];
      for (;;) {
        if (s[i] === '.' && /[A-Za-z_]/.test(s[i + 1] || '')) {
          let j = ++i; while (j < n && /\w/.test(s[j])) j++;
          const name = s.slice(i, j); i = j;
          if (s[i] === '(') m.push({ n: name, call: balanced('(', ')') }); else m.push({ n: name });
        } else if (s[i] === '[') m.push({ ix: balanced('[', ']') });
        else return m;
      }
    }
    function sq() {
      let v = ''; i++;
      for (;;) {
        if (i >= n) perr("The string is missing the terminator: '.");
        if (s[i] === "'") { if (s[i + 1] === "'") { v += "'"; i += 2; continue; } i++; return v; }
        v += s[i++];
      }
    }
    function dq() {
      let v = ''; i++;
      for (;;) {
        if (i >= n) perr('The string is missing the terminator: ".');
        const c = s[i];
        if (c === '`' && i + 1 < n) { const e = s[i + 1]; v += e === 'n' ? '\n' : e === 't' ? '\t' : e === '$' ? '\u0003' : e; i += 2; continue; }
        if (c === '"') { if (s[i + 1] === '"') { v += '"'; i += 2; continue; } i++; return v; }
        v += c; i++;
      }
    }
    function one() {
      const c = s[i];
      if (c === "'") return { k: 's', v: sq() };
      if (c === '"') return { k: 'dq', v: dq() };
      if (c === '@' && s[i + 1] === '{') { i++; return { k: 'ht', v: balanced('{', '}') }; }
      if (c === '@' && s[i + 1] === '(') { i++; const v = balanced('(', ')'); return { k: 'paren', v, m: members() }; }
      if (c === '{') return { k: 'sb', v: balanced('{', '}') };
      if (c === '(') { const v = balanced('(', ')'); return { k: 'paren', v, m: members() }; }
      if (c === '$') {
        let j = ++i;
        if (s[j] === '{') { const v = balanced('{', '}'); return { k: 'v', v, m: members() }; }
        while (j < n && /[\w:]/.test(s[j])) j++;
        if (s[j - 1] === ':' && !/^env:/i.test(s.slice(i, j))) j--;
        const v = s.slice(i, j); i = j;
        if (!v) perr("Variable reference is not valid. '$' was not followed by a valid variable name character.");
        return { k: 'v', v, m: members() };
      }
      if (c === '!' ) { i++; return { k: '!' }; }
      if (c === '-' && /[A-Za-z_]/.test(s[i + 1] || '')) {
        let j = i + 1; while (j < n && /[\w-]/.test(s[j]) && !(s[j] === '-' && !/\w/.test(s[j + 1] || ''))) j++;
        const t = { k: 'p', n: s.slice(i + 1, j), raw: s.slice(i, j) }; i = j;
        if (s[i] === ':' && i + 1 < n && s[i + 1] !== ' ') { i++; t.v = one(); }
        return t;
      }
      let j = i;
      while (j < n && !STOPW.includes(s[j])) { if (s[j] === '>' ) break; j++; }
      if (j === i) perr(`Unexpected token '${c}' in expression or statement.`);
      const v = s.slice(i, j); i = j;
      return { k: 'w', v, num: /^-?\d+(\.\d+)?$/.test(v) };
    }
    while (i < n) {
      const c = s[i];
      if (c === ' ' || c === '\t') { i++; continue; }
      if (c === '|') { if (s[i + 1] === '|') { T.push({ k: ';', op: '||' }); i += 2; continue; } T.push({ k: '|' }); i++; continue; }
      if (c === '&' && s[i + 1] === '&') { T.push({ k: ';', op: '&&' }); i += 2; continue; }
      if (c === ';') { T.push({ k: ';', op: ';' }); i++; continue; }
      if (c === ',') { T.push({ k: ',' }); i++; continue; }
      if (c === '>' || (c === '2' && s[i + 1] === '>')) throw new PErr('redirecionar a saída para arquivo (>) não é suportado neste simulador.', true);
      if (c === ')' || c === '}') perr(`Unexpected token '${c}' in expression or statement.`);
      if (c === '&') perr(`The ampersand (&) character is not allowed. The & operator is reserved for future use; wrap an ampersand in double quotation marks ("&") to pass it as part of a string.`);
      T.push(one());
    }
    return T;
  }
  function mergeCommas(toks) {
    const out = [];
    for (let k = 0; k < toks.length; k++) {
      const t = toks[k];
      if (t.k !== ',') { out.push(t); continue; }
      const prev = out.pop(), next = toks[++k];
      if (!prev || !next || next.k === 'p' || next.k === ',' || next.k === '|' || next.k === ';') throw new PErr('ParserError: Missing argument in parameter list.', true);
      if (prev.k === 'p') { /* -Param:a,b */
        if (!prev.v) throw new PErr('ParserError: Missing argument in parameter list.', true);
        const arr = prev.v.k === 'arr' ? prev.v : { k: 'arr', items: [prev.v] };
        arr.items.push(next); prev.v = arr; out.push(prev); continue;
      }
      const arr = prev.k === 'arr' ? prev : { k: 'arr', items: [prev] };
      arr.items.push(next); out.push(arr);
    }
    return out;
  }
  function statements(T) {
    const st = [];
    let cur = { op: ';', els: [[]] };
    T.forEach(t => {
      if (t.k === ';') { st.push(cur); cur = { op: t.op, els: [[]] }; }
      else if (t.k === '|') cur.els.push([]);
      else cur.els[cur.els.length - 1].push(t);
    });
    st.push(cur);
    return st.filter(s => s.els.some(e => e.length)).map(s => {
      if (s.els.some(e => !e.length)) throw new PErr('ParserError: An empty pipe element is not allowed.', true);
      return s;
    });
  }
  const tokText = t => t.k === 'w' || t.k === 's' || t.k === 'dq' ? t.v : t.k === 'v' ? '$' + t.v : t.k === 'p' ? t.raw : t.k === 'arr' ? t.items.map(tokText).join(',') : t.k === 'sb' ? '{' + t.v + '}' : '(' + (t.v || '') + ')';

  /* ---------- sistema padrão: o que todo Windows Server tem ---------- */
  const SVC0 = [
    ['BITS', 'Background Intelligent Transfer Service', 'Stopped', 'Manual', 'C:\\Windows\\System32\\svchost.exe -k netsvcs -p'],
    ['Dnscache', 'DNS Client', 'Running', 'Automatic', 'C:\\Windows\\system32\\svchost.exe -k NetworkService -p', 1020],
    ['EventLog', 'Windows Event Log', 'Running', 'Automatic', 'C:\\Windows\\System32\\svchost.exe -k LocalServiceNetworkRestricted -p', 1132],
    ['LanmanServer', 'Server', 'Running', 'Automatic', 'C:\\Windows\\system32\\svchost.exe -k netsvcs -p', 904],
    ['mpssvc', 'Windows Defender Firewall', 'Running', 'Automatic', 'C:\\Windows\\system32\\svchost.exe -k LocalServiceNoNetworkFirewall -p', 1544],
    ['Schedule', 'Task Scheduler', 'Running', 'Automatic', 'C:\\Windows\\system32\\svchost.exe -k netsvcs -p', 904],
    ['Spooler', 'Print Spooler', 'Stopped', 'Disabled', 'C:\\Windows\\System32\\spoolsv.exe'],
    ['TermService', 'Remote Desktop Services', 'Running', 'Manual', 'C:\\Windows\\System32\\svchost.exe -k NetworkService', 1288],
    ['W32Time', 'Windows Time', 'Running', 'Manual', 'C:\\Windows\\system32\\svchost.exe -k LocalService', 1360],
    ['WinDefend', 'Microsoft Defender Antivirus Service', 'Running', 'Automatic', '"C:\\ProgramData\\Microsoft\\Windows Defender\\platform\\4.18.24090.11-0\\MsMpEng.exe"', 2240],
    ['WinRM', 'Windows Remote Management (WS-Management)', 'Running', 'Automatic', 'C:\\Windows\\System32\\svchost.exe -k NetworkService -p', 1020],
    ['wuauserv', 'Windows Update', 'Stopped', 'Manual', 'C:\\Windows\\system32\\svchost.exe -k netsvcs -p']
  ];
  const PROC0 = [
    [4, 'System', 'SYSTEM', null, 0, 812.4, 0.1],
    [96, 'Registry', 'SYSTEM', null, 0, 1.2, 38.5],
    [388, 'smss', 'SYSTEM', 'C:\\Windows\\System32\\smss.exe', 0, 0.2, 1.1],
    [512, 'csrss', 'SYSTEM', 'C:\\Windows\\system32\\csrss.exe', 0, 3.1, 5.2],
    [588, 'wininit', 'SYSTEM', 'C:\\Windows\\system32\\wininit.exe', 0, 0.3, 6.8],
    [680, 'services', 'SYSTEM', 'C:\\Windows\\system32\\services.exe', 0, 9.8, 10.4],
    [696, 'lsass', 'SYSTEM', 'C:\\Windows\\system32\\lsass.exe', 0, 14.6, 22.7],
    [904, 'svchost', 'SYSTEM', 'C:\\Windows\\system32\\svchost.exe', 0, 21.3, 48.2, 'C:\\Windows\\system32\\svchost.exe -k netsvcs -p'],
    [1020, 'svchost', 'NETWORK SERVICE', 'C:\\Windows\\system32\\svchost.exe', 0, 4.4, 14.9, 'C:\\Windows\\system32\\svchost.exe -k NetworkService -p'],
    [1132, 'svchost', 'LOCAL SERVICE', 'C:\\Windows\\System32\\svchost.exe', 0, 6.02, 18.3, 'C:\\Windows\\System32\\svchost.exe -k LocalServiceNetworkRestricted -p'],
    [1288, 'svchost', 'NETWORK SERVICE', 'C:\\Windows\\System32\\svchost.exe', 0, 7.7, 21.6, 'C:\\Windows\\System32\\svchost.exe -k NetworkService'],
    [1360, 'svchost', 'LOCAL SERVICE', 'C:\\Windows\\system32\\svchost.exe', 0, 0.4, 7.9, 'C:\\Windows\\system32\\svchost.exe -k LocalService'],
    [1544, 'svchost', 'LOCAL SERVICE', 'C:\\Windows\\system32\\svchost.exe', 0, 2.2, 9.6, 'C:\\Windows\\system32\\svchost.exe -k LocalServiceNoNetworkFirewall -p'],
    [2240, 'MsMpEng', 'SYSTEM', 'C:\\ProgramData\\Microsoft\\Windows Defender\\platform\\4.18.24090.11-0\\MsMpEng.exe', 0, 388.1, 212.4]
  ];
  const TASK0 = [
    ['\\', 'MicrosoftEdgeUpdateTaskMachineCore', 'C:\\Program Files (x86)\\Microsoft\\EdgeUpdate\\MicrosoftEdgeUpdate.exe', '/c', 'Microsoft Corporation', 'Keeps your Microsoft software up to date.'],
    ['\\Microsoft\\Windows\\Defrag\\', 'ScheduledDefrag', '%windir%\\system32\\defrag.exe', '-c -h -o -$', 'Microsoft Corporation', 'This task optimizes local storage drives.'],
    ['\\Microsoft\\Windows\\Diagnosis\\', 'Scheduled', '%windir%\\system32\\sdiagschd.exe', '', 'Microsoft Corporation', 'The Windows Scheduled Maintenance Task performs periodic maintenance.'],
    ['\\Microsoft\\Windows\\Time Synchronization\\', 'SynchronizeTime', '%windir%\\system32\\sc.exe', 'start w32time task_started', 'Microsoft Corporation', 'Maintains date and time synchronization.'],
    ['\\Microsoft\\Windows\\Windows Defender\\', 'Windows Defender Scheduled Scan', 'C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.24090.11-0\\MpCmdRun.exe', 'Scan -ScheduleJob -ScanTrigger 55', 'Microsoft Corporation', 'Periodic scan task.'],
    ['\\Microsoft\\Windows\\WindowsUpdate\\', 'Scheduled Start', 'C:\\Windows\\system32\\sc.exe', 'start wuauserv', 'Microsoft Corporation', 'This task is used to start the Windows Update service when needed.']
  ];
  const GROUP0 = [
    ['Administrators', 'S-1-5-32-544', 'Administrators have complete and unrestricted access to the computer/domain'],
    ['Backup Operators', 'S-1-5-32-551', 'Backup Operators can override security restrictions for the sole purpose of backing up or restoring files'],
    ['Guests', 'S-1-5-32-546', 'Guests have the same access as members of the Users group by default, except for the Guest account which is further restricted'],
    ['Remote Desktop Users', 'S-1-5-32-555', 'Members in this group are granted the right to logon remotely'],
    ['Users', 'S-1-5-32-545', 'Users are prevented from making accidental or intentional system-wide changes and can run most applications']
  ];
  const USER0 = [
    { name: 'Administrator', rid: 500, enabled: true, desc: 'Built-in account for administering the computer/domain' },
    { name: 'DefaultAccount', rid: 503, enabled: false, desc: 'A user account managed by the system.' },
    { name: 'Guest', rid: 501, enabled: false, desc: 'Built-in account for guest access to the computer/domain' },
    { name: 'WDAGUtilityAccount', rid: 504, enabled: false, desc: 'A user account managed and used by the system for Windows Defender Application Guard scenarios.' }
  ];
  const TCP_STATES = ['Closed', 'Listen', 'SynSent', 'SynReceived', 'Established', 'FinWait1', 'FinWait2', 'CloseWait', 'Closing', 'LastAck', 'TimeWait', 'DeleteTCB', 'Bound'];
  const PROTECTED = ['system', 'registry', 'smss', 'csrss', 'wininit', 'services', 'lsass', 'msmpeng'];

  function Pwsh(cfg) {
    this.cfg = cfg;
    this.user = cfg.user || 'ana';
    this.host = String(cfg.host || 'SRV01').toUpperCase();
    this.admin = !!cfg.admin;
    this.now = toD(cfg.now || '2026-12-03T09:14:00');
    this.ip = cfg.ip || '10.0.50.30';
    this.sidBase = cfg.sidBase || 'S-1-5-21-3623811015-3361044348-30300820';
    this.hist = [];
    this.vars = {};
    this.errs = [];
    this.home = ['Users', this.user];
    this.initFs();
    this.initAccounts();
    this.initSystem();
    this.initAD();
    this.cwd = cfg.cwd ? this.canon(this.segs(cfg.cwd)) : this.home.slice();
    this.prev = this.cwd;
  }
  const P = Pwsh.prototype;
  P.dt = function (v, dflt) { return toD(v, this.now) || toD(dflt || '2026-11-20T10:00:00'); };

  /* ---------- arquivos ---------- */
  P.initFs = function () {
    this.root = { t: 'd', name: 'C:', ch: {}, mt: this.dt('2026-11-02T08:00') };
    ['Windows', 'Windows\\System32', 'Windows\\System32\\drivers\\etc', 'Windows\\Temp', 'Program Files', 'Program Files (x86)', 'ProgramData', 'Users', 'Users\\Public',
      'Users\\' + this.user, 'Users\\' + this.user + '\\Desktop', 'Users\\' + this.user + '\\Documents', 'Users\\' + this.user + '\\Downloads'].forEach(p => this.mkdirp('C:\\' + p, '2026-11-02T08:00'));
    this.lookup(['ProgramData']).hid = true;
    this.mkdirp('C:\\Users\\' + this.user + '\\AppData\\Local\\Temp', '2026-11-02T08:00');
    this.mkdirp('C:\\Users\\' + this.user + '\\AppData\\Roaming', '2026-11-02T08:00');
    this.lookup(this.home.concat('AppData')).hid = true;
    this.addFile('C:\\Users\\' + this.user + '\\NTUSER.DAT', { c: 'regf (registro do usuário: HKCU)', size: 1048576, hidden: true, system: true, mt: this.now.iso.slice(0, 11) + '09:02:01' });
    const sys = { 'C:\\Windows\\System32\\drivers\\etc\\hosts': '# Copyright (c) 1993-2009 Microsoft Corp.\n#\n# This is a sample HOSTS file used by Microsoft TCP/IP for Windows.\n#\n# localhost name resolution is handled within DNS itself.\n#\t127.0.0.1       localhost\n#\t::1             localhost\n' };
    [['notepad.exe', 201216], ['cmd.exe', 323584], ['whoami.exe', 80896], ['svchost.exe', 57528], ['lsass.exe', 84400]].forEach(([f, size]) => { sys['C:\\Windows\\System32\\' + f] = { c: 'MZ (programa do Windows)', size, mt: '2026-10-14T03:12' }; });
    Object.entries(sys).forEach(([p, f]) => this.addFile(p, f));
    Object.entries(this.cfg.dirs || {}).forEach(([p, o]) => { const n = this.mkdirp(p); if (o.hidden) n.hid = true; if (o.mt) n.mt = this.dt(o.mt); });
    Object.entries(this.cfg.files || {}).forEach(([p, f]) => this.addFile(p, f));
    const fix = n => {
      if (n.t === 'd') return Object.values(n.ch).forEach(fix);
      if (n.c.includes('{{sha256:')) n.c = n.c.replace(/\{\{sha256:([^}]+)\}\}/g, (m, p) => { const x = this.lookup(this.segs(p)); return x && x.t === 'f' ? sha256(x.c) : m; });
    };
    fix(this.root);
  };
  P.mkdirp = function (p, mt) {
    let n = this.root;
    for (const s of this.segs(p)) {
      const k = lc(s);
      if (!n.ch[k]) n.ch[k] = { t: 'd', name: s, ch: {}, mt: this.dt(mt || '2026-11-20T10:00') };
      n = n.ch[k];
    }
    return n;
  };
  P.addFile = function (p, f) {
    if (typeof f === 'string') f = { c: f };
    const sg = this.segs(p), name = sg.pop(), dir = this.mkdirp('C:\\' + sg.join('\\'));
    dir.ch[lc(name)] = { t: 'f', name, c: (f.c || '').replace(/^\n/, ''), mt: this.dt(f.mt), hid: !!f.hidden, sys: !!f.system, sz: f.size, ro: !!f.ro };
  };
  /* caminho → lista de pastas a partir de C:\ (resolve ~, ., .., \ e caminhos relativos) */
  P.segs = function (p) {
    p = String(p).replace(/\//g, '\\');
    let base;
    if (/^~(\\|$)/.test(p)) { base = this.home.slice(); p = p.slice(1); }
    else if (/^c:/i.test(p)) { base = p.length === 2 ? (this.cwd || []).slice() : []; p = p.slice(2); }
    else if (p.startsWith('\\')) base = [];
    else base = (this.cwd || this.home).slice();
    for (const s of p.split('\\')) { if (!s || s === '.') continue; if (s === '..') base.pop(); else base.push(s); }
    return base;
  };
  P.lookup = function (sg) { let n = this.root; for (const s of sg) { if (!n || n.t !== 'd') return null; n = n.ch[lc(s)]; } return n || null; };
  P.canon = function (sg) { let n = this.root; return sg.map(s => { const c = n && n.t === 'd' ? n.ch[lc(s)] : null; n = c; return c ? c.name : s; }); };
  P.full = function (sg) { return 'C:\\' + sg.join('\\'); };
  P.isReg = p => /^(Microsoft\.PowerShell\.Core\\)?Registry::/i.test(p) || /^HK(LM|CU|EY_)/i.test(p);
  P.drive = function (p) { if (/^[a-z]:/i.test(p) && lc(p[0]) !== 'c') throw new PErr(`Cannot find drive. A drive with the name '${p[0].toUpperCase()}' does not exist.`); };
  const modeOf = n => n.t === 'd' ? `d--${n.hid ? 'h' : '-'}${n.sys ? 's' : '-'}` : `-a${n.ro ? 'r' : '-'}${n.hid ? 'h' : '-'}${n.sys ? 's' : '-'}`;
  const attrsOf = n => [n.ro && 'ReadOnly', n.hid && 'Hidden', n.sys && 'System', n.t === 'd' ? 'Directory' : 'Archive'].filter(Boolean).join(', ');
  P.fobj = function (n, sg) {
    const full = this.full(sg), dsg = sg.slice(0, -1), dir = this.full(dsg);
    if (n.t === 'd') return mk('Dir', { Name: sg.length ? n.name : 'C:\\', FullName: full, Parent: dsg.length ? dsg[dsg.length - 1] : (sg.length ? 'C:\\' : null), Root: 'C:\\', Exists: true, LastWriteTime: n.mt, Mode: modeOf(n), Attributes: attrsOf(n), PSIsContainer: true }, { _dir: dir, _n: n, _sg: sg });
    const dot = n.name.lastIndexOf('.');
    return mk('File', { Name: n.name, FullName: full, DirectoryName: dir, Directory: dir, Length: n.sz != null ? n.sz : bytes(n.c), Extension: dot > 0 ? n.name.slice(dot) : '', IsReadOnly: !!n.ro, Exists: true, LastWriteTime: n.mt, Mode: modeOf(n), Attributes: attrsOf(n), PSIsContainer: false }, { _dir: dir, _n: n, _sg: sg });
  };
  const kids = n => Object.values(n.ch).sort((a, b) => (a.t === b.t ? 0 : a.t === 'd' ? -1 : 1) || (lc(a.name) < lc(b.name) ? -1 : 1));
  /* expande caminhos (com curingas) em itens; errs vão para this.e */
  P.items = function (cn, paths, o) {
    o = o || {};
    const out = [];
    flat(paths).forEach(p => {
      p = str(p);
      if (this.isReg(p)) { out.push({ reg: this.regKey(p), p }); return; }
      this.drive(p);
      const sg = this.segs(p), last = sg[sg.length - 1] || '';
      if (hasWild(last)) {
        const dn = this.lookup(sg.slice(0, -1)), re = wild(last);
        const hits = dn && dn.t === 'd' ? kids(dn).filter(c => re.test(c.name) && (o.force || !c.hid)) : [];
        if (!hits.length && !o.quiet) { if (!dn) this.e(cn, `Cannot find path '${this.full(this.canon(sg.slice(0, -1)))}' because it does not exist.`); }
        hits.forEach(c => out.push({ n: c, sg: this.canon(sg.slice(0, -1)).concat(c.name) }));
        return;
      }
      const n = this.lookup(sg);
      if (!n || (n.hid && o.needForce && !o.force)) { this.e(cn, o.needForce && n ? `Could not find item ${this.full(this.canon(sg))}.` : `Cannot find path '${this.full(this.canon(sg))}' because it does not exist.`); return; }
      out.push({ n, sg: this.canon(sg) });
    });
    return out;
  };
  P.rel = function (full) { const c = this.full(this.cwd); const b = c.endsWith('\\') ? c : c + '\\'; return lc(full).startsWith(lc(b)) ? full.slice(b.length) : full; };
  const linesOf = c => c === '' ? [] : c.replace(/\n$/, '').split('\n');

  /* ---------- contas, serviços, processos, rede, tarefas, registro, eventos ---------- */
  P.initAccounts = function () {
    const cu = this.cfg.users || [];
    this.users = USER0.filter(u => !cu.some(x => lc(x.name) === lc(u.name))).map(u => Object.assign({}, u)).concat(cu.map(u => Object.assign({}, USER0.find(x => lc(x.name) === lc(u.name)) || {}, u)));
    let rid = 1000;
    this.users.forEach(u => { if (u.rid == null) u.rid = rid++; else if (u.rid >= rid) rid = u.rid + 1; if (u.enabled == null) u.enabled = true; });
    this.users.sort((a, b) => lc(a.name) < lc(b.name) ? -1 : 1);
    const cg = this.cfg.groups || {};
    this.groups = GROUP0.map(([name, sid, desc]) => ({ name, sid, desc, members: ({ Administrators: ['Administrator'], Guests: ['Guest'], Users: [] })[name] || [] }));
    Object.entries(cg).forEach(([name, mem]) => {
      let g = this.groups.find(x => lc(x.name) === lc(name));
      if (!g) { g = { name, sid: this.sidBase + '-' + (1100 + this.groups.length), desc: '', members: [] }; this.groups.push(g); }
      g.members = mem.slice();
    });
  };
  P.sidOf = function (name) {
    const l = lc(String(name).split('\\').pop());
    if (l === 'system') return 'S-1-5-18';
    const u = this.users.find(x => lc(x.name) === l);
    return u ? `${this.sidBase}-${u.rid}` : 'S-1-0-0';
  };
  P.initSystem = function () {
    const c = this.cfg, now = this.now;
    this.svcs = SVC0.map(([name, disp, status, start, path, pid]) => ({ name, disp, status, start, path, pid: status === 'Running' ? pid : null, user: 'LocalSystem' }));
    (c.services || []).forEach(s => { this.svcs = this.svcs.filter(x => lc(x.name) !== lc(s.name)); this.svcs.push(Object.assign({ status: 'Running', start: 'Automatic', user: 'LocalSystem' }, s)); });
    this.svcs.sort((a, b) => lc(a.name) < lc(b.name) ? -1 : 1);
    const upt = '2026-12-01T06:02:11';
    this.procs = PROC0.map(([id, name, user, path, si, cpu, ws, cmd]) => ({ id, name, user, path, si, cpu, ws, cmd: cmd || path, start: upt }));
    this.procs.push({ id: c.pid || 5480, name: 'pwsh', user: this.user, path: 'C:\\Program Files\\PowerShell\\7\\pwsh.exe', si: 2, cpu: 1.42, ws: 92.3, cmd: '"C:\\Program Files\\PowerShell\\7\\pwsh.exe"', start: this.now.iso.slice(0, 11) + '09:02:40' });
    this.procs.push({ id: 4112, name: 'explorer', user: this.user, path: 'C:\\Windows\\Explorer.EXE', si: 2, cpu: 6.81, ws: 104.6, cmd: 'C:\\Windows\\Explorer.EXE', start: this.now.iso.slice(0, 11) + '09:01:55' });
    (c.procs || []).forEach(p => { this.procs = this.procs.filter(x => x.id !== p.id); this.procs.push(Object.assign({ si: 0, cpu: 0.1, ws: 8.4, user: 'SYSTEM' }, p, { start: p.start ? this.dt(p.start).iso : upt })); });
    this.procs.forEach(p => { p.start = this.dt(p.start).iso; });
    this.conns = [['0.0.0.0', 135, 904], ['0.0.0.0', 445, 4], ['0.0.0.0', 3389, 1288], ['0.0.0.0', 5985, 4], ['0.0.0.0', 49664, 696]].map(([la, lp, pid]) => ({ la, lp, ra: '0.0.0.0', rp: 0, state: 'Listen', pid }));
    (c.conns || []).forEach(x => this.conns.push(Object.assign({ la: this.ip, state: 'Established' }, x)));
    this.tasks = TASK0.map(([path, name, exec, args, author, desc]) => ({ path, name, exec, args, author, desc, state: 'Ready' }));
    (c.tasks || []).forEach(t => this.tasks.push(Object.assign({ path: '\\', state: 'Ready' }, t)));
    this.reg = {};
    const addKey = (k, vals) => { const p = this.regKey(k); const o = this.reg[lc(p)] || (this.reg[lc(p)] = { path: p, vals: {} }); Object.assign(o.vals, vals || {}); };
    addKey('HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run', { SecurityHealth: '%windir%\\system32\\SecurityHealthSystray.exe' });
    addKey('HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce', {});
    addKey('HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run', {});
    addKey('HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce', {});
    Object.entries(c.reg || {}).forEach(([k, v]) => addKey(k, v));
    this.events = (c.events || []).map(e => Object.assign({ log: 'Security' }, e, { t: this.dt(e.t, now.iso).iso }));
    this.events.sort((a, b) => a.t < b.t ? -1 : a.t > b.t ? 1 : 0);
    this.events.forEach((e, i) => { e.rec = 18200 + i; });
  };
  P.regKey = function (p) {
    let s = String(p).replace(/\//g, '\\').replace(/^(Microsoft\.PowerShell\.Core\\)?Registry::/i, '');
    s = s.replace(/^HKEY_LOCAL_MACHINE/i, 'HKLM:').replace(/^HKEY_CURRENT_USER/i, 'HKCU:').replace(/^(HKLM|HKCU)(?!:)/i, '$1:');
    s = s.replace(/^(hklm|hkcu):/i, m => m.toUpperCase()).replace(/\\+/g, '\\').replace(/\\$/, '');
    if (/^HK(LM|CU):$/.test(s)) s += '\\';
    return s;
  };
  P.hive = k => k.replace(/^HKLM:\\?/, 'HKEY_LOCAL_MACHINE\\').replace(/^HKCU:\\?/, 'HKEY_CURRENT_USER\\').replace(/\\$/, '');
  P.regGet = function (k) {
    const l = lc(k);
    if (this.reg[l]) return this.reg[l];
    const sub = Object.keys(this.reg).find(x => x.startsWith(l.endsWith('\\') ? l : l + '\\'));
    if (sub) { const parts = k.split('\\'); return { path: k, vals: {}, virt: true, name: parts[parts.length - 1] }; }
    return null;
  };
  P.addEvent = function (e) { e.t = this.now.iso; e.rec = 18200 + this.events.length; e.log = e.log || 'Security'; this.events.push(e); };

  /* mensagens dos eventos, no texto que o Windows grava */
  const row = (k, v) => `    ${pad(k + ':', 27)}${v == null ? '-' : v}`;
  const blk = (title, rows) => title + ':\n' + rows.map(r => row(r[0], r[1])).join('\n');
  P.subject = function (by, lid) {
    if (!by) return blk('Subject', [['Security ID', 'S-1-5-18'], ['Account Name', this.host + '$'], ['Account Domain', this.cfg.domain || 'WORKGROUP'], ['Logon ID', '0x3E7']]);
    return blk('Subject', [['Security ID', this.sidOf(by)], ['Account Name', by], ['Account Domain', this.host], ['Logon ID', lid || '0x5A2C1F']]);
  };
  P.msg = function (e) {
    const H = this.host, nul = blk('Subject', [['Security ID', 'S-1-0-0'], ['Account Name', '-'], ['Account Domain', '-'], ['Logon ID', '0x0']]);
    const rdp = +e.type === 10 || +e.type === 2 || +e.type === 11;
    switch (+e.id) {
      case 4624: return 'An account was successfully logged on.\n\n' + (rdp ? this.subject() : nul) + '\n\n' +
        blk('Logon Information', [['Logon Type', e.type], ['Restricted Admin Mode', rdp ? 'No' : '-'], ['Virtual Account', 'No'], ['Elevated Token', e.elevated || 'Yes']]) + '\n\n' +
        `Impersonation Level:           Impersonation\n\n` +
        blk('New Logon', [['Security ID', this.sidOf(e.user)], ['Account Name', e.user], ['Account Domain', e.dom || H], ['Logon ID', e.lid || '0x5A2C1F'], ['Linked Logon ID', '0x0'], ['Network Account Name', '-'], ['Network Account Domain', '-'], ['Logon GUID', '{00000000-0000-0000-0000-000000000000}']]) + '\n\n' +
        blk('Process Information', rdp ? [['Process ID', '0x4c8'], ['Process Name', 'C:\\Windows\\System32\\svchost.exe']] : [['Process ID', '0x0'], ['Process Name', '-']]) + '\n\n' +
        blk('Network Information', [['Workstation Name', e.ws || (rdp ? H : '-')], ['Source Network Address', e.ip || '-'], ['Source Port', e.port || 0]]) + '\n\n' +
        blk('Detailed Authentication Information', [['Logon Process', rdp ? 'User32' : 'NtLmSsp'], ['Authentication Package', rdp ? 'Negotiate' : 'NTLM'], ['Transited Services', '-'], ['Package Name (NTLM only)', rdp ? '-' : 'NTLM V2'], ['Key Length', rdp ? 0 : 128]]) + '\n\n' +
        'This event is generated when a logon session is created. It is generated on the computer that was accessed.\n\n' +
        'The logon type field indicates the kind of logon that occurred. The most common types are 2 (interactive) and 3 (network).';
      case 4625: return 'An account failed to log on.\n\n' + nul + '\n\n' + pad('Logon Type:', 31) + e.type + '\n\n' +
        blk('Account For Which Logon Failed', [['Security ID', 'S-1-0-0'], ['Account Name', e.user], ['Account Domain', e.dom || '']]) + '\n\n' +
        blk('Failure Information', [['Failure Reason', e.sub === '0xC0000072' ? 'Account currently disabled.' : 'Unknown user name or bad password.'], ['Status', e.sub === '0xC0000072' ? '0xC000006E' : '0xC000006D'], ['Sub Status', e.sub || '0xC000006A']]) + '\n\n' +
        blk('Process Information', [['Caller Process ID', '0x0'], ['Caller Process Name', '-']]) + '\n\n' +
        blk('Network Information', [['Workstation Name', e.ws || '-'], ['Source Network Address', e.ip || '-'], ['Source Port', e.port || 0]]) + '\n\n' +
        blk('Detailed Authentication Information', [['Logon Process', 'NtLmSsp'], ['Authentication Package', 'NTLM'], ['Transited Services', '-'], ['Package Name (NTLM only)', '-'], ['Key Length', 0]]) + '\n\n' +
        'This event is generated when a logon request fails. It is generated on the computer where access was attempted.';
      case 4672: return 'Special privileges assigned to new logon.\n\n' + this.subject(e.user, e.lid) + '\n\n' +
        'Privileges:                    SeSecurityPrivilege\n                               SeBackupPrivilege\n                               SeRestorePrivilege\n                               SeTakeOwnershipPrivilege\n                               SeDebugPrivilege\n                               SeImpersonatePrivilege';
      case 4720: return 'A user account was created.\n\n' + this.subject(e.by, e.lid) + '\n\n' +
        blk('New Account', [['Security ID', this.sidOf(e.user)], ['Account Name', e.user], ['Account Domain', H]]) + '\n\n' +
        blk('Attributes', [['SAM Account Name', e.user], ['Display Name', '<value not set>'], ['User Principal Name', '-'], ['Home Directory', '<value not set>'], ['Password Last Set', '<never>'], ['Account Expires', '<never>'], ['Primary Group ID', 513], ['Old UAC Value', '0x0'], ['New UAC Value', '0x15'], ['User Account Control', "Account Disabled, 'Password Not Required' - Enabled, 'Normal Account' - Enabled"]]);
      case 4722: case 4725: return `A user account was ${+e.id === 4722 ? 'enabled' : 'disabled'}.\n\n` + this.subject(e.by, e.lid) + '\n\n' +
        blk('Target Account', [['Security ID', this.sidOf(e.user)], ['Account Name', e.user], ['Account Domain', H]]);
      case 4732: case 4733: { const g = this.groups.find(x => lc(x.name) === lc(e.group || 'Administrators')) || { sid: '', name: e.group };
        return `A member was ${+e.id === 4732 ? 'added to' : 'removed from'} a security-enabled local group.\n\n` + this.subject(e.by, e.lid) + '\n\n' +
          blk('Member', [['Security ID', this.sidOf(e.member)], ['Account Name', '-']]) + '\n\n' +
          blk('Group', [['Security ID', g.sid], ['Group Name', g.name], ['Group Domain', /^S-1-5-32-/.test(g.sid) ? 'Builtin' : H]]) + '\n\n' +
          blk('Additional Information', [['Privileges', '-']]); }
      case 4698: return 'A scheduled task was created.\n\n' + this.subject(e.by, e.lid) + '\n\n' +
        blk('Task Information', [['Task Name', '\\' + e.task], ['Task Content', `<?xml version="1.0" encoding="UTF-16"?> <Task version="1.2"> ... <Actions Context="Author"><Exec><Command>${e.cmd || ''}</Command><Arguments>${e.args || ''}</Arguments></Exec></Actions></Task>`]]);
      case 7045: return `A service was installed in the system.\n\nService Name:  ${e.svc}\nService File Name:  ${e.path}\nService Type:  user mode service\nService Start Type:  auto start\nService Account:  LocalSystem`;
    }
    return e.msg || '';
  };
  const TASKN = { 4624: 'Logon', 4625: 'Logon', 4672: 'Special Logon', 4720: 'User Account Management', 4722: 'User Account Management', 4725: 'User Account Management', 4732: 'Security Group Management', 4733: 'Security Group Management', 4698: 'Other Object Access Events' };
  P.eprops = function (e) {
    const H = this.host, nulS = ['S-1-0-0', '-', '-', '0x0'];
    let v = null;
    if (+e.id === 4625) v = nulS.concat(['S-1-0-0', e.user, e.dom || '', '0xc000006d', '%%2313', e.sub || '0xc000006a', +e.type, 'NtLmSsp ', 'NTLM', e.ws || '-', '-', '-', 0, '0x0', '-', e.ip || '-', String(e.port || 0)]);
    if (+e.id === 4624) { const rdp = +e.type === 10; v = (rdp ? ['S-1-5-18', H + '$', 'WORKGROUP', '0x3e7'] : nulS).concat([this.sidOf(e.user), e.user, e.dom || H, e.lid || '0x5a2c1f', +e.type, rdp ? 'User32 ' : 'NtLmSsp ', rdp ? 'Negotiate' : 'NTLM', e.ws || (rdp ? H : '-'), '{00000000-0000-0000-0000-000000000000}', '-', rdp ? '-' : 'NTLM V2', rdp ? 0 : 128, rdp ? '0x4c8' : '0x0', rdp ? 'C:\\Windows\\System32\\svchost.exe' : '-', e.ip || '-', String(e.port || 0), '%%1833', rdp ? '%%1843' : '-', '-', '-', '%%1843', '0x0', '%%1842']); }
    return (v || []).map(x => mk('EventProperty', { Value: x }));
  };
  P.eobj = function (e) {
    const sec = e.log === 'Security', fail = +e.id === 4625;
    return mk('Event', {
      Message: this.msg(e), Id: +e.id, Version: +e.id === 4624 ? 2 : 0, Qualifiers: sec ? null : 16384, Level: sec ? 0 : 4, Task: sec ? 12544 : 0, Opcode: 0,
      Keywords: sec ? (fail ? -9218868437227405312 : -9214364837600034816) : 36028797018963968, RecordId: e.rec,
      ProviderName: sec ? 'Microsoft-Windows-Security-Auditing' : 'Service Control Manager', LogName: e.log, ProcessId: sec ? 696 : 680, ThreadId: 1180,
      MachineName: this.host, UserId: sec ? null : 'S-1-5-18', TimeCreated: new D(e.t), ContainerLog: e.log, LevelDisplayName: 'Information', OpcodeDisplayName: 'Info',
      TaskDisplayName: sec ? TASKN[e.id] || 'Other System Events' : null, KeywordsDisplayNames: sec ? [fail ? 'Audit Failure' : 'Audit Success'] : ['Classic'], Properties: this.eprops(e)
    });
  };
  P.uobj = function (u) {
    return mk('LocalUser', { AccountExpires: null, Description: u.desc || '', Enabled: !!u.enabled, FullName: u.full || '', PasswordChangeableDate: u.pwdSet ? this.dt(u.pwdSet) : null, PasswordExpires: null, UserMayChangePassword: true, PasswordRequired: u.pwdReq != null ? !!u.pwdReq : true, PasswordLastSet: u.pwdSet ? this.dt(u.pwdSet) : null, LastLogon: u.lastLogon ? this.dt(u.lastLogon) : null, Name: u.name, SID: `${this.sidBase}-${u.rid}`, PrincipalSource: 'Local', ObjectClass: 'User' }, { _u: u });
  };
  P.pobj = function (p, withUser) {
    const o = { NPM: Math.round(p.ws * 0.18 * 1024), PM: Math.round(p.ws * 0.7 * 1048576), WS: Math.round(p.ws * 1048576), CPU: p.cpu, Id: p.id, SI: p.si, ProcessName: p.name, Path: p.path || null, CommandLine: p.cmd || null, StartTime: new D(p.start), Handles: 120 + (p.id % 700) };
    if (withUser) o.UserName = p.user === this.user ? `${this.host}\\${p.user}` : p.user === 'SYSTEM' ? 'NT AUTHORITY\\SYSTEM' : /SERVICE$/.test(p.user) ? 'NT AUTHORITY\\' + p.user : p.user;
    return mk('Process', o, { _p: p });
  };
  P.sobj = function (s) { return mk('Service', { Name: s.name, DisplayName: s.disp, Status: s.status, StartType: s.start, ServiceType: 'Win32OwnProcess', UserName: s.user || 'LocalSystem', Description: s.desc || '', BinaryPathName: s.path || '', DependentServices: [], ServicesDependedOn: [], CanPauseAndContinue: false, CanShutdown: s.status === 'Running', CanStop: s.status === 'Running' }, { _s: s }); };
  P.tobj = function (t) {
    const act = mk('TaskAction', { Id: null, Arguments: t.args || null, Execute: t.exec, WorkingDirectory: null, PSComputerName: null });
    const trg = mk('TaskTrigger', { Enabled: true, StartBoundary: t.trigger || '2026-11-02T03:00:00', Repetition: null, PSComputerName: null });
    return mk('Task', { Actions: [act], Author: t.author || null, Date: t.date || null, Description: t.desc || null, State: t.state, TaskName: t.name, TaskPath: t.path, Triggers: [trg], URI: t.path + t.name, PSComputerName: null }, { _k: t });
  };
  P.cobj = function (c) { return mk('TCP', { LocalAddress: c.la, LocalPort: c.lp, RemoteAddress: c.ra, RemotePort: c.rp, State: c.state, AppliedSetting: c.state === 'Listen' ? null : /^10\./.test(c.ra) ? 'Datacenter' : 'Internet', OwningProcess: c.pid, CreationTime: null }, { _c: c }); };

  /* ---------- especificação dos cmdlets ---------- */
  const TYPEN = { s: 'String', 's[]': 'String[]', i: 'Int32', 'i[]': 'Int32[]', sw: 'SwitchParameter', any: 'Object', 'any[]': 'Object[]', sb: 'ScriptBlock', ht: 'Hashtable[]' };
  const parseSpec = s => (s || '').split(/\s+/).filter(Boolean).map(x => {
    const [names, t, pos] = x.split(':'), [n, ...al] = names.replace(/!$/, '').split('/');
    return { n, al, t: t.replace(/!$/, ''), pos: pos != null && pos !== '' ? +pos.replace(/!$/, '') : null, req: /!$/.test(x) };
  });
  const COMMON = parseSpec('ErrorAction/ea:s Verbose/vb:sw Debug/db:sw WarningAction/wa:s');
  const C = {}, AL = {};
  const SRC = {};
  function def(name, al, spec, d, f, o) {
    C[lc(name)] = Object.assign({ name, al, ps: parseSpec(spec), d, f }, o || {});
    al.forEach(a => { AL[lc(a)] = lc(name); });
  }
  /* programas nativos e cmdlets que não existem aqui: em vez de "not recognized" seco, uma dica em português */
  const NATIVE = {
    netstat: 'Get-NetTCPConnection', tasklist: 'Get-Process', taskkill: 'Stop-Process', schtasks: 'Get-ScheduledTask', net: 'Get-LocalUser e Get-LocalGroupMember',
    reg: 'Get-ItemProperty', sc: 'Get-Service', 'sc.exe': 'Get-Service', wevtutil: 'Get-WinEvent', certutil: 'Get-FileHash', ipconfig: 'Get-NetTCPConnection (este lab não tem a parte de rede)',
    'get-eventlog': 'Get-WinEvent -FilterHashtable @{LogName=\'Security\'; Id=4625}', grep: 'Select-String', findstr: 'Select-String', head: 'Get-Content -TotalCount 10', tail: 'Get-Content -Tail 10',
    wc: 'Measure-Object', ps: null, find: 'Get-ChildItem -Recurse -Filter', 'get-ciminstance': 'Get-Service (a propriedade BinaryPathName mostra o executável)', 'get-wmiobject': 'Get-Service ou Get-Process',
    'invoke-expression': null, iex: null, 'invoke-webrequest': null, iwr: null, curl: null, wget: null, 'start-process': null, sudo: 'um console aberto com "Executar como administrador"'
  };

  /* ---------- execução ---------- */
  P.e = function (cn, m) { this.errs.push(`${cn}: ${m}`); };
  P.prompt = function () { return `PS ${this.full(this.cwd)}>`; };
  P.exec = function (line) {
    const res = { line: String(line).trim().replace(/\s+/g, ' '), argv: [], out: '', err: '', code: 0 };
    if (!res.line) return res;
    this.hist.push(String(line).trim());
    this.errs = [];
    const outs = [];
    let st = [];
    try { st = statements(lex(String(line).trim())); } catch (e) { this.errs.push(e.message); }
    let failed = false;
    st.forEach(s => {
      if (s.op === '&&' && failed) return;
      if (s.op === '||' && !failed) return;
      const n0 = this.errs.length;
      try { const r = this.render(this.pipe(s.els)); if (r) outs.push(r); } catch (e) {
        if (!(e instanceof PErr)) throw e;
        this.errs.push(e.message);
      }
      failed = this.errs.length > n0;
    });
    if (this.clear) { res.clear = true; this.clear = false; }
    res.out = outs.join('\n');
    res.err = this.errs.join('\n');
    res.code = this.errs.length ? 1 : 0;
    return res;
  };
  /* roda um texto e devolve os objetos (para (subexpressões)) */
  P.evalSrc = function (src) {
    const st = statements(lex(src));
    return [].concat(...st.map(s => this.pipe(s.els)));
  };
  P.pipe = function (els) {
    /* $nome = expressão ou pipeline: guarda o resultado (um objeto, uma lista ou $null) */
    const a0 = els[0];
    if (a0.length > 1 && a0[0].k === 'v' && !(a0[0].m || []).length && a0[1].k === 'w' && a0[1].v === '=') {
      const name = lc(a0[0].v);
      if (['true', 'false', 'null', '_', 'psitem', 'home', 'pwd'].includes(name) || name.startsWith('env:')) throw new PErr(`Cannot overwrite variable ${a0[0].v} because it is read-only or constant.`, true);
      const rest = [a0.slice(2)].concat(els.slice(1));
      if (!rest[0].length) throw new PErr(`ParserError: You must provide a value expression following the '=' operator.`, true);
      const r = this.pipe(rest);
      this.vars[name] = r.length === 1 ? r[0] : r.length ? r : null;
      return [];
    }
    let data = null;
    els.forEach((el, k) => {
      const t0 = el[0];
      if (t0.k !== 'w' || t0.num) {
        if (k) throw new PErr('ParserError: Expressions are only allowed as the first element of a pipeline.', true);
        if (el.length > 1 && el[1].k === 'w' && /^[+\-*/]=$/.test(el[1].v)) throw new PErr(`o operador ${el[1].v} não é suportado neste simulador: use $x = ... com o valor completo.`, true);
        if (el.length > 1) throw new PErr(`ParserError: Unexpected token '${tokText(el[1])}' in expression or statement.`, true);
        const v = this.ev(t0);
        data = v == null ? [] : isArr(v) ? v : [v];
        return;
      }
      data = this.runCmd(el, data);
    });
    return data || [];
  };
  P.resolve = function (name) {
    const l = lc(name);
    return C[l] || (AL[l] && C[AL[l]]) || null;
  };
  P.runCmd = function (el, input) {
    let name = el[0].v, args = mergeCommas(el.slice(1));
    const l = lc(name);
    if (l === 'cd..' || l === 'cd\\') { args = [{ k: 'w', v: l === 'cd..' ? '..' : '\\' }]; name = 'Set-Location'; }
    if (l === 'whoami' || l === 'whoami.exe') return this.whoami(args.map(t => str(this.ev(t))));
    if (l === 'hostname' || l === 'hostname.exe') return [this.host];
    if (l === 'exit') return [];
    if (l === 'submit') throw new PErr('submit: use submit CV{...} sozinho na linha para enviar a flag.', true);
    const spec = this.resolve(name);
    if (!spec) {
      const bare = l.replace(/\.exe$/, '');
      let m = `${name}: The term '${name}' is not recognized as a name of a cmdlet, function, script file, or executable program.\nCheck the spelling of the name, or if a path was included, verify that the path is correct and try again.`;
      if (/[\\/]/.test(name) && /\.(exe|ps1|bat|cmd)$/i.test(name) && this.lookup(this.segs(name))) m = `${name}: este simulador não executa programas nem scripts. Investigue o arquivo com Get-FileHash, Get-Item e Get-Content.`;
      else if (bare in NATIVE) m += `\n(dica do simulador: ${NATIVE[bare] ? 'aqui, use ' + NATIVE[bare] : 'este simulador não tem esse comando'}.)`;
      throw new PErr(m, true);
    }
    const cn = spec.name, n0 = this.errs.length;
    let ea = null, out;
    if (spec.raw) {
      args = args.filter((t, k) => { if (t.k === 'p' && /^(erroraction|ea)$/i.test(t.n)) { ea = str(this.ev(t.v || args[k + 1])); if (!t.v) args[k + 1] = { k: 'skip' }; return false; } return t.k !== 'skip'; });
      try { out = spec.f.call(this, args, input, cn); } catch (e) { if (e instanceof PErr && !e.raw) e.message = `${cn}: ${e.message}`; e.raw = true; throw e; }
    } else {
      let p;
      try { p = this.bind(spec, args); } catch (e) { if (e instanceof PErr && !e.raw) { e.message = `${cn}: ${e.message}`; e.raw = true; } throw e; }
      ea = p.ErrorAction;
      const miss = spec.ps.filter(x => x.req && p[x.n] == null && !(spec.pipeReq && input && input.length));
      if (miss.length && !(input && !input.length && spec.pipeReq)) throw new PErr(`${cn}: Cannot process command because of one or more missing mandatory parameters: ${miss.map(x => x.n).join(' ')}.`, true);
      try { out = spec.f.call(this, p, input, cn); } catch (e) {
        if (!(e instanceof PErr)) throw e;
        if (!e.raw) { e.message = `${cn}: ${e.message}`; e.raw = true; }
        if (/^(silentlycontinue|ignore)$/i.test(ea || '')) { this.errs.length = n0; return []; }
        throw e;
      }
    }
    if (/^(silentlycontinue|ignore)$/i.test(ea || '')) this.errs.length = n0;
    return out || [];
  };
  P.bind = function (spec, toks) {
    const p = {}, posv = [], all = spec.ps.concat(COMMON);
    const find = name => {
      const l = lc(name);
      let hit = all.filter(x => lc(x.n) === l || x.al.some(a => lc(a) === l));
      if (!hit.length) hit = all.filter(x => lc(x.n).startsWith(l) || x.al.some(a => lc(a).startsWith(l)));
      hit = hit.filter((x, i) => hit.indexOf(x) === i);
      if (!hit.length) throw new PErr(`A parameter cannot be found that matches parameter name '${name}'.`);
      if (hit.length > 1) throw new PErr(`Parameter cannot be processed because the parameter name '${name}' is ambiguous. Possible matches include: ${hit.map(x => '-' + x.n).join(' ')}.`);
      return hit[0];
    };
    for (let k = 0; k < toks.length; k++) {
      const t = toks[k];
      if (t.k !== 'p') { posv.push(t); continue; }
      const sp = find(t.n);
      if (sp.n in p) throw new PErr(`Cannot bind parameter because parameter '${sp.n}' is specified more than once. To provide multiple values to parameters that can accept multiple values, use the array syntax. For example, "-parameter value1,value2,value3".`);
      if (sp.t === 'sw') { p[sp.n] = t.v ? truthy(this.ev(t.v)) : true; continue; }
      let vt = t.v;
      if (!vt) {
        vt = toks[k + 1];
        if (!vt || vt.k === 'p') throw new PErr(`Missing an argument for parameter '${sp.n}'. Specify a parameter of type '${sp.t === 'ht' ? 'System.Collections.Hashtable[]' : 'System.' + TYPEN[sp.t]}' and try again.`);
        k++;
      }
      p[sp.n] = this.conv(sp, this.ev(vt));
    }
    const free = spec.ps.filter(x => x.pos != null && !(x.n in p)).sort((a, b) => a.pos - b.pos);
    posv.forEach(t => {
      const sp = free.shift();
      if (!sp) throw new PErr(`A positional parameter cannot be found that accepts argument '${tokText(t)}'.`);
      p[sp.n] = this.conv(sp, this.ev(t));
    });
    return p;
  };
  P.conv = function (sp, v) {
    const bad = (x, ty) => new PErr(`Cannot bind parameter '${sp.n}'. Cannot convert value "${str(x)}" to type "System.${ty}". Error: "The input string '${str(x)}' was not in a correct format."`);
    switch (sp.t) {
      case 's': return v == null ? '' : str(isArr(v) && v.length === 1 ? v[0] : v);
      case 's[]': return flat(v).map(str);
      case 'i': { const x = isArr(v) && v.length === 1 ? v[0] : v; const nn = Number(x); if (x === '' || x == null || isArr(x) || !Number.isInteger(nn)) throw bad(x, 'Int32'); return nn; }
      case 'i[]': return flat(v).map(x => { const nn = Number(x); if (x === '' || !Number.isInteger(nn)) throw bad(x, 'Int32'); return nn; });
      case 'ht': return flat(v).map(x => { if (!isObj(x) || x._t !== 'Hashtable') throw new PErr(`Cannot bind parameter '${sp.n}'. Cannot convert the "${str(x)}" value of type "System.String" to type "System.Collections.Hashtable".`); return x; });
      default: return v;
    }
  };
  /* valor de um token */
  P.ev = function (t, item) {
    switch (t.k) {
      case 's': return t.v;
      case 'dq': return this.interp(t.v, item);
      case 'w': return t.num ? Number(t.v) : t.v;
      case 'arr': return t.items.map(x => this.ev(x, item));
      case 'v': return this.applyM(this.variable(t.v, item), t.m, item);
      case 'paren': { const r = this.evParen(t.v, item); return this.applyM(r, t.m, item); }
      case 'ht': return this.ht(t.v, item);
      case 'sb': return new SB(t.v);
      case 'p': return t.raw;
      case '!': return '!';
    }
    return null;
  };
  P.evParen = function (src, item) {
    const s = src.trim();
    if (!s) return [];
    const T = lex(s);
    /* uma expressão dentro de () (ex.: ($_.Id -eq 4)) ou um comando (ex.: (Get-FileHash x).Hash) */
    if (T.length && (T[0].k !== 'w' || T[0].num) && !T.some(x => x.k === '|' || x.k === ';')) return this.compile(new SB(s))(item);
    const r = this.evalSrc(s);
    return r.length === 1 ? r[0] : r.length ? r : null;
  };
  P.interp = function (s, item) {
    return s.replace(/\$(env:\w+|\w+)((?:\.\w+)*)/gi, (m, v, mem) => str(this.applyM(this.variable(v, item), mem ? mem.split('.').filter(Boolean).map(n => ({ n })) : [], item))).replace(/\u0003/g, '$');
  };
  P.env = function () {
    return { username: this.user, computername: this.host, userprofile: this.full(this.home), userdomain: this.cfg.domain || this.host, systemroot: 'C:\\Windows', windir: 'C:\\Windows', programdata: 'C:\\ProgramData', temp: this.full(this.home) + '\\AppData\\Local\\Temp', homedrive: 'C:', os: 'Windows_NT' };
  };
  P.variable = function (name, item) {
    const l = lc(name);
    if (l === 'true') return true;
    if (l === 'false') return false;
    if (l === 'null') return null;
    if (l === '_' || l === 'psitem') return item === undefined ? null : item;
    if (l.startsWith('env:')) { const v = this.env()[l.slice(4)]; return v == null ? null : v; }
    if (l === 'home') return this.full(this.home);
    if (l === 'pwd') return mk('PathInfo', { Path: this.full(this.cwd) });
    if (this.vars && Object.prototype.hasOwnProperty.call(this.vars, l)) return this.vars[l];
    return null;
  };
  P.applyM = function (v, ms, item) {
    (ms || []).forEach(m => {
      if (m.ix != null) {
        const iv = this.evParen(m.ix, item), i = Number(iv);
        if (isArr(v)) v = v[i < 0 ? v.length + i : i];
        else if (typeof v === 'string') v = v[i] == null ? null : v[i];
        else v = i === 0 || i === -1 ? v : null;
        if (v === undefined) v = null;
      } else if (m.call != null) {
        const a = m.call.trim() ? flat(mergeCommas(lex(m.call)).map(t => this.ev(t, item))) : [];
        v = callM(v, m.n, a);
      } else v = member(v, m.n);
    });
    return v;
  };
  P.ht = function (src, item) {
    const o = mk('Hashtable', {});
    let d = 0, q = null, cur = '';
    const parts = [];
    for (const c of src) {
      if (q) { cur += c; if (c === q) q = null; continue; }
      if (c === "'" || c === '"') { q = c; cur += c; continue; }
      if (c === '{' || c === '(') d++;
      if (c === '}' || c === ')') d--;
      if ((c === ';' || c === '\n') && !d) { parts.push(cur); cur = ''; continue; }
      cur += c;
    }
    parts.push(cur);
    parts.map(x => x.trim()).filter(Boolean).forEach(x => {
      const eq = x.indexOf('=');
      if (eq < 0) throw new PErr("ParserError: Missing '=' operator after key in hash literal.", true);
      const k = x.slice(0, eq).trim().replace(/^['"]|['"]$/g, ''), vs = x.slice(eq + 1).trim();
      if (!vs) throw new PErr('ParserError: Missing statement after \'=\' in hash literal.', true);
      const T = mergeCommas(lex(vs));
      if (T.length !== 1) throw new PErr(`ParserError: Unexpected token '${tokText(T[1] || T[0])}' in expression or statement.`, true);
      o[k] = this.ev(T[0], item);
    });
    return o;
  };
  /* scriptblock como expressão: { $_.Prop -eq 'x' -and -not $_.Y } */
  P.compile = function (sb) {
    if (sb.fn) return sb.fn;
    const self = this;
    const T = mergeCommas(lex(sb.src));
    if (T.some(t => t.k === '|' || t.k === ';')) throw new PErr('este simulador só entende scriptblocks com uma expressão, como { $_.Name -eq \'x\' }.', true);
    if (!T.length) return (sb.fn = () => null);
    let k = 0;
    const opAt = () => T[k] && T[k].k === 'p' ? lc(T[k].n) : null;
    function or() { let l = and(); while (opAt() === 'or' || opAt() === 'xor') { const o = opAt(); k++; const L = l, r = and(); l = o === 'or' ? it => truthy(L(it)) || truthy(r(it)) : it => truthy(L(it)) !== truthy(r(it)); } return l; }
    function and() { let l = not(); while (opAt() === 'and') { k++; const L = l, r = not(); l = it => truthy(L(it)) && truthy(r(it)); } return l; }
    function not() { if (opAt() === 'not' || (T[k] && T[k].k === '!')) { k++; const x = not(); return it => !truthy(x(it)); } return comp(); }
    function comp() {
      const l = prim(), o = opAt() && opName(opAt());
      if (!o) return l;
      k++;
      if (!T[k] || T[k].k === 'p') throw new PErr(`ParserError: You must provide a value expression following the '-${o.o}' operator.`, true);
      const r = prim();
      return it => { const a = l(it), b = r(it); if (isArr(a) && !['contains', 'notcontains'].includes(o.o)) { const f = a.filter(x => test(o.o, x, b, o.cs)); return f; } return test(o.o, a, b, o.cs); };
    }
    function prim() {
      const t = T[k++];
      if (!t) throw new PErr('ParserError: Missing expression.', true);
      if (t.k === 'w' && !t.num) throw new PErr(`${t.v}: The term '${t.v}' is not recognized as a name of a cmdlet, function, script file, or executable program.\nCheck the spelling of the name, or if a path was included, verify that the path is correct and try again.\n(dica do simulador: dentro de { } use $_.${t.v} para ler a propriedade do objeto.)`, true);
      if (t.k === 'p') throw new PErr(`ParserError: Unexpected token '${t.raw}' in expression or statement.`, true);
      return it => self.ev(t, it);
    }
    const fn = or();
    if (k < T.length) throw new PErr(`ParserError: Unexpected token '${tokText(T[k])}' in expression or statement.`, true);
    return (sb.fn = fn);
  };
  /* valor de uma propriedade: nome, scriptblock ou @{n=..;e=..} */
  P.pval = function (o, p) {
    if (p instanceof SB) return this.compile(p)(o);
    if (isObj(p) && p._t === 'Hashtable') { const e = getProp(p, 'Expression') ?? getProp(p, 'e'); return e instanceof SB ? this.compile(e)(o) : getProp(o, str(e)); }
    return getProp(o, str(p));
  };
  P.pname = function (o, p) {
    if (p instanceof SB) return p.src.trim();
    if (isObj(p) && p._t === 'Hashtable') { const n = getProp(p, 'Name') ?? getProp(p, 'n') ?? getProp(p, 'Label') ?? getProp(p, 'l'); const e = getProp(p, 'Expression') ?? getProp(p, 'e'); return str(n != null ? n : e instanceof SB ? e.src.trim() : e); }
    if (!isObj(o)) return str(p);
    const l = lc(str(p)), k = Object.keys(o).find(x => lc(x) === l);
    return k || (PALIAS[o._t] && PALIAS[o._t][l] ? l.replace(/^./, ch => ch.toUpperCase()) : str(p));
  };
  /* expande nomes com curinga (Format-List *, Select-Object *Name) */
  P.expandProps = function (o, ps) {
    const out = [];
    flat(ps).forEach(p => {
      if (typeof p === 'string' && hasWild(p) && isObj(o)) Object.keys(o).filter(k => wild(p).test(k)).forEach(k => out.push(k));
      else out.push(p);
    });
    return out;
  };

  /* ---------- saída (Out-Default) ---------- */
  P.render = function (objs) {
    const out = [];
    let i = 0;
    while (i < objs.length) {
      const o = objs[i];
      if (o == null) { i++; continue; }
      if (!isObj(o)) { out.push(isArr(o) ? o.map(str).join('\n') : o instanceof D ? o.long() : str(o)); i++; continue; }
      if (o._fmt != null) { out.push(o._fmt); i++; continue; }
      const key = x => x._t === 'File' || x._t === 'Dir' ? 'FS' : x._t;
      let j = i + 1;
      while (j < objs.length && isObj(objs[j]) && key(objs[j]) === key(o) && objs[j]._fmt == null) j++;
      out.push(this.view(objs.slice(i, j)));
      i = j;
    }
    return out.join('\n').replace(/\s+$/, '');
  };
  function table(rows, cols, opts) {
    opts = opts || {};
    const cells = rows.map(o => cols.map(c => cell(c.f(o))));
    const right = cols.map((c, k) => c.r != null ? c.r : rows.length > 0 && rows.every(o => { const v = c.f(o); return v == null || typeof v === 'number'; }) && rows.some(o => typeof c.f(o) === 'number'));
    const last = cols.length - 1;
    const w = cols.map((c, k) => Math.min(Math.max(c.h.length, ...cells.map(r => r[k].length)), k === last ? 120 : (c.max || 70)));
    const fit = (s, k) => s.length > w[k] ? s.slice(0, w[k] - 1) + '…' : s;
    const line = vals => vals.map((v, k) => k === last && !right[k] ? fit(v, k) : pad(fit(v, k), w[k], right[k])).join(' ').replace(/\s+$/, '');
    const L = [];
    if (!opts.noHead) { L.push(line(cols.map(c => c.h))); L.push(line(cols.map(c => '-'.repeat(c.h.length)))); }
    cells.forEach(r => L.push(line(r)));
    return '\n' + L.join('\n') + '\n';
  }
  function list(rows, props) {
    return '\n' + rows.map(o => {
      const ps = props(o), w = Math.max(...ps.map(p => p.h.length));
      return ps.map(p => {
        const v = p.f(o), s = isArr(v) || typeof v !== 'string' ? cell(v) : v;
        return pad(p.h, w) + ' : ' + s.split('\n').join('\n' + ' '.repeat(w + 3));
      }).join('\n');
    }).join('\n\n') + '\n';
  }
  const colsOf = names => names.map(n => ({ h: n, f: o => getProp(o, n) }));
  /* visões padrão de cada tipo (o que o PowerShell mostra sem Format-*) */
  const VIEW = {
    PathInfo: ['Path'], LocalUser: ['Name', 'Enabled', 'Description'], LocalGroup: ['Name', 'Description'], GroupMember: ['ObjectClass', 'Name', 'PrincipalSource'],
    Task: ['TaskPath', 'TaskName', 'State'], TCP: ['LocalAddress', 'LocalPort', 'RemoteAddress', 'RemotePort', 'State', 'AppliedSetting', 'OwningProcess'],
    FileHash: ['Algorithm', 'Hash', 'Path'], CmdInfo: ['CommandType', 'Name', 'Version', 'Source'], History: ['Id', 'CommandLine'],
    TextMeasure: ['Lines', 'Words', 'Characters', 'Property'], Hashtable: null
  };
  const LISTV = {
    Measure: ['Count', 'Average', 'Sum', 'Maximum', 'Minimum', 'Property'], Event: ['TimeCreated', 'ProviderName', 'Id', 'Message'],
    Process: ['Id', 'Handles', 'CPU', 'SI', 'Name'], Service: ['Name', 'DisplayName', 'Status', 'DependentServices', 'ServicesDependedOn', 'CanPauseAndContinue', 'CanShutdown', 'CanStop', 'ServiceType'],
    File: ['Directory', 'Name', 'Length', 'LastWriteTime', 'Mode'], Dir: ['Name', 'FullName', 'LastWriteTime', 'Mode'], Task: ['TaskPath', 'TaskName', 'State', 'Author', 'Description', 'Actions', 'Triggers']
  };
  P.view = function (rows) {
    const t = rows[0]._t;
    if (t === 'File' || t === 'Dir') return this.fsView(rows);
    if (t === 'Process') {
      const f2 = v => v == null ? '' : v.toFixed(2);
      if (rows[0].UserName != null) return '\n' + pad('WS(M)', 10, true) + pad('CPU(s)', 9, true) + pad('Id', 8, true) + ' ' + pad('UserName', 30) + ' ProcessName\n' + pad('-----', 10, true) + pad('------', 9, true) + pad('--', 8, true) + ' ' + pad('--------', 30) + ' -----------\n' +
        rows.map(o => pad(f2(o.WS / 1048576), 10, true) + pad(f2(o.CPU), 9, true) + pad(o.Id, 8, true) + ' ' + pad(o.UserName, 30) + ' ' + o.ProcessName).join('\n') + '\n';
      return '\n' + pad('NPM(K)', 7, true) + pad('PM(M)', 9, true) + pad('WS(M)', 11, true) + pad('CPU(s)', 11, true) + pad('Id', 8, true) + pad('SI', 4, true) + ' ProcessName\n' + pad('------', 7, true) + pad('-----', 9, true) + pad('-----', 11, true) + pad('------', 11, true) + pad('--', 8, true) + pad('--', 4, true) + ' -----------\n' +
        rows.map(o => pad(Math.round(o.NPM / 1024), 7, true) + pad(f2(o.PM / 1048576), 9, true) + pad(f2(o.WS / 1048576), 11, true) + pad(f2(o.CPU), 11, true) + pad(o.Id, 8, true) + pad(o.SI, 4, true) + ' ' + o.ProcessName).join('\n') + '\n';
    }
    if (t === 'Service') return table(rows, [{ h: 'Status', f: o => o.Status, max: 8 }, { h: 'Name', f: o => o.Name }, { h: 'DisplayName', f: o => o.DisplayName }]);
    if (t === 'Event') {
      let s = '', i = 0;
      while (i < rows.length) {
        const pv = rows[i].ProviderName; let j = i;
        while (j < rows.length && rows[j].ProviderName === pv) j++;
        s += `\n   ProviderName: ${pv}\n` + table(rows.slice(i, j), [{ h: 'TimeCreated', f: o => o.TimeCreated }, { h: 'Id', r: true, f: o => o.Id }, { h: 'LevelDisplayName', f: o => o.LevelDisplayName }, { h: 'Message', f: o => o.Message }]);
        i = j;
      }
      return s;
    }
    if (t === 'MatchInfo') return '\n' + rows.map(o => o._s).join('\n') + '\n';
    if (t === 'Member') {
      let s = '', i = 0;
      while (i < rows.length) { const tn = rows[i]._tn; let j = i; while (j < rows.length && rows[j]._tn === tn) j++; s += `\n   TypeName: ${tn}\n` + table(rows.slice(i, j), colsOf(['Name', 'MemberType', 'Definition'])); i = j; }
      return s;
    }
    if (t === 'RegItem') {
      return `\n    Hive: ${rows[0]._hive}\n\n` + pad('Name', 30) + ' Property\n' + pad('----', 30) + ' --------\n' + rows.map(o => pad(o.PSChildName, 30) + ' ' + o._props).join('\n') + '\n';
    }
    if (t === 'GroupInfo') return table(rows, colsOf(['Count', 'Name'].concat('Group' in rows[0] ? ['Group'] : [])));
    if (t === 'Hashtable') return table(rows.flatMap(o => Object.keys(o).map(k => ({ Name: k, Value: o[k] }))), colsOf(['Name', 'Value']));
    if (VIEW[t]) return table(rows, colsOf(VIEW[t]));
    if (LISTV[t]) return list(rows, () => LISTV[t].map(n => ({ h: n, f: o => getProp(o, n) })));
    const keys = Object.keys(rows[0]);
    if (keys.length <= 4) return table(rows, colsOf(keys));
    return list(rows, o => Object.keys(o).map(n => ({ h: n, f: x => x[n] })));
  };
  P.fsView = function (rows) {
    let s = '', i = 0;
    while (i < rows.length) {
      const dir = rows[i]._dir; let j = i;
      while (j < rows.length && rows[j]._dir === dir && (rows[j]._t === 'File' || rows[j]._t === 'Dir')) j++;
      s += `\n    Directory: ${dir}\n\n` + pad('Mode', 21) + 'LastWriteTime' + pad('Length', 15, true) + ' Name\n' + pad('----', 21) + '-------------' + pad('------', 15, true) + ' ----\n';
      rows.slice(i, j).forEach(o => {
        const d = o.LastWriteTime;
        s += pad(o.Mode, 15) + pad(d.d(), 10, true) + ' ' + pad(d.tm(false), 8, true) + pad(o._t === 'File' ? o.Length : '', 15, true) + ' ' + (o._t === 'Dir' ? DIR_A + o.Name + DIR_B : o.Name) + '\n';
      });
      i = j;
    }
    return s;
  };

  /* ---------- cmdlets ---------- */

  def('Get-Location', ['gl', 'pwd'], '', 'mostra a pasta atual', function () { return [mk('PathInfo', { Path: this.full(this.cwd) })]; });
  def('Set-Location', ['cd', 'sl', 'chdir'], 'Path:s:0', 'entra numa pasta (cd .. volta uma, cd ~ vai para a sua pasta, cd \\ vai para a raiz C:\\)', function (p) {
    const t = p.Path == null || p.Path === '' ? '~' : p.Path;
    if (t === '-') { const x = this.cwd; this.cwd = this.prev; this.prev = x; return []; }
    if (this.isReg(t)) throw new PErr('este simulador não navega pelo registro. Leia as chaves com Get-ItemProperty \'HKLM:\\...\'', true);
    this.drive(t);
    const sg = this.segs(t), n = this.lookup(sg);
    if (!n || n.t !== 'd') throw new PErr(`Cannot find path '${this.full(this.canon(sg))}' because it does not exist.`);
    this.prev = this.cwd; this.cwd = this.canon(sg);
    return [];
  });
  def('Get-ChildItem', ['gci', 'ls', 'dir'], 'Path/LiteralPath:s[]:0 Filter:s:1 Include:s[] Exclude:s[] Recurse/s:sw Force:sw Name:sw File/af:sw Directory/ad/d:sw Hidden/ah/h:sw Depth:i', 'lista arquivos e pastas (-Force mostra os ocultos, -Recurse entra nas subpastas, -Filter *.log filtra)', function (p, input, cn) {
    const paths = p.Path || (input && input.length ? input.map(x => isObj(x) ? x.FullName || str(x) : str(x)) : ['.']);
    const showHid = p.Force || p.Hidden, out = [];
    const ok = c => (!p.Filter || wild(p.Filter).test(c.name)) && (!p.Include || p.Include.some(g => wild(g).test(c.name))) && !(p.Exclude || []).some(g => wild(g).test(c.name)) &&
      (!p.File || c.t === 'f') && (!p.Directory || c.t === 'd') && (!p.Hidden || c.hid);
    const walk = (n, sg, depth, base) => {
      const ks = kids(n).filter(c => showHid || !c.hid);
      ks.forEach(c => { if (ok(c)) out.push(p.Name ? sg.concat(c.name).slice(base).join('\\') : this.fobj(c, sg.concat(c.name))); });
      if ((p.Recurse || p.Depth != null) && (p.Depth == null || depth < p.Depth)) ks.filter(c => c.t === 'd').forEach(c => walk(c, sg.concat(c.name), depth + 1, base));
    };
    paths.forEach(path => {
      if (this.isReg(path)) {
        const k = this.regKey(path), r = this.regGet(k);
        if (!r) return this.e(cn, `Cannot find path '${k}' because it does not exist.`);
        const pre = lc(k.endsWith('\\') ? k : k + '\\'), seen = {};
        Object.values(this.reg).forEach(x => { if (lc(x.path).startsWith(pre)) { const nm = x.path.slice(pre.length).split('\\')[0]; if (!seen[lc(nm)]) { seen[lc(nm)] = 1; out.push(this.regItem(k + (k.endsWith('\\') ? '' : '\\') + nm)); } } });
        return;
      }
      this.drive(path);
      const sg = this.segs(path), last = sg[sg.length - 1] || '';
      if (hasWild(last)) {
        const psg = this.canon(sg.slice(0, -1)), dn = this.lookup(psg);
        if (!dn || dn.t !== 'd') return this.e(cn, `Cannot find path '${this.full(psg)}' because it does not exist.`);
        const re = wild(last);
        kids(dn).filter(c => re.test(c.name) && (showHid || !c.hid)).forEach(c => {
          if (c.t === 'd' && !p.Recurse) { if (ok(c)) out.push(p.Name ? c.name : this.fobj(c, psg.concat(c.name))); }
          else if (ok(c)) out.push(p.Name ? c.name : this.fobj(c, psg.concat(c.name)));
        });
        if (p.Recurse) kids(dn).filter(c => c.t === 'd' && (showHid || !c.hid)).forEach(c => { const sv = p.Filter; p.Filter = p.Filter || last; walk(c, psg.concat(c.name), 1, psg.length); p.Filter = sv; });
        return;
      }
      const n = this.lookup(sg), csg = this.canon(sg);
      if (!n) return this.e(cn, `Cannot find path '${this.full(csg)}' because it does not exist.`);
      if (n.t === 'f') { out.push(p.Name ? n.name : this.fobj(n, csg)); return; }
      walk(n, csg, 0, csg.length);
    });
    return out;
  });
  def('Get-Item', ['gi'], 'Path/LiteralPath:s[]:0! Force:sw', 'mostra um item (arquivo, pasta ou chave do registro)', function (p, input, cn) {
    return this.items(cn, p.Path, { force: p.Force, needForce: true }).map(x => x.reg ? (this.regGet(x.reg) ? this.regItem(x.reg) : (this.e(cn, `Cannot find path '${x.reg}' because it does not exist.`), null)) : this.fobj(x.n, x.sg)).filter(Boolean);
  });
  P.regItem = function (k) {
    const r = this.regGet(k), parts = k.split('\\'), name = parts.pop();
    const vals = r ? Object.entries(r.vals) : [], w = Math.max(0, ...vals.map(([n]) => n.length));
    return mk('RegItem', { Name: this.hive(k), Property: vals.map(([n]) => n), PSChildName: name, SubKeyCount: 0, ValueCount: vals.length }, { _hive: this.hive(parts.join('\\')), _props: vals.map(([n, v]) => pad(n, w) + ' : ' + v).join('\n' + ' '.repeat(31)) });
  };
  def('Get-Content', ['gc', 'cat', 'type'], 'Path/LiteralPath/FullName:s[]:0 TotalCount/First/Head:i Tail/Last:i Raw:sw Encoding:s', 'mostra o conteúdo de um arquivo (-Tail 5 últimas linhas, -TotalCount 5 primeiras)', function (p, input, cn) {
    let paths = p.Path;
    if (!paths && input) paths = input.map(x => isObj(x) ? x.FullName || x.Path || str(x) : str(x));
    if (!paths) throw new PErr('Cannot process command because of one or more missing mandatory parameters: Path.');
    const out = [];
    this.items(cn, paths).forEach(x => {
      if (x.reg) return this.e(cn, `Cannot use interface. The IContentCmdletProvider interface is not implemented by this provider.`);
      if (x.n.t === 'd') return this.e(cn, `Unable to get content because it is a directory: '${this.full(x.sg)}'. Please use 'Get-ChildItem' instead.`);
      if (p.Raw) { out.push(x.n.c); return; }
      let L = linesOf(x.n.c);
      if (p.TotalCount != null && p.TotalCount >= 0) L = L.slice(0, p.TotalCount);
      if (p.Tail != null) L = p.Tail === 0 ? [] : L.slice(-p.Tail);
      L.forEach(l => out.push(l));
    });
    return out;
  });
  def('Select-String', ['sls'], 'Pattern:s[]:0! Path/LiteralPath:s[]:1 SimpleMatch:sw CaseSensitive:sw NotMatch:sw List:sw Quiet:sw AllMatches:sw Context:i[] Raw:sw', 'procura um texto (expressão regular) em arquivos ou na saída de outro comando, como o grep', function (p, input, cn) {
    const pats = p.Pattern, out = [];
    const re = pats.map(x => p.SimpleMatch ? null : regex(x, p.CaseSensitive));
    const hit = l => pats.some((x, k) => p.SimpleMatch ? (p.CaseSensitive ? l.includes(x) : lc(l).includes(lc(x))) : re[k].test(l)) !== !!p.NotMatch;
    const pat = l => pats.find((x, k) => p.SimpleMatch ? lc(l).includes(lc(x)) : re[k].test(l)) || pats[0];
    const scan = (lines, file) => {
      for (let i = 0; i < lines.length; i++) {
        const l = lines[i];
        if (!hit(l)) continue;
        if (p.Quiet) { out.push(true); return true; }
        const disp = file ? `${this.rel(file)}:${i + 1}:${l}` : l;
        out.push(p.Raw ? l : mk('MatchInfo', { IgnoreCase: !p.CaseSensitive, LineNumber: i + 1, Line: l, Filename: file ? file.split('\\').pop() : 'InputStream', Path: file || 'InputStream', Pattern: pat(l) }, { _s: disp }));
        if (p.List) return true;
      }
      return false;
    };
    if (p.Path) {
      this.items(cn, p.Path).forEach(x => {
        if (x.reg) return;
        if (x.n.t === 'd') return this.e(cn, `The file ${this.full(x.sg)} cannot be read: Access to the path '${this.full(x.sg)}' is denied.`);
        scan(linesOf(x.n.c), this.full(x.sg));
      });
    } else if (input) {
      const strs = [];
      input.forEach(x => {
        if (isObj(x) && x._t === 'File') scan(linesOf(x._n.c), x.FullName);
        else if (isObj(x) && x._t === 'Dir') this.e(cn, `The file ${x.FullName} cannot be read: Access to the path '${x.FullName}' is denied.`);
        else strs.push(isObj(x) && x._t === 'MatchInfo' ? x.Line : str(x));
      });
      if (strs.length) scan(strs, null);
    }
    if (p.Quiet && !out.length) out.push(false);
    return out;
  });
  def('Get-FileHash', [], 'Path/LiteralPath:s[]:0 Algorithm:s', 'calcula o hash de um arquivo (SHA256 por padrão) para comparar com uma lista de IOCs', function (p, input, cn) {
    const alg = (p.Algorithm || 'SHA256').toUpperCase();
    if (!['SHA1', 'SHA256', 'SHA384', 'SHA512', 'MD5'].includes(alg)) throw new PErr(`Cannot validate argument on parameter 'Algorithm'. The argument "${p.Algorithm}" does not belong to the set "SHA1,SHA256,SHA384,SHA512,MD5" specified by the ValidateSet attribute. Supply an argument that is in the set and then try the command again.`);
    if (alg !== 'SHA256') throw new PErr(`este simulador só calcula SHA256 (o padrão, e o que as listas de IOC costumam usar). Rode sem -Algorithm.`, true);
    let paths = p.Path;
    if (!paths && input) paths = input.filter(x => !(isObj(x) && x._t === 'Dir')).map(x => isObj(x) ? x.FullName || str(x) : str(x));
    if (!paths) throw new PErr('Cannot process command because of one or more missing mandatory parameters: Path.');
    return this.items(cn, paths).filter(x => !x.reg && x.n.t === 'f').map(x => mk('FileHash', { Algorithm: 'SHA256', Hash: sha256(x.n.c).toUpperCase(), Path: this.full(x.sg) }));
  });

  /* ajuda */
  const SRCMOD = {};
  P.syntax = function (s) {
    return s.name + ' ' + s.ps.map(x => {
      const ty = TYPEN[x.t];
      if (x.t === 'sw') return `[-${x.n}]`;
      if (x.pos != null) return x.req ? `[-${x.n}] <${ty}>` : `[[-${x.n}] <${ty}>]`;
      return x.req ? `-${x.n} <${ty}>` : `[-${x.n} <${ty}>]`;
    }).join(' ') + ' [<CommonParameters>]';
  };
  def('Get-Help', ['help', 'man'], 'Name:s:0 Examples:sw Full:sw Detailed:sw Online:sw Parameter:s Category:s[]', 'mostra a ajuda de um cmdlet (Get-Help Get-ChildItem)', function (p, input, cn) {
    if (!p.Name) {
      return ['', 'Ajuda do PowerShell simulado do Cyber Visual. Cmdlets disponíveis:', ''].concat(Object.values(C).map(s => '  ' + pad(s.name, 26) + s.d), ['', 'Detalhes de um: Get-Help <nome>   (ex.: Get-Help Get-ChildItem)', 'Dica: Tab completa nomes de cmdlets, parâmetros e caminhos; ↑ repete comandos; | passa objetos de um cmdlet para o outro.']);
    }
    if (hasWild(p.Name)) {
      const hits = Object.values(C).filter(s => wild(p.Name).test(s.name));
      if (!hits.length) throw new PErr(`Get-Help could not find ${p.Name} in a help file in this session.`);
      return [mk('Fmt', {}, { _fmt: table(hits, [{ h: 'Name', f: s => s.name }, { h: 'Category', f: () => 'Cmdlet' }, { h: 'Module', f: s => SRCMOD[s.name] }, { h: 'Synopsis', f: s => s.d }]).replace(/\n$/, '') })];
    }
    const s = this.resolve(p.Name);
    if (!s) throw new PErr(`Get-Help could not find ${p.Name} in a help file in this session. To download updated help topics type: "Update-Help".`);
    return [`\nNAME\n    ${s.name}\n\nSYNOPSIS\n    ${s.d}\n\nSYNTAX\n    ${this.syntax(s)}\n\nALIASES\n    ${s.al.length ? s.al.join(', ') : 'None'}\n` + (s.ex ? `\nEXEMPLOS\n${s.ex.map(e => '    PS> ' + e).join('\n')}\n` : '') + `\nREMARKS\n    Ajuda resumida do simulador. No Windows de verdade, Get-Help ${s.name} -Examples mostra exemplos\n    e Get-Help ${s.name} -Online abre a documentação completa.`];
  });
  def('Get-Command', ['gcm'], 'Name:s[]:0 Verb:s[] Noun:s[] Module:s[]', 'lista os cmdlets (Get-Command *Process*, Get-Command -Verb Get)', function (p, input, cn) {
    const out = [];
    (p.Name || ['*']).forEach(nm => {
      const l = lc(nm);
      if (!hasWild(nm) && AL[l]) { out.push(mk('CmdInfo', { CommandType: 'Alias', Name: `${l} -> ${C[AL[l]].name}`, Version: '', Source: '' })); return; }
      if (!hasWild(nm) && (l === 'whoami' || l === 'hostname' || l === 'whoami.exe' || l === 'hostname.exe')) { out.push(mk('CmdInfo', { CommandType: 'Application', Name: l.replace(/(\.exe)?$/, '.exe'), Version: '10.0.20348.1', Source: 'C:\\Windows\\system32\\' + l.replace(/(\.exe)?$/, '.exe') })); return; }
      const hits = Object.values(C).filter(s => wild(nm).test(s.name) && (!p.Module || p.Module.some(m => wild(m).test(SRCMOD[s.name] || ''))) && (!p.Verb || p.Verb.some(v => wild(v).test(s.name.split('-')[0]))) && (!p.Noun || p.Noun.some(v => wild(v).test(s.name.split('-').slice(1).join('-')))));
      if (!hits.length && !hasWild(nm)) return this.e(cn, `The term '${nm}' is not recognized as a name of a cmdlet, function, script file, or executable program.\nCheck the spelling of the name, or if a path was included, verify that the path is correct and try again.`);
      hits.sort((a, b) => a.name < b.name ? -1 : 1).forEach(s => out.push(mk('CmdInfo', { CommandType: s.fn ? 'Function' : 'Cmdlet', Name: s.name, Version: /^Microsoft\.PowerShell\.(Management|Utility|Core|Diagnostics)$/.test(SRCMOD[s.name]) ? '7.0.0.0' : SRCMOD[s.name] === 'ActiveDirectory' ? '1.0.1.0' : '1.0.0.0', Source: SRCMOD[s.name] })));
    });
    return out;
  });
  def('Get-Member', ['gm'], 'Name:s[]:0 MemberType:s', 'mostra as propriedades de um objeto (o que dá para usar em Select-Object e Where-Object)', function (p, input) {
    const seen = {}, out = [];
    (input || []).forEach(o => {
      const tn = isObj(o) ? (o._t.startsWith('Selected.') ? 'Selected.' + (TFULL[o._t.slice(9)] || o._t.slice(9)) : TFULL[o._t] || 'System.Management.Automation.PSCustomObject') : typeof o === 'string' ? 'System.String' : typeof o === 'number' ? 'System.Int32' : typeof o === 'boolean' ? 'System.Boolean' : o instanceof D ? 'System.DateTime' : 'System.Object';
      if (seen[tn]) return;
      seen[tn] = 1;
      const typ = v => v == null ? 'System.Object' : typeof v === 'string' ? 'string' : typeof v === 'number' ? (Number.isInteger(v) ? 'int' : 'double') : typeof v === 'boolean' ? 'bool' : v instanceof D ? 'datetime' : isArr(v) ? 'System.Object[]' : 'System.Object';
      let mem = [];
      if (isObj(o)) {
        const note = o._t.startsWith('Selected.') || o._t === 'RegKey' || !TFULL[o._t];
        mem = Object.keys(o).map(k => ({ Name: k, MemberType: note ? 'NoteProperty' : 'Property', Definition: note ? `${typ(o[k])} ${k}=${cell(o[k])}` : `${typ(o[k])} ${k} {get;}` }));
        Object.entries(PALIAS[o._t] || {}).forEach(([a, k]) => mem.push({ Name: a.replace(/^./, c => c.toUpperCase()), MemberType: 'AliasProperty', Definition: `${a.replace(/^./, c => c.toUpperCase())} = ${k}` }));
        if (o._t === 'Process') mem.push({ Name: 'Kill', MemberType: 'Method', Definition: 'void Kill()' });
        mem.push({ Name: 'ToString', MemberType: 'Method', Definition: 'string ToString()' });
      } else if (typeof o === 'string') mem = [{ Name: 'Contains', MemberType: 'Method', Definition: 'bool Contains(string value)' }, { Name: 'Replace', MemberType: 'Method', Definition: 'string Replace(string oldValue, string newValue)' }, { Name: 'Split', MemberType: 'Method', Definition: 'string[] Split(string separator)' }, { Name: 'StartsWith', MemberType: 'Method', Definition: 'bool StartsWith(string value)' }, { Name: 'ToLower', MemberType: 'Method', Definition: 'string ToLower()' }, { Name: 'ToUpper', MemberType: 'Method', Definition: 'string ToUpper()' }, { Name: 'Length', MemberType: 'Property', Definition: 'int Length {get;}' }];
      mem.sort((a, b) => (a.MemberType === b.MemberType ? 0 : a.MemberType.includes('Method') ? 1 : b.MemberType.includes('Method') ? -1 : 0) || (lc(a.Name) < lc(b.Name) ? -1 : 1));
      if (p.Name) mem = mem.filter(m => p.Name.some(n => wild(n).test(m.Name)));
      if (p.MemberType) mem = mem.filter(m => wild(p.MemberType).test(m.MemberType) || (lc(p.MemberType) === 'properties' && /Property/.test(m.MemberType)));
      mem.forEach(m => out.push(mk('Member', m, { _tn: tn })));
    });
    if (!input || !input.length) throw new PErr('You must specify an object for the Get-Member cmdlet.');
    return out;
  });
  def('Get-History', ['h', 'history', 'ghy'], 'Count:i:0', 'lista os comandos já digitados', function (p) {
    const H = this.hist.slice(0, -1).map((l, i) => mk('History', { Id: i + 1, CommandLine: l }));
    return p.Count ? H.slice(-p.Count) : H;
  });
  def('Clear-Host', ['cls', 'clear'], '', 'limpa a tela', function () { this.clear = true; return []; }, { fn: true });
  def('Get-Date', [], 'Format:s', 'mostra a data e a hora do lab (sempre a mesma); (Get-Date).AddDays(-90) volta 90 dias', function (p) { return [p.Format != null ? fmtDate(this.now, str(p.Format)) : this.now]; });
  def('Write-Output', ['echo', 'write'], 'InputObject:any:0', 'escreve um valor na saída', function (p, input) { return p.InputObject != null ? flat(p.InputObject) : input || []; });
  def('Write-Host', [], 'Object:any:0 ForegroundColor:s NoNewline:sw', 'escreve um texto na tela', function (p) { return [flat(p.Object).map(str).join(' ')]; });
  def('Out-Host', ['oh', 'more'], 'Paging:sw', 'mostra a saída na tela (aqui, igual a não usar nada)', function (p, input) { return input || []; });
  def('Out-String', [], 'Stream:sw Width:i', 'transforma a saída em texto', function (p, input) { return [this.render(input || []) + '\n']; });

  /* pipeline: filtrar, escolher, ordenar, agrupar, contar, formatar */
  def('Where-Object', ['where', '?'], '', "filtra objetos: Where-Object State -eq 'Ready' ou Where-Object { $_.CPU -gt 10 }", function (toks, input, cn) {
    let sb = null, prop = null, op = null, val, hasVal = false;
    for (let k = 0; k < toks.length; k++) {
      const t = toks[k];
      if (t.k === 'p') {
        const n = lc(t.n), nx = () => t.v || toks[++k];
        if ('filterscript'.startsWith(n) && n.length > 1) { sb = this.ev(nx()); continue; }
        if (n === 'property') { prop = str(this.ev(nx())); continue; }
        if (n === 'value') { val = this.ev(nx()); hasVal = true; continue; }
        const o = opName(n);
        if (o) { if (op) throw new PErr('Parameter set cannot be resolved using the specified named parameters. One or more parameters issued cannot be used together or an insufficient number of parameters were provided.'); op = o; continue; }
        throw new PErr(`A parameter cannot be found that matches parameter name '${t.n}'.`);
      }
      const v = this.ev(t);
      if (v instanceof SB) sb = v;
      else if (prop == null) prop = str(v);
      else if (!hasVal) { val = v; hasVal = true; }
      else throw new PErr(`A positional parameter cannot be found that accepts argument '${tokText(t)}'.`);
    }
    if (!sb && prop == null) throw new PErr('Cannot process command because of one or more missing mandatory parameters: FilterScript.');
    if (!input) return [];
    if (sb) { const fn = this.compile(sb); return input.filter(it => truthy(fn(it))); }
    if (op && !hasVal) throw new PErr(`The specified operator requires both the -Property and -Value parameters. Supply both parameters and retry.`);
    return input.filter(it => { const a = getProp(it, prop); return op ? test(op.o, a, val, op.cs) : truthy(a); });
  }, { raw: true });
  def('ForEach-Object', ['foreach', '%'], '', 'faz algo com cada objeto: ForEach-Object { $_.Name } ou ForEach-Object Name', function (toks, input) {
    const t = toks.find(x => x.k !== 'p') || (toks[0] && toks[0].v) || toks[1];
    if (!t) throw new PErr('Cannot process command because of one or more missing mandatory parameters: Process.');
    const v = this.ev(t);
    if (!input) return [];
    if (v instanceof SB) { const fn = this.compile(v); return flat(input.map(it => fn(it))).filter(x => x != null); }
    return flat(input.map(it => getProp(it, str(v)))).filter(x => x != null);
  }, { raw: true });
  def('Select-Object', ['select'], 'Property:any:0 First:i Last:i Skip:i ExpandProperty:s Unique:sw Index:i[] ExcludeProperty:s[]', 'escolhe propriedades (Select-Object Name, Id) ou quantidade (-First 5, -Last 5)', function (p, input) {
    let L = input || [];
    if (p.Unique) L = L.filter((x, i) => L.findIndex(y => isObj(x) && isObj(y) ? str(x) === str(y) && JSON.stringify(x) === JSON.stringify(y) : cmp(x, y, true) === 0) === i);
    if (p.Skip) L = L.slice(p.Skip);
    if (p.First != null) L = L.slice(0, p.First);
    if (p.Last != null) L = p.Last ? L.slice(-p.Last) : [];
    if (p.Index) L = p.Index.map(i => L[i]).filter(x => x !== undefined);
    if (p.Property != null) {
      const props = flat(p.Property);
      L = L.map(o => {
        const names = this.expandProps(o, props);
        const r = {};
        names.forEach(n => { if (n === '*') Object.keys(o || {}).forEach(k => { r[k] = o[k]; }); else r[this.pname(o, n)] = this.pval(o, n); });
        (p.ExcludeProperty || []).forEach(x => Object.keys(r).filter(k => wild(x).test(k)).forEach(k => delete r[k]));
        return mk('Selected.' + (isObj(o) ? o._t : 'Object'), r);
      });
    }
    if (p.ExpandProperty) {
      const out = [];
      L.forEach(o => {
        const k = propKey(o, p.ExpandProperty);
        if (!k && !(typeof o === 'string' && lc(p.ExpandProperty) === 'length')) throw new PErr(`Property "${p.ExpandProperty}" cannot be found.`);
        flat(getProp(o, p.ExpandProperty)).forEach(v => out.push(v));
      });
      return out;
    }
    return L;
  });
  def('Sort-Object', ['sort'], 'Property:any:0 Descending:sw Unique:sw CaseSensitive:sw', 'ordena objetos por uma propriedade (-Descending inverte)', function (p, input) {
    const props = p.Property == null ? [] : flat(p.Property);
    const key = o => props.length ? props.map(x => isObj(x) && x._t === 'Hashtable' && getProp(x, 'Descending') != null ? this.pval(o, getProp(x, 'Expression') ?? getProp(x, 'e')) : this.pval(o, x)) : [isObj(o) ? (o._t === 'Process' ? o.ProcessName : o._t === 'Service' ? o.Name : str(o)) : o];
    const arr = (input || []).map((o, i) => ({ o, k: key(o), i }));
    arr.sort((a, b) => { for (let j = 0; j < a.k.length; j++) { const c = cmp(a.k[j], b.k[j], p.CaseSensitive); if (c) return p.Descending ? -c : c; } return a.i - b.i; });
    let out = arr.map(x => x.o);
    if (p.Unique) out = out.filter((o, i) => i === 0 || key(out[i - 1]).some((v, j) => cmp(v, key(o)[j]) !== 0));
    return out;
  });
  def('Group-Object', ['group'], 'Property:any:0 NoElement:sw CaseSensitive:sw', 'agrupa e conta objetos iguais (Count e Name)', function (p, input) {
    const props = p.Property == null ? [] : flat(p.Property), G = [];
    (input || []).forEach(o => {
      const name = props.length ? props.map(x => str(this.pval(o, x))).join(', ') : str(o);
      let g = G.find(x => p.CaseSensitive ? x.Name === name : lc(x.Name) === lc(name));
      if (!g) { g = { Count: 0, Name: name, Group: [] }; G.push(g); }
      g.Count++; g.Group.push(o);
    });
    return G.map(g => mk('GroupInfo', p.NoElement ? { Count: g.Count, Name: g.Name } : { Count: g.Count, Name: g.Name, Group: g.Group, Values: [g.Name] }));
  });
  def('Measure-Object', ['measure'], 'Property:s[]:0 Sum:sw Average:sw Maximum:sw Minimum:sw Line:sw Word:sw Character:sw', 'conta objetos (Count) e soma ou calcula média, máximo e mínimo', function (p, input) {
    const L = input || [];
    if (p.Line || p.Word || p.Character) {
      const txt = L.map(str);
      return [mk('TextMeasure', { Lines: p.Line ? txt.reduce((n, t) => n + t.split('\n').length, 0) : null, Words: p.Word ? txt.reduce((n, t) => n + t.split(/\s+/).filter(Boolean).length, 0) : null, Characters: p.Character ? txt.reduce((n, t) => n + t.length, 0) : null, Property: null })];
    }
    const props = p.Property || [null];
    return props.map(pr => {
      const vals = pr ? L.map(o => getProp(o, pr)).filter(v => v != null) : L;
      if (pr && L.length && !L.some(o => propKey(o, pr))) throw new PErr(`The property "${pr}" cannot be found in the input for any objects.`);
      const nums = vals.map(Number);
      const want = p.Sum || p.Average || p.Maximum || p.Minimum;
      if (want && nums.some(isNaN)) throw new PErr(`Input object "${str(vals[nums.findIndex(isNaN)])}" is not numeric.`);
      return mk('Measure', { Count: vals.length, Average: p.Average ? nums.reduce((a, b) => a + b, 0) / (nums.length || 1) : null, Sum: p.Sum ? nums.reduce((a, b) => a + b, 0) : null, Maximum: p.Maximum ? Math.max(...nums) : null, Minimum: p.Minimum ? Math.min(...nums) : null, Property: pr ? (propKey(L[0], pr) || pr) : null });
    });
  });
  const fmtProps = function (o, props) {
    if (props == null) return null;
    return this.expandProps(o, flat(props)).flatMap(n => n === '*' ? Object.keys(o) : [n]).map(n => ({ h: this.pname(o, n), f: x => this.pval(x, n) }));
  };
  def('Format-Table', ['ft'], 'Property:any:0 AutoSize:sw Wrap:sw HideTableHeaders:sw GroupBy:s', 'mostra objetos em tabela (Format-Table Name, Id)', function (p, input) {
    const L = (input || []).filter(x => x != null);
    if (!L.length) return [];
    if (p.Property == null && !p.HideTableHeaders) { const r = this.render(L); return r ? [mk('Fmt', {}, { _fmt: '\n' + r.replace(/^\n+/, '') + '\n' })] : []; }
    const first = L.find(isObj);
    const cols = first ? (p.Property == null ? (VIEW[first._t] ? colsOf(VIEW[first._t]) : colsOf(Object.keys(first).slice(0, 10))) : fmtProps.call(this, first, p.Property)) : [{ h: '', f: x => x }];
    return [mk('Fmt', {}, { _fmt: table(L, cols.map(c => ({ h: c.h, f: c.f })), { noHead: p.HideTableHeaders }).replace(/\n$/, '') })];
  });
  def('Format-List', ['fl'], 'Property:any:0 GroupBy:s', 'mostra cada objeto como lista "Nome : valor" (Format-List * mostra tudo)', function (p, input) {
    const L = (input || []).filter(x => x != null);
    if (!L.length) return [];
    const objs = L.filter(isObj), plain = L.filter(x => !isObj(x));
    const s = objs.length ? list(objs, o => p.Property == null ? (LISTV[o._t] || Object.keys(o)).map(n => ({ h: n, f: x => getProp(x, n) })) : fmtProps.call(this, o, p.Property)) : '';
    return [mk('Fmt', {}, { _fmt: (s + (plain.length ? plain.map(str).join('\n') + '\n' : '')).replace(/\n$/, '') })];
  });

  /* identidade */
  P.whoami = function (a) {
    const me = `${lc(this.cfg.domain || this.host)}\\${this.user}`, sid = this.sidOf(this.user);
    const isAdm = (this.groups.find(g => g.name === 'Administrators') || { members: [] }).members.some(m => lc(m.split('\\').pop()) === lc(this.user));
    if (!a.length) return [me];
    const o = lc(a[0]);
    if (o === '/user') return ['', 'USER INFORMATION', '----------------', '', pad('User Name', me.length) + ' SID', '='.repeat(me.length) + ' ' + '='.repeat(sid.length), me + ' ' + sid];
    if (o === '/groups') {
      const G = [['Everyone', 'Well-known group', 'S-1-1-0', 'Mandatory group, Enabled by default, Enabled group']];
      if (isAdm) G.push(['BUILTIN\\Administrators', 'Alias', 'S-1-5-32-544', this.admin ? 'Mandatory group, Enabled by default, Enabled group, Group owner' : 'Group used for deny only']);
      G.push(['BUILTIN\\Remote Desktop Users', 'Alias', 'S-1-5-32-555', 'Mandatory group, Enabled by default, Enabled group'], ['BUILTIN\\Users', 'Alias', 'S-1-5-32-545', 'Mandatory group, Enabled by default, Enabled group'],
        ['NT AUTHORITY\\REMOTE INTERACTIVE LOGON', 'Well-known group', 'S-1-5-14', 'Mandatory group, Enabled by default, Enabled group'], ['NT AUTHORITY\\Authenticated Users', 'Well-known group', 'S-1-5-11', 'Mandatory group, Enabled by default, Enabled group'],
        [this.admin ? 'Mandatory Label\\High Mandatory Level' : 'Mandatory Label\\Medium Mandatory Level', 'Label', this.admin ? 'S-1-16-12288' : 'S-1-16-8192', '']);
      const w = [0, 1, 2].map(k => Math.max(...G.map(g => g[k].length)));
      return ['', 'GROUP INFORMATION', '-----------------', '', ['Group Name', 'Type', 'SID', 'Attributes'].map((h, k) => k < 3 ? pad(h, w[k]) : h).join(' '), w.map(x => '='.repeat(x)).concat('='.repeat(50)).join(' ')].concat(G.map(g => g.map((x, k) => k < 3 ? pad(x, w[k]) : x).join(' ').replace(/\s+$/, '')));
    }
    if (o === '/?') return ['WHOAMI [/USER | /GROUPS]   (versão resumida do simulador)'];
    throw new PErr(`ERROR: Invalid argument/option - '${a[0]}'.\nType "WHOAMI /?" for usage.`, true);
  };

  /* contas e grupos locais */
  P.findUsers = function (cn, names, input) {
    if (!names && input) return input.map(x => isObj(x) && x._u ? x._u : this.users.find(u => lc(u.name) === lc(isObj(x) ? x.Name : str(x)))).filter(Boolean);
    const out = [];
    flat(names).forEach(n => {
      n = str(n).split('\\').pop();
      const hit = this.users.filter(u => wild(n).test(u.name));
      if (!hit.length && !hasWild(n)) this.e(cn, `User ${n} was not found.`);
      hit.forEach(u => out.push(u));
    });
    return out;
  };
  def('Get-LocalUser', ['glu'], 'Name:s[]:0 SID:s[]', 'lista as contas locais (Name, Enabled, Description)', function (p, input, cn) {
    let U = p.Name ? this.findUsers(cn, p.Name) : this.users;
    if (p.SID) U = U.filter(u => p.SID.some(s => lc(`${this.sidBase}-${u.rid}`) === lc(s)));
    return U.map(u => this.uobj(u));
  });
  P.setEnabled = function (cn, p, input, on) {
    if (!p.Name && !(input && input.length) && !p.InputObject) throw new PErr('Cannot process command because of one or more missing mandatory parameters: Name.');
    const U = this.findUsers(cn, p.Name, input);
    if (!U.length) return [];
    if (!this.admin) throw new PErr('Access denied.');
    U.forEach(u => { if (!!u.enabled !== on) this.addEvent({ id: on ? 4722 : 4725, by: this.user, user: u.name }); u.enabled = on; });
    return p.PassThru ? U.map(u => this.uobj(u)) : [];
  };
  def('Disable-LocalUser', ['dlu'], 'Name:s[]:0 PassThru:sw WhatIf:sw Confirm:sw', 'desativa uma conta local (precisa de administrador)', function (p, input, cn) {
    if (p.WhatIf) return this.findUsers(cn, p.Name, input).map(u => `What if: Performing the operation "Disable local user" on target "${u.name}".`);
    return this.setEnabled(cn, p, input, false);
  });
  def('Enable-LocalUser', ['elu'], 'Name:s[]:0 PassThru:sw WhatIf:sw Confirm:sw', 'reativa uma conta local (precisa de administrador)', function (p, input, cn) { return this.setEnabled(cn, p, input, true); });
  P.findGroup = function (n) {
    const g = this.groups.find(x => lc(x.name) === lc(str(n).split('\\').pop()));
    if (!g) throw new PErr(`Group ${n} was not found.`);
    return g;
  };
  def('Get-LocalGroup', ['glg'], 'Name:s[]:0', 'lista os grupos locais', function (p) {
    const G = p.Name ? this.groups.filter(g => p.Name.some(n => wild(n).test(g.name))) : this.groups.slice().sort((a, b) => a.name < b.name ? -1 : 1);
    if (p.Name && !G.length && !p.Name.some(hasWild)) throw new PErr(`Group ${p.Name[0]} was not found.`);
    return G.map(g => mk('LocalGroup', { Description: g.desc, Name: g.name, SID: g.sid, PrincipalSource: 'Local', ObjectClass: 'Group' }));
  });
  P.memObj = function (m) {
    const full = m.includes('\\') ? m : `${this.host}\\${m}`;
    const isG = this.groups.some(g => lc(g.name) === lc(m)) || /\\Domain (Admins|Users)$/i.test(m);
    return mk('GroupMember', { Name: full, SID: m.includes('\\') && !lc(m).startsWith(lc(this.host) + '\\') ? 'S-1-5-21-1004336348-1177238915-682003330-512' : this.sidOf(m), PrincipalSource: m.includes('\\') && !lc(m).startsWith(lc(this.host) + '\\') ? 'ActiveDirectory' : 'Local', ObjectClass: isG ? 'Group' : 'User' });
  };
  def('Get-LocalGroupMember', ['glgm'], 'Group/Name:s:0! Member:s:1', 'lista os membros de um grupo local (Get-LocalGroupMember Administrators)', function (p) {
    const g = this.findGroup(p.Group);
    let M = g.members.slice().sort((a, b) => lc(a) < lc(b) ? -1 : 1).map(m => this.memObj(m));
    if (p.Member) { M = M.filter(m => wild(p.Member).test(m.Name) || wild(p.Member).test(m.Name.split('\\').pop())); if (!M.length) throw new PErr(`Principal ${p.Member} was not found.`); }
    return M;
  });
  def('Remove-LocalGroupMember', ['rlgm'], 'Group/Name:s:0! Member:s[]:1! WhatIf:sw Confirm:sw', 'tira uma conta de um grupo local (precisa de administrador)', function (p, input, cn) {
    const g = this.findGroup(p.Group);
    if (!this.admin) throw new PErr('Access denied.');
    p.Member.forEach(m => {
      const s = m.split('\\').pop(), i = g.members.findIndex(x => lc(x.split('\\').pop()) === lc(s));
      if (i < 0) { this.e(cn, this.users.some(u => lc(u.name) === lc(s)) ? `Member ${this.host}\\${s} was not found in group ${g.name}.` : `Principal ${m} was not found.`); return; }
      if (p.WhatIf) return;
      g.members.splice(i, 1);
      this.addEvent({ id: 4733, by: this.user, member: s, group: g.name });
    });
    return p.WhatIf ? p.Member.map(m => `What if: Performing the operation "Remove member" on target "${g.name}".`) : [];
  });

  /* eventos */
  def('Get-WinEvent', [], 'LogName:s[]:0 FilterHashtable:ht MaxEvents:i Oldest:sw ListLog:s[]', "lê o log de eventos: Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625}", function (p) {
    if (p.ListLog) {
      const logs = [['Application', 1024], ['Security', this.events.filter(e => e.log === 'Security').length + 30102], ['System', 8812]];
      return logs.filter(([n]) => p.ListLog.some(x => wild(x).test(n))).map(([n, c]) => mk('LogInfo', { LogMode: 'Circular', MaximumSizeInBytes: n === 'Security' ? 134217728 : 20971520, RecordCount: c, LogName: n }));
    }
    let logs = p.LogName, ids = null, start = null, end = null;
    if (p.FilterHashtable) {
      const h = p.FilterHashtable[0];
      Object.keys(h).forEach(k => { if (!['logname', 'id', 'starttime', 'endtime', 'providername', 'level', 'keywords', 'data'].includes(lc(k))) throw new PErr(`The '${k}' key is not valid in a hashtable used to filter events.`); });
      logs = flat(getProp(h, 'LogName'));
      if (!logs.length) { if (getProp(h, 'ProviderName')) logs = [/Security/i.test(str(getProp(h, 'ProviderName'))) ? 'Security' : 'System']; else throw new PErr('No events were found that match the specified selection criteria.'); }
      if (getProp(h, 'Id') != null) ids = flat(getProp(h, 'Id')).map(Number);
      if (getProp(h, 'StartTime') != null) { start = toD(getProp(h, 'StartTime'), this.now); if (!start) throw new PErr(`Cannot convert value "${str(getProp(h, 'StartTime'))}" to type "System.DateTime".`); }
      if (getProp(h, 'EndTime') != null) end = toD(getProp(h, 'EndTime'), this.now);
    }
    if (!logs) throw new PErr('este simulador precisa de -LogName ou -FilterHashtable. Exemplo: Get-WinEvent -LogName Security -MaxEvents 5', true);
    let out = [];
    logs.forEach(l => {
      const name = ['Security', 'System', 'Application', 'Windows PowerShell'].find(x => lc(x) === lc(l));
      if (!name) throw new PErr(`There is not an event log on the localhost computer that matches "${l}".`);
      if (name === 'Security' && !this.admin) throw new PErr('Could not retrieve information about the Security log. Error: Attempted to perform an unauthorized operation..');
      out = out.concat(this.events.filter(e => e.log === name));
    });
    out = out.filter(e => (!ids || ids.includes(+e.id)) && (!start || e.t >= start.iso) && (!end || e.t <= end.iso));
    out.sort((a, b) => a.t < b.t ? 1 : a.t > b.t ? -1 : b.rec - a.rec);
    if (p.Oldest) out.reverse();
    if (p.MaxEvents != null) out = out.slice(0, p.MaxEvents);
    if (!out.length) throw new PErr('No events were found that match the specified selection criteria.');
    return out.map(e => this.eobj(e));
  });

  /* serviços */
  P.findSvcs = function (cn, names, input, byDisp) {
    if (!names && input) return input.map(x => isObj(x) && x._s ? x._s : this.svcs.find(s => lc(s.name) === lc(isObj(x) ? x.Name : str(x)))).filter(Boolean);
    const out = [];
    flat(names).forEach(n => {
      const hit = this.svcs.filter(s => wild(n).test(byDisp ? s.disp : s.name) || (!byDisp && !hasWild(n) && lc(s.disp) === lc(n)));
      if (!hit.length && !hasWild(n)) this.e(cn, byDisp ? `Cannot find any service with display name '${n}'.` : `Cannot find any service with service name '${n}'.`);
      hit.forEach(s => { if (!out.includes(s)) out.push(s); });
    });
    return out;
  };
  def('Get-Service', ['gsv'], 'Name/ServiceName:s[]:0 DisplayName:s[]', 'lista os serviços (Status, Name, DisplayName); Format-List * mostra o executável (BinaryPathName)', function (p, input, cn) {
    const S = p.DisplayName ? this.findSvcs(cn, p.DisplayName, null, true) : p.Name ? this.findSvcs(cn, p.Name) : this.svcs;
    return S.map(s => this.sobj(s));
  });
  P.killProc = function (pr) {
    this.procs = this.procs.filter(x => x !== pr);
    this.conns = this.conns.filter(c => c.pid !== pr.id);
    this.svcs.forEach(s => { if (s.pid === pr.id) { s.status = 'Stopped'; s.pid = null; } });
  };
  def('Stop-Service', ['spsv'], 'Name/ServiceName:s[]:0 Force:sw PassThru:sw WhatIf:sw Confirm:sw', 'para um serviço (precisa de administrador)', function (p, input, cn) {
    if (!p.Name && !(input && input.length)) throw new PErr('Cannot process command because of one or more missing mandatory parameters: Name.');
    const S = this.findSvcs(cn, p.Name, input);
    S.forEach(s => {
      if (!this.admin) return this.e(cn, `Service '${s.disp} (${s.name})' cannot be stopped due to the following error: Cannot open ${s.name} service on computer '.'.`);
      if (p.WhatIf) return;
      const pr = this.procs.find(x => x.id === s.pid);
      if (pr && !this.svcs.some(o => o !== s && o.pid === pr.id && o.status === 'Running')) this.killProc(pr);
      s.status = 'Stopped'; s.pid = null;
    });
    return p.WhatIf ? S.map(s => `What if: Performing the operation "Stop-Service" on target "${s.disp} (${s.name})".`) : p.PassThru ? S.map(s => this.sobj(s)) : [];
  });
  def('Set-Service', [], 'Name/ServiceName:s:0 StartupType/StartType:s Status:s DisplayName:s PassThru:sw WhatIf:sw Confirm:sw', 'muda um serviço: Set-Service Nome -StartupType Disabled (precisa de administrador)', function (p, input, cn) {
    if (!p.Name && !(input && input.length)) throw new PErr('Cannot process command because of one or more missing mandatory parameters: Name.');
    const S = this.findSvcs(cn, p.Name ? [p.Name] : null, input);
    const types = ['Boot', 'System', 'Automatic', 'Manual', 'Disabled', 'AutomaticDelayedStart'];
    const st = p.StartupType != null ? types.find(t => lc(t) === lc(p.StartupType)) : null;
    if (p.StartupType != null && !st) throw new PErr(`Cannot bind parameter 'StartupType'. Cannot convert value "${p.StartupType}" to type "Microsoft.PowerShell.Commands.ServiceStartupType". Error: "Unable to match the identifier name ${p.StartupType} to a valid enumerator name. Specify one of the following enumerator names and try again:\nBoot, System, Automatic, Manual, Disabled, AutomaticDelayedStart, InvalidValue"`);
    if (p.Status != null && !/^(stopped|running|paused)$/i.test(p.Status)) throw new PErr(`Cannot bind parameter 'Status' to the target. Exception setting "Status": "The "${p.Status}" value is not valid."`);
    S.forEach(s => {
      if (!this.admin) return this.e(cn, `Service '${s.disp} (${s.name})' cannot be configured due to the following error: Access is denied`);
      if (p.WhatIf) return;
      if (st) s.start = st;
      if (p.DisplayName) s.disp = p.DisplayName;
      if (p.Status && /^stopped$/i.test(p.Status)) { const pr = this.procs.find(x => x.id === s.pid); if (pr) this.killProc(pr); s.status = 'Stopped'; s.pid = null; }
      if (p.Status && /^running$/i.test(p.Status) && s.status !== 'Running') { if (s.start === 'Disabled') this.e(cn, `Service '${s.disp} (${s.name})' cannot be started due to the following error: Cannot start service ${s.name} on computer '.'.`); else s.status = 'Running'; }
    });
    return p.PassThru ? S.map(s => this.sobj(s)) : [];
  });

  /* processos */
  def('Get-Process', ['gps', 'ps'], 'Name/ProcessName:s[]:0 Id/PID:i[] IncludeUserName:sw', 'lista os processos (-Id 1234 ou -Name svchost); -IncludeUserName mostra o dono', function (p, input, cn) {
    if (p.IncludeUserName && !this.admin) throw new PErr("The 'IncludeUserName' parameter requires elevated user rights. Try running the command again in a session that has been opened with elevated user rights (that is, Run as Administrator).");
    let L = this.procs.slice().sort((a, b) => lc(a.name) < lc(b.name) ? -1 : lc(a.name) > lc(b.name) ? 1 : a.id - b.id);
    if (p.Id) {
      const out = [];
      p.Id.forEach(id => { const x = L.find(q => q.id === id); if (x) out.push(x); else this.e(cn, `Cannot find a process with the process identifier ${id}.`); });
      L = out;
    } else if (p.Name) {
      const out = [];
      p.Name.forEach(n => { const re = wild(n.replace(/\.exe$/i, '')), h = L.filter(q => re.test(q.name)); if (!h.length && !hasWild(n)) this.e(cn, `Cannot find a process with the name "${n}". Verify the process name and call the cmdlet again.`); h.forEach(q => { if (!out.includes(q)) out.push(q); }); });
      L = out;
    }
    return L.map(x => this.pobj(x, p.IncludeUserName));
  });
  def('Stop-Process', ['kill', 'spps'], 'Id:i[]:0 Name/ProcessName:s[] Force:sw PassThru:sw WhatIf:sw Confirm:sw', 'encerra um processo: Stop-Process -Id 1234 -Force', function (p, input, cn) {
    let L = [];
    if (p.Id) p.Id.forEach(id => { const x = this.procs.find(q => q.id === id); if (x) L.push(x); else this.e(cn, `Cannot find a process with the process identifier ${id}.`); });
    else if (p.Name) p.Name.forEach(n => { const h = this.procs.filter(q => wild(n.replace(/\.exe$/i, '')).test(q.name)); if (!h.length) this.e(cn, `Cannot find a process with the name "${n}". Verify the process name and call the cmdlet again.`); L = L.concat(h); });
    else if (input) L = input.map(x => isObj(x) && x._p ? x._p : this.procs.find(q => q.id === Number(getProp(x, 'Id')))).filter(Boolean);
    else throw new PErr('Cannot process command because of one or more missing mandatory parameters: Id.');
    const out = [];
    L.forEach(x => {
      if (!this.procs.includes(x)) return;
      if (p.WhatIf) { out.push(`What if: Performing the operation "Stop-Process" on target "${x.name} (${x.id})".`); return; }
      const mine = x.user === this.user;
      if (!mine && !p.Force && p.Confirm !== false) { this.errs.push(`Confirm\nAre you sure you want to perform the Stop-Process operation on the following item: ${x.name}(${x.id})?\n[Y] Yes  [A] Yes to All  [N] No  [L] No to All  [S] Suspend  [?] Help (default is "Y"):\n(simulador: este terminal não responde perguntas. O processo é de outro usuário (${x.user}); confirme de antemão com -Force.)`); return; }
      if (PROTECTED.includes(lc(x.name)) || (!mine && !this.admin)) { this.e(cn, `Cannot stop process "${x.name} (${x.id})" because of the following error: Access is denied.`); return; }
      this.killProc(x);
      if (p.PassThru) out.push(this.pobj(x));
    });
    return out;
  });

  /* rede */
  def('Get-NetTCPConnection', [], 'LocalAddress:s[]:0 LocalPort:i[]:1 RemoteAddress:s[] RemotePort:i[] State:s[] OwningProcess:i[]', 'lista as conexões TCP (-State Established mostra as ativas) e o processo dono (OwningProcess)', function (p) {
    if (p.State) p.State = p.State.map(s => { const v = TCP_STATES.find(x => lc(x) === lc(s)); if (!v) throw new PErr(`Cannot process argument transformation on parameter 'State'. Cannot convert value "${s}" to type "Microsoft.PowerShell.Cmdletization.GeneratedTypes.NetTCPConnection.State[]". Error: "Unable to match the identifier name ${s} to a valid enumerator name. Specify one of the following enumerator names and try again:\n${TCP_STATES.join(', ')}"`); return v; });
    const F = [['LocalAddress', 'la'], ['LocalPort', 'lp'], ['RemoteAddress', 'ra'], ['RemotePort', 'rp'], ['State', 'state'], ['OwningProcess', 'pid']];
    let L = this.conns;
    F.forEach(([k, f]) => { if (p[k]) L = L.filter(c => p[k].some(v => lc(v) === lc(c[f]))); });
    if (!L.length) { const k = F.find(([k]) => p[k]); throw new PErr(`No MSFT_NetTCPConnection objects found with property '${k ? k[0] : 'State'}' equal to '${k ? p[k[0]].join(', ') : ''}'.  Verify the value of the property and retry.`); }
    return L.map(c => this.cobj(c));
  });

  /* tarefas agendadas */
  P.findTasks = function (cn, names, path, input) {
    if (!names && input) return input.map(x => isObj(x) && x._k ? x._k : null).filter(Boolean);
    let T = this.tasks.slice().sort((a, b) => a.path === b.path ? (lc(a.name) < lc(b.name) ? -1 : 1) : a.path === '\\' ? -1 : b.path === '\\' ? 1 : lc(a.path) < lc(b.path) ? -1 : 1);
    if (path) T = T.filter(t => wild(path).test(t.path));
    if (!names) return T;
    const out = [];
    flat(names).forEach(n => {
      const h = T.filter(t => wild(n).test(t.name));
      if (!h.length && !hasWild(n)) this.e(cn, `No MSFT_ScheduledTask objects found with property 'TaskName' equal to '${n}'.  Verify the value of the property and retry.`);
      h.forEach(t => out.push(t));
    });
    return out;
  };
  def('Get-ScheduledTask', [], 'TaskName:s[]:0 TaskPath:s:1', 'lista as tarefas agendadas (TaskPath, TaskName, State); a propriedade Actions diz o que cada uma executa', function (p, input, cn) {
    return this.findTasks(cn, p.TaskName, p.TaskPath).map(t => this.tobj(t));
  });
  def('Unregister-ScheduledTask', [], 'TaskName:s[]:0 TaskPath:s:1 Confirm:sw WhatIf:sw PassThru:sw', 'apaga uma tarefa agendada: Unregister-ScheduledTask -TaskName X -Confirm:$false', function (p, input, cn) {
    if (!p.TaskName && !(input && input.length)) throw new PErr('Cannot process command because of one or more missing mandatory parameters: TaskName.');
    const T = this.findTasks(cn, p.TaskName, p.TaskPath, input);
    T.forEach(t => {
      if (p.WhatIf) return;
      if (p.Confirm !== false) return this.errs.push(`Confirm\nAre you sure you want to perform this action?\nPerforming operation 'Delete' on Target '${t.path}${t.name}'.\n[Y] Yes  [A] Yes to All  [N] No  [L] No to All  [S] Suspend  [?] Help (default is "Y"):\n(simulador: este terminal não responde perguntas; confirme de antemão com -Confirm:$false.)`);
      if (!this.admin) return this.e(cn, 'Access is denied.');
      this.tasks = this.tasks.filter(x => x !== t);
    });
    return p.WhatIf ? T.map(t => `What if: Performing operation 'Delete' on Target '${t.path}${t.name}'.`) : [];
  });
  def('Disable-ScheduledTask', [], 'TaskName:s[]:0 TaskPath:s:1 WhatIf:sw Confirm:sw', 'desativa uma tarefa agendada sem apagar (State fica Disabled)', function (p, input, cn) {
    if (!p.TaskName && !(input && input.length)) throw new PErr('Cannot process command because of one or more missing mandatory parameters: TaskName.');
    const T = this.findTasks(cn, p.TaskName, p.TaskPath, input), out = [];
    T.forEach(t => { if (!this.admin) return this.e(cn, 'Access is denied.'); if (!p.WhatIf) t.state = 'Disabled'; out.push(this.tobj(t)); });
    return out;
  });

  /* registro */
  P.regProps = function (k, r, names) {
    const o = {};
    Object.entries(r.vals).forEach(([n, v]) => { if (!names || names.some(x => wild(x).test(n))) o[n] = v; });
    const parts = k.replace(/\\$/, '').split('\\');
    Object.assign(o, { PSPath: 'Microsoft.PowerShell.Core\\Registry::' + this.hive(k), PSParentPath: 'Microsoft.PowerShell.Core\\Registry::' + this.hive(parts.slice(0, -1).join('\\')), PSChildName: parts[parts.length - 1], PSDrive: k.slice(0, 4), PSProvider: 'Microsoft.PowerShell.Core\\Registry' });
    return mk('RegKey', o);
  };
  def('Get-ItemProperty', ['gp'], 'Path/LiteralPath:s[]:0! Name:s[]:1', "lê valores do registro: Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run'", function (p, input, cn) {
    const out = [];
    this.items(cn, p.Path).forEach(x => {
      if (!x.reg) { out.push(this.fobj(x.n, x.sg)); return; }
      const r = this.regGet(x.reg);
      if (!r) return this.e(cn, `Cannot find path '${x.reg}' because it does not exist.`);
      if (p.Name) { const miss = p.Name.filter(n => !hasWild(n) && !Object.keys(r.vals).some(v => lc(v) === lc(n))); miss.forEach(n => this.e(cn, `Property ${n} does not exist at path ${this.hive(x.reg)}.`)); if (miss.length === p.Name.length) return; }
      out.push(this.regProps(x.reg, r, p.Name));
    });
    return out;
  });
  def('Remove-ItemProperty', ['rp'], 'Path/LiteralPath:s[]:0! Name:s[]:1! Force:sw WhatIf:sw Confirm:sw', 'apaga um valor do registro (em HKLM, precisa de administrador)', function (p, input, cn) {
    const out = [];
    this.items(cn, p.Path).forEach(x => {
      if (!x.reg) return this.e(cn, `este simulador só remove propriedades do registro (HKLM:\\ ou HKCU:\\).`);
      const r = this.regGet(x.reg);
      if (!r) return this.e(cn, `Cannot find path '${x.reg}' because it does not exist.`);
      p.Name.forEach(n => {
        const hits = Object.keys(r.vals).filter(v => wild(n).test(v));
        if (!hits.length) return this.e(cn, `Property ${n} does not exist at path ${this.hive(x.reg)}.`);
        if (p.WhatIf) { out.push(`What if: Performing the operation "Remove Property" on target "Item: ${this.hive(x.reg)} Property: ${hits[0]}".`); return; }
        if (/^HKLM/.test(x.reg) && !this.admin) return this.e(cn, 'Requested registry access is not allowed.');
        hits.forEach(v => delete r.vals[v]);
      });
    });
    return out;
  });

  /* ---------- Active Directory (módulo ActiveDirectory do RSAT) ----------
     cfg.ad = { domain: 'corp.aurora-tech.com', netbios: 'AURORA', sidBase?, users: [...], groups: [...], computers: [...] }
       users:     { sam, given, sur, name?, ou, rid, enabled, lastLogon, pwdSet, pwdNever, desc, spn: [], created, title, dept, locked }
       groups:    { name, ou?, rid, scope?, cat?, desc, members: ['sam' ou 'nome do grupo'] }   (os grupos padrão já existem)
       computers: { name, ou, rid, enabled, lastLogon, os, ip, created }
     ou: caminho sem o domínio ('OU=Usuarios,OU=Aurora'); o padrão é 'CN=Users'. Datas: 'AAAA-MM-DD HH:MM'.
     Sem cfg.ad, os cmdlets dizem que não há domínio, como num computador fora do AD. */
  const AD_GROUP0 = [
    ['Domain Admins', 512, 'Designated administrators of the domain', 'Global'], ['Domain Users', 513, 'All domain users', 'Global'],
    ['Domain Computers', 515, 'All workstations and servers joined to the domain', 'Global'], ['Schema Admins', 518, 'Designated administrators of the schema', 'Universal'],
    ['Enterprise Admins', 519, 'Designated administrators of the enterprise', 'Universal'], ['Group Policy Creator Owners', 520, 'Members in this group can modify group policy for the domain', 'Global'],
    ['Protected Users', 525, 'Members of this group are afforded additional protections against authentication security threats.', 'Global']
  ];
  const AD_BUILTIN = [['Administrators', 'S-1-5-32-544'], ['Account Operators', 'S-1-5-32-548'], ['Backup Operators', 'S-1-5-32-551'], ['Server Operators', 'S-1-5-32-549'], ['Print Operators', 'S-1-5-32-550'], ['Remote Desktop Users', 'S-1-5-32-555']];
  const AD_UEXT = ['AccountExpirationDate', 'AdminCount', 'CannotChangePassword', 'Created', 'Department', 'Description', 'DisplayName', 'LastBadPasswordAttempt', 'LastLogonDate', 'LockedOut', 'MemberOf', 'Modified', 'PasswordExpired', 'PasswordLastSet', 'PasswordNeverExpires', 'PasswordNotRequired', 'ServicePrincipalName', 'Title', 'whenChanged', 'whenCreated'];
  const AD_GEXT = ['AdminCount', 'Created', 'Description', 'ManagedBy', 'MemberOf', 'Members', 'whenCreated'];
  const AD_CEXT = ['Created', 'Description', 'IPv4Address', 'LastLogonDate', 'MemberOf', 'OperatingSystem', 'PasswordLastSet', 'whenCreated'];
  const guidOf = s => { const h = sha256('guid:' + s); return `${h.slice(0, 8)}-${h.slice(8, 12)}-4${h.slice(13, 16)}-a${h.slice(17, 20)}-${h.slice(20, 32)}`; };
  const sortKeys = o => { const r = {}; Object.keys(o).sort((a, b) => lc(a) < lc(b) ? -1 : lc(a) > lc(b) ? 1 : 0).forEach(k => { r[k] = o[k]; }); return r; };
  /* [TimeSpan]: '90', '90.00:00:00' ou '12:00:00' → dias */
  const tsDays = v => { const s = str(v).trim(); let m; if (/^\d+(\.\d+)?$/.test(s)) return +s; if ((m = /^(?:(\d+)\.)?(\d{1,2}):(\d{2})(?::(\d{2}))?$/.exec(s))) return +(m[1] || 0) + (+m[2] + +m[3] / 60) / 24; return null; };
  P.initAD = function () {
    const a = this.cfg.ad;
    this.ad = null;
    if (!a) return;
    const dc = a.domain.split('.').map(x => 'DC=' + x).join(','), base = a.sidBase || 'S-1-5-21-2948104735-1903382916-417294452';
    const at = (x, dflt) => x == null ? null : this.dt(x, dflt);
    const AD = this.ad = { domain: a.domain, netbios: a.netbios || a.domain.split('.')[0].toUpperCase(), dc, users: [], groups: [], computers: [] };
    const nameOf = u => u.name || [u.given, u.sur].filter(Boolean).join(' ') || u.sam;
    AD.users = [{ sam: 'Administrator', rid: 500, desc: 'Built-in account for administering the computer/domain', pwdNever: true, created: '2019-03-04 10:12', pwdSet: '2024-02-15 09:30', lastLogon: '2026-11-02 08:10' },
      { sam: 'Guest', rid: 501, enabled: false, desc: 'Built-in account for guest access to the computer/domain', pwdNever: true, created: '2019-03-04 10:12' },
      { sam: 'krbtgt', rid: 502, enabled: false, desc: 'Key Distribution Center Service Account', created: '2019-03-04 10:14', pwdSet: '2019-03-04 10:14' }]
      .filter(u => !(a.users || []).some(x => lc(x.sam) === lc(u.sam))).concat(a.users || []).map(u => {
        const name = nameOf(u);
        return { sam: u.sam, name, given: u.given || null, sur: u.sur || null, dn: `CN=${name},${u.ou || 'CN=Users'},${dc}`, sid: `${base}-${u.rid}`, rid: u.rid, enabled: u.enabled !== false,
          lastLogon: at(u.lastLogon), pwdSet: at(u.pwdSet), pwdNever: !!u.pwdNever, desc: u.desc || null, spn: (u.spn || []).slice(), created: at(u.created || '2023-01-10 09:00'),
          title: u.title || null, dept: u.dept || null, locked: !!u.locked, upn: /^(Administrator|Guest|krbtgt)$/.test(u.sam) ? null : `${u.sam}@${a.upnSuffix || a.domain}`, guid: guidOf(a.domain + '/' + u.sam) };
      });
    const cg = a.groups || [];
    AD.groups = AD_GROUP0.map(([name, rid, desc, scope]) => ({ name, rid, desc, scope, ou: 'CN=Users' }))
      .concat(AD_BUILTIN.map(([name, sid]) => ({ name, sid, ou: 'CN=Builtin', scope: 'DomainLocal', desc: '' })))
      .filter(g => !cg.some(x => lc(x.name) === lc(g.name)))
      .concat(cg.map(g => Object.assign({}, AD_GROUP0.concat(AD_BUILTIN).some(x => lc(x[0]) === lc(g.name)) ? { ou: /^S-1-5-32/.test((AD_BUILTIN.find(x => lc(x[0]) === lc(g.name)) || [])[1] || '') ? 'CN=Builtin' : 'CN=Users' } : {}, g)))
      .map(g => {
        const d0 = AD_GROUP0.find(x => lc(x[0]) === lc(g.name)), b0 = AD_BUILTIN.find(x => lc(x[0]) === lc(g.name));
        return { name: g.name, dn: `CN=${g.name},${g.ou || 'CN=Users'},${dc}`, sid: b0 ? b0[1] : `${base}-${g.rid || (d0 && d0[1])}`, scope: g.scope || (d0 && d0[3]) || (b0 ? 'DomainLocal' : 'Global'), cat: g.cat || 'Security',
          desc: g.desc != null ? g.desc : d0 ? d0[2] : '', members: (g.members || []).slice(), created: at(g.created || '2019-03-04 10:14'), guid: guidOf(a.domain + '/g/' + g.name) };
      });
    if (!cg.some(g => lc(g.name) === 'domain admins')) AD.groups.find(g => g.name === 'Domain Admins').members = ['Administrator'];
    AD.computers = (a.computers || []).map(c => ({ name: c.name, sam: c.name + '$', dn: `CN=${c.name},${c.ou || 'CN=Computers'},${dc}`, sid: `${base}-${c.rid}`, enabled: c.enabled !== false, lastLogon: at(c.lastLogon), os: c.os || null, ip: c.ip || null, desc: c.desc || null, created: at(c.created || '2023-01-10 09:00'), pwdSet: at(c.pwdSet || c.lastLogon), dns: `${lc(c.name)}.${a.domain}`, guid: guidOf(a.domain + '/c/' + c.name) }));
  };
  P.adNeed = function () {
    if (!this.ad) throw new PErr('Unable to contact the server. This may be because this server does not exist, it is currently down, or it does not have the Active Directory Web Services running.');
    return this.ad;
  };
  /* acha um usuário, grupo ou computador pelo sAMAccountName, nome, DN, SID ou GUID (como o -Identity real) */
  P.adFind = function (kind, id, quiet) {
    const AD = this.adNeed();
    if (isObj(id) && id._ad) id = id._ad.dn;
    const s = lc(str(id).trim());
    const L = kind === 'user' ? AD.users : kind === 'group' ? AD.groups : kind === 'computer' ? AD.computers : AD.users.concat(AD.groups, AD.computers);
    const hit = L.find(x => [x.sam, x.dn, x.sid, x.guid, kind === 'group' || kind === 'any' ? x.name : null, kind === 'computer' || kind === 'any' ? x.name : null].filter(Boolean).some(v => lc(v) === s));
    if (!hit && !quiet) throw new PErr(`Cannot find an object with identity: '${str(id)}' under: '${AD.dc}'.`);
    return hit || null;
  };
  P.adKind = function (x) { return this.ad.users.includes(x) ? 'user' : this.ad.groups.includes(x) ? 'group' : 'computer'; };
  P.adMemberOf = function (x) { const key = lc(x.sam || x.name); return this.ad.groups.filter(g => g.members.some(m => lc(m) === key || lc(m) === lc(x.name))); };
  P.adMembers = function (g, rec, seen) {
    seen = seen || {};
    /* Domain Users e Domain Computers: o grupo principal (primaryGroupID) de cada conta, que não aparece em MemberOf */
    const out = g.name === 'Domain Users' ? this.ad.users.filter(u => u.sam !== 'Guest') : g.name === 'Domain Computers' ? this.ad.computers.filter(c => !/Domain Controllers/.test(c.dn)) : [];
    g.members.forEach(m => {
      const x = this.ad.users.find(u => lc(u.sam) === lc(m)) || this.ad.computers.find(c => lc(c.sam) === lc(m) || lc(c.name) === lc(m)) || this.ad.groups.find(y => lc(y.name) === lc(m));
      if (!x) return;
      if (rec && this.ad.groups.includes(x)) { if (!seen[x.dn]) { seen[x.dn] = 1; this.adMembers(x, true, seen).forEach(y => { if (!out.includes(y)) out.push(y); }); } return; }
      if (!out.includes(x)) out.push(x);
    });
    return out;
  };
  P.adProps = function (cn, want, ext) {
    if (want == null) return [];
    const ws = flat(want).map(str);
    if (ws.some(w => w === '*')) return ext.slice();
    return ws.map(w => { const k = ext.find(x => lc(x) === lc(w)); if (!k && !['name', 'samaccountname', 'distinguishedname', 'enabled', 'sid', 'objectguid', 'objectclass', 'userprincipalname', 'givenname', 'surname'].includes(lc(w))) throw new PErr(`One or more properties are invalid.\nParameter name: ${w}`); return k; }).filter(Boolean);
  };
  P.adUser = function (u, props) {
    const o = { DistinguishedName: u.dn, Enabled: u.enabled, GivenName: u.given, Name: u.name, ObjectClass: 'user', ObjectGUID: u.guid, SamAccountName: u.sam, SID: u.sid, Surname: u.sur, UserPrincipalName: u.upn };
    const ext = { AccountExpirationDate: null, AdminCount: this.adPriv(u) ? 1 : null, CannotChangePassword: false, Created: u.created, Department: u.dept, Description: u.desc, DisplayName: u.given ? u.name : null, LastBadPasswordAttempt: null, LastLogonDate: u.lastLogon,
      LockedOut: u.locked, MemberOf: this.adMemberOf(u).map(g => g.dn), Modified: u.pwdSet || u.created, PasswordExpired: false, PasswordLastSet: u.pwdSet, PasswordNeverExpires: u.pwdNever, PasswordNotRequired: false,
      ServicePrincipalName: u.spn.slice(), Title: u.title, whenChanged: u.pwdSet || u.created, whenCreated: u.created };
    (props || []).forEach(k => { o[k] = ext[k]; });
    return mk('ADUser', sortKeys(o), { _ad: u });
  };
  P.adGroup = function (g, props) {
    const o = { DistinguishedName: g.dn, GroupCategory: g.cat, GroupScope: g.scope, Name: g.name, ObjectClass: 'group', ObjectGUID: g.guid, SamAccountName: g.name, SID: g.sid };
    const ext = { AdminCount: /^(Domain Admins|Enterprise Admins|Schema Admins|Administrators|Account Operators|Backup Operators|Server Operators|Print Operators)$/.test(g.name) ? 1 : null, Created: g.created, Description: g.desc, ManagedBy: null,
      MemberOf: this.adMemberOf(g).map(x => x.dn), Members: this.adMembers(g, false).map(x => x.dn), whenCreated: g.created };
    (props || []).forEach(k => { o[k] = ext[k]; });
    return mk('ADGroup', sortKeys(o), { _ad: g });
  };
  P.adComputer = function (c, props) {
    const o = { DistinguishedName: c.dn, DNSHostName: c.dns, Enabled: c.enabled, Name: c.name, ObjectClass: 'computer', ObjectGUID: c.guid, SamAccountName: c.sam, SID: c.sid, UserPrincipalName: null };
    const ext = { Created: c.created, Description: c.desc, IPv4Address: c.ip, LastLogonDate: c.lastLogon, MemberOf: this.adMemberOf(c).map(g => g.dn), OperatingSystem: c.os, PasswordLastSet: c.pwdSet, whenCreated: c.created };
    (props || []).forEach(k => { o[k] = ext[k]; });
    return mk('ADComputer', sortKeys(o), { _ad: c });
  };
  P.adPrincipal = function (x) {
    const k = this.adKind(x);
    return mk('ADPrincipal', { distinguishedName: x.dn, name: x.name, objectClass: k, objectGUID: x.guid, SamAccountName: k === 'group' ? x.name : x.sam, SID: x.sid }, { _ad: x });
  };
  P.adAccount = function (x) {
    const k = this.adKind(x);
    return mk('ADAccount', { AccountExpirationDate: null, DistinguishedName: x.dn, Enabled: x.enabled, LastLogonDate: x.lastLogon, LockedOut: !!x.locked, Name: x.name, ObjectClass: k, ObjectGUID: x.guid, PasswordExpired: false, PasswordNeverExpires: !!x.pwdNever, SamAccountName: x.sam, SID: x.sid, UserPrincipalName: x.upn || null }, { _ad: x });
  };
  /* membro (direto ou por grupo aninhado) de um grupo privilegiado? */
  P.adPriv = function (x) {
    return ['Domain Admins', 'Enterprise Admins', 'Schema Admins', 'Administrators', 'Account Operators', 'Backup Operators', 'Server Operators'].some(n => { const g = this.ad.groups.find(y => y.name === n); return g && this.adMembers(g, true).includes(x); });
  };
  /* -Filter: a linguagem de filtro do módulo (PowerShell Expression Language): Prop -op valor, -and, -or, -not, ( ) e * */
  P.adFilter = function (cn, f, kind) {
    const src = str(f instanceof SB ? f.src : f).trim();
    if (!src) throw new PErr(`Cannot validate argument on parameter 'Filter'. The argument is null or empty. Provide an argument that is not null or empty, and then try the command again.`);
    if (src === '*') return () => true;
    const err = m => new PErr(`Error parsing query: '${src}' Error Message: '${m}' at position: '1'.`);
    const T = []; let i = 0;
    while (i < src.length) {
      const c = src[i]; let m;
      if (/\s/.test(c)) { i++; continue; }
      if (c === '(' || c === ')') { T.push({ k: c }); i++; continue; }
      if (c === "'" || c === '"') { const j = src.indexOf(c, i + 1); if (j < 0) throw err('syntax error'); T.push({ k: 'v', v: src.slice(i + 1, j) }); i = j + 1; continue; }
      if ((m = /^-[A-Za-z]+/.exec(src.slice(i)))) { T.push({ k: 'op', v: lc(m[0].slice(1)) }); i += m[0].length; continue; }
      if ((m = /^\$(true|false|null)\b/i.exec(src.slice(i)))) { T.push({ k: 'v', v: lc(m[1]) === 'true' ? true : lc(m[1]) === 'false' ? false : null }); i += m[0].length; continue; }
      if ((m = /^\$(\w+)((?:\.\w+)*)/.exec(src.slice(i)))) {
        /* variável do console ($d = (Get-Date).AddDays(-90)), também com .Propriedade, como no módulo AD */
        const vn = lc(m[1]);
        if (!Object.prototype.hasOwnProperty.call(this.vars, vn)) throw new PErr(`Variable: '${m[1]}' found in expression: $${m[1]} is not defined.`);
        T.push({ k: 'v', v: this.applyM(this.vars[vn], m[2].split('.').filter(Boolean).map(n => ({ n }))) }); i += m[0].length; continue;
      }
      if (c === '$') throw new PErr(`Variable: '${src.slice(i + 1).split(/\W/)[0]}' found in expression: $${src.slice(i + 1).split(/\W/)[0]} is not defined.`);
      if ((m = /^[^\s()'"]+/.exec(src.slice(i)))) { T.push({ k: 'w', v: m[0] }); i += m[0].length; continue; }
    }
    const ext = kind === 'user' ? AD_UEXT : kind === 'group' ? AD_GEXT : AD_CEXT;
    const sample = kind === 'user' ? this.adUser(this.ad.users[0], ext) : kind === 'group' ? this.adGroup(this.ad.groups[0], ext) : this.adComputer(this.ad.computers[0] || { name: 'X', sam: 'X$', dn: '', sid: '', guid: '' }, ext);
    let k = 0;
    const OPS2 = ['eq', 'ne', 'like', 'notlike', 'gt', 'ge', 'lt', 'le', 'approx'];
    const val1 = (v, w, op) => {
      if (v == null || v === '' || (isArr(v) && !v.length)) return op === 'ne' || op === 'notlike' ? w != null : op === 'eq' ? w == null : false;
      if (isArr(v)) return op === 'ne' || op === 'notlike' ? v.every(x => val1(x, w, op)) : v.some(x => val1(x, w, op));
      if (w == null) return op === 'ne';
      if (op === 'like' || op === 'approx') return wild(str(w)).test(str(v));
      if (op === 'notlike') return !wild(str(w)).test(str(v));
      return test(op, v, w, false);
    };
    const or = () => { let l = and(); while (T[k] && T[k].k === 'op' && T[k].v === 'or') { k++; const a = l, b = and(); l = o => a(o) || b(o); } return l; };
    const and = () => { let l = not(); while (T[k] && T[k].k === 'op' && T[k].v === 'and') { k++; const a = l, b = not(); l = o => a(o) && b(o); } return l; };
    const not = () => { if (T[k] && T[k].k === 'op' && T[k].v === 'not') { k++; const x = not(); return o => !x(o); } return cmpx(); };
    const cmpx = () => {
      const t = T[k++];
      if (!t) throw err('syntax error');
      if (t.k === '(') { const e = or(); if (!T[k] || T[k].k !== ')') throw err('syntax error'); k++; return e; }
      if (t.k !== 'w') throw err('syntax error');
      const prop = propKey(sample, t.v);
      if (!prop) throw err(`Property: '${t.v}' not found in object type: '${kind}'.`);
      const o = T[k++];
      if (!o || o.k !== 'op' || !OPS2.includes(o.v)) throw err('syntax error');
      const w = T[k++];
      if (!w || (w.k !== 'v' && w.k !== 'w')) throw err('syntax error');
      const wv = w.k === 'w' && /^-?\d+$/.test(w.v) ? Number(w.v) : w.v;
      return obj => val1(getProp(obj, prop), wv, o.v);
    };
    const fn = or();
    if (k < T.length) throw err('syntax error');
    return fn;
  };
  /* Get-ADUser / Get-ADGroup / Get-ADComputer: -Identity, -Filter, -Properties, -SearchBase */
  P.adGet = function (cn, p, input, kind) {
    const AD = this.adNeed();
    const ext = kind === 'user' ? AD_UEXT : kind === 'group' ? AD_GEXT : AD_CEXT;
    const props = this.adProps(cn, p.Properties, ext);
    const make = x => kind === 'user' ? this.adUser(x, props) : kind === 'group' ? this.adGroup(x, props) : this.adComputer(x, props);
    const L = kind === 'user' ? AD.users : kind === 'group' ? AD.groups : AD.computers;
    if (p.Identity == null && p.Filter == null && input && input.length) return input.map(x => this.adFind(kind, x)).map(make);
    if (p.Identity != null && p.Filter != null) throw new PErr('Parameter set cannot be resolved using the specified named parameters. One or more parameters issued cannot be used together or an insufficient number of parameters were provided.');
    if (p.Identity != null) return [make(this.adFind(kind, isArr(p.Identity) ? p.Identity[0] : p.Identity))];
    if (p.Filter == null) throw new PErr('Cannot process command because of one or more missing mandatory parameters: Filter.');
    const f = this.adFilter(cn, p.Filter, kind), full = kind === 'user' ? AD_UEXT : kind === 'group' ? AD_GEXT : AD_CEXT;
    let hits = L.filter(x => f(kind === 'user' ? this.adUser(x, full) : kind === 'group' ? this.adGroup(x, full) : this.adComputer(x, full)));
    if (p.SearchBase) hits = hits.filter(x => lc(x.dn).endsWith(lc(p.SearchBase)));
    if (p.ResultSetSize != null) hits = hits.slice(0, p.ResultSetSize);
    return hits.map(make);
  };
  P.adCanWrite = function () {
    const me = this.ad.users.find(u => lc(u.sam) === lc(this.user)), da = this.ad.groups.find(g => g.name === 'Domain Admins');
    if (!me || !this.adMembers(da, true).includes(me)) throw new PErr('Insufficient access rights to perform the operation');
  };
  P.adConfirm = function (p, target) {
    if (p.Confirm === true) throw new PErr(`Confirm\nAre you sure you want to perform this action?\nPerforming the operation "Set" on target "${target}".\n[Y] Yes  [A] Yes to All  [N] No  [L] No to All  [S] Suspend  [?] Help (default is "Y"):\n(simulador: este terminal não responde perguntas; confirme de antemão com -Confirm:$false.)`, true);
  };
  def('Get-ADUser', [], 'Identity:any:0 Filter:any Properties/Property:s[] SearchBase:s ResultSetSize:i Server:s', 'procura contas de usuário no Active Directory (Get-ADUser -Identity ana.souza; Get-ADUser -Filter \'Enabled -eq $false\')', function (p, input, cn) { return this.adGet(cn, p, input, 'user'); });
  def('Get-ADGroup', [], 'Identity:any:0 Filter:any Properties/Property:s[] SearchBase:s ResultSetSize:i Server:s', 'procura grupos no Active Directory (Get-ADGroup \'Domain Admins\' -Properties Members)', function (p, input, cn) { return this.adGet(cn, p, input, 'group'); });
  def('Get-ADComputer', [], 'Identity:any:0 Filter:any Properties/Property:s[] SearchBase:s ResultSetSize:i Server:s', 'procura contas de computador no Active Directory (Get-ADComputer -Filter * -Properties LastLogonDate)', function (p, input, cn) { return this.adGet(cn, p, input, 'computer'); });
  def('Get-ADGroupMember', [], 'Identity:any:0! Recursive:sw Server:s', 'lista os membros de um grupo do AD (-Recursive abre os grupos aninhados)', function (p, input, cn) {
    const g = this.adFind('group', p.Identity);
    return this.adMembers(g, p.Recursive).map(x => this.adPrincipal(x));
  });
  def('Search-ADAccount', [], 'AccountInactive:sw AccountDisabled:sw AccountExpired:sw AccountExpiring:sw LockedOut:sw PasswordExpired:sw PasswordNeverExpires:sw TimeSpan:s DateTime:s UsersOnly:sw ComputersOnly:sw SearchBase:s ResultSetSize:i Server:s', 'acha contas inativas, desativadas, bloqueadas ou com senha que nunca expira (Search-ADAccount -AccountInactive -TimeSpan 90.00:00:00 -UsersOnly)', function (p) {
    const AD = this.adNeed();
    const modes = ['AccountInactive', 'AccountDisabled', 'AccountExpired', 'AccountExpiring', 'LockedOut', 'PasswordExpired', 'PasswordNeverExpires'].filter(k => p[k]);
    if (modes.length !== 1) throw new PErr('Parameter set cannot be resolved using the specified named parameters. One or more parameters issued cannot be used together or an insufficient number of parameters were provided.');
    if ((p.TimeSpan != null || p.DateTime != null) && !['AccountInactive', 'AccountExpiring'].includes(modes[0])) throw new PErr(`A parameter cannot be found that matches parameter name '${p.TimeSpan != null ? 'TimeSpan' : 'DateTime'}'.`);
    let L = (p.ComputersOnly ? [] : AD.users).concat(p.UsersOnly ? [] : AD.computers);
    const nowMs = Date.parse(this.now.iso + 'Z');
    if (modes[0] === 'AccountInactive') {
      let lim;
      if (p.DateTime != null) { const d = toD(p.DateTime, this.now); if (!d) throw new PErr(`Cannot bind parameter 'DateTime'. Cannot convert value "${p.DateTime}" to type "System.DateTime".`); lim = Date.parse(d.iso + 'Z'); }
      else { const days = p.TimeSpan != null ? tsDays(p.TimeSpan) : 15; if (days == null) throw new PErr(`Cannot bind parameter 'TimeSpan'. Cannot convert value "${p.TimeSpan}" to type "System.TimeSpan". Error: "String '${p.TimeSpan}' was not recognized as a valid TimeSpan."`); lim = nowMs - days * 864e5; }
      L = L.filter(x => !x.lastLogon || Date.parse(x.lastLogon.iso + 'Z') < lim);
    }
    if (modes[0] === 'AccountDisabled') L = L.filter(x => !x.enabled);
    if (modes[0] === 'PasswordNeverExpires') L = L.filter(x => x.pwdNever);
    if (modes[0] === 'LockedOut') L = L.filter(x => x.locked);
    if (['AccountExpired', 'AccountExpiring', 'PasswordExpired'].includes(modes[0])) L = [];
    if (p.SearchBase) L = L.filter(x => lc(x.dn).endsWith(lc(p.SearchBase)));
    if (p.ResultSetSize != null) L = L.slice(0, p.ResultSetSize);
    return L.map(x => this.adAccount(x));
  });
  def('Disable-ADAccount', [], 'Identity:any:0 PassThru:sw WhatIf:sw Confirm:sw Server:s', 'desativa uma conta do AD (usuário ou computador) sem apagá-la', function (p, input, cn) {
    this.adNeed();
    const ids = p.Identity != null ? flat(p.Identity) : (input || []);
    if (!ids.length) throw new PErr('Cannot process command because of one or more missing mandatory parameters: Identity.');
    const X = ids.map(x => { const u = this.adFind('any', x); if (this.ad.groups.includes(u)) throw new PErr(`Cannot find an object with identity: '${str(isObj(x) ? x.Name : x)}' under: '${this.ad.dc}'.`); return u; });
    if (p.WhatIf) return X.map(x => `What if: Performing the operation "Set" on target "${x.dn}".`);
    this.adCanWrite();
    X.forEach(x => { this.adConfirm(p, x.dn); x.enabled = false; });
    return p.PassThru ? X.map(x => this.adAccount(x)) : [];
  });
  def('Remove-ADGroupMember', [], 'Identity:any:0! Members/Member:any:1! WhatIf:sw Confirm:sw Server:s', 'tira membros de um grupo do AD (pede confirmação: use -Confirm:$false)', function (p, input, cn) {
    const g = this.adFind('group', p.Identity);
    const X = flat(p.Members).map(m => this.adFind('any', m));
    if (p.WhatIf) return [`What if: Performing the operation "Set" on target "${g.dn}".`];
    this.adCanWrite();
    if (p.Confirm !== false) this.adConfirm({ Confirm: true }, g.dn);
    const miss = X.find(x => !g.members.some(m => lc(m) === lc(x.sam || x.name) || lc(m) === lc(x.name)));
    if (miss) throw new PErr(`The specified account name is not a member of the group`);
    X.forEach(x => { g.members = g.members.filter(m => lc(m) !== lc(x.sam || x.name) && lc(m) !== lc(x.name)); });
    return [];
  });
  def('Set-ADUser', [], 'Identity:any:0! PasswordNeverExpires:any Description:s Enabled:any PassThru:sw WhatIf:sw Confirm:sw Server:s', 'muda atributos de uma conta do AD (Set-ADUser svc-backup -PasswordNeverExpires $false)', function (p, input, cn) {
    const u = this.adFind('user', p.Identity);
    if (p.WhatIf) return [`What if: Performing the operation "Set" on target "${u.dn}".`];
    this.adCanWrite();
    this.adConfirm(p, u.dn);
    if (p.PasswordNeverExpires != null) u.pwdNever = truthy(p.PasswordNeverExpires);
    if (p.Description != null) u.desc = p.Description;
    if (p.Enabled != null) u.enabled = truthy(p.Enabled);
    return p.PassThru ? [this.adUser(u, [])] : [];
  });

  /* módulo de origem de cada cmdlet (Get-Command) */
  const MODS = {
    'Microsoft.PowerShell.Management': ['Get-Location', 'Set-Location', 'Get-ChildItem', 'Get-Item', 'Get-Content', 'Get-ItemProperty', 'Remove-ItemProperty', 'Get-Process', 'Stop-Process', 'Get-Service', 'Stop-Service', 'Set-Service'],
    'Microsoft.PowerShell.Utility': ['Select-String', 'Get-FileHash', 'Get-Member', 'Get-Date', 'Write-Output', 'Write-Host', 'Out-String', 'Select-Object', 'Sort-Object', 'Group-Object', 'Measure-Object', 'Format-Table', 'Format-List'],
    'Microsoft.PowerShell.Core': ['Get-Help', 'Get-Command', 'Get-History', 'Where-Object', 'ForEach-Object', 'Out-Host', 'Clear-Host'],
    'Microsoft.PowerShell.LocalAccounts': ['Get-LocalUser', 'Disable-LocalUser', 'Enable-LocalUser', 'Get-LocalGroup', 'Get-LocalGroupMember', 'Remove-LocalGroupMember'],
    'Microsoft.PowerShell.Diagnostics': ['Get-WinEvent'], ScheduledTasks: ['Get-ScheduledTask', 'Unregister-ScheduledTask', 'Disable-ScheduledTask'], NetTCPIP: ['Get-NetTCPConnection'],
    ActiveDirectory: ['Get-ADUser', 'Get-ADGroup', 'Get-ADGroupMember', 'Get-ADComputer', 'Search-ADAccount', 'Disable-ADAccount', 'Remove-ADGroupMember', 'Set-ADUser']
  };
  Object.entries(MODS).forEach(([m, L]) => L.forEach(n => { SRCMOD[n] = m; }));
  const EX = {
    'Get-ChildItem': ['Get-ChildItem', 'Get-ChildItem -Force', 'Get-ChildItem C:\\Logs -Recurse -Filter *.log'],
    'Get-Content': ['Get-Content .\\notas.txt', 'Get-Content .\\app.log -Tail 20'],
    'Select-String': ["Select-String -Path .\\app.log -Pattern 'FAIL'", "Get-Content .\\app.log | Select-String 'erro'"],
    'Where-Object': ["Get-Service | Where-Object Status -eq 'Running'", 'Get-Process | Where-Object { $_.CPU -gt 100 }'],
    'Select-Object': ['Get-Process | Select-Object -First 5', 'Get-LocalUser | Select-Object Name, Enabled, LastLogon'],
    'Sort-Object': ['Get-Process | Sort-Object CPU -Descending'],
    'Get-WinEvent': ["Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625} -MaxEvents 10", "Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624,4625} | Format-List TimeCreated, Id, Message"],
    'Get-LocalGroupMember': ['Get-LocalGroupMember Administrators'],
    'Get-ScheduledTask': ['Get-ScheduledTask', 'Get-ScheduledTask -TaskName X | Select-Object -ExpandProperty Actions'],
    'Get-ItemProperty': ["Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run'"],
    'Get-NetTCPConnection': ['Get-NetTCPConnection -State Established'],
    'Stop-Process': ['Stop-Process -Id 1234 -Force'],
    'Unregister-ScheduledTask': ['Unregister-ScheduledTask -TaskName X -Confirm:$false'],
    'Remove-ItemProperty': ["Remove-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run' -Name X"],
    'Get-FileHash': ['Get-FileHash C:\\caminho\\arquivo.exe'],
    'Get-ADUser': ['Get-ADUser -Identity ana.souza -Properties LastLogonDate, MemberOf', "Get-ADUser -Filter 'PasswordNeverExpires -eq $true' -Properties PasswordLastSet", "Get-ADUser -Filter 'ServicePrincipalName -like \"*\"' -Properties ServicePrincipalName"],
    'Get-ADGroupMember': ["Get-ADGroupMember -Identity 'Domain Admins'", "Get-ADGroupMember -Identity 'Domain Admins' -Recursive"],
    'Get-ADGroup': ["Get-ADGroup -Identity 'Domain Admins' -Properties Members", "Get-ADGroup -Filter 'Name -like \"*Admins*\"'"],
    'Get-ADComputer': ["Get-ADComputer -Filter * -Properties LastLogonDate, OperatingSystem"],
    'Search-ADAccount': ['Search-ADAccount -AccountInactive -TimeSpan 90.00:00:00 -UsersOnly', 'Search-ADAccount -PasswordNeverExpires', 'Search-ADAccount -AccountDisabled -UsersOnly'],
    'Disable-ADAccount': ['Disable-ADAccount -Identity usuario -WhatIf', 'Disable-ADAccount -Identity usuario'],
    'Remove-ADGroupMember': ["Remove-ADGroupMember -Identity 'Domain Admins' -Members usuario -WhatIf", "Remove-ADGroupMember -Identity 'Domain Admins' -Members usuario -Confirm:$false"],
    'Set-ADUser': ['Set-ADUser -Identity usuario -PasswordNeverExpires $false']
  };
  Object.entries(EX).forEach(([n, e]) => { C[lc(n)].ex = e; });
  /* comandos que pedem uma coisa só pela entrada do pipeline */
  ['stop-process', 'stop-service', 'set-service', 'disable-localuser', 'enable-localuser', 'unregister-scheduledtask', 'disable-scheduledtask', 'get-content', 'get-filehash', 'disable-adaccount'].forEach(n => { C[n].pipeReq = true; });

  /* ---------- Tab ---------- */
  P.complete = function (word, before, cmdPos) {
    const w = word.replace(/^['"]/, ''), lw = lc(w);
    const names = Object.values(C).map(s => s.name).concat(['whoami', 'hostname', 'submit']);
    if (cmdPos) return names.filter(n => lc(n).startsWith(lw)).sort().map(n => n + ' ');
    const seg = before.split(/[|;]/).pop().trim(), cmd = (seg.split(/\s+/)[0] || ''), spec = this.resolve(cmd);
    if (w.startsWith('-')) {
      if (!spec) return [];
      const ps = spec.raw ? (spec.name === 'Where-Object' ? ['FilterScript', 'Property', 'Value'].concat(OPS.map(o => o.toUpperCase().replace(/^NOT/, 'Not').replace(/LIKE$/, 'Like').replace(/MATCH$/, 'Match').replace(/CONTAINS$/, 'Contains'))) : ['Process', 'MemberName']) : spec.ps.map(x => x.n).concat(COMMON.map(x => x.n));
      return ps.filter(n => lc('-' + n).startsWith(lw)).map(n => '-' + n + ' ');
    }
    if (spec && /^(get-help|get-command)$/i.test(spec.name)) return names.filter(n => lc(n).startsWith(lw)).sort().map(n => n + ' ');
    if (/^-?\w*$/.test(w) && /-(Name|Group)\s*$/i.test(before) && spec && /localgroup/i.test(spec.name)) return this.groups.map(g => g.name).filter(n => lc(n).startsWith(lw)).map(n => (n.includes(' ') ? `'${n}'` : n) + ' ');
    if (spec && /localgroupmember$/i.test(spec.name) && !/\s-\w+\s+\S+\s+$/.test(' ' + seg + ' ') && seg.split(/\s+/).length === 1) return this.groups.map(g => g.name).filter(n => lc(n).startsWith(lw)).map(n => (n.includes(' ') ? `'${n}'` : n) + ' ');
    if (/^hk/i.test(w)) return ['HKLM:\\', 'HKCU:\\'].filter(x => lc(x).startsWith(lw));
    const sl = Math.max(w.lastIndexOf('\\'), w.lastIndexOf('/')), dir = sl >= 0 ? w.slice(0, sl + 1) : '', pre = lc(w.slice(sl + 1));
    let sg;
    try { if (/^[a-z]:/i.test(dir) && lc(dir[0]) !== 'c') return []; sg = this.segs(dir || '.'); } catch (e) { return []; }
    const n = this.lookup(sg);
    if (!n || n.t !== 'd') return [];
    return kids(n).filter(c => lc(c.name).startsWith(pre) && !c.hid).map(c => {
      const pth = (dir || '.\\') + c.name;
      return /\s/.test(pth) ? `'${pth}${c.t === 'd' ? '\\' : ''}'` + (c.t === 'd' ? '' : ' ') : pth + (c.t === 'd' ? '\\' : ' ');
    });
  };

  const HELP = {};
  Object.values(C).forEach(s => { HELP[s.name] = s.d; });
  HELP.whoami = 'mostra o usuário atual (whoami /groups mostra os grupos e se o console é de administrador)';
  HELP.hostname = 'mostra o nome do computador';
  Pwsh.HELP = HELP;
  Pwsh.sha256 = sha256;
  G.CVPwsh = Pwsh;
})(typeof window !== 'undefined' ? window : globalThis);
