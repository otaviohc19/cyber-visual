/* Cyber Visual — js/forense.js
   Análise de malware e forense no terminal simulado (trilha "Análise de malware e forense").
   Pluga-se no CVShell (js/shell.js) só nas máquinas com cfg.forense: true e acrescenta
   md5sum, sha1sum, yara, stat, zcat e zgrep; e ensina ls, find, file, strings, xxd, grep e sha256sum
   a lidar com bytes de verdade e com as datas MAC (modificação, acesso, mudança e criação).

   Nada aqui executa nada: as "amostras" são bytes fictícios montados a partir dos dados do lab.
   - cfg.files[caminho].pe  = { ts, sec: ['.text', ...], str: ['texto', ...], pad: bytes }  → cabeçalho MZ/PE
     sem código (ponto de entrada zero, seções vazias), só com as strings que o aluno vai achar;
   - cfg.files[caminho].elf = { str: [...], pad }  → cabeçalho ELF de 64 bits sem código;
   - cfg.files[caminho].gz  = 'texto'  → arquivo gzip de verdade (deflate com Huffman fixo), como o logrotate deixa;
   - cfg.files[caminho].ts / cfg.dirs[caminho].ts = '2026-12-02 22:51:37.482913540' ou { m, a, c, b }:
     datas de modificação, acesso, mudança (ctime) e criação (birth), no fuso -0300;
   - {{md5:/caminho}}, {{sha1:/caminho}} e {{sha256:/caminho}} no conteúdo de um arquivo viram o hash real
     dos bytes de outro (listas de IOCs).
   Também liga o redirecionamento "> arquivo" e ">> arquivo" (só nestas máquinas), para o aluno gravar regras YARA. */
(function (G) {
  'use strict';
  const Shell = G.CVShell;
  if (!Shell) return;
  const P = Shell.prototype, opts = Shell.opts, strip = Shell.strip;
  const pad = (s, n, left) => { s = String(s); return s.length >= n ? s : left ? ' '.repeat(n - s.length) + s : s + ' '.repeat(n - s.length); };
  const FXHELP = {
    md5sum: 'calcula o hash MD5 (--tag no estilo BSD, -c confere uma lista)',
    sha1sum: 'calcula o hash SHA-1 (--tag no estilo BSD, -c confere uma lista)',
    yara: 'aplica regras YARA: yara [-s] [-r] [-g] [-m] [-n] regras.yar arquivo|pasta',
    stat: 'mostra as datas MAC (Access, Modify, Change, Birth) e o inode (-c FORMATO, ex.: -c "%y %n")',
    zcat: 'mostra o conteúdo de um arquivo .gz (logs antigos que o logrotate compactou)',
    zgrep: 'grep dentro de arquivos .gz (aceita as opções do grep)'
  };
  const TZ = -3 * 3600, TZS = '-0300';
  const utf8 = s => Array.from(new TextEncoder().encode(s));
  const lat = s => { const o = new Array(s.length); for (let i = 0; i < s.length; i++) o[i] = s.charCodeAt(i) & 255; return o; };
  const fromB = b => { let s = ''; for (let i = 0; i < b.length; i += 4096) s += String.fromCharCode.apply(null, b.slice(i, i + 4096)); return s; };
  /* bytes de um nó: binário (cada caractere é um byte) ou texto (UTF-8) */
  const bytesOf = n => (n.bin ? lat(n.c) : utf8(n.c));
  const hasNul = n => n.bin && n.c.includes('\u0000');

  /* ---------- hashes sobre bytes ---------- */
  function md5(b) {
    const K = [], S = [7, 12, 17, 22, 5, 9, 14, 20, 4, 11, 16, 23, 6, 10, 15, 21];
    for (let i = 0; i < 64; i++) K[i] = Math.floor(Math.abs(Math.sin(i + 1)) * 2 ** 32) >>> 0;
    const m = b.slice(), L = b.length * 8;
    m.push(0x80); while (m.length % 64 !== 56) m.push(0);
    for (let i = 0; i < 8; i++) m.push(Math.floor(L / 2 ** (8 * i)) & 255);
    let a0 = 0x67452301, b0 = 0xefcdab89 | 0, c0 = 0x98badcfe | 0, d0 = 0x10325476;
    for (let o = 0; o < m.length; o += 64) {
      const M = [];
      for (let i = 0; i < 16; i++) M[i] = m[o + i * 4] | (m[o + i * 4 + 1] << 8) | (m[o + i * 4 + 2] << 16) | (m[o + i * 4 + 3] << 24);
      let A = a0, B = b0, C = c0, D = d0;
      for (let i = 0; i < 64; i++) {
        let F, g;
        if (i < 16) { F = (B & C) | (~B & D); g = i; } else if (i < 32) { F = (D & B) | (~D & C); g = (5 * i + 1) % 16; } else if (i < 48) { F = B ^ C ^ D; g = (3 * i + 5) % 16; } else { F = C ^ (B | ~D); g = (7 * i) % 16; }
        F = (F + A + K[i] + M[g]) | 0; A = D; D = C; C = B;
        const s = S[(i >> 4) * 4 + (i & 3)];
        B = (B + ((F << s) | (F >>> (32 - s)))) | 0;
      }
      a0 = (a0 + A) | 0; b0 = (b0 + B) | 0; c0 = (c0 + C) | 0; d0 = (d0 + D) | 0;
    }
    return [a0, b0, c0, d0].map(v => [0, 8, 16, 24].map(s => ((v >>> s) & 255).toString(16).padStart(2, '0')).join('')).join('');
  }
  function sha1(b) {
    const m = b.slice(), L = b.length * 8, r = (x, n) => (x << n) | (x >>> (32 - n));
    m.push(0x80); while (m.length % 64 !== 56) m.push(0);
    for (let i = 7; i >= 0; i--) m.push(Math.floor(L / 2 ** (8 * i)) & 255);
    let H = [0x67452301, 0xefcdab89 | 0, 0x98badcfe | 0, 0x10325476, 0xc3d2e1f0 | 0];
    for (let o = 0; o < m.length; o += 64) {
      const w = [];
      for (let i = 0; i < 16; i++) w[i] = (m[o + i * 4] << 24) | (m[o + i * 4 + 1] << 16) | (m[o + i * 4 + 2] << 8) | m[o + i * 4 + 3];
      for (let i = 16; i < 80; i++) w[i] = r(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
      let [a, bb, c, d, e] = H;
      for (let i = 0; i < 80; i++) {
        const f = i < 20 ? (bb & c) | (~bb & d) : i < 40 ? bb ^ c ^ d : i < 60 ? (bb & c) | (bb & d) | (c & d) : bb ^ c ^ d;
        const k = i < 20 ? 0x5a827999 : i < 40 ? 0x6ed9eba1 : i < 60 ? 0x8f1bbcdc | 0 : 0xca62c1d6 | 0;
        const t = (r(a, 5) + f + e + k + w[i]) | 0; e = d; d = c; c = r(bb, 30); bb = a; a = t;
      }
      H = H.map((v, i) => (v + [a, bb, c, d, e][i]) | 0);
    }
    return H.map(v => (v >>> 0).toString(16).padStart(8, '0')).join('');
  }
  function sha256(b) {
    const K = [], H = [];
    const isP = n => { for (let f = 2; f * f <= n; f++) if (n % f === 0) return false; return true; };
    for (let n = 2, k = 0; k < 64; n++) if (isP(n)) { if (k < 8) H[k] = (Math.pow(n, 1 / 2) * 2 ** 32) | 0; K[k++] = (Math.pow(n, 1 / 3) * 2 ** 32) | 0; }
    const m = b.slice(), L = b.length * 8, r = (x, n) => (x >>> n) | (x << (32 - n));
    m.push(0x80); while (m.length % 64 !== 56) m.push(0);
    for (let i = 7; i >= 0; i--) m.push(Math.floor(L / 2 ** (8 * i)) & 255);
    for (let o = 0; o < m.length; o += 64) {
      const w = [];
      for (let i = 0; i < 16; i++) w[i] = (m[o + i * 4] << 24) | (m[o + i * 4 + 1] << 16) | (m[o + i * 4 + 2] << 8) | m[o + i * 4 + 3];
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
  const HASH = { md5, sha1, sha256 };
  const CRC = []; for (let n = 0; n < 256; n++) { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; CRC[n] = c >>> 0; }
  const crc32 = b => { let c = 0xffffffff; for (const x of b) c = CRC[(c ^ x) & 255] ^ (c >>> 8); return (c ^ 0xffffffff) >>> 0; };
  const le16 = v => [v & 255, (v >>> 8) & 255], le32 = v => [v & 255, (v >>> 8) & 255, (v >>> 16) & 255, (v >>> 24) & 255];

  /* ---------- amostras fictícias (bytes) ---------- */
  /* bytes de enchimento determinísticos, todos não imprimíveis (não criam strings falsas) */
  const filler = (n, seed) => { const o = []; let x = seed >>> 0 || 1; for (let i = 0; i < n; i++) { x ^= x << 13; x >>>= 0; x ^= x >>> 17; x ^= x << 5; x >>>= 0; const v = x & 255; o.push(v >= 0x20 && v < 0x7f ? v | 0x80 : v); } return o; };
  const seedOf = s => { let h = 2166136261; for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 16777619); } return h >>> 0; };
  const strBlob = list => { const o = []; (list || []).forEach((s, i) => { o.push(0, 0); utf8(s).forEach(x => o.push(x)); o.push(0); if (i % 3 === 2) o.push(0x90, 0xc3, 0); }); return o; };
  /* PE32 (Windows) sem código: cabeçalho DOS (stub zerado, só a mensagem), cabeçalho PE, tabela de seções
     vazias e, a partir de 0x400, as strings. Ponto de entrada 0: não há instrução nenhuma para rodar. */
  function pe(o) {
    const b = new Array(0x400).fill(0);
    const put = (at, arr) => arr.forEach((v, i) => { b[at + i] = v; });
    put(0, [0x4d, 0x5a, 0x90, 0, 3, 0, 0, 0, 4, 0, 0, 0, 0xff, 0xff, 0, 0, 0xb8, 0]);
    put(0x18, [0x40, 0]); put(0x3c, le32(0x80));
    put(0x4e, utf8('This program cannot be run in DOS mode.\r\r\n$'));
    const sec = o.sec || ['.text', '.rdata', '.data', '.rsrc'];
    put(0x80, [0x50, 0x45, 0, 0, 0x4c, 0x01].concat(le16(sec.length), le32(o.ts || 0), le32(0), le32(0), le16(0xe0), le16(0x0102)));
    const oh = 0x98;
    put(oh, [0x0b, 0x01, 14, 36]);
    put(oh + 28, le32(0x400000)); put(oh + 32, le32(0x1000)); put(oh + 36, le32(0x200));
    put(oh + 40, le16(6)); put(oh + 48, le16(6)); put(oh + 56, le32(0x1000 * (sec.length + 1))); put(oh + 60, le32(0x400));
    put(oh + 68, le16(o.gui === false ? 3 : 2)); put(oh + 70, le16(0x8140));
    put(oh + 72, le32(0x100000)); put(oh + 76, le32(0x1000)); put(oh + 80, le32(0x100000)); put(oh + 84, le32(0x1000)); put(oh + 92, le32(16));
    const data = strBlob(o.str);
    while (data.length % 0x200) data.push(0);
    const CH = { '.text': 0x60000020, '.rdata': 0x40000040, '.data': 0xc0000040, '.rsrc': 0x40000040, '.reloc': 0x42000040 };
    sec.forEach((s, i) => {
      const at = oh + 0xe0 + i * 40, isR = s === '.rdata';
      put(at, utf8(s.slice(0, 8)));
      put(at + 8, le32(isR ? data.length : 0)); put(at + 12, le32(0x1000 * (i + 1)));
      put(at + 16, le32(isR ? data.length : 0)); put(at + 20, le32(isR ? 0x400 : 0)); put(at + 36, le32(CH[s] || 0x40000040));
    });
    return b.concat(data, filler(o.pad || 0, o.seed || 7));
  }
  /* ELF de 64 bits sem código: só o cabeçalho (sem segmentos nem seções) e as strings. */
  function elf(o) {
    const b = [0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0x3e, 0, 1, 0, 0, 0];
    while (b.length < 52) b.push(0);
    b.push(64, 0, 56, 0, 0, 0, 64, 0, 0, 0, 0, 0);
    return b.concat(strBlob(o.str), filler(o.pad || 0, o.seed || 11));
  }
  /* gzip de verdade: deflate em bloco único com Huffman fixo, só literais (o zcat real descompacta). */
  function gzip(text) {
    const src = utf8(text), out = [0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3];
    let acc = 0, nb = 0;
    const bits = (v, n) => { for (let i = 0; i < n; i++) { acc |= ((v >>> i) & 1) << nb; if (++nb === 8) { out.push(acc); acc = 0; nb = 0; } } };
    const code = (v, n) => { for (let i = n - 1; i >= 0; i--) bits((v >>> i) & 1, 1); };
    bits(1, 1); bits(1, 2);
    src.forEach(x => { if (x < 144) code(0x30 + x, 8); else code(0x190 + x - 144, 9); });
    code(0, 7);
    if (nb) out.push(acc);
    return out.concat(le32(crc32(src)), le32(src.length >>> 0));
  }

  /* ---------- datas (segundos desde 1970, com fração) ---------- */
  const MON = 'JanFebMarAprMayJunJulAugSepOctNovDec';
  const parseTs = s => {
    const m = /^(\d{4})-(\d\d)-(\d\d)(?:[ T](\d\d):(\d\d)(?::(\d\d)(?:\.(\d{1,9}))?)?)?$/.exec(String(s).trim());
    if (!m) return null;
    return Date.UTC(+m[1], +m[2] - 1, +m[3], +(m[4] || 0), +(m[5] || 0), +(m[6] || 0)) / 1000 - TZ + (m[7] ? +('0.' + m[7]) : 0);
  };
  const parts = t => { const d = new Date(Math.floor(t + TZ) * 1000); return { Y: d.getUTCFullYear(), M: d.getUTCMonth(), D: d.getUTCDate(), h: d.getUTCHours(), m: d.getUTCMinutes(), s: d.getUTCSeconds(), w: d.getUTCDay() }; };
  const z2 = v => String(v).padStart(2, '0');
  const nsOf = t => String(Math.round((t - Math.floor(t)) * 1e9)).padStart(9, '0').slice(0, 9);
  /* data completa (stat, ls --full-time); a fração vem do lab (ts.f<k>) quando ele a informa, sem perder dígitos */
  const fracOf = s => { const m = /\.(\d{1,9})$/.exec(String(s).trim()); return m ? m[1].padEnd(9, '0') : '000000000'; };
  const isoT = (ts, k) => { const t = ts[k], p = parts(t); return `${p.Y}-${z2(p.M + 1)}-${z2(p.D)} ${z2(p.h)}:${z2(p.m)}:${z2(p.s)}.${ts['f' + k] || nsOf(t)} ${TZS}`; };
  P.lsDate = function (t) {
    const p = parts(t), recent = t > this.fx.now - 15778476 && t <= this.fx.now + 3600;
    return `${MON.substr(p.M * 3, 3)} ${pad(p.D, 2, true)} ` + (recent ? `${z2(p.h)}:${z2(p.m)}` : ` ${p.Y}`);
  };
  /* data antiga do simulador ("Dec  3 08:25" ou "Apr  8  2024") → segundos, com segundos e fração estáveis por caminho */
  P.fxFromMt = function (mt, path) {
    const h = seedOf(path || ''), m = /^(\w{3})\s+(\d+)\s+(?:(\d+):(\d+)|(\d{4}))$/.exec(mt || '');
    if (!m) return this.fx.base + (h % 7200);
    const mon = MON.indexOf(m[1]) / 3;
    let t = Date.UTC(m[5] ? +m[5] : 2026, mon, +m[2], m[3] ? +m[3] : 0, m[4] ? +m[4] : 0, m[3] ? h % 60 : 0) / 1000 - TZ + (h % 1e6) / 1e6;
    if (t > this.fx.now) t = this.fx.now - 30 - (h % 600);
    return t;
  };
  /* datas MAC de um nó; se um comando do simulador mudou o arquivo (sed -i, touch...), modificação e mudança = agora */
  P.times = function (n, path) {
    if (!n.ts) { const t = this.fxFromMt(n.mt, path); n.ts = { a: t, m: t, c: t, b: t, mt: n.mt }; }
    if (n.mt !== n.ts.mt) { const now = this.fx.now; n.ts.m = n.ts.c = now; n.ts.fm = n.ts.fc = NOWF; n.ts.mt = n.mt = this.lsDate(now); }
    return n.ts;
  };
  const NOWF = '318402761'; /* fração fixa do "agora" do simulador */
  P.touchNow = function (n, born) {
    const now = this.fx.now;
    n.ts = Object.assign(n.ts || {}, { m: now, c: now, fm: NOWF, fc: NOWF, mt: this.lsDate(now) });
    if (born) Object.assign(n.ts, { a: now, b: now, fa: NOWF, fb: NOWF });
    n.mt = n.ts.mt;
  };

  /* ---------- estado da máquina ---------- */
  Shell.plugins.push(function (cfg) {
    if (!cfg.forense) return;
    this.fx = { now: parseTs(cfg.now || '2026-12-03 09:14:07'), base: parseTs(cfg.fxBase || '2026-11-02 14:03:00') };
    this.cmds = Object.assign({}, this.cmds, FXHELP);
    const files = cfg.files || {};
    Object.keys(files).forEach(p => {
      const f = files[p], n = this.node(p);
      if (!n || typeof f !== 'object') return;
      let b = null;
      if (f.pe) b = pe(Object.assign({ seed: seedOf(p) }, f.pe));
      else if (f.elf) b = elf(Object.assign({ seed: seedOf(p) }, f.elf));
      else if (f.gz != null) { n.gz = f.gz; b = gzip(f.gz); }
      if (b) { n.c = fromB(b); n.bin = true; n.sz = b.length; }
    });
    /* hashes de outros arquivos (depois de montar os binários) */
    Object.keys(files).forEach(p => {
      const c = typeof files[p] === 'string' ? files[p] : files[p].c;
      if (!c || !/\{\{(md5|sha1|sha256):/.test(c)) return;
      this.node(p).c = c.replace(/^\n/, '').replace(/\{\{(md5|sha1|sha256):([^}]+)\}\}/g, (m, alg, q) => { const x = this.node(q); return x ? HASH[alg](bytesOf(x)) : m; });
    });
    /* datas MAC: as do lab (ts) ou, sem elas, a data curta (mt); as pastas e arquivos padrão ficam numa data antiga.
       Birth (criação): a do lab (ts.b) ou, sem ela, a mais antiga das datas informadas, porque um arquivo não pode
       nascer depois de ser lido ou mudado. Arquivo que já existia e foi alterado depois deve trazer ts.b.
       Pasta sem ts.b nasceu no máximo junto com o arquivo mais antigo dentro dela: gravar um arquivo novo numa
       pasta muda a mtime e a ctime dela, mas não a criação. */
    const DATE0 = this.root.mt, spec = Object.assign({}, cfg.dirs || {}, files);
    const rec = (path, n) => {
      const s = spec[path] && typeof spec[path] === 'object' ? spec[path].ts : null;
      let ts, bFixed = false;
      if (s) {
        const o = typeof s === 'string' ? { m: s } : s, m = parseTs(o.m);
        ts = { m, a: o.a ? parseTs(o.a) : m, c: o.c ? parseTs(o.c) : m };
        ['m', 'a', 'c'].forEach(x => { ts['f' + x] = fracOf(o[x] || o.m); });
        if (o.b) { ts.b = parseTs(o.b); ts.fb = fracOf(o.b); bFixed = true; }
        else { const k = ['m', 'a', 'c'].reduce((x, y) => (ts[y] < ts[x] ? y : x), 'm'); ts.b = ts[k]; ts.fb = ts['f' + k]; }
      } else {
        const t = n.mt === DATE0 && !(spec[path] && spec[path].mt) ? this.fx.base + (seedOf(path) % 86400) / 7 : this.fxFromMt(n.mt, path);
        ts = { a: t, m: t, c: t, b: t };
      }
      n.mt = ts.mt = this.lsDate(ts.m); n.ts = ts;
      if (n.t === 'd') {
        Object.keys(n.ch).forEach(k => {
          const ch = n.ch[k];
          rec((path === '/' ? '' : path) + '/' + k, ch);
          if (!bFixed && ch.ts.b < ts.b) { ts.b = ch.ts.b; ts.fb = ch.ts.fb; }
        });
      }
    };
    rec('/', this.root);
  });

  /* til: como no bash, ~ no começo de uma palavra sem aspas vira a home (o sha256sum e o file mostram o caminho já expandido) */
  const expand0 = P.expand;
  P.expand = function (words) {
    if (!this.fx) return expand0.call(this, words);
    const h = this.users[this.user].home;
    return expand0.call(this, words.map(w => (w.q ? w : { v: w.v.replace(/^~(?=\/|$)/, h), q: false })));
  };

  /* ---------- redirecionamento (> e >>): grava a saída num arquivo, com as permissões do usuário ---------- */
  P.redirect = function (argv, stdin, tty, redir) {
    if (!this.fx) return null;
    const r = this.run(argv, stdin, false), target = redir.out;
    this.euid = this.user;
    if (target === '/dev/null') return { o: '', e: r.e, c: r.c };
    const fail = m => ({ o: '', e: [r.e, `bash: ${target}: ${m}`].filter(Boolean).join('\n'), c: 1 });
    const w = this.walk(target), txt = strip(r.o || '');
    const data = txt ? txt + '\n' : '';
    if (w.n) {
      if (w.n.t === 'd') return fail('Is a directory');
      if (!this.can(w.n, 2)) return fail('Permission denied');
      w.n.c = redir.app ? w.n.c + data : data; w.n.bin = false; w.n.sz = null; delete w.n.gz;
      this.touchNow(w.n);
    } else {
      const dw = this.walk(this.abs(target).replace(/\/[^/]*$/, '') || '/');
      if (dw.err === 'Permission denied') return fail('Permission denied');
      if (!dw.n || dw.n.t !== 'd') return fail('No such file or directory');
      if (!this.can(dw.n, 2) || !this.can(dw.n, 1)) return fail('Permission denied');
      const u = this.users[this.user] || { groups: [this.user] }, n = this.mk('f', 0o664, this.user, (u.groups || [this.user])[0]);
      n.c = data; dw.n.ch[this.base(target)] = n;
      this.touchNow(n, true); this.touchNow(dw.n);
    }
    return { o: '', e: r.e, c: r.c };
  };

  /* ---------- hashes: md5sum, sha1sum, sha256sum (sobre os bytes) ---------- */
  const TAG = { md5sum: 'MD5', sha1sum: 'SHA1', sha256sum: 'SHA256' };
  P.hashCmd = function (cmd, alg, a, stdin) {
    const { o, rest } = opts(a);
    const bad = a.find(x => /^-/.test(x) && !/^(-[bctw]+|--tag|--check|--binary|--text|--strict|--quiet|--status|-)$/.test(x));
    if (bad) return { e: `${cmd}: ${bad.startsWith('--') ? `unrecognized option '${bad}'` : `invalid option -- '${bad.replace(/^-+/, '').replace(/[bctw]/g, '')[0]}'`}\nTry '${cmd} --help' for more information.`, c: 1 };
    const sum = (name, list) => {
      if (name == null || name === '-') return { h: HASH[alg](utf8(stdin == null ? '' : stdin)) };
      const w = this.walk(name);
      if (w.err) return { err: `${cmd}: ${name}: ${w.err}` };
      if (w.n.t === 'd') return { err: `${cmd}: ${name}: Is a directory` };
      if (!this.can(w.n, 4)) return { err: `${cmd}: ${name}: Permission denied` };
      void list;
      return { h: HASH[alg](bytesOf(w.n)) };
    };
    if (o.c || o.check) {
      const out = [], errs = []; let bad1 = 0, miss = 0, fmt = 0;
      const { list, errs: e0 } = this.inputs(cmd, rest, stdin);
      errs.push(...e0);
      list.forEach(x => x.c.split('\n').forEach(l => {
        if (!l.trim()) return;
        const m = /^([0-9a-f]+) [ *](.+)$/i.exec(l) || /^\w+ \((.+)\) = ([0-9a-f]+)$/i.exec(l);
        if (!m) { fmt++; return; }
        const [h, f] = /^\w+ \(/.test(l) ? [m[2], m[1]] : [m[1], m[2]];
        const r = sum(f);
        if (r.err) { errs.push(r.err); out.push(`${f}: FAILED open or read`); miss++; return; }
        if (r.h === h.toLowerCase()) { if (!o.quiet) out.push(`${f}: OK`); } else { out.push(`${f}: FAILED`); bad1++; }
      }));
      if (fmt) errs.push(`${cmd}: WARNING: ${fmt} line${fmt > 1 ? 's are' : ' is'} improperly formatted`);
      if (miss) errs.push(`${cmd}: WARNING: ${miss} listed file${miss > 1 ? 's' : ''} could not be read`);
      if (bad1) errs.push(`${cmd}: WARNING: ${bad1} computed checksum${bad1 > 1 ? 's' : ''} did NOT match`);
      return { o: out.join('\n'), e: errs.join('\n'), c: bad1 || miss || e0.length ? 1 : 0 };
    }
    const names = rest.length ? rest : [null], out = [], errs = [];
    names.forEach(nm => {
      const r = sum(nm);
      if (r.err) { errs.push(r.err); return; }
      out.push(o.tag ? `${TAG[cmd]} (${nm == null ? '-' : nm}) = ${r.h}` : `${r.h}  ${nm == null ? '-' : nm}`);
    });
    return { o: out.join('\n'), e: errs.join('\n'), c: errs.length ? 1 : 0 };
  };
  P.c_md5sum = function (a, s) { return this.hashCmd('md5sum', 'md5', a, s); };
  P.c_sha1sum = function (a, s) { return this.hashCmd('sha1sum', 'sha1', a, s); };
  const sha0 = P.c_sha256sum;
  P.c_sha256sum = function (a, s) { return this.fx ? this.hashCmd('sha256sum', 'sha256', a, s) : sha0.call(this, a, s); };

  /* ---------- file, strings, xxd e grep entendem bytes ---------- */
  const file0 = P.c_file, strings0 = P.c_strings, xxd0 = P.c_xxd, grep0 = P.c_grep, ls0 = P.c_ls, find0 = P.c_find;
  const rd16 = (b, i) => b[i] | (b[i + 1] << 8), rd32 = (b, i) => (b[i] | (b[i + 1] << 8) | (b[i + 2] << 16) | (b[i + 3] << 24)) >>> 0;
  /* descrição igual à do file 5.45 para os formatos que estes labs montam */
  const describe = (b, n) => {
    if (b[0] === 0x1f && b[1] === 0x8b) return `gzip compressed data, from Unix, original size modulo 2^32 ${rd32(b, b.length - 4)}`;
    if (b[0] === 0x7f && b[1] === 0x45 && b[2] === 0x4c && b[3] === 0x46) {
      const typ = { 1: 'relocatable', 2: 'executable', 3: 'pie executable', 4: 'core file' }[rd16(b, 16)] || 'unknown';
      const ph = rd16(b, 56), sh = rd16(b, 60);
      return `ELF ${b[4] === 2 ? '64' : '32'}-bit LSB ${typ}, ${rd16(b, 18) === 0x3e ? 'x86-64' : 'Intel 80386'}, version 1 (SYSV)` + (ph ? '' : ', no program header') + (sh ? '' : ', no section header');
    }
    if (b[0] === 0x4d && b[1] === 0x5a) {
      const o = rd32(b, 0x3c);
      if (o + 24 < b.length && b[o] === 0x50 && b[o + 1] === 0x45 && !b[o + 2] && !b[o + 3]) {
        const mach = { 0x14c: 'Intel 80386', 0x8664: 'x86-64' }[rd16(b, o + 4)] || 'unknown processor', ns = rd16(b, o + 6);
        const plus = rd16(b, o + 24) === 0x20b, sub = rd16(b, o + 24 + 68);
        return `PE32${plus ? '+' : ''} executable (${sub === 2 ? 'GUI' : sub === 3 ? 'console' : 'native'}) ${mach}, for MS Windows, ${ns} section${ns === 1 ? '' : 's'}`;
      }
      return 'MS-DOS executable';
    }
    if (hasNul(n)) return 'data';
    return null;
  };
  /* PDF como no file 5.45: a versão vem logo depois de "%PDF-" (até o primeiro espaço) e, se houver um "/Count",
     o primeiro número depois dele vira a contagem de páginas ("PDF document, version 1.7, 0 page(s)") */
  const pdfDesc = c => {
    const m = /^%PDF-(\S*)/.exec(c || '');
    if (!m) return null;
    const i = c.indexOf('/Count'), pg = i < 0 ? null : /\d+/.exec(c.slice(i + 6));
    return `PDF document, version ${m[1]}` + (pg ? `, ${pg[0]} page(s)` : '');
  };
  P.c_file = function (a) {
    if (!this.fx) return file0.call(this, a);
    const out = [], list = a.filter(x => !/^-/.test(x)), W = Math.max(0, ...list.map(p => p.length + 1));
    list.forEach(p => {
      const w = this.walk(p), n = w.n;
      const pdf = n && n.t === 'f' && !n.bin && this.can(n, 4) ? pdfDesc(n.c) : null;
      const d = pdf || (n && n.t === 'f' && n.bin && this.can(n, 4) ? describe(bytesOf(n), n) : file0.call(this, [p]).o.slice(p.length + 2));
      /* com vários arquivos, o file alinha as descrições numa coluna */
      out.push(pad(p + ':', list.length > 1 ? W : 0) + ' ' + d);
    });
    return { o: out.join('\n'), c: 0 };
  };
  /* strings como o GNU strings: sequências de 4+ caracteres imprimíveis (ou -n N), em qualquer lugar do arquivo;
     -t x|d|o mostra o deslocamento; -e l procura texto UTF-16LE (Windows) */
  P.c_strings = function (a, stdin) {
    if (!this.fx) return strings0.call(this, a, stdin);
    let min = 4, rad = null, enc = 's'; const files = [];
    for (let i = 0; i < a.length; i++) {
      const x = a[i];
      let m;
      if (x === '-n' || x === '--bytes') min = +a[++i];
      else if ((m = /^(?:-n|--bytes=)(\d+)$/.exec(x)) || (m = /^-(\d+)$/.exec(x))) min = +m[1];
      else if (x === '-t') rad = a[++i];
      else if ((m = /^(?:-t|--radix=)([xdo])$/.exec(x))) rad = m[1];
      else if (x === '-e') enc = a[++i];
      else if ((m = /^(?:-e|--encoding=)([sSlbLB])$/.exec(x))) enc = m[1];
      else if (x === '-a' || x === '--all' || x === '-d') { /* padrão */ }
      else if (/^-/.test(x)) return { e: `strings: invalid option -- '${x.replace(/^-+/, '')[0]}'\nUsage: strings [option(s)] [file(s)]`, c: 1 };
      else files.push(x);
    }
    if (!(min > 0)) return { e: `strings: invalid minimum string length ${min}`, c: 1 };
    if (rad && !/^[xdo]$/.test(rad)) return { e: `strings: invalid radix: '${rad}'`, c: 1 };
    const out = [], errs = [];
    const scan = b => {
      const pr = c => (c >= 32 && c < 127) || c === 9;
      const step = enc === 'l' || enc === 'b' ? 2 : 1;
      let cur = '', at = 0;
      const flush = () => { if (cur.length >= min) out.push((rad ? pad(at.toString(rad === 'x' ? 16 : rad === 'o' ? 8 : 10), 7, true) + ' ' : '') + cur); cur = ''; };
      for (let i = 0; i + step - 1 < b.length; i += step) {
        const c = step === 1 ? b[i] : enc === 'l' ? (b[i + 1] === 0 ? b[i] : -1) : (b[i] === 0 ? b[i + 1] : -1);
        if (c >= 0 && pr(c)) { if (!cur) at = i; cur += String.fromCharCode(c); } else { flush(); if (step === 2 && c < 0) i -= 1; }
      }
      flush();
    };
    if (!files.length) scan(utf8(stdin == null ? '' : stdin));
    files.forEach(p => {
      const w = this.walk(p);
      if (w.err) { errs.push(`strings: '${p}': ${w.err === 'Permission denied' ? 'Permission denied' : 'No such file'}`); return; }
      if (w.n.t === 'd') { errs.push(`strings: Warning: '${p}' is a directory`); return; }
      if (!this.can(w.n, 4)) { errs.push(`strings: ${p}: Permission denied`); return; }
      scan(bytesOf(w.n));
    });
    return { o: out.join('\n'), e: errs.join('\n'), c: errs.length ? 1 : 0 };
  };
  /* xxd em binários: os mesmos formatos do js/shell.js, mas sobre os bytes; -l N limita, -s N começa em N */
  P.c_xxd = function (a, stdin) {
    if (!this.fx) return xxd0.call(this, a, stdin);
    let len = null, skip = 0; const b = [];
    for (let i = 0; i < a.length; i++) {
      const x = a[i];
      if (x === '-l' || x === '-len') len = parseInt(a[++i], 0); else if (/^-l\d/.test(x)) len = parseInt(x.slice(2), 0);
      else if (x === '-s' || x === '-seek') skip = parseInt(a[++i], 0); else if (/^-s\d/.test(x)) skip = parseInt(x.slice(2), 0);
      else b.push(x);
    }
    const f = b.filter(x => !/^-/.test(x)), n = f.length === 1 ? this.node(f[0]) : null;
    if (!n || !n.bin || /r/.test(b.filter(x => /^-/.test(x)).join(''))) {
      if (len == null && !skip) return xxd0.call(this, b, stdin);
      const r = this.inputs('xxd', f, stdin);
      if (r.errs.length) return xxd0.call(this, b, stdin);
      const s = fromB(utf8(r.list[0].c).slice(skip, len == null ? undefined : skip + len));
      return this.xxdBytes(lat(s), b.some(x => /^-p|^-ps/.test(x)), skip);
    }
    if (!this.can(n, 4)) return { e: `xxd: ${f[0]}: Permission denied`, c: 2 };
    const all = bytesOf(n);
    return this.xxdBytes(all.slice(skip, len == null ? undefined : skip + len), b.some(x => /^-p|^-ps/.test(x)), skip);
  };
  P.xxdBytes = function (b, plain, base) {
    const h2 = v => v.toString(16).padStart(2, '0');
    if (plain) { const L = []; for (let i = 0; i < b.length; i += 30) L.push(b.slice(i, i + 30).map(h2).join('')); return { o: L.join('\n'), c: 0 }; }
    const L = [];
    for (let i = 0; i < b.length; i += 16) {
      const row = b.slice(i, i + 16); let h = '';
      for (let k = 0; k < 16; k += 2) h += (k < row.length ? h2(row[k]) + (k + 1 < row.length ? h2(row[k + 1]) : '  ') : '    ') + ' ';
      L.push(`${(i + (base || 0)).toString(16).padStart(8, '0')}: ${h} ${row.map(c => c >= 32 && c < 127 ? String.fromCharCode(c) : '.').join('')}`);
    }
    return { o: L.join('\n'), c: 0 };
  };
  /* grep num binário (com bytes nulos): como o GNU grep 3.x, avisa "binary file matches" em vez de imprimir lixo */
  P.c_grep = function (a, stdin) {
    if (!this.fx) return grep0.call(this, a, stdin);
    const { o, rest } = opts(a, 'efABCm');
    if (o.r || o.R || o.a || o.c || o.l || o.L || o.q || o.text) return grep0.call(this, a, stdin);
    const pat = o.e == null && o.f == null ? rest[0] : null, files = pat == null ? rest : rest.slice(1);
    const bins = files.filter(p => { const n = this.node(p); return n && n.t === 'f' && hasNul(n) && this.can(n, 4); });
    if (!bins.length) return grep0.call(this, a, stdin);
    const flags = a.slice(0, a.length - files.length), out = [], errs = []; let hit = false, code = 1;
    files.forEach(p => {
      if (bins.includes(p)) { const r = grep0.call(this, flags.concat(['-c', p]), null); if (+(r.o || 0) > 0 && !o.v) { errs.push(`grep: ${p}: binary file matches`); hit = true; } return; }
      const r = grep0.call(this, flags.concat([p]), null);
      if (r.o) { out.push(files.length > 1 ? r.o.split('\n').map(l => l === '--' ? l : p + ':' + l).join('\n') : r.o); hit = true; }
      if (r.e) { errs.push(r.e); if (code !== 0) code = 2; }
    });
    return { o: out.join('\n'), e: errs.join('\n'), c: hit ? 0 : code };
  };

  /* ---------- ls com as datas MAC: --full-time, -u (acesso), -c (mudança), -t ordena pela data mostrada ---------- */
  P.c_ls = function (a, stdin, tty) {
    if (!this.fx) return ls0.call(this, a, stdin, tty);
    let full = false, which = 'm', sortT = false, rev = false, long = false;
    const b = [];
    for (const x of a) {
      if (x === '--full-time') { full = true; long = true; continue; }
      const tm = /^--time=(\w+)$/.exec(x);
      if (tm) { which = { atime: 'a', access: 'a', use: 'a', ctime: 'c', status: 'c', birth: 'b', creation: 'b', mtime: 'm', modification: 'm' }[tm[1]] || 'm'; continue; }
      if (/^-[^-]/.test(x)) {
        let y = '-';
        for (const ch of x.slice(1)) {
          if (ch === 'u') which = 'a'; else if (ch === 'c') which = 'c'; else if (ch === 't') sortT = true;
          else if (ch === 'r') rev = true;
          else { y += ch; if (ch === 'l') long = true; }
        }
        if (y.length > 1) b.push(y);
        continue;
      }
      b.push(x);
    }
    if (full) b.unshift('-l');
    /* como o GNU ls, os nomes passados na linha de comando também saem em ordem alfabética */
    const ops = b.filter(x => !/^-/.test(x)), okey = x => x.replace(/^\.+/, '').toLowerCase();
    if (ops.length > 1) { const so = ops.slice().sort((x, y) => (okey(x) < okey(y) ? -1 : okey(x) > okey(y) ? 1 : 0)); let k = 0; b.forEach((x, i) => { if (!/^-/.test(x)) b[i] = so[k++]; }); }
    if (!long && which !== 'm') sortT = true;
    if (!sortT && rev) b.unshift('-r');
    const saved = [];
    const swap = (path, n) => {
      const ts = this.times(n, path);
      saved.push([n, n.mt]);
      n.mt = full ? isoT(ts, which) : this.lsDate(ts[which]);
      if (n.t === 'd') Object.keys(n.ch).forEach(k => swap((path === '/' ? '' : path) + '/' + k, n.ch[k]));
    };
    swap('/', this.root);
    let r;
    try { r = ls0.call(this, b, stdin, tty); } finally { saved.forEach(([n, mt]) => { n.mt = mt; if (n.ts) n.ts.mt = mt; }); }
    if (!sortT || !r.o) return r;
    /* reordena cada bloco pela data escolhida (mais nova primeiro; empate, pelo nome), como o GNU ls */
    const rowRe = full ? /^\S+\s+\d+\s+\S+\s+\S+\s+\S+\s+\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d{9} [-+]\d{4} (.*)$/ : /^\S+\s+\d+\s+\S+\s+\S+\s+\S+\s+\w{3}\s+\d+\s+(?:\d\d:\d\d|\d{4}) (.*)$/;
    const paths = b.filter(x => !/^-/.test(x)), p0 = paths[0] || '.', n0 = this.node(p0);
    let cur = paths.length <= 1 && n0 && n0.t === 'd' && !b.some(x => /^-\w*d/.test(x)) ? p0 : '';
    const kOf = nm => strip(nm).replace(/^\.+/, '').toLowerCase();
    const tOf = nm => { const p = cur === '' ? strip(nm) : cur.replace(/\/$/, '') + '/' + strip(nm), n = this.node(p); return n ? this.times(n, this.abs(p))[which] : 0; };
    const out = []; let grp = [];
    const flush = () => { grp.sort((x, y) => (y.t - x.t) || (x.k < y.k ? -1 : x.k > y.k ? 1 : 0)); if (rev) grp.reverse(); grp.forEach(g => out.push(g.l)); grp = []; };
    r.o.split('\n').forEach(l => {
      const h = /^(.*):$/.exec(l);
      if (h && paths.includes(h[1])) { flush(); cur = h[1]; out.push(l); return; }
      if (long) {
        const m = rowRe.exec(l);
        if (m) grp.push({ l, t: tOf(m[1]), k: kOf(m[1]) }); else { flush(); out.push(l); }
        return;
      }
      if (l === '') { flush(); out.push(l); return; }
      if (tty && l.includes('  ')) { flush(); grp = l.split('  ').map(x => ({ l: x, t: tOf(x), k: kOf(x) })); const at = out.length; flush(); out.push(out.splice(at).join('  ')); return; }
      grp.push({ l, t: tOf(l), k: kOf(l) });
    });
    flush();
    return { o: out.join('\n'), e: r.e, c: r.c };
  };

  /* ---------- find com datas: -newer, -anewer, -cnewer, -newerXY, -mtime, -mmin, -atime, -amin, -ctime, -cmin ---------- */
  P.c_find = function (a) {
    if (!this.fx) return find0.call(this, a);
    const keep = [], tests = [], now = this.fx.now;
    const refT = (ref, y) => {
      if (y === 't') { const t = parseTs(ref); if (t == null) throw new Error(`I cannot figure out how to interpret ‘${ref}’ as a date or time`); return t; }
      const w = this.walk(ref);
      if (w.err) throw new Error(`‘${ref}’: ${w.err}`);
      return this.times(w.n, this.abs(ref))[y];
    };
    try {
      for (let i = 0; i < a.length; i++) {
        const t = a[i], v = a[i + 1];
        let m;
        if ((m = /^-(newer|anewer|cnewer)$/.exec(t)) || (m = /^-newer([aBcm])([aBcmt])$/.exec(t))) {
          if (v == null) throw new Error(`missing argument to \`${t}'`);
          const x = m[1] === 'newer' ? 'm' : m[1] === 'anewer' ? 'a' : m[1] === 'cnewer' ? 'c' : m[1] === 'B' ? 'b' : m[1];
          const y = m[2] ? (m[2] === 'B' ? 'b' : m[2]) : 'm';
          const ref = refT(v, y);
          tests.push(ts => ts[x] > ref); i++;
        } else if ((m = /^-([amc])(time|min)$/.exec(t))) {
          if (v == null) throw new Error(`missing argument to \`${t}'`);
          const n = /^([+-]?)(\d+)$/.exec(v);
          if (!n) throw new Error(`invalid argument \`${v}' to \`${t}'`);
          const unit = m[2] === 'time' ? 86400 : 60, k = +n[2], x = m[1], days = m[2] === 'time';
          tests.push(ts => {
            const age = (now - ts[x]) / unit;
            if (days) { const d = Math.floor(age); return n[1] === '+' ? d > k : n[1] === '-' ? d < k : d === k; }
            return n[1] === '+' ? age > k : n[1] === '-' ? age < k : Math.ceil(age) === k;
          });
          i++;
        } else keep.push(t);
      }
    } catch (e) { return { e: 'find: ' + e.message, c: 1 }; }
    const r = find0.call(this, keep);
    if (!tests.length || !r.o) return r;
    return { o: r.o.split('\n').filter(p => { const n = this.node(p); return n && tests.every(f => f(this.times(n, this.abs(p)))); }).join('\n'), e: r.e, c: r.c };
  };

  /* ---------- stat (formato do GNU coreutils 9.x) ---------- */
  const UIDS = { root: 0, daemon: 1, 'www-data': 33, syslog: 104, nobody: 65534 };
  const GIDS = { root: 0, adm: 4, tty: 5, sudo: 27, 'www-data': 33, shadow: 42, users: 100, crontab: 107, syslog: 110 };
  P.idOf = function (name, grp) {
    const u = this.users[name];
    if (grp) return GIDS[name] != null ? GIDS[name] : u ? u.uid : 1000;
    return u ? u.uid : UIDS[name] != null ? UIDS[name] : 1000;
  };
  P.c_stat = function (a) {
    let fmt = null, printf = false, terse = false; const files = [];
    for (let i = 0; i < a.length; i++) {
      const x = a[i];
      let m;
      if (x === '-c' || x === '--format') { fmt = a[++i]; if (fmt == null) return { e: `stat: option requires an argument -- 'c'\nTry 'stat --help' for more information.`, c: 1 }; }
      else if ((m = /^--format=([\s\S]*)$/.exec(x))) fmt = m[1];
      else if (x === '--printf') { fmt = a[++i]; printf = true; }
      else if ((m = /^--printf=([\s\S]*)$/.exec(x))) { fmt = m[1]; printf = true; }
      else if (x === '-t' || x === '--terse') terse = true;
      else if (x === '-L' || x === '--dereference') { /* sem links simbólicos aqui */ }
      else if (/^-/.test(x)) return { e: `stat: invalid option -- '${x.replace(/^-+/, '')[0]}'\nTry 'stat --help' for more information.`, c: 1 };
      else files.push(x);
    }
    if (!files.length) return { e: "stat: missing operand\nTry 'stat --help' for more information.", c: 1 };
    const out = [], errs = [];
    files.forEach(p => {
      const w = this.walk(p);
      if (w.err) { errs.push(`stat: cannot statx '${p}': ${w.err}`); return; }
      const n = w.n, ts = this.times(n, this.abs(p)), size = this.size(n);
      const type = n.t === 'd' ? 'directory' : size ? 'regular file' : 'regular empty file';
      const links = n.t === 'd' ? 2 + Object.values(n.ch).filter(x => x.t === 'd').length : 1;
      const ino = 262144 + seedOf(this.abs(p)) % 3000000, blocks = Math.ceil(size / 4096) * 8;
      const mode = (n.mode & 0o7777).toString(8), modeA = this.modeStr(n), raw = (n.mode | (n.t === 'd' ? 0o40000 : 0o100000)).toString(16);
      const uid = this.idOf(n.owner), gid = this.idOf(n.group, true);
      const sec = t => String(Math.floor(t));
      if (fmt != null) {
        const F = { n: p, N: `'${p}'`, s: String(size), b: String(blocks), B: '512', o: '4096', F: type, a: mode, A: modeA, U: n.owner, u: String(uid), G: n.group, g: String(gid), i: String(ino), h: String(links), d: '64769', D: 'fd01', m: '/', f: raw, x: isoT(ts, 'a'), y: isoT(ts, 'm'), z: isoT(ts, 'c'), w: isoT(ts, 'b'), X: sec(ts.a), Y: sec(ts.m), Z: sec(ts.c), W: sec(ts.b), '%': '%' };
        let s = fmt.replace(/%([a-zA-Z%])/g, (m0, k) => (F[k] != null ? F[k] : '?'));
        if (printf) s = s.replace(/\\(n|t|\\)/g, (m0, k) => ({ n: '\n', t: '\t', '\\': '\\' }[k]));
        out.push(printf ? s.replace(/\n$/, '') : s);
        return;
      }
      if (terse) { out.push([p, size, blocks, raw, uid, gid, 'fd01', ino, links, 0, 0, sec(ts.a), sec(ts.m), sec(ts.c), sec(ts.b), 4096].join(' ')); return; }
      out.push(`  File: ${p}\n  Size: ${pad(size, 10)}\tBlocks: ${pad(blocks, 10)} IO Block: ${pad(4096, 6)} ${type}\nDevice: 253,1\tInode: ${pad(ino, 11)} Links: ${links}\nAccess: (${mode.padStart(4, '0')}/${modeA})  Uid: (${pad(uid, 5, true)}/${pad(n.owner, 8, true)})   Gid: (${pad(gid, 5, true)}/${pad(n.group, 8, true)})\nAccess: ${isoT(ts, 'a')}\nModify: ${isoT(ts, 'm')}\nChange: ${isoT(ts, 'c')}\n Birth: ${isoT(ts, 'b')}`);
    });
    return { o: out.join('\n'), e: errs.join('\n'), c: errs.length ? 1 : 0 };
  };

  /* ---------- zcat e zgrep ---------- */
  P.gunz = function (cmd, p) {
    const w = this.walk(p);
    if (w.err) return { err: `gzip: ${p}: ${w.err}` };
    if (w.n.t === 'd') return { err: `gzip: ${p} is a directory -- ignored` };
    if (!this.can(w.n, 4)) return { err: `gzip: ${p}: Permission denied` };
    if (w.n.gz == null) return cmd === 'zgrep' && !w.n.bin ? { c: w.n.c } : { err: `gzip: ${p}: not in gzip format` };
    return { c: w.n.gz };
  };
  P.c_zcat = function (a, stdin) {
    const files = a.filter(x => !/^-/.test(x));
    if (!files.length) return stdin == null ? { e: 'gzip: compressed data not read from a terminal. Use -f to force decompression.\nFor help, type: gzip -h', c: 1 } : { e: 'gzip: stdin: not in gzip format', c: 1 };
    const out = [], errs = [];
    files.forEach(p => { const r = this.gunz('zcat', p); if (r.err) errs.push(r.err); else out.push(r.c.replace(/\n$/, '')); });
    return { o: out.join('\n'), e: errs.join('\n'), c: errs.length ? 1 : 0 };
  };
  P.c_zgrep = function (a, stdin) {
    const { o, rest } = opts(a, 'efABCm');
    const pat = o.e == null && o.f == null ? rest[0] : null, files = pat == null ? rest : rest.slice(1);
    if (pat == null && o.e == null && o.f == null) return { e: 'Usage: grep [OPTION]... PATTERNS [FILE]...', c: 2 };
    const flags = a.slice(0, a.length - files.length);
    if (!files.length) return grep0.call(this, flags, stdin);
    const out = [], errs = []; let hit = false;
    files.forEach(p => {
      const d = this.gunz('zgrep', p);
      if (d.err) { errs.push(d.err); return; }
      const r = grep0.call(this, flags, d.c);
      if (r.e) errs.push(r.e);
      const many = files.length > 1 && !o.h;
      if (o.c) { out.push((many ? p + ':' : '') + (r.o || '0')); if (+r.o > 0) hit = true; return; }
      if (!r.o) return;
      hit = true;
      if (o.l) out.push(p);
      else out.push(many ? r.o.split('\n').map(l => (l === '--' ? l : p + ':' + l)).join('\n') : r.o);
    });
    return { o: out.join('\n'), e: errs.join('\n'), c: hit ? 0 : errs.length ? 2 : 1 };
  };

  /* ---------- YARA ----------
     Regras: rule Nome [: tags] { meta: ... strings: ... condition: ... }, com strings de texto
     (nocase, wide, ascii, fullword), hexadecimais ({ 4D 5A ?? [2-4] (00|01) }) e regex (/.../is).
     Condição: and, or, not, parênteses, $a, #a, @a[i], !a[i], $a at N, $a in (A..B), any/all/none/N of them|($a, $b*),
     filesize, números com KB/MB, uint8/16/32(be)(N), comparações, + - * \ %, true/false e nomes de outras regras.
     Saída como o yara 4.x: "Regra arquivo"; -s acrescenta "0xDESLOCAMENTO:$id: dado". */
  const KW = ['all', 'and', 'any', 'ascii', 'at', 'condition', 'contains', 'false', 'filesize', 'for', 'fullword', 'global', 'import', 'in', 'include', 'meta', 'nocase', 'none', 'not', 'of', 'or', 'private', 'rule', 'strings', 'them', 'true', 'wide', 'xor', 'base64', 'entrypoint', 'matches'];
  const yErr = (file, line, m) => { const e = new Error(`${file}(${line}): error: ${m}`); e.yara = true; return e; };
  const yLex = (src, file) => {
    const T = []; let i = 0, line = 1;
    const E = m => { throw yErr(file, line, m); };
    while (i < src.length) {
      const c = src[i];
      if (c === '\n') { line++; i++; continue; }
      if (/\s/.test(c)) { i++; continue; }
      if (src.startsWith('//', i)) { while (i < src.length && src[i] !== '\n') i++; continue; }
      if (src.startsWith('/*', i)) { const j = src.indexOf('*/', i + 2); if (j < 0) E('syntax error, unexpected end of file'); line += (src.slice(i, j).match(/\n/g) || []).length; i = j + 2; continue; }
      const prev = T[T.length - 1];
      if (prev && prev.t === '=' && c === '{') {
        const j = src.indexOf('}', i); if (j < 0) E('syntax error, unexpected end of file');
        T.push({ t: 'hex', v: src.slice(i + 1, j), l: line }); line += (src.slice(i, j).match(/\n/g) || []).length; i = j + 1; continue;
      }
      if (prev && prev.t === '=' && c === '/') {
        let j = i + 1, s = '';
        while (j < src.length && src[j] !== '/' && src[j] !== '\n') { if (src[j] === '\\' && j + 1 < src.length) { s += src[j] + src[j + 1]; j += 2; } else s += src[j++]; }
        if (src[j] !== '/') E('syntax error, unexpected end of file');
        j++; let fl = ''; while (/[is]/.test(src[j] || '')) fl += src[j++];
        T.push({ t: 'regex', v: s, f: fl, l: line }); i = j; continue;
      }
      if (c === '"') {
        let j = i + 1, s = '';
        while (j < src.length && src[j] !== '"') {
          if (src[j] === '\n') E('unterminated string');
          if (src[j] === '\\') {
            const n = src[j + 1];
            if (n === 'x' && /^[0-9a-fA-F]{2}$/.test(src.substr(j + 2, 2))) { s += String.fromCharCode(parseInt(src.substr(j + 2, 2), 16)); j += 4; continue; }
            const map = { n: '\n', t: '\t', r: '\r', '"': '"', '\\': '\\' };
            if (map[n] == null) E('illegal escape sequence');
            s += map[n]; j += 2; continue;
          }
          s += src[j++];
        }
        if (src[j] !== '"') E('unterminated string');
        T.push({ t: 'str', v: s, l: line }); i = j + 1; continue;
      }
      let m;
      const rest = src.slice(i);
      if ((m = /^\$[A-Za-z0-9_]*\*?/.exec(rest))) { T.push({ t: 'sid', v: m[0], l: line }); i += m[0].length; continue; }
      if ((c === '#' || c === '@' || (c === '!' && src[i + 1] !== '=')) && (m = /^[#@!][A-Za-z0-9_]*/.exec(rest))) { T.push({ t: c === '#' ? 'cnt' : c === '@' ? 'off' : 'len', v: '$' + m[0].slice(1), l: line }); i += m[0].length; continue; }
      if ((m = /^(0x[0-9a-fA-F]+|0o[0-7]+|\d+)(KB|MB)?(?![A-Za-z0-9_])/.exec(rest))) { let v = m[1].startsWith('0o') ? parseInt(m[1].slice(2), 8) : Number(m[1]); if (m[2]) v *= m[2] === 'KB' ? 1024 : 1048576; T.push({ t: 'num', v, l: line }); i += m[0].length; continue; }
      if ((m = /^[A-Za-z_][A-Za-z0-9_]*/.exec(rest))) { T.push({ t: 'id', v: m[0], l: line }); i += m[0].length; continue; }
      if ((m = /^(\.\.|==|!=|<=|>=|<<|>>|[{}():=,<>+\-*\\%[\]&|^~.])/.exec(rest))) { T.push({ t: m[0], v: m[0], l: line }); i += m[0].length; continue; }
      E('syntax error, unexpected $undefined');
    }
    T.push({ t: 'eof', v: '', l: line });
    return T;
  };
  const hexRe = (src, E) => {
    const s = src.replace(/\/\/[^\n]*/g, '').replace(/\/\*[\s\S]*?\*\//g, '').replace(/\s+/g, '');
    if (!s) E('empty hex string');
    let out = '', i = 0;
    const nib = (p, hiWild) => { let c = '['; for (let k = 0; k < 16; k++) { const v = hiWild ? k * 16 + parseInt(p, 16) : parseInt(p, 16) * 16 + k; c += '\\x' + v.toString(16).padStart(2, '0'); } return c + ']'; };
    while (i < s.length) {
      const c = s[i];
      if (/[0-9A-Fa-f?]/.test(c)) {
        const p = s.slice(i, i + 2);
        if (!/^[0-9A-Fa-f?]{2}$/.test(p)) E('invalid hex string');
        out += p === '??' ? '[\\s\\S]' : p[0] === '?' ? nib(p[1], true) : p[1] === '?' ? nib(p[0], false) : '\\x' + p.toLowerCase();
        i += 2;
      } else if (c === '[') {
        const j = s.indexOf(']', i), m = j > 0 ? /^(\d*)(-?)(\d*)$/.exec(s.slice(i + 1, j)) : null;
        if (!m || (!m[2] && !m[1])) E('invalid jump length');
        out += m[2] ? `[\\s\\S]{${m[1] || 0},${m[3]}}` : `[\\s\\S]{${m[1]}}`; i = j + 1;
      } else if (c === '(') { out += '(?:'; i++; } else if (c === ')') { out += ')'; i++; } else if (c === '|') { out += '|'; i++; }
      else E('invalid hex string');
    }
    return out;
  };
  const reEsc = s => s.replace(/[\s\S]/g, ch => (/[A-Za-z0-9_ ]/.test(ch) ? ch : '\\x' + ch.charCodeAt(0).toString(16).padStart(2, '0')));
  function yCompile(src, file, known) {
    const T = yLex(src, file); let k = 0;
    const E = (m, l) => { throw yErr(file, l || T[k].l, m); };
    const desc = t => t.t === 'eof' ? 'end of file' : t.t === 'id' ? (KW.includes(t.v) ? `_${t.v.toUpperCase()}_` : `identifier "${t.v}"`) : t.t === 'sid' ? `string identifier "${t.v}"` : t.t === 'str' ? `text string "${t.v}"` : t.t === 'num' ? 'integer number' : `'${t.v}'`;
    const peek = () => T[k], next = () => T[k++];
    const is = (t, v) => T[k].t === t && (v == null || T[k].v === v);
    const want = (t, v) => { if (!is(t, v)) E(`syntax error, unexpected ${desc(T[k])}, expecting ${v ? (t === 'id' ? `_${v.toUpperCase()}_` : `'${v}'`) : t === 'id' ? 'identifier' : t === 'sid' ? 'string identifier' : t === 'str' ? 'text string' : `'${t}'`}`); return next(); };
    const rules = [], names = Object.assign({}, known || {});
    while (!is('eof')) {
      if (is('id', 'import')) { next(); const m = want('str'); E(`unknown module "${m.v}"`, m.l); }
      if (is('id', 'include')) E('includes are disabled');
      const r = { private: false, global: false, tags: [], meta: [], strings: [] };
      while (is('id', 'private') || is('id', 'global')) r[next().v] = true;
      want('id', 'rule');
      const nm = peek();
      if (nm.t !== 'id' || KW.includes(nm.v)) E(`syntax error, unexpected ${desc(nm)}, expecting identifier`);
      next(); r.name = nm.v;
      if (names[r.name]) E(`duplicated identifier "${r.name}"`, nm.l);
      if (is(':')) { next(); while (is('id') && !KW.includes(peek().v)) r.tags.push(next().v); }
      want('{');
      if (is('id', 'meta')) {
        next(); want(':');
        while (is('id') && !['strings', 'condition'].includes(peek().v)) {
          const key = next().v; want('=');
          const v = next();
          if (v.t === 'str') r.meta.push([key, `"${yEsc(v.v)}"`]); else if (v.t === 'num') r.meta.push([key, String(v.v)]);
          else if (v.t === '-' && is('num')) r.meta.push([key, '-' + next().v]);
          else if (v.t === 'id' && (v.v === 'true' || v.v === 'false')) r.meta.push([key, v.v]);
          else { k--; E(`syntax error, unexpected ${desc(v)}`); }
        }
      }
      if (is('id', 'strings')) {
        next(); want(':');
        while (is('sid')) {
          const id = next();
          if (id.v.endsWith('*')) E('syntax error, unexpected string identifier with wildcard');
          if (r.strings.some(s => s.id === id.v && id.v !== '$')) E(`duplicated string identifier "${id.v}"`, id.l);
          want('=');
          const v = next(), s = { id: id.v, line: id.l, mods: {}, ref: false };
          if (v.t === 'str') { if (!v.v) E('empty string'); s.kind = 'text'; s.text = v.v; }
          else if (v.t === 'hex') { s.kind = 'hex'; s.src = hexRe(v.v, m => E(m, v.l)); }
          else if (v.t === 'regex') { s.kind = 'regex'; s.src = v.v; s.flags = v.f; }
          else { k--; E(`syntax error, unexpected ${desc(v)}`); }
          while (is('id') && ['nocase', 'wide', 'ascii', 'fullword', 'private', 'xor', 'base64'].includes(peek().v)) {
            const md = next().v;
            if (md === 'xor' || md === 'base64') E(`este simulador não implementa o modificador ${md}`);
            if (s.kind === 'hex' && md !== 'private') E(`invalid modifier "${md}" for hex string`);
            s.mods[md] = true;
          }
          let re;
          if (s.kind === 'text') {
            const alt = [];
            if (!s.mods.wide || s.mods.ascii) alt.push(reEsc(s.text));
            if (s.mods.wide) alt.push(Array.from(s.text).map(ch => reEsc(ch) + '\\x00').join(''));
            re = alt.length > 1 ? '(?:' + alt.join('|') + ')' : alt[0];
          } else re = s.src;
          const fl = s.flags || '';
          try { s.re = new RegExp(re, 'g' + (s.mods.nocase || fl.includes('i') ? 'i' : '') + (fl.includes('s') ? 's' : '')); }
          catch (e) { E(`invalid regular expression "${s.src}"`, v.l); }
          r.strings.push(s);
        }
        if (!r.strings.length) E(`syntax error, unexpected ${desc(peek())}, expecting string identifier`);
      }
      want('id', 'condition'); want(':');
      const strs = r.strings;
      const findS = (id, l) => { const s = strs.find(x => x.id === id); if (!s) E(`undefined string identifier "${id}"`, l); s.ref = true; return s; };
      const setOf = () => {
        if (is('id', 'them')) { next(); if (!strs.length) E('undefined string identifier "$*"'); strs.forEach(s => { s.ref = true; }); return strs; }
        want('(');
        const out = [];
        for (;;) {
          const t = want('sid');
          if (t.v.endsWith('*')) { const pre = t.v.slice(0, -1), got = strs.filter(s => s.id.startsWith(pre)); if (!got.length) E(`undefined string identifier "${t.v}"`, t.l); got.forEach(s => { s.ref = true; out.push(s); }); }
          else out.push(findS(t.v, t.l));
          if (!is(',')) break;
          next();
        }
        want(')');
        return out;
      };
      const quant = q => {
        want('id', 'of');
        const set = setOf();
        return c => { const n = set.filter(s => c.m(s).length).length; if (q === 'none') return n === 0; return n >= (q === 'all' ? set.length : q === 'any' ? 1 : q(c)); };
      };
      let expr;
      const primary = () => {
        const t = peek();
        if (t.t === '(') { next(); const e = expr(); want(')'); return e; }
        if (t.t === 'num') { next(); if (is('id', 'of')) return quant(() => t.v); return () => t.v; }
        if (t.t === 'id') {
          if (t.v === 'true' || t.v === 'false') { next(); return () => t.v === 'true'; }
          if (t.v === 'filesize') { next(); return c => c.b.length; }
          if (['any', 'all', 'none'].includes(t.v)) { next(); return quant(t.v); }
          const um = /^(u?int)(8|16|32)(be)?$/.exec(t.v);
          if (um) {
            next(); want('('); const at = expr(); want(')');
            const w = +um[2] / 8, be = !!um[3], sg = um[1] === 'int';
            return c => { const o = at(c); if (!(o >= 0) || o + w > c.b.length) return undefined; let v = 0; for (let i = 0; i < w; i++) v += c.b[o + (be ? i : w - 1 - i)] * 2 ** (8 * (w - 1 - i)); if (sg && v >= 2 ** (8 * w - 1)) v -= 2 ** (8 * w); return v; };
          }
          if (KW.includes(t.v)) E(`syntax error, unexpected ${desc(t)}`);
          next();
          if (!names[t.v]) E(`undefined identifier "${t.v}"`, t.l);
          return c => !!c.rules[t.v];
        }
        if (t.t === 'sid') {
          next();
          if (t.v.endsWith('*')) E('syntax error, unexpected string identifier with wildcard');
          const s = findS(t.v, t.l);
          if (is('id', 'at')) { next(); const at = primary(); return c => c.m(s).some(x => x.o === at(c)); }
          if (is('id', 'in')) { next(); want('('); const lo = expr(); want('..'); const hi = expr(); want(')'); return c => c.m(s).some(x => x.o >= lo(c) && x.o <= hi(c)); }
          return c => c.m(s).length > 0;
        }
        if (t.t === 'cnt') { next(); const s = findS(t.v, t.l); return c => c.m(s).length; }
        if (t.t === 'off' || t.t === 'len') {
          next(); const s = findS(t.v, t.l); let ix = () => 1;
          if (is('[')) { next(); ix = expr(); want(']'); }
          return c => { const x = c.m(s)[ix(c) - 1]; return x ? (t.t === 'off' ? x.o : x.d.length) : undefined; };
        }
        if (t.t === '-') { next(); const e = primary(); return c => -e(c); }
        E(`syntax error, unexpected ${desc(t)}`);
      };
      const mul = () => { let l = primary(); while (is('*') || is('\\') || is('%')) { const op = next().t, r0 = primary(), l0 = l; l = c => { const x = l0(c), y = r0(c); return op === '*' ? x * y : y ? (op === '%' ? x % y : Math.trunc(x / y)) : undefined; }; } return l; };
      const add = () => { let l = mul(); while (is('+') || is('-')) { const op = next().t, r0 = mul(), l0 = l; l = c => (op === '+' ? l0(c) + r0(c) : l0(c) - r0(c)); } return l; };
      const cmp = () => {
        const l = add();
        if (['==', '!=', '<', '>', '<=', '>='].includes(peek().t)) {
          const op = next().t, r0 = add();
          return c => { const x = l(c), y = r0(c); if (x === undefined || y === undefined) return false; return { '==': x === y, '!=': x !== y, '<': x < y, '>': x > y, '<=': x <= y, '>=': x >= y }[op]; };
        }
        return l;
      };
      const not = () => { if (is('id', 'not')) { next(); const e = not(); return c => !e(c); } return cmp(); };
      const and = () => { let l = not(); while (is('id', 'and')) { next(); const r0 = not(), l0 = l; l = c => !!l0(c) && !!r0(c); } return l; };
      expr = () => { let l = and(); while (is('id', 'or')) { next(); const r0 = and(), l0 = l; l = c => !!l0(c) || !!r0(c); } return l; };
      r.cond = expr();
      want('}');
      const un = strs.find(s => !s.ref);
      if (un) E(`unreferenced string "${un.id}"`, un.line);
      names[r.name] = true;
      rules.push(r);
    }
    return rules;
  }
  /* todas as ocorrências de uma string nos bytes (inclusive sobrepostas), como o yara -s mostra */
  const yMatches = (s, txt) => {
    const out = [];
    s.re.lastIndex = 0;
    let m;
    while ((m = s.re.exec(txt)) && out.length < 1000) {
      const o = m.index, d = m[0];
      s.re.lastIndex = o + 1;
      if (!d.length) continue;
      if (s.mods.fullword) { const w = ch => /[A-Za-z0-9]/.test(ch || ''); if (w(txt[o - 1]) || w(txt[o + d.length])) continue; }
      out.push({ o, d });
    }
    return out;
  };
  /* como o cli/yara.c do yara 4.x: -s mostra string hexadecimal com print_hex_string (até 64 bytes e " ...") e
     texto ou regex com print_string (32 a 126 como estão, inclusive a barra invertida; o resto vira \xHH) */
  const yShow = (s, d) => (s.kind === 'hex' ? Array.from(d.slice(0, 64)).map(ch => ch.charCodeAt(0).toString(16).toUpperCase().padStart(2, '0')).join(' ') + (d.length > 64 ? ' ...' : '') :
    Array.from(d).map(ch => { const v = ch.charCodeAt(0); return v >= 32 && v <= 126 ? ch : '\\x' + v.toString(16).toUpperCase().padStart(2, '0'); }).join(''));
  /* -m: os textos do meta passam pelo print_escaped (\\, \" e \' com barra; \t \n \r...; o resto em octal \ooo) */
  const yEsc = t => Array.from(unescape(encodeURIComponent(t))).map(ch => { /* bytes UTF-8 */
    const v = ch.charCodeAt(0), ce = { 7: 'a', 8: 'b', 9: 't', 10: 'n', 11: 'v', 12: 'f', 13: 'r' }[v];
    if (ch === '"' || ch === "'" || ch === '\\') return '\\' + ch;
    if (v >= 127 || (v < 32 && !ce)) return '\\' + v.toString(8).padStart(3, '0');
    return v < 32 ? '\\' + ce : ch;
  }).join('');
  P.c_yara = function (a) {
    const fl = {}, args = [];
    const LONG = { '--print-strings': 's', '--recursive': 'r', '--print-tags': 'g', '--print-meta': 'm', '--negate': 'n', '--no-warnings': 'w', '--count': 'c' };
    const unk = x => ({ e: `yara: este simulador entende -s, -r, -g, -m, -n, -c e -w (opção desconhecida: ${x})`, c: 1 });
    for (const x of a) {
      if (/^--/.test(x)) { if (!LONG[x]) return unk(x); fl[LONG[x]] = true; }
      else if (/^-[A-Za-z]+$/.test(x)) { for (const ch of x.slice(1)) { if (!'srgmnwc'.includes(ch)) return unk('-' + ch); fl[ch] = true; } }
      else args.push(x);
    }
    if (args.length < 2) return { e: 'yara: wrong number of arguments\nUsage: yara [OPTION]... [NAMESPACE:]RULES_FILE... FILE | DIR | PID\n\nTry `--help` for more options', c: 1 };
    const target = args.pop();
    let rules = [];
    for (const rf of args) {
      const w = this.walk(rf);
      if (w.err || w.n.t === 'd' || !this.can(w.n, 4)) return { e: `error: could not open file: ${rf}`, c: 1 };
      try { rules = rules.concat(yCompile(w.n.bin ? '' : w.n.c, rf, Object.fromEntries(rules.map(r => [r.name, true])))); } catch (e) { if (e.yara) return { e: e.message, c: 1 }; throw e; }
    }
    const tw = this.walk(target);
    if (tw.err) return { e: `error scanning ${target}: could not open file`, c: 1 };
    const list = [], errs = [];
    if (tw.n.t === 'd') {
      const base = target.length > 1 ? target.replace(/\/+$/, '') : target;
      const rec = (p, n) => {
        if (!this.can(n, 4) || !this.can(n, 1)) { errs.push(`error scanning ${p}: could not open file`); return; }
        Object.keys(n.ch).sort().forEach(k => { const c = n.ch[k], q = (p === '/' ? '' : p) + '/' + k; if (c.t === 'd') { if (fl.r) rec(q, c); } else list.push([q, c]); });
      };
      rec(base, tw.n);
    } else list.push([target, tw.n]);
    const out = [];
    list.forEach(([p, n]) => {
      if (!this.can(n, 4)) { errs.push(`error scanning ${p}: could not open file`); return; }
      const b = bytesOf(n), txt = fromB(b), cache = new Map();
      const c = { b, rules: {}, m: s => { if (!cache.has(s)) cache.set(s, yMatches(s, txt)); return cache.get(s); } };
      let cnt = 0;
      rules.forEach(r => {
        const ok = !!r.cond(c);
        c.rules[r.name] = ok;
        if (r.private || ok === !!fl.n) return;
        cnt++;
        if (fl.c) return;
        out.push(r.name + (fl.g ? ` [${r.tags.join(',')}]` : '') + (fl.m ? ` [${r.meta.map(([k2, v]) => k2 + '=' + v).join(',')}]` : '') + ' ' + p);
        if (fl.s && !fl.n) r.strings.forEach(s => c.m(s).forEach(x => out.push(`0x${x.o.toString(16)}:${s.id}: ${yShow(s, x.d)}`)));
      });
      if (fl.c) out.push(`${p}: ${cnt}`);
    });
    return { o: out.join('\n'), e: errs.join('\n'), c: 0 };
  };
  /* para os testes: os mesmos bytes e hashes que o terminal usa */
  Shell.fx = { md5, sha1, sha256, gzip, pe, elf, bytesOf };
})(typeof window !== 'undefined' ? window : globalThis);
