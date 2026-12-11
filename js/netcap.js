/* Cyber Visual — js/netcap.js
   Captura de tráfego no terminal simulado (trilha "Redes e captura de tráfego").
   Pluga-se no CVShell (js/shell.js): acrescenta tcpdump, tshark, capinfos, ip, iw, getcap, setcap e openssl.

   As capturas são dados (cfg.caps de cada lab): hosts e uma lista curta de pacotes. Daqui sai, para cada
   pacote, o quadro Ethernet completo em bytes (IP, TCP/UDP/ICMP/ARP, HTTP, DNS, TLS, com checksums certos).
   Tudo o que o terminal mostra é lido desses bytes e do que foi montado junto com eles, e o mesmo código
   gera os arquivos .pcap para baixar (scripts/pcap.mjs): o Wireshark de verdade vê exatamente o que o lab mostra.

   Formato de cfg.caps['/caminho/arquivo.pcap'] (ou '@eth0' para o tráfego "ao vivo" de uma interface):
     { dl: 'nome-do-download', t0: epoch (UTC), seed: 'texto',
       h: { apelido: [ip, mac, nome-dns, ttl] },
       p: [ { t: segundos, s: 'apelido:porta', d: 'apelido:porta', f: 'S'|'SA'|'A'|'PA'|'FA'|'R'|'RA',
              x: 'texto da carga (HTTP)', tls: [registros], n: bytes aleatórios,
              dns: { id, q, a: [ips] }, icmp: 'req'|'rep', arp: 'req'|'rep', o: 'mss'|'none' } ] }
   Registros TLS: { ch: 'sni' } ClientHello, { sh: 12|13 } ServerHello, { cert: [pem...] }, { ske: 1 },
     { shd: 1 }, { cke: 1 }, { ccs: 1 }, { enc: 1 } (handshake cifrado), { app: bytes }. */
(function (G) {
  'use strict';
  const Shell = G.CVShell;
  if (!Shell) return;
  const P = Shell.prototype;
  /* comandos desta extensão (nome → ajuda); entram em this.cmds só nas máquinas com rede configurada */
  const NETHELP = {};
  const pad = (s, n, left) => { s = String(s); return s.length >= n ? s : left ? ' '.repeat(n - s.length) + s : s + ' '.repeat(n - s.length); };
  const TZ = -3 * 3600; /* horário de Brasília (sem horário de verão) */
  const SNAP = 262144;

  /* ---------- bytes ---------- */
  const utf8 = s => Array.from(new TextEncoder().encode(s));
  const be16 = v => [(v >>> 8) & 255, v & 255];
  const be24 = v => [(v >>> 16) & 255, (v >>> 8) & 255, v & 255];
  const be32 = v => [(v >>> 24) & 255, (v >>> 16) & 255, (v >>> 8) & 255, v & 255];
  const rd16 = (b, i) => (b[i] << 8) | b[i + 1];
  const rd32 = (b, i) => ((b[i] << 24) | (b[i + 1] << 16) | (b[i + 2] << 8) | b[i + 3]) >>> 0;
  const ipB = s => s.split('.').map(Number);
  const macB = s => s.split(':').map(x => parseInt(x, 16));
  const h2 = v => (v < 16 ? '0' : '') + v.toString(16);
  const hx = (v, n) => '0x' + v.toString(16).padStart(n, '0');
  const cat = list => { const o = []; list.forEach(a => { for (let i = 0; i < a.length; i++) o.push(a[i]); }); return o; };
  function cksum(a) {
    let s = 0;
    for (let i = 0; i < a.length; i += 2) s += (a[i] << 8) + (i + 1 < a.length ? a[i + 1] : 0);
    while (s >> 16) s = (s & 0xffff) + (s >> 16);
    return (~s) & 0xffff;
  }
  const hash = str => { let h = 2166136261; for (let i = 0; i < str.length; i++) { h ^= str.charCodeAt(i); h = Math.imul(h, 16777619); } return h >>> 0; };
  const prng = seed => { let a = seed >>> 0; return () => { a = (a + 0x6D2B79F5) >>> 0; let t = a; t = Math.imul(t ^ (t >>> 15), t | 1); t ^= t + Math.imul(t ^ (t >>> 7), t | 61); return ((t ^ (t >>> 14)) >>> 0) / 4294967296; }; };
  const rbytes = (rnd, n) => { const o = []; for (let i = 0; i < n; i++) o.push((rnd() * 256) | 0); return o; };
  const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  function unb64(s) {
    const o = []; let buf = 0, bits = 0;
    for (const ch of s.replace(/[^A-Za-z0-9+/]/g, '')) { buf = (buf << 6) | B64.indexOf(ch); bits += 6; if (bits >= 8) { bits -= 8; o.push((buf >> bits) & 255); } }
    return o;
  }
  const pemDer = pem => { const m = /-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----/.exec(pem || ''); return m ? unb64(m[1]) : null; };
  /* SHA-256 e SHA-1 sobre bytes (impressão digital dos certificados) */
  function sha256b(b) {
    const K = [], H = [];
    const isP = n => { for (let f = 2; f * f <= n; f++) if (n % f === 0) return false; return true; };
    for (let n = 2, k = 0; k < 64; n++) if (isP(n)) { if (k < 8) H[k] = (Math.pow(n, 1 / 2) * 2 ** 32) | 0; K[k++] = (Math.pow(n, 1 / 3) * 2 ** 32) | 0; }
    b = b.slice(); const L = b.length * 8;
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
    return cat(H.map(v => be32(v >>> 0)));
  }
  function sha1b(b) {
    let H = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    b = b.slice(); const L = b.length * 8;
    b.push(0x80); while (b.length % 64 !== 56) b.push(0);
    for (let i = 7; i >= 0; i--) b.push(i > 3 ? 0 : (L >>> (i * 8)) & 255);
    const rl = (x, n) => (x << n) | (x >>> (32 - n));
    for (let o = 0; o < b.length; o += 64) {
      const w = [];
      for (let i = 0; i < 16; i++) w[i] = (b[o + i * 4] << 24) | (b[o + i * 4 + 1] << 16) | (b[o + i * 4 + 2] << 8) | b[o + i * 4 + 3];
      for (let i = 16; i < 80; i++) w[i] = rl(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
      let [a, bb, c, d, e] = H;
      for (let i = 0; i < 80; i++) {
        const f = i < 20 ? (bb & c) | (~bb & d) : i < 40 ? bb ^ c ^ d : i < 60 ? (bb & c) | (bb & d) | (c & d) : bb ^ c ^ d;
        const k = i < 20 ? 0x5A827999 : i < 40 ? 0x6ED9EBA1 : i < 60 ? 0x8F1BBCDC : 0xCA62C1D6;
        const t = (rl(a, 5) + f + e + k + w[i]) | 0; e = d; d = c; c = rl(bb, 30); bb = a; a = t;
      }
      H = [H[0] + a | 0, H[1] + bb | 0, H[2] + c | 0, H[3] + d | 0, H[4] + e | 0];
    }
    return cat(H.map(v => be32(v >>> 0)));
  }

  /* ---------- certificados (texto do openssl x509 -text guardado no lab, cfg.x509) ---------- */
  const MONS = 'JanFebMarAprMayJunJulAugSepOctNovDec';
  const certDate = s => { const m = /(\w{3})\s+(\d+) (\d+):(\d+):(\d+) (\d{4})/.exec(s || ''); return m ? Date.UTC(+m[6], MONS.indexOf(m[1]) / 3, +m[2], +m[3], +m[4], +m[5]) / 1000 : 0; };
  function certInfo(text, pem) {
    const g = re => { const m = re.exec(text); return m ? m[1].trim() : ''; };
    const der = pemDer(pem) || [];
    const info = {
      text, der,
      subject: g(/Subject: (.*)/), issuer: g(/Issuer: (.*)/),
      nb: g(/Not Before: (.*)/), na: g(/Not After : (.*)/),
      serial: g(/Serial Number: \d+ \((0x[0-9a-f]+)\)/).replace(/^0x/, '').toUpperCase(),
      san: (/Subject Alternative Name: *\n\s*(.*)/.exec(text) || [])[1] || '',
      ca: /CA:TRUE/.test(text)
    };
    info.rdn = s => s.split(/, (?=[A-Z]+ = )/).map(x => { const i = x.indexOf(' = '); return [x.slice(0, i), x.slice(i + 3)]; });
    return info;
  }
  const WSAT = { C: 'id-at-countryName', O: 'id-at-organizationName', OU: 'id-at-organizationalUnitName', CN: 'id-at-commonName' };
  const wsName = (info, s) => info.rdn(s).slice().reverse().map(([k, v]) => `${WSAT[k] || k}=${v}`).join(',');
  const isoUtc = ep => new Date(ep * 1000).toISOString().replace('T', ' ').replace(/\.\d+Z$/, '');

  /* ---------- TLS ---------- */
  const CS = { 0x1301: 'TLS_AES_128_GCM_SHA256', 0x1302: 'TLS_AES_256_GCM_SHA384', 0x1303: 'TLS_CHACHA20_POLY1305_SHA256', 0xc02b: 'TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256', 0xc02f: 'TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256', 0xc02c: 'TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384', 0xc030: 'TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384' };
  const TLSN = { 0x0301: 'TLSv1', 0x0302: 'TLSv1.1', 0x0303: 'TLSv1.2', 0x0304: 'TLSv1.3' };
  const TLSV = { 0x0301: 'TLS 1.0', 0x0302: 'TLS 1.1', 0x0303: 'TLS 1.2', 0x0304: 'TLS 1.3' };
  const HST = { 1: 'Client Hello', 2: 'Server Hello', 11: 'Certificate', 12: 'Server Key Exchange', 14: 'Server Hello Done', 16: 'Client Key Exchange' };
  const CT = { 20: 'Change Cipher Spec', 21: 'Alert', 22: 'Handshake', 23: 'Application Data' };
  function tlsBuild(recs, rnd, ctx, getCert) {
    const out = [], info = [];
    const rec = (ct, ver, body, i) => { info.push(Object.assign({ ct, ver, lv: ctx.v || ver, len: body.length }, i)); out.push(ct, ...be16(ver), ...be16(body.length)); body.forEach(x => out.push(x)); };
    const hs = (type, body) => cat([[type], be24(body.length), body]);
    const ext = (type, body) => cat([be16(type), be16(body.length), body]);
    recs.forEach(r => {
      if (r.ch) {
        const sni = utf8(r.ch), suites = [0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030];
        ctx.sid = rbytes(rnd, 32);
        const exts = [
          ['server_name', 0, cat([be16(sni.length + 3), [0], be16(sni.length), sni])],
          ['ec_point_formats', 11, [1, 0]],
          ['supported_groups', 10, [0, 6, 0, 0x1d, 0, 0x17, 0, 0x18]],
          ['application_layer_protocol_negotiation', 16, cat([[0, 12, 2], utf8('h2'), [8], utf8('http/1.1')])],
          ['signature_algorithms', 13, [0, 16, 4, 3, 8, 4, 4, 1, 5, 3, 8, 5, 5, 1, 8, 6, 6, 1]],
          ['supported_versions', 43, [4, 3, 4, 3, 3]],
          ['psk_key_exchange_modes', 45, [1, 1]],
          ['key_share', 51, cat([[0, 36, 0, 0x1d, 0, 32], rbytes(rnd, 32)])]
        ];
        const extB = cat(exts.map(e => ext(e[1], e[2])));
        const rand = rbytes(rnd, 32);
        const body = cat([[3, 3], rand, [32], ctx.sid, be16(suites.length * 2), cat(suites.map(be16)), [1, 0], be16(extB.length), extB]);
        rec(22, 0x0301, hs(1, body), { hs: { t: 1, len: body.length, sni: r.ch, suites, rand, sid: ctx.sid, exts: exts.map(e => [e[0], e[1], e[2].length]), extLen: extB.length } });
      } else if (r.sh) {
        const v13 = r.sh === 13, cs = v13 ? 0x1301 : 0xc02b, rand = rbytes(rnd, 32);
        const exts = v13 ? [['supported_versions', 43, [3, 4]], ['key_share', 51, cat([[0, 0x1d, 0, 32], rbytes(rnd, 32)])]]
          : [['renegotiation_info', 0xff01, [0]], ['ec_point_formats', 11, [1, 0]], ['extended_master_secret', 23, []]];
        const extB = cat(exts.map(e => ext(e[1], e[2])));
        const body = cat([[3, 3], rand, [32], ctx.sid || rbytes(rnd, 32), be16(cs), [0], be16(extB.length), extB]);
        rec(22, 0x0303, hs(2, body), { hs: { t: 2, len: body.length, cs, rand, sid: ctx.sid, sv: v13 ? 0x0304 : 0, exts: exts.map(e => [e[0], e[1], e[2].length]), extLen: extB.length } });
        ctx.v = v13 ? 0x0304 : 0x0303; ctx.cs = cs;
      } else if (r.cert) {
        const certs = r.cert.map(getCert);
        const list = cat(certs.map(c => cat([be24(c.der.length), c.der])));
        const body = cat([be24(list.length), list]);
        rec(22, 0x0303, hs(11, body), { hs: { t: 11, len: body.length, certs, listLen: list.length } });
      } else if (r.ske) {
        const sig = cat([[0x30, 0x45, 0x02, 0x20], rbytes(rnd, 32), [0x02, 0x21, 0x00], rbytes(rnd, 32)]);
        const body = cat([[3, 0, 0x1d, 32], rbytes(rnd, 32), [4, 3], be16(sig.length), sig]);
        rec(22, 0x0303, hs(12, body), { hs: { t: 12, len: body.length, sigLen: sig.length } });
      } else if (r.shd) rec(22, 0x0303, hs(14, []), { hs: { t: 14, len: 0 } });
      else if (r.cke) { const body = cat([[32], rbytes(rnd, 32)]); rec(22, 0x0303, hs(16, body), { hs: { t: 16, len: body.length } }); }
      else if (r.ccs) rec(20, 0x0303, [1], {});
      else if (r.enc) rec(22, 0x0303, rbytes(rnd, 40), { enc: true });
      else if (r.app) rec(23, 0x0303, rbytes(rnd, r.app), {});
    });
    return { bytes: out, info };
  }
  const tlsLabel = r => r.ct === 22 ? (r.enc ? 'Encrypted Handshake Message' : HST[r.hs.t] + (r.hs.t === 1 ? ` (SNI=${r.hs.sni})` : '')) : CT[r.ct];

  /* ---------- HTTP e DNS ---------- */
  function httpParse(pl) {
    const s = String.fromCharCode.apply(null, pl);
    const m = /^([A-Z]+) (\S+) (HTTP\/1\.[01])\r\n/.exec(s), r = /^(HTTP\/1\.[01]) (\d{3}) ([^\r\n]*)\r\n/.exec(s);
    if (!m && !r) return null;
    const end = s.indexOf('\r\n\r\n'), head = s.slice(0, end < 0 ? s.length : end).split('\r\n');
    const hd = head.slice(1).map(l => { const i = l.indexOf(':'); return [l.slice(0, i), l.slice(i + 1).trim(), l]; });
    const get = k => (hd.find(x => x[0].toLowerCase() === k) || [])[1];
    const rest = end < 0 ? [] : pl.slice(end + 4);
    let body; try { body = decodeURIComponent(rest.map(x => '%' + h2(x)).join('')); } catch (e) { body = String.fromCharCode.apply(null, rest); }
    const o = { first: head[0], hd, body, raw: rest, get, ctype: (get('content-type') || '').split(';')[0] };
    if (m) Object.assign(o, { req: true, method: m[1], uri: m[2], ver: m[3] });
    else Object.assign(o, { resp: true, ver: r[1], code: +r[2], phrase: r[3] });
    return o;
  }
  const dnsName = n => cat(n.split('.').map(l => cat([[l.length], utf8(l)]))).concat([0]);
  function dnsBuild(q) {
    const resp = !!q.a, an = q.a || [];
    const name = dnsName(q.q);
    const parts = [be16(q.id), be16(resp ? 0x8180 : 0x0100), be16(1), be16(an.length), [0, 0, 0, 0], name, [0, 1, 0, 1]];
    an.forEach(ip => parts.push([0xc0, 0x0c, 0, 1, 0, 1], be32(q.ttl || 300), [0, 4], ipB(ip)));
    return cat(parts);
  }

  /* ---------- montagem dos pacotes ---------- */
  const FL = { F: 1, S: 2, R: 4, P: 8, A: 16, U: 32 };
  function build(spec, getCert) {
    const H = spec.h, rnd = prng(hash(spec.seed || 'cv'));
    const flows = {}, ipid = {}, out = [];
    let stream = 0;
    const ep = (s, dir) => {
      const [h, p] = String(s).split(':'), x = H[h];
      if (!x) throw new Error('netcap: host desconhecido "' + h + '" (' + dir + ')');
      return { h, ip: x[0], mac: x[1], ttl: x[3] || 64, port: p ? +p : null };
    };
    spec.p.forEach((q, i) => {
      const rel = Math.round(q.t * 1e6), s = ep(q.s, 'origem'), d = ep(q.d, 'destino');
      const pk = { no: i + 1, rel, us: spec.t0 * 1e6 + rel, eth: { src: s.mac, dst: q.arp === 'req' ? 'ff:ff:ff:ff:ff:ff' : d.mac } };
      let l3;
      if (q.arp) {
        const op = q.arp === 'req' ? 1 : 2;
        pk.eth.type = 0x0806;
        pk.arp = { op, sha: s.mac, spa: s.ip, tha: op === 1 ? '00:00:00:00:00:00' : d.mac, tpa: d.ip };
        l3 = cat([[0, 1, 8, 0, 6, 4, 0, op], macB(pk.arp.sha), ipB(s.ip), macB(pk.arp.tha), ipB(d.ip)]);
      } else {
        pk.eth.type = 0x0800;
        const id = ipid[s.h] = ((ipid[s.h] == null ? hash(s.h + spec.seed) : ipid[s.h] + 1 + (hash(s.h + i) % 3)) & 0xffff);
        let proto, l4, df = true;
        const pseudo = len => cat([ipB(s.ip), ipB(d.ip), [0, proto], be16(len)]);
        if (q.icmp) {
          proto = 1; df = q.icmp === 'req';
          /* como o ping do Linux: struct timeval (16 bytes, little-endian) + 0x10, 0x11... até completar 56 bytes */
          const le = v => [v & 255, (v >>> 8) & 255, (v >>> 16) & 255, (v >>> 24) & 255, 0, 0, 0, 0];
          const data = cat([le(Math.floor(pk.us / 1e6)), le(pk.us % 1e6)]);
          for (let k = 0x10; k < 0x38; k++) data.push(k);
          l4 = cat([[q.icmp === 'req' ? 8 : 0, 0, 0, 0], be16(q.id || 1), be16(q.seq || 1), data]);
          const c = cksum(l4); l4[2] = c >> 8; l4[3] = c & 255;
          pk.icmp = { type: l4[0], code: 0, id: q.id || 1, seq: q.seq || 1, ck: c, dlen: data.length };
        } else if (q.dns) {
          proto = 17; df = false;
          const dns = dnsBuild(q.dns);
          l4 = cat([be16(s.port), be16(d.port), be16(8 + dns.length), [0, 0], dns]);
          const c = cksum(pseudo(l4.length).concat(l4)) || 0xffff; l4[6] = c >> 8; l4[7] = c & 255;
          pk.udp = { sp: s.port, dp: d.port, len: l4.length, ck: c };
          pk.dns = { id: q.dns.id, resp: !!q.dns.a, q: q.dns.q, a: q.dns.a || [], len: dns.length, ttl: q.dns.ttl || 300 };
          pk.pl = dns;
        } else {
          proto = 6;
          const me = s.ip + ':' + s.port, you = d.ip + ':' + d.port, key = [me, you].sort().join('|');
          const F = flows[key] || (flows[key] = { nxt: {}, isn: {}, ts: {}, ws: {}, tls: {}, stream: stream++, init: me });
          let fl = 0; for (const ch of q.f) fl |= FL[ch];
          if (fl & FL.S) { F.isn[me] = F.nxt[me] = hash(me + '>' + you + spec.seed); if (!(fl & FL.A)) F.init = me; }
          let seq = F.nxt[me];
          if (seq == null) seq = (fl & FL.R) ? 0 : (F.nxt[me] = hash(me + you));
          const ack = (fl & FL.A) ? (F.nxt[you] != null ? F.nxt[you] : 0) : 0;
          let pl = [];
          if (q.x) pl = utf8(q.x);
          else if (q.tls) { const t = tlsBuild(q.tls, rnd, F.tls, getCert); pl = t.bytes; pk.tls = t.info; pk.tlsCtx = F.tls; }
          else if (q.n) pl = rbytes(rnd, q.n);
          F.nxt[me] = (seq + pl.length + ((fl & FL.S) ? 1 : 0) + ((fl & FL.F) ? 1 : 0)) >>> 0;
          /* opções: SYN do Linux (mss, sackOK, TS, nop, wscale), nmap (só mss), demais (nop, nop, TS) */
          const tsv = ((hash(s.h + 'ts') % 3000000000) + Math.floor(pk.us / 1000) % 1000000000) >>> 0;
          const ecr = F.ts[you] || 0;
          let opts = [], ob = [];
          /* quem responde a um SYN só com mss (nmap) devolve só mss, sem TS nem wscale */
          const mode = q.o || ((fl & FL.R) ? 'none' : (fl & FL.S) ? ((fl & FL.A) && F.synMode === 'mss' ? 'mss' : 'syn') : 'ts');
          if ((fl & FL.S) && !(fl & FL.A)) F.synMode = mode;
          if (mode === 'syn') { opts = [['mss', 1460], ['sackOK'], ['TS', tsv, (fl & FL.A) ? ecr : 0], ['nop'], ['wscale', 7]]; ob = cat([[2, 4, 5, 0xb4, 4, 2, 8, 10], be32(tsv), be32((fl & FL.A) ? ecr : 0), [1, 3, 3, 7]]); F.ws[me] = 7; }
          else if (mode === 'mss') { opts = [['mss', 1460]]; ob = [2, 4, 5, 0xb4]; }
          else if (mode === 'ts') { opts = [['nop'], ['nop'], ['TS', tsv, ecr]]; ob = cat([[1, 1, 8, 10], be32(tsv), be32(ecr)]); }
          if (opts.some(o => o[0] === 'TS')) F.ts[me] = tsv;
          const win = q.win != null ? q.win : (fl & FL.R) ? 0 : (fl & FL.S) ? ((fl & FL.A) ? (mode === 'mss' ? 64240 : 65160) : (mode === 'mss' ? 1024 : 64240)) : (me === F.init ? 502 : 509);
          const hl = 20 + ob.length;
          l4 = cat([be16(s.port), be16(d.port), be32(seq), be32(ack), [(hl / 4) << 4, fl], be16(win), [0, 0, 0, 0], ob, pl]);
          const c = cksum(pseudo(l4.length).concat(l4)); l4[16] = c >> 8; l4[17] = c & 255;
          pk.tcp = { sp: s.port, dp: d.port, seq, ack, fl, win, opts, hl, ck: c, len: pl.length, key, F };
          pk.pl = pl;
          if (pl.length && !pk.tls) pk.http = httpParse(pl);
        }
        const ip = cat([[0x45, 0], be16(20 + l4.length), be16(id), [df ? 0x40 : 0, 0, q.ttl || s.ttl, proto, 0, 0], ipB(s.ip), ipB(d.ip)]);
        const c = cksum(ip); ip[10] = c >> 8; ip[11] = c & 255;
        pk.ip = { src: s.ip, dst: d.ip, ttl: q.ttl || s.ttl, id, df, proto, len: 20 + l4.length, ck: c };
        l3 = ip.concat(l4);
      }
      pk.b = cat([macB(pk.eth.dst), macB(pk.eth.src), be16(pk.eth.type), l3]);
      out.push(pk);
    });
    /* números relativos como o Wireshark: a partir do ISN de cada lado (ou do 1º número visto, menos 1) */
    out.forEach(pk => {
      const t = pk.tcp; if (!t) return;
      const F = t.F, me = pk.ip.src + ':' + t.sp, you = pk.ip.dst + ':' + t.dp;
      F.base = F.base || {};
      if (F.base[me] == null) F.base[me] = F.isn[me] != null ? F.isn[me] : (t.seq - 1) >>> 0;
      if ((t.fl & FL.A) && F.base[you] == null) F.base[you] = F.isn[you] != null ? F.isn[you] : (t.ack - 1) >>> 0;
      t.rseq = (t.seq - F.base[me]) >>> 0;
      t.rack = (t.fl & FL.A) ? (t.ack - F.base[you]) >>> 0 : 0;
      t.wsKnown = F.ws[me] != null && F.ws[you] != null;
      t.stream = F.stream;
      if (pk.tls) pk.tlsV = pk.tls[pk.tls.length - 1].lv;
    });
    /* ping: liga pedido e resposta */
    out.forEach(pk => { if (pk.icmp && pk.icmp.type === 0) { const rq = out.find(x => x.icmp && x.icmp.type === 8 && x.icmp.id === pk.icmp.id && x.icmp.seq === pk.icmp.seq && x.ip.src === pk.ip.dst); if (rq) { rq.icmp.pair = pk.no; pk.icmp.pair = rq.no; } } });
    return out;
  }

  /* arquivo pcap clássico (libpcap 2.4, microssegundos, little-endian, Ethernet) */
  function pcapFile(pkts) {
    const le32 = v => [v & 255, (v >>> 8) & 255, (v >>> 16) & 255, (v >>> 24) & 255];
    const parts = [[0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0], le32(0), le32(0), le32(SNAP), le32(1)];
    pkts.forEach(p => { parts.push(le32(Math.floor(p.us / 1e6)), le32(p.us % 1e6), le32(p.b.length), le32(p.b.length), p.b); });
    return cat(parts);
  }

  /* ---------- formatação comum ---------- */
  const SERV = { 20: 'ftp-data', 21: 'ftp', 22: 'ssh', 23: 'telnet', 25: 'smtp', 53: 'domain', 67: 'bootps', 68: 'bootpc', 80: 'http', 110: 'pop3', 123: 'ntp', 135: 'epmap', 139: 'netbios-ssn', 143: 'imap2', 161: 'snmp', 389: 'ldap', 443: 'https', 445: 'microsoft-ds', 636: 'ldaps', 993: 'imaps', 1433: 'ms-sql-s', 3306: 'mysql', 3389: 'ms-wbt-server', 5432: 'postgresql', 8080: 'http-alt' };
  const tm = (us, mode) => {
    const d = new Date(Math.floor(us / 1e6) * 1000 + TZ * 1000), u = String(us % 1e6).padStart(6, '0');
    const hms = [d.getUTCHours(), d.getUTCMinutes(), d.getUTCSeconds()].map(v => String(v).padStart(2, '0')).join(':');
    if (mode === 4) return `${d.getUTCFullYear()}-${String(d.getUTCMonth() + 1).padStart(2, '0')}-${String(d.getUTCDate()).padStart(2, '0')} ${hms}.${u}`;
    return `${hms}.${u}`;
  };
  /* fuso de São Paulo de verdade (o tshark mostra -02 nas datas com horário de verão, ex.: o "GMT Unix Time" do TLS) */
  let TZF = null;
  const tzOff = sec => {
    try {
      TZF = TZF || new Intl.DateTimeFormat('en-US', { timeZone: 'America/Sao_Paulo', hourCycle: 'h23', year: 'numeric', month: 'numeric', day: 'numeric', hour: 'numeric', minute: 'numeric', second: 'numeric' });
      const p = {}; TZF.formatToParts(new Date(sec * 1000)).forEach(x => { p[x.type] = x.value; });
      return Date.UTC(+p.year, p.month - 1, +p.day, +p.hour % 24, +p.minute, +p.second) / 1000 - sec;
    } catch (e) { return TZ; }
  };
  const wsTime = (us, utc) => {
    const sec = Math.floor(us / 1e6), off = utc ? 0 : tzOff(sec), d = new Date((sec + off) * 1000);
    const z = utc ? 'UTC' : (off < 0 ? '-' : '+') + String(Math.floor(Math.abs(off) / 3600)).padStart(2, '0') + (Math.abs(off) % 3600 ? String(Math.abs(off) % 3600 / 60).padStart(2, '0') : '');
    return `${MONS.substr(d.getUTCMonth() * 3, 3)} ${pad(d.getUTCDate(), 2, true)}, ${d.getUTCFullYear()} ${[d.getUTCHours(), d.getUTCMinutes(), d.getUTCSeconds()].map(v => String(v).padStart(2, '0')).join(':')}.${String(us % 1e6).padStart(6, '0')}000 ${z}`;
  };
  const sec = us => (us / 1e6).toFixed(6);
  /* segundos com 9 casas, sem erro de ponto flutuante (us é inteiro) */
  const s9 = us => (us < 0 ? '-' : '') + Math.floor(Math.abs(us) / 1e6) + '.' + String(Math.abs(us) % 1e6).padStart(6, '0') + '000';
  const isGraph = c => c > 32 && c < 127;
  /* tcpdump -A: o pacote a partir do IP, com o que não é texto virando ponto */
  function asciiDump(b) {
    let s = '\n';
    for (let i = 0; i < b.length; i++) {
      const c = b[i];
      if (c === 13) { if (i + 1 >= b.length || b[i + 1] !== 10) s += '.'; }
      else s += (isGraph(c) || c === 9 || c === 32 || c === 10) ? String.fromCharCode(c) : '.';
    }
    return s;
  }
  /* tcpdump -X: hexadecimal + ASCII, 16 bytes por linha */
  function hexDump(b, ascii) {
    let s = '';
    for (let o = 0; o < b.length; o += 16) {
      const row = b.slice(o, o + 16);
      let hexs = '';
      for (let k = 0; k < row.length; k += 2) hexs += ' ' + h2(row[k]) + (k + 1 < row.length ? h2(row[k + 1]) : '');
      s += `\n\t0x${o.toString(16).padStart(4, '0')}: ` + (ascii ? `${pad(hexs, 40)}  ${row.map(c => isGraph(c) ? String.fromCharCode(c) : '.').join('')}` : hexs);
    }
    return s;
  }
  /* tshark -x: hexadecimal no formato do Wireshark */
  function wsHex(b) {
    const L = [];
    for (let o = 0; o < b.length; o += 16) {
      const row = b.slice(o, o + 16);
      L.push(`${o.toString(16).padStart(4, '0')}  ${pad(row.map(h2).join(' '), 47)}   ${row.map(c => (c >= 32 && c < 127) ? String.fromCharCode(c) : '.').join('')}`);
    }
    return L.join('\n');
  }

  /* ---------- filtro de captura (BPF), o do tcpdump ---------- */
  class BpfErr extends Error {}
  const PROTO_KW = ['ether', 'ip', 'ip6', 'arp', 'rarp', 'tcp', 'udp', 'icmp'];
  const BPF_CONST = { 'tcp-fin': 1, 'tcp-syn': 2, 'tcp-rst': 4, 'tcp-push': 8, 'tcp-ack': 16, 'tcp-urg': 32, tcpflags: 13, icmptype: 0, icmpcode: 1, 'icmp-echoreply': 0, 'icmp-echo': 8, 'icmp-unreach': 3 };
  function bpfCompile(src, resolve) {
    const T = []; const re = /\s*(&&|\|\||==|!=|>=|<=|[()[\]!&|<>=+\-*:]|[A-Za-z0-9_.\/:-]+)/y;
    let m; re.lastIndex = 0;
    while (re.lastIndex < src.length && (m = re.exec(src))) { if (!m[1]) break; T.push(m[1]); }
    if (src.trim() && re.lastIndex < src.trim().length && T.join('').length < src.replace(/\s+/g, '').length) throw new BpfErr("can't parse filter expression: syntax error");
    let i = 0, last = null;
    const syn = () => { throw new BpfErr("can't parse filter expression: syntax error"); };
    const peek = () => T[i], next = () => T[i++];
    const OR = () => { let a = AND(); while (peek() === 'or' || peek() === '||') { next(); const b = AND(); const x = a; a = p => x(p) || b(p); } return a; };
    const AND = () => { let a = NOT(); while (peek() === 'and' || peek() === '&&') { next(); const b = NOT(); const x = a; a = p => x(p) && b(p); } return a; };
    const NOT = () => { if (peek() === 'not' || peek() === '!') { next(); const a = NOT(); return p => !a(p); } return PRIM(); };
    const isNum = s => /^(0x[0-9a-f]+|\d+)$/i.test(s);
    /* comparação aritmética: tcp[13] & 2 != 0, tcp[tcpflags] == tcp-syn, ip[8] < 64 */
    const ARITH = () => {
      const atom = () => {
        const t = next();
        if (t === '(') { const v = ARITH(); if (next() !== ')') syn(); return v; }
        if (t == null) syn();
        if (isNum(t)) { const v = Number(t); return () => v; }
        if (BPF_CONST[t] != null) { const v = BPF_CONST[t]; return () => v; }
        if (/^(ip|tcp|udp|icmp|ether)$/.test(t) && peek() === '[') {
          next(); const off = ARITH(); let size = 1;
          if (peek() === ':') { next(); size = +next(); if (![1, 2, 4].includes(size)) syn(); }
          if (next() !== ']') syn();
          return p => {
            let base;
            if (t === 'ether') base = 0;
            else if (!p.ip) return null;
            else if (t === 'ip') base = 14;
            else if ((t === 'tcp' && p.tcp) || (t === 'udp' && p.udp) || (t === 'icmp' && p.icmp)) base = 34;
            else return null;
            const o = base + off(p);
            if (o + size > p.b.length) return null;
            let v = 0; for (let k = 0; k < size; k++) v = v * 256 + p.b[o + k];
            return v;
          };
        }
        if (t === 'len') return p => p.b.length;
        syn();
      };
      const bin = (lhs, ops) => { let a = lhs(); while (ops.includes(peek())) { const op = next(), x = a, b = lhs(); a = p => { const u = x(p), v = b(p); if (u == null || v == null) return null; return op === '&' ? u & v : op === '|' ? u | v : op === '+' ? u + v : op === '-' ? u - v : u * v; }; } return a; };
      const mul = () => bin(atom, ['*']), add = () => bin(mul, ['+', '-']), band = () => bin(add, ['&']);
      return bin(band, ['|']);
    };
    const PRIM = () => {
      const t = peek();
      if (t == null) syn();
      if (t === '(') {
        /* pode ser lógica (host x or y) ou aritmética ((tcp[13] & 2) != 0) */
        const save = i;
        try { next(); const a = OR(); if (next() !== ')') syn(); if (!/^(==|!=|>|<|>=|<=|=|&|\|)$/.test(peek() || '')) return a; } catch (e) { if (!(e instanceof BpfErr) || /unknown|non-network/.test(e.message)) throw e; }
        i = save;
      }
      const QW = ['src', 'dst', 'host', 'net', 'port', 'portrange', 'less', 'greater', 'len', 'and', 'or', 'not', 'broadcast'];
      if (last && /^[A-Za-z0-9_.\/:-]+$/.test(t) && !PROTO_KW.includes(t) && !QW.includes(t) && !/^(==|!=|>|<|>=|<=|=|&|\||\[|\+|-|\*)$/.test(T[i + 1] || '')) {
        const { proto: p0, dir: d0, type: y0 } = last;
        return PRIM2(p0, d0, y0);
      }
      if (/\[/.test(T[i + 1] || '') || isNum(t) || t === 'len' || (t === '(')) {
        const l = ARITH(), op = next();
        if (!/^(==|!=|>|<|>=|<=|=)$/.test(op || '')) syn();
        const r = ARITH();
        return p => { const a = l(p), b = r(p); if (a == null || b == null) return false; return op === '==' || op === '=' ? a === b : op === '!=' ? a !== b : op === '>' ? a > b : op === '<' ? a < b : op === '>=' ? a >= b : a <= b; };
      }
      let proto = null, dir = null, type = null;
      if (PROTO_KW.includes(t)) { proto = next(); if (/\./.test(proto)) syn(); }
      else if (/\./.test(t) && /^(ip|tcp|udp|eth|http|tls|dns|arp|icmp|frame)\./.test(t)) syn();
      if (peek() === 'src' || peek() === 'dst') { dir = next(); if ((peek() === 'or' || peek() === 'and') && (T[i + 1] === 'src' || T[i + 1] === 'dst')) { dir = 'both:' + next(); next(); } }
      if (['host', 'net', 'port', 'portrange'].includes(peek())) type = next();
      if (peek() === 'broadcast' && proto === 'ether') { next(); return p => p.eth.dst === 'ff:ff:ff:ff:ff:ff'; }
      if (peek() === 'less' || peek() === 'greater') { const k = next(), v = next(); if (!isNum(v || '')) syn(); return k === 'less' ? p => p.b.length <= +v : p => p.b.length >= +v; }
      if (!type && !dir && proto) {
        if (peek() === '[') { i--; const l = ARITH(), op = next(); if (!/^(==|!=|>|<|>=|<=|=)$/.test(op || '')) syn(); const r = ARITH(); return p => { const a = l(p), b = r(p); if (a == null || b == null) return false; return op === '==' || op === '=' ? a === b : op === '!=' ? a !== b : op === '>' ? a > b : op === '<' ? a < b : op === '>=' ? a >= b : a <= b; }; }
        if (proto === 'ether') syn();
        last = null;
        return p => proto === 'ip' ? !!p.ip : proto === 'arp' ? !!p.arp : proto === 'ip6' || proto === 'rarp' ? false : !!p[proto];
      }
      if (!type && !dir && !proto) syn();
      return PRIM2(proto, dir, type || 'host');
    };
    /* o valor de um primitivo: host X, net N/len, port P (ou só X, repetindo o qualificador anterior: "port 80 or 443") */
    const PRIM2 = (proto, dir, type) => {
      const val = next();
      if (val == null || ['and', 'or', 'not', ')', '(', '&&', '||', '!'].includes(val)) syn();
      last = { proto, dir, type };
      const side = (p, f) => { const d = dir || 'src or dst'; if (d === 'src') return f('src'); if (d === 'dst') return f('dst'); if (d === 'both:dst' || d === 'both:src' || d === 'src or dst') return f('src') || f('dst'); return f('src') && f('dst'); };
      if (proto === 'ether') {
        if (type !== 'host') syn();
        const mac = val.toLowerCase();
        if (!/^([0-9a-f]{1,2}:){5}[0-9a-f]{1,2}$/.test(mac)) throw new BpfErr(`unknown ether host '${val}'`);
        const norm = mac.split(':').map(x => x.padStart(2, '0')).join(':');
        return p => side(p, k => p.eth[k] === norm);
      }
      if (type === 'host') {
        let ip = val;
        if (!/^\d+\.\d+\.\d+\.\d+$/.test(val)) { ip = resolve(val); if (!ip) throw new BpfErr(`unknown host '${val}'`); }
        return p => {
          if (proto && proto !== 'ip' && proto !== 'arp' && !p[proto]) return false;
          if (p.ip && proto !== 'arp') return side(p, k => p.ip[k] === ip);
          if (p.arp && (!proto || proto === 'arp')) return side(p, k => (k === 'src' ? p.arp.spa : p.arp.tpa) === ip);
          return false;
        };
      }
      if (type === 'net') {
        const mm = /^(\d+(?:\.\d+){0,3})(?:\/(\d+))?$/.exec(val);
        if (!mm) throw new BpfErr("can't parse filter expression: syntax error");
        const oct = mm[1].split('.').map(Number); const bits = mm[2] != null ? +mm[2] : oct.length * 8;
        while (oct.length < 4) oct.push(0);
        const num = ((oct[0] << 24) | (oct[1] << 16) | (oct[2] << 8) | oct[3]) >>> 0, mask = bits ? (~0 << (32 - bits)) >>> 0 : 0;
        if ((num & ~mask) >>> 0) throw new BpfErr(`non-network bits set in "${val}"`);
        const inNet = a => { if (!a) return false; const o = a.split('.').map(Number); return ((((o[0] << 24) | (o[1] << 16) | (o[2] << 8) | o[3]) >>> 0) & mask) >>> 0 === num; };
        return p => p.ip ? side(p, k => inNet(p.ip[k])) : p.arp ? side(p, k => inNet(k === 'src' ? p.arp.spa : p.arp.tpa)) : false;
      }
      if (type === 'port' || type === 'portrange') {
        let lo, hi;
        const svc = n => { if (/^\d+$/.test(n)) return +n; const k = Object.keys(SERV).find(x => SERV[x] === n || (n === 'www' && x === '80')); if (k == null) throw new BpfErr(`unknown port '${n}'`); return +k; };
        if (type === 'portrange') { const r = /^(\w+)-(\w+)$/.exec(val); if (!r) syn(); lo = svc(r[1]); hi = svc(r[2]); } else lo = hi = svc(val);
        return p => {
          const l4 = (proto === 'tcp' || !proto) && p.tcp ? p.tcp : (proto === 'udp' || !proto) && p.udp ? p.udp : null;
          if (!l4) return false;
          return side(p, k => { const v = k === 'src' ? l4.sp : l4.dp; return v >= lo && v <= hi; });
        };
      }
      syn();
    };
    if (!T.length) return () => true;
    const f = OR();
    if (i < T.length) syn();
    return f;
  }

  /* ---------- tcpdump: uma linha (ou mais, com -v/-A/-X) por pacote ---------- */
  function tdPacket(pk, o, seqT, nm) {
    const flagStr = f => ['F', 'S', 'R', 'P', '.', 'U'].filter((c, k) => f & (1 << k)).join('') || 'none';
    const ip = a => (o.n ? a : nm.host(a) || a);
    const port = p => (o.n ? String(p) : SERV[p] || String(p)); /* no tcpdump 4.99, -n já deixa as portas como número */
    /* -t sem hora; -tt segundos desde 1970; -ttt diferença para o pacote anterior; -tttt data e hora; -ttttt diferença para o primeiro */
    const dt = us => ' ' + tm(us - TZ * 1e6);
    let ts = o.t === 1 ? '' : o.t === 2 ? sec(pk.us) + ' ' : o.t === 3 ? dt(pk.us - (o.prevUs != null ? o.prevUs : pk.us)) + ' ' : o.t === 4 ? tm(pk.us, 4) + ' ' : o.t >= 5 ? dt(pk.us - (o.firstUs != null ? o.firstUs : pk.us)) + ' ' : tm(pk.us) + ' ';
    if (o.firstUs == null) o.firstUs = pk.us;
    o.prevUs = pk.us;
    let s = ts;
    const len = pk.b.length;
    if (pk.arp) {
      const a = pk.arp;
      const body = (o.v ? 'Ethernet (len 6), IPv4 (len 4), ' : '') + (a.op === 1 ? `Request who-has ${ip(a.tpa)} tell ${ip(a.spa)}, length 28` : `Reply ${ip(a.spa)} is-at ${a.sha}, length 28`);
      return s + (o.e ? `${pk.eth.src} > ${pk.eth.dst}, ethertype ARP (0x0806), length ${len}: ` : 'ARP, ') + (o.e ? body.replace(/^/, '') : body) + extra(pk, o);
    }
    if (o.e) s += `${pk.eth.src} > ${pk.eth.dst}, ethertype IPv4 (0x0800), length ${len}: `;
    else s += 'IP ';
    const I = pk.ip;
    const pname = { 1: 'ICMP', 6: 'TCP', 17: 'UDP' }[I.proto];
    if (o.v) s += `(tos 0x0, ttl ${I.ttl}, id ${I.id}, offset 0, flags [${I.df ? 'DF' : 'none'}], proto ${pname} (${I.proto}), length ${I.len})\n    `;
    if (pk.icmp) {
      const c = pk.icmp;
      s += `${ip(I.src)} > ${ip(I.dst)}: ICMP echo ${c.type === 8 ? 'request' : 'reply'}, id ${c.id}, seq ${c.seq}, length ${I.len - 20}`;
      return s + extra(pk, o);
    }
    if (pk.udp) {
      const u = pk.udp;
      s += `${ip(I.src)}.${port(u.sp)} > ${ip(I.dst)}.${port(u.dp)}: `;
      if (o.v >= 2) s += '[udp sum ok] ';
      if (pk.dns) {
        const d = pk.dns;
        if (d.resp) s += `${d.id}${o.v >= 2 ? ' q: A? ' + d.q + '.' : ''} ${d.a.length}/0/0 ${d.a.map(x => (o.v ? `${d.q}. ` : '') + (o.v >= 3 ? `[${fmtTtl(d.ttl)}] ` : '') + 'A ' + x).join(', ')} (${d.len})`;
        else s += `${d.id}+ A? ${d.q}. (${d.len})`;
      } else s += `UDP, length ${u.len - 8}`;
      return s + extra(pk, o);
    }
    const t = pk.tcp;
    let seq = t.seq, ack = t.ack;
    /* números relativos, como o tcpdump (print-tcp.c): a conversa é registrada no 1º pacote com ACK */
    if (!o.S && (t.fl & FL.A)) {
      const me = I.src + ':' + t.sp, you = I.dst + ':' + t.dp, k = t.key;
      const e = seqT[k];
      if (!e || (t.fl & FL.S)) seqT[k] = { [me]: t.seq, [you]: (t.ack - 1) >>> 0 };
      else { seq = (t.seq - e[me]) >>> 0; ack = (t.ack - e[you]) >>> 0; }
    }
    s += `${ip(I.src)}.${port(t.sp)} > ${ip(I.dst)}.${port(t.dp)}: Flags [${flagStr(t.fl)}]`;
    if (o.v) s += `, cksum 0x${t.ck.toString(16).padStart(4, '0')} (correct)`;
    if (o.v > 1 || t.len > 0 || (t.fl & (FL.S | FL.F | FL.R))) s += `, seq ${seq}` + (t.len > 0 ? `:${(seq + t.len) >>> 0}` : '');
    if (t.fl & FL.A) s += `, ack ${ack}`;
    s += `, win ${t.win}`;
    if (t.opts.length) s += `, options [${t.opts.map(x => x[0] === 'TS' ? `TS val ${x[1]} ecr ${x[2]}` : x.join(' ')).join(',')}]`;
    s += `, length ${t.len}`;
    if (t.len && pk.http && (t.sp === 80 || t.dp === 80 || t.sp === 8080 || t.dp === 8080)) {
      if (o.v) {
        /* como o txtproto_print do tcpdump: uma linha por linha do texto; a última sem fim de linha leva " [|http]";
           ao achar um byte que não é ASCII imprimível (um "ç", por exemplo), trata o resto como binário e para ali */
        const txt = String.fromCharCode.apply(null, pk.pl);
        const L = txt.split(/\r?\n/), partial = L.pop(), ok = l => !/[^\t\x20-\x7e]/.test(l);
        const k = L.findIndex(l => !ok(l)), shown = k < 0 ? L : L.slice(0, k);
        s += `: HTTP, length: ${t.len}` + shown.map(l => '\n\t' + l).join('') + (k < 0 && partial && ok(partial) ? '\n\t' + partial + ' [|http]' : '');
      } else s += `: HTTP: ${pk.http.first}`;
    }
    return s + extra(pk, o);
  }
  const fmtTtl = v => { const m = Math.floor(v / 60), s = v % 60; return (m ? m + 'm' : '') + (s || !m ? s + 's' : ''); };
  function extra(pk, o) {
    const l3 = pk.b.slice(14);
    if (o.X) return hexDump(o.X > 1 ? pk.b : l3, true);
    if (o.x) return hexDump(o.x > 1 ? pk.b : l3, false);
    if (o.A) return asciiDump(o.A > 1 ? pk.b : l3);
    return '';
  }

  /* ---------- tshark: resumo, -V, campos e filtro de exibição ---------- */
  const tcpFlagNames = f => ['FIN', 'SYN', 'RST', 'PSH', 'ACK', 'URG'].filter((n, k) => f & (1 << k)).join(', ');
  function proto(pk) {
    if (pk.arp) return 'ARP';
    if (pk.icmp) return 'ICMP';
    if (pk.dns) return 'DNS';
    if (pk.http) return pk.http.raw.length && pk.http.ctype === 'application/json' ? 'HTTP/JSON' : 'HTTP';
    if (pk.tls) return TLSN[pk.tlsV];
    return pk.tcp ? 'TCP' : 'UDP';
  }
  function info(pk) {
    if (pk.arp) return pk.arp.op === 1 ? `Who has ${pk.arp.tpa}? Tell ${pk.arp.spa}` : `${pk.arp.spa} is at ${pk.arp.sha}`;
    if (pk.icmp) { const c = pk.icmp; return `Echo (ping) ${c.type === 8 ? 'request ' : 'reply   '} id=${hx(c.id, 4)}, seq=${c.seq}/${((c.seq & 255) << 8) | (c.seq >> 8)}, ttl=${pk.ip.ttl}`; }
    if (pk.dns) { const d = pk.dns; return d.resp ? `Standard query response ${hx(d.id, 4)} A ${d.q}${d.a.map(x => ' A ' + x).join('')}` : `Standard query ${hx(d.id, 4)} A ${d.q}`; }
    if (pk.http) { const h = pk.http, j = h.raw.length && h.ctype === 'application/json' ? ', JSON' : '', ct = h.ctype ? ' (' + h.ctype + ')' : ''; return (h.req ? `${h.method} ${h.uri} ${h.ver} ` : `${h.ver} ${h.code} ${h.phrase} `) + j + ct; }
    if (pk.tls) return pk.tls.map(tlsLabel).join(', ');
    const t = pk.tcp;
    let s = `${t.sp} → ${t.dp} [${tcpFlagNames(t.fl)}] Seq=${t.rseq}` + ((t.fl & FL.A) ? ` Ack=${t.rack}` : '') + ` Win=${winCalc(pk)} Len=${t.len}`;
    t.opts.forEach(x => { if (x[0] === 'mss') s += ' MSS=' + x[1]; if (x[0] === 'sackOK') s += ' SACK_PERM'; if (x[0] === 'TS') s += ` TSval=${x[1]} TSecr=${x[2]}`; if (x[0] === 'wscale') s += ' WS=' + (1 << x[1]); });
    return s;
  }
  /* análise da captura em uso pelo tshark (anaOf), por pacote */
  let CUR = null;
  const curA = p => (CUR && CUR.get(p)) || {};
  const winCalc = p => { const a = curA(p); return a.wsf > 0 ? p.tcp.win * a.wsf : p.tcp.win; };
  const addrs = pk => pk.arp ? [pk.eth.src, pk.eth.dst === 'ff:ff:ff:ff:ff:ff' ? 'Broadcast' : pk.eth.dst] : [pk.ip.src, pk.ip.dst];
  const httpSub = h => !h.raw.length ? [] : h.ctype === 'application/x-www-form-urlencoded' ? ['urlencoded-form'] : h.ctype === 'application/json' ? ['json'] : /^text\//.test(h.ctype) ? ['data-text-lines'] : ['media'];
  const protos = pk => ['eth', 'ethertype'].concat(pk.arp ? ['arp'] : ['ip', pk.icmp ? 'icmp' : pk.tcp ? 'tcp' : 'udp']).concat(pk.dns ? ['dns'] : pk.http ? ['http'].concat(httpSub(pk.http)) : pk.tls ? ['tls'].concat(certProtos(pk)) : pk.icmp || (pk.tcp && pk.tcp.len) ? ['data'] : []);
  const formItems = h => h && h.ctype === 'application/x-www-form-urlencoded' && h.body ? h.body.split('&').map(kv => { const i = kv.indexOf('='); const dec = x => { try { return decodeURIComponent(x.replace(/\+/g, ' ')); } catch (e) { return x; } }; return [dec(i < 0 ? kv : kv.slice(0, i)), dec(i < 0 ? '' : kv.slice(i + 1))]; }) : [];
  const hsAll = pk => (pk.tls || []).filter(r => r.hs).map(r => r.hs);
  const certsOf = pk => hsAll(pk).filter(h => h.t === 11).flatMap(h => h.certs);
  const rdnVals = (c, s) => c.rdn(s).map(x => x[1]);
  /* campos do Wireshark (subconjunto): tipo + leitura a partir do pacote */
  const FIELDS = {
    'frame.number': ['n', p => p.no], 'frame.len': ['n', p => p.b.length], 'frame.time_relative': ['t', p => s9(p.rel)],
    'frame.time': ['s', p => wsTime(p.us)], 'frame.time_epoch': ['t', p => s9(p.us)], 'frame.protocols': ['s', p => protos(p).join(':')],
    'eth.src': ['m', p => p.eth.src], 'eth.dst': ['m', p => p.eth.dst], 'eth.addr': ['m', p => [p.eth.dst, p.eth.src]], 'eth.type': ['h4', p => p.eth.type],
    'arp.opcode': ['n', p => p.arp && p.arp.op], 'arp.src.proto_ipv4': ['i', p => p.arp && p.arp.spa], 'arp.dst.proto_ipv4': ['i', p => p.arp && p.arp.tpa], 'arp.src.hw_mac': ['m', p => p.arp && p.arp.sha],
    'ip.src': ['i', p => p.ip && p.ip.src], 'ip.dst': ['i', p => p.ip && p.ip.dst], 'ip.addr': ['i', p => p.ip && [p.ip.src, p.ip.dst]], 'ip.ttl': ['n', p => p.ip && p.ip.ttl],
    'ip.id': ['h4', p => p.ip && p.ip.id], 'ip.proto': ['n', p => p.ip && p.ip.proto], 'ip.len': ['n', p => p.ip && p.ip.len], 'ip.flags.df': ['b', p => p.ip && (p.ip.df ? 1 : 0)],
    'tcp.srcport': ['n', p => p.tcp && p.tcp.sp], 'tcp.dstport': ['n', p => p.tcp && p.tcp.dp], 'tcp.port': ['n', p => p.tcp && [p.tcp.sp, p.tcp.dp]],
    'tcp.stream': ['n', p => p.tcp && curA(p).stream], 'tcp.seq': ['n', p => p.tcp && p.tcp.rseq], 'tcp.ack': ['n', p => p.tcp && ((p.tcp.fl & FL.A) ? p.tcp.rack : 0)],
    'tcp.seq_raw': ['n', p => p.tcp && p.tcp.seq], 'tcp.ack_raw': ['n', p => p.tcp && p.tcp.ack], 'tcp.len': ['n', p => p.tcp && p.tcp.len],
    'tcp.flags': ['h4', p => p.tcp && p.tcp.fl], 'tcp.flags.syn': ['b', p => p.tcp && (p.tcp.fl & FL.S ? 1 : 0)], 'tcp.flags.ack': ['b', p => p.tcp && (p.tcp.fl & FL.A ? 1 : 0)],
    'tcp.flags.fin': ['b', p => p.tcp && (p.tcp.fl & FL.F ? 1 : 0)], 'tcp.flags.reset': ['b', p => p.tcp && (p.tcp.fl & FL.R ? 1 : 0)], 'tcp.flags.push': ['b', p => p.tcp && (p.tcp.fl & FL.P ? 1 : 0)],
    'tcp.flags.str': ['s', p => p.tcp && ['F', 'S', 'R', 'P', 'A', 'U', 'E', 'C', 'N', 'R', 'R', 'R'].map((c, k) => (p.tcp.fl & (1 << k)) ? c : '·').reverse().join('')],
    'tcp.window_size_value': ['n', p => p.tcp && p.tcp.win], 'tcp.window_size': ['n', p => p.tcp && winCalc(p)],
    'udp.srcport': ['n', p => p.udp && p.udp.sp], 'udp.dstport': ['n', p => p.udp && p.udp.dp], 'udp.port': ['n', p => p.udp && [p.udp.sp, p.udp.dp]], 'udp.length': ['n', p => p.udp && p.udp.len],
    'icmp.type': ['n', p => p.icmp && p.icmp.type], 'icmp.code': ['n', p => p.icmp && 0], 'icmp.seq': ['n', p => p.icmp && p.icmp.seq],
    'dns.id': ['h4', p => p.dns && p.dns.id], 'dns.qry.name': ['s', p => p.dns && p.dns.q], 'dns.a': ['i', p => p.dns && p.dns.a.length ? p.dns.a : undefined], 'dns.flags.response': ['b', p => p.dns && (p.dns.resp ? 1 : 0)],
    'http.request': ['b', p => p.http && p.http.req ? 1 : undefined], 'http.response': ['b', p => p.http && p.http.resp ? 1 : undefined],
    'http.request.method': ['s', p => p.http && p.http.method], 'http.request.uri': ['s', p => p.http && p.http.uri], 'http.request.version': ['s', p => p.http && p.http.req ? p.http.ver : undefined],
    'http.request.full_uri': ['s', p => p.http && p.http.req ? 'http://' + (p.http.get('host') || p.ip.dst) + p.http.uri : undefined],
    'http.host': ['s', p => p.http && p.http.get('host')], 'http.user_agent': ['s', p => p.http && p.http.get('user-agent')], 'http.cookie': ['s', p => p.http && p.http.get('cookie')],
    'http.set_cookie': ['s', p => p.http && p.http.get('set-cookie')], 'http.authorization': ['s', p => p.http && p.http.get('authorization')], 'http.location': ['s', p => p.http && p.http.get('location')],
    'http.server': ['s', p => p.http && p.http.get('server')], 'http.content_type': ['s', p => p.http && p.http.get('content-type')],
    'http.response.code': ['n', p => p.http && p.http.code], 'http.response.phrase': ['s', p => p.http && p.http.phrase], 'http.file_data': ['s', p => p.http && p.http.raw.length ? p.http.raw.map(h2).join('') : undefined],
    'urlencoded-form.key': ['s', p => { const f = formItems(p.http); return f.length ? f.map(x => x[0]) : undefined; }],
    'urlencoded-form.value': ['s', p => { const f = formItems(p.http); return f.length ? f.map(x => x[1]) : undefined; }],
    /* no TLS 1.3 o tipo dos registros de dados vira "opaque_type" */
    'tls.record.content_type': ['n', p => { const v = p.tls && p.tls.filter(r => !(r.ct === 23 && r.lv === 0x0304)).map(r => r.ct); return v && v.length ? v : undefined; }],
    'tls.record.opaque_type': ['n', p => { const v = p.tls && p.tls.filter(r => r.ct === 23 && r.lv === 0x0304).map(r => r.ct); return v && v.length ? v : undefined; }],
    'tls.record.version': ['h4', p => p.tls && p.tls.map(r => r.ver)],
    'tls.handshake': ['s', p => { const v = p.tls && p.tls.filter(r => r.ct === 22).map(() => '1'); return v && v.length ? v : undefined; }],
    'tls.handshake.type': ['n', p => { const h = hsAll(p); return h.length ? h.map(x => x.t) : undefined; }],
    'tls.handshake.version': ['h4', p => { const h = hsAll(p).filter(x => x.t <= 2); return h.length ? h.map(() => 0x0303) : undefined; }],
    'tls.handshake.extensions_server_name': ['s', p => { const h = hsAll(p).filter(x => x.sni); return h.length ? h.map(x => x.sni) : undefined; }],
    'tls.handshake.extensions.supported_version': ['h4', p => { const h = hsAll(p).filter(x => x.t <= 2); return h.length ? h.flatMap(x => x.t === 1 ? [0x0304, 0x0303] : x.sv ? [x.sv] : []) : undefined; }],
    'tls.handshake.ciphersuite': ['h4', p => { const h = hsAll(p).filter(x => x.t <= 2); return h.length ? h.flatMap(x => x.t === 1 ? x.suites : [x.cs]) : undefined; }],
    'tls.handshake.certificate': ['x', p => { const d = p.tls ? derCerts(p) : []; return d.length ? d.map(x => x.map(h2).join('')) : undefined; }],
    'tls.app_data': ['x', p => { const v = p.tls ? tlsRecords(p).filter(r => r.ct === 23).map(r => r.body.map(h2).join('')) : []; return v.length ? v : undefined; }],
    'x509sat.uTF8String': ['s', p => { const c = certsOf(p); return c.length ? c.flatMap(x => rdnVals(x, x.issuer).filter((v, k) => x.rdn(x.issuer)[k][0] !== 'C').concat(rdnVals(x, x.subject).filter((v, k) => x.rdn(x.subject)[k][0] !== 'C'))) : undefined; }],
    'x509ce.dNSName': ['s', p => { const c = certsOf(p).filter(x => x.san); return c.length ? c.map(x => x.san.replace(/^DNS:/, '')) : undefined; }],
    'x509af.serialNumber': ['x', p => { const c = p.tls ? x509Of(p) : []; return c.length ? c.map(x => x.serial) : undefined; }],
    '_ws.col.Protocol': ['s', p => proto(p)], '_ws.col.Info': ['s', p => info(p).replace(/\s+$/, '')], '_ws.col.Source': ['s', p => addrs(p)[0]], '_ws.col.Destination': ['s', p => addrs(p)[1]]
  };
  const PROTOS = { frame: p => true, eth: p => true, arp: p => !!p.arp, ip: p => !!p.ip, tcp: p => !!p.tcp, udp: p => !!p.udp, icmp: p => !!p.icmp, dns: p => !!p.dns, http: p => !!p.http, tls: p => !!p.tls, data: p => !!(p.icmp || (p.tcp && p.tcp.len && !p.http && !p.tls)), json: p => !!(p.http && p.http.raw.length && p.http.ctype === 'application/json'), 'data-text-lines': p => !!(p.http && p.http.raw.length && /^text\//.test(p.http.ctype)), 'urlencoded-form': p => formItems(p.http).length > 0,
    /* no tshark 4.2 com -Y, os protocolos do certificado não ficam testáveis por presença (só os campos) */
    x509sat: p => false, x509ce: p => false, x509af: p => false };
  /* bytes de cada protocolo, para "http contains ..." */
  const PBYTES = { frame: p => p.b, eth: p => p.b, arp: p => p.b.slice(14), ip: p => p.b.slice(14), tcp: p => p.b.slice(34), udp: p => p.b.slice(34), icmp: p => p.b.slice(34), dns: p => p.pl, http: p => p.pl, tls: p => p.pl, data: p => p.icmp ? p.b.slice(58) : p.pl };
  ['http.request.line', 'http.response.line'].forEach(k => { FIELDS[k] = ['s', p => p.http && !!p.http.req === (k === 'http.request.line') && p.http.hd.length ? p.http.hd.map(x => x[2] + '\r\n') : undefined]; });
  const fieldVals = (p, name) => { const v = FIELDS[name][1](p); return v == null ? [] : [].concat(v).filter(x => x != null); };
  const fmtField = (type, v) => type === 'h4' ? hx(v, 4) : type === 'h' ? hx(v, 2) : type === 'b' ? (v ? 'True' : 'False') : String(v).replace(/\\/g, '\\\\').replace(/\r/g, '\\r').replace(/\n/g, '\\n').replace(/\t/g, '\\t');
  class DfErr extends Error {}
  function dfCompile(src) {
    const T = []; const re = /\s*("(?:[^"\\]|\\.)*"|&&|\|\||==|!=|>=|<=|~=|[(){}<>!=,]|[A-Za-z0-9_.:\/-]+|\S)/y;
    let m;
    while (re.lastIndex < src.length && (m = re.exec(src))) { if (m[1] === undefined) break; T.push({ v: m[1], at: m.index + m[0].length - m[1].length }); }
    let i = 0;
    const bad = (tok, msg) => { const at = tok ? tok.at : src.length; throw new DfErr(msg + '\n    ' + src + '\n    ' + ' '.repeat(at) + '^' + '~'.repeat(Math.max(0, (tok ? tok.v.length : 1) - 1))); };
    const peek = () => T[i] && T[i].v, next = () => T[i++];
    const OR = () => { let a = AND(); while (/^(or|\|\|)$/.test(peek() || '')) { next(); const b = AND(), x = a; a = p => x(p) || b(p); } return a; };
    const AND = () => { let a = NOT(); while (/^(and|&&)$/.test(peek() || '')) { next(); const b = NOT(), x = a; a = p => x(p) && b(p); } return a; };
    const NOT = () => { if (/^(not|!)$/.test(peek() || '')) { next(); const a = NOT(); return p => !a(p); } return PRIM(); };
    const OPS = { '==': 'eq', eq: 'eq', '!=': 'ne', ne: 'ne', '>': 'gt', gt: 'gt', '<': 'lt', lt: 'lt', '>=': 'ge', ge: 'ge', '<=': 'le', le: 'le', contains: 'contains', matches: 'matches', in: 'in', '~=': 'ane' };
    const conv = (type, tok) => {
      let s = tok.v;
      if (/^"/.test(s)) s = s.slice(1, -1).replace(/\\(.)/g, '$1');
      if (type === 'n' || type === 'h4' || type === 'h' || type === 't') { const n = /^0x[0-9a-f]+$/i.test(s) ? parseInt(s, 16) : /^-?\d+(\.\d+)?$/.test(s) ? Number(s) : NaN; if (isNaN(n)) bad(tok, `"${s}" is not a valid number.`); return n; }
      if (type === 'b') { if (/^(1|true|True)$/.test(s)) return 1; if (/^(0|false|False)$/.test(s)) return 0; bad(tok, `"${s}" is not a valid boolean.`); }
      if (type === 'i') { const mm = /^(\d+\.\d+\.\d+\.\d+)(?:\/(\d+))?$/.exec(s); if (!mm) bad(tok, `"${s}" is not a valid hostname or IPv4 address.`); return { ip: mm[1], bits: mm[2] != null ? +mm[2] : 32 }; }
      if (type === 'm') { if (!/^([0-9a-f]{2}[:-]){5}[0-9a-f]{2}$/i.test(s)) bad(tok, `"${s}" is not a valid Ethernet address.`); return s.toLowerCase().replace(/-/g, ':'); }
      return s;
    };
    const ipNum = a => a.split('.').reduce((x, o) => (x * 256) + +o, 0);
    const cmp = (type, op, v, lit) => {
      if (type === 'i') { const mask = lit.bits ? Math.pow(2, 32) - Math.pow(2, 32 - lit.bits) : 0; const a = ipNum(v), b = ipNum(lit.ip); const am = Math.floor(a / Math.pow(2, 32 - lit.bits)), bm = Math.floor(b / Math.pow(2, 32 - lit.bits)); void mask; if (op === 'eq') return am === bm; if (op === 'ne' || op === 'ane') return am !== bm; return op === 'gt' ? a > b : op === 'lt' ? a < b : op === 'ge' ? a >= b : a <= b; }
      if (type === 'x' && op === 'contains') return String(v).includes(utf8(lit).map(h2).join(''));
      if (type === 's' || type === 'm') { if (op === 'contains') return String(v).includes(lit); if (op === 'matches') { try { return new RegExp(lit, 'i').test(v); } catch (e) { return false; } } }
      const x = (type === 's' || type === 'm') ? String(v) : Number(v);
      return op === 'eq' ? x === lit : op === 'ne' || op === 'ane' ? x !== lit : op === 'gt' ? x > lit : op === 'lt' ? x < lit : op === 'ge' ? x >= lit : x <= lit;
    };
    const PRIM = () => {
      const tok = next();
      if (!tok) bad(null, 'Unexpected end of filter expression.');
      if (tok.v === '(') { const a = OR(); if (peek() !== ')') bad(T[i], T[i] ? `"${T[i].v}" was unexpected in this context.` : 'Missing closing parenthesis.'); next(); return a; }
      const name = tok.v;
      if (!FIELDS[name] && !PROTOS[name]) {
        if (/^[A-Za-z_][\w.-]*$/.test(name)) bad(tok, `"${name}" is not a valid protocol or protocol field.`);
        bad(tok, `"${name}" was unexpected in this context.`);
      }
      const opTok = T[i];
      const op = opTok && OPS[opTok.v];
      if (!op) {
        if (opTok && opTok.v === '=') bad(opTok, '"=" was unexpected in this context.');
        if (PROTOS[name] && !FIELDS[name]) return PROTOS[name];
        return p => fieldVals(p, name).length > 0;
      }
      if (!FIELDS[name] && PBYTES[name] && (op === 'contains' || op === 'matches')) {
        next(); const lt = next();
        if (!lt) bad(null, 'Unexpected end of filter expression.');
        const lit = /^"/.test(lt.v) ? lt.v.slice(1, -1).replace(/\\(.)/g, '$1') : lt.v;
        const txt = p => String.fromCharCode.apply(null, PBYTES[name](p) || []);
        const want = String.fromCharCode.apply(null, utf8(lit));
        return p => { if (!PROTOS[name](p)) return false; const t = txt(p); if (op === 'contains') return t.includes(want); try { return new RegExp(lit, 'i').test(t); } catch (e) { return false; } };
      }
      if (!FIELDS[name]) bad(tok, `"${name}" is a protocol, not a field; it can only be tested for presence.`);
      next();
      const type = FIELDS[name][0];
      if (op === 'in') {
        if (peek() !== '{') bad(T[i], 'Missing "{" after "in".');
        next(); const lits = [];
        /* no 4.2 os itens do conjunto vão separados por vírgula; "a..b" é faixa */
        while (peek() && peek() !== '}') {
          if (lits.length) { if (peek() !== ',') bad(T[i], `"${peek()}" was unexpected in this context.`); next(); }
          const it = next();
          if (!it) break;
          const r = /^(.+)\.\.(.+)$/.exec(it.v);
          if (r && /^[nht]/.test(type)) lits.push({ lo: conv(type, { v: r[1], at: it.at }), hi: conv(type, { v: r[2], at: it.at }) });
          else lits.push(conv(type, it));
        }
        if (peek() !== '}') bad(null, 'Unexpected end of filter expression.');
        next();
        return p => fieldVals(p, name).some(v => lits.some(l => l && l.lo != null ? Number(v) >= l.lo && Number(v) <= l.hi : cmp(type, 'eq', v, l)));
      }
      const lt = next();
      if (!lt || /^(and|or|&&|\|\||\)|not|!)$/.test(lt.v)) bad(lt, lt ? `"${lt.v}" was unexpected in this context.` : 'Unexpected end of filter expression.');
      if ((op === 'contains' || op === 'matches') && !/^[smx]$/.test(type)) bad(opTok, `${name} (type=${type === 'i' ? 'IPv4 address' : 'Unsigned integer'}) cannot participate in '${opTok.v}' comparison.`);
      const lit = conv(type, lt);
      if (op === 'ne') return p => !fieldVals(p, name).some(v => cmp(type, 'eq', v, lit));
      return p => fieldVals(p, name).some(v => cmp(type, op, v, lit));
    };
    if (!T.length) return () => true;
    const f = OR();
    if (i < T.length) bad(T[i], `"${T[i].v}" was unexpected in this context.`);
    return f;
  }

  /* ---------- análise da captura (o que o tshark calcula numa passada só) ----------
     Para cada pacote: tempos, índice de stream TCP/UDP, completude da conversa TCP, "ACK do quadro N",
     RTT, iRTT, bytes em trânsito, pares DNS e HTTP. Tudo olha só para trás, como o tshark com -r
     (ele não volta para preencher "resposta no quadro N" no pedido). */
  const ANA = new WeakMap();
  const gtSeq = (a, b) => ((a - b) | 0) > 0;
  function anaOf(pkts) {
    let m = ANA.get(pkts);
    if (m) return m;
    m = new Map(); ANA.set(pkts, m);
    const tcpS = {}, udpS = {}, dnsQ = [];
    let nTcp = 0, nUdp = 0;
    pkts.forEach((pk, i) => {
      const a = { prevUs: i ? pkts[i - 1].us : pk.us };
      m.set(pk, a);
      if (pk.tcp) {
        const t = pk.tcp, fl = t.fl, me = pk.ip.src + ':' + t.sp, you = pk.ip.dst + ':' + t.dp;
        const S = tcpS[t.key] || (tcpS[t.key] = { n: nTcp++, comp: 0, first: pk.us, prev: pk.us, ual: {}, lastAck: {}, maxSeq: {}, push: {}, syn: null, irtt: null, noWs: false, ws: {}, fin: {}, hreq: [], hresp: [] });
        a.stream = S.n; a.comp = S.comp;
        if (fl & FL.S) S.comp |= (fl & FL.A) ? 2 : 1;
        else if ((fl & FL.A) && (S.comp & 2)) S.comp |= 4;
        if (t.len > 0) S.comp |= 8;
        if (fl & FL.F) S.comp |= 16;
        if (fl & FL.R) S.comp |= 32;
        a.tFirst = pk.us - S.first; a.tPrev = pk.us - S.prev; S.prev = pk.us;
        /* escala da janela: só vale se os dois SYN tiverem a opção */
        if (fl & FL.S) { const w = t.opts.find(x => x[0] === 'wscale'); if (w) S.ws[me] = w[1]; else S.noWs = true; }
        a.wsf = (fl & FL.S) ? null : S.noWs ? -2 : (S.ws[me] != null && S.ws[you] != null) ? (1 << S.ws[me]) : -1;
        /* ACK de qual segmento (lista de segmentos ainda não confirmados do outro lado) */
        if (fl & FL.A) {
          const L = S.ual[you] || [];
          for (let k = 0; k < L.length;) {
            const u = L[k];
            if (t.ack === u.nxt) { a.ackFrame = u.no; a.rtt = pk.us - u.us; L.splice(k, 1); continue; }
            if (gtSeq(t.ack, u.seq) && !gtSeq(t.ack, u.nxt)) { u.seq = t.ack; k++; continue; }
            if (gtSeq(u.nxt, t.ack)) { k++; continue; }
            L.splice(k, 1);
          }
          S.lastAck[me] = t.ack;
        }
        if ((fl & FL.S) && !(fl & FL.A)) S.syn = pk.us;
        else if ((fl & FL.A) && !(fl & FL.S) && S.syn != null && S.irtt == null) S.irtt = pk.us - S.syn;
        a.irtt = S.irtt;
        const nxt = (t.seq + t.len + ((fl & FL.S) ? 1 : 0) + ((fl & FL.F) ? 1 : 0)) >>> 0;
        if (S.maxSeq[me] == null || gtSeq(nxt, S.maxSeq[me])) S.maxSeq[me] = nxt;
        if (t.len > 0 || (fl & (FL.S | FL.F))) (S.ual[me] = S.ual[me] || []).push({ seq: t.seq, nxt, no: pk.no, us: pk.us });
        if (t.len > 0 && S.lastAck[you] != null) { const f = (S.maxSeq[me] - S.lastAck[you]) | 0; if (f > 0) a.bif = f; }
        if (t.len > 0) S.push[me] = (S.push[me] || 0) + t.len;
        if ((fl & FL.P) && S.push[me]) { a.psh = S.push[me]; S.push[me] = 0; }
        if (fl & FL.F) { a.fin = S.fin[you] ? 'undergoes' : 'initiates'; S.fin[me] = true; }
        if (pk.http) {
          const h = pk.http;
          if (h.req) { a.http = { n: S.hreq.length + 1, prevReq: S.hreq.length ? S.hreq[S.hreq.length - 1].no : null }; S.hreq.push({ no: pk.no, us: pk.us, uri: 'http://' + (h.get('host') || pk.ip.dst) + h.uri }); }
          else {
            const n = S.hresp.length + 1, rq = S.hreq[n - 1];
            a.http = { n, prevReq: n > 1 && S.hreq[n - 2] ? S.hreq[n - 2].no : null, prevResp: S.hresp.length ? S.hresp[S.hresp.length - 1].no : null, req: rq ? rq.no : null, since: rq ? pk.us - rq.us : null, uri: rq ? rq.uri : null };
            S.hresp.push({ no: pk.no });
          }
        }
      } else if (pk.udp) {
        const key = [pk.ip.src + ':' + pk.udp.sp, pk.ip.dst + ':' + pk.udp.dp].sort().join('|');
        const S = udpS[key] || (udpS[key] = { n: nUdp++, first: pk.us, prev: pk.us });
        a.stream = S.n; a.tFirst = pk.us - S.first; a.tPrev = pk.us - S.prev; S.prev = pk.us;
        if (pk.dns && !pk.dns.resp) dnsQ.push({ id: pk.dns.id, key, no: pk.no, us: pk.us });
        else if (pk.dns) { const q = dnsQ.slice().reverse().find(x => x.id === pk.dns.id && x.key === key); if (q) { a.dnsReq = q.no; a.dnsTime = pk.us - q.us; } }
      }
    });
    return m;
  }

  /* ---------- MD5 (impressão JA3 do TLS) ---------- */
  function md5hex(str) {
    const b = utf8(str), L = b.length * 8;
    b.push(0x80); while (b.length % 64 !== 56) b.push(0);
    for (let i = 0; i < 8; i++) b.push(i < 4 ? (L >>> (i * 8)) & 255 : 0);
    const K = [], R = [7, 12, 17, 22, 5, 9, 14, 20, 4, 11, 16, 23, 6, 10, 15, 21];
    for (let i = 0; i < 64; i++) K[i] = (Math.abs(Math.sin(i + 1)) * 4294967296) | 0;
    let h0 = 0x67452301, h1 = 0xefcdab89, h2v = 0x98badcfe, h3 = 0x10325476;
    for (let o = 0; o < b.length; o += 64) {
      const w = []; for (let i = 0; i < 16; i++) w[i] = b[o + i * 4] | (b[o + i * 4 + 1] << 8) | (b[o + i * 4 + 2] << 16) | (b[o + i * 4 + 3] << 24);
      let A = h0, B = h1, C = h2v, D = h3;
      for (let i = 0; i < 64; i++) {
        let F, g;
        if (i < 16) { F = (B & C) | (~B & D); g = i; } else if (i < 32) { F = (D & B) | (~D & C); g = (5 * i + 1) % 16; } else if (i < 48) { F = B ^ C ^ D; g = (3 * i + 5) % 16; } else { F = C ^ (B | ~D); g = (7 * i) % 16; }
        const s = R[(i >> 4) * 4 + (i % 4)], x = (A + F + K[i] + w[g]) | 0;
        A = D; D = C; C = B; B = (B + ((x << s) | (x >>> (32 - s)))) | 0;
      }
      h0 = (h0 + A) | 0; h1 = (h1 + B) | 0; h2v = (h2v + C) | 0; h3 = (h3 + D) | 0;
    }
    return [h0, h1, h2v, h3].map(v => [0, 8, 16, 24].map(s => h2((v >>> s) & 255)).join('')).join('');
  }
  const sha256hex = s => sha256b(utf8(s)).map(h2).join('');

  /* ---------- DER (certificados X.509) ---------- */
  function der(b, o) {
    const tag = b[o]; let len = b[o + 1], h = 2;
    if (len & 0x80) { const n = len & 0x7f; len = 0; for (let k = 0; k < n; k++) len = len * 256 + b[o + 2 + k]; h = 2 + n; }
    return { tag, s: o + h, e: o + h + len, len, o };
  }
  const derKids = (b, x) => { const out = []; for (let o = x.s; o < x.e;) { const c = der(b, o); out.push(c); o = c.e; } return out; };
  const derOid = (b, x) => { const v = b.slice(x.s, x.e), out = [Math.floor(v[0] / 40), v[0] % 40]; let n = 0; for (let k = 1; k < v.length; k++) { n = n * 128 + (v[k] & 127); if (!(v[k] & 128)) { out.push(n); n = 0; } } return out.join('.'); };
  const derStr = (b, x) => { try { return decodeURIComponent(b.slice(x.s, x.e).map(c => '%' + h2(c)).join('')); } catch (e) { return String.fromCharCode.apply(null, b.slice(x.s, x.e)); } };
  const derHex = (b, x) => b.slice(x.s, x.e).map(h2).join('');
  const OIDN = {
    '1.2.840.10045.4.3.2': 'ecdsa-with-SHA256', '1.2.840.10045.4.3.3': 'ecdsa-with-SHA384', '1.2.840.10045.2.1': 'id-ecPublicKey', '1.2.840.10045.3.1.7': 'secp256r1', '1.3.132.0.34': 'secp384r1',
    '1.2.840.113549.1.1.1': 'rsaEncryption', '1.2.840.113549.1.1.11': 'sha256WithRSAEncryption',
    '2.5.4.6': 'id-at-countryName', '2.5.4.10': 'id-at-organizationName', '2.5.4.11': 'id-at-organizationalUnitName', '2.5.4.3': 'id-at-commonName', '2.5.4.7': 'id-at-localityName', '2.5.4.8': 'id-at-stateOrProvinceName',
    '2.5.29.19': 'id-ce-basicConstraints', '2.5.29.15': 'id-ce-keyUsage', '2.5.29.37': 'id-ce-extKeyUsage', '2.5.29.14': 'id-ce-subjectKeyIdentifier', '2.5.29.35': 'id-ce-authorityKeyIdentifier', '2.5.29.17': 'id-ce-subjectAltName',
    '1.3.6.1.5.5.7.3.1': 'id-kp-serverAuth', '1.3.6.1.5.5.7.3.2': 'id-kp-clientAuth'
  };
  const oidN = o => OIDN[o] || o;
  /* lê o certificado: o que a árvore do Wireshark mostra e o que vira campo (-e) */
  function x509(b) {
    const top = der(b, 0), [tbs, sigAlg, sigVal] = derKids(b, top), T = derKids(b, tbs);
    let k = 0;
    const ver = T[0].tag === 0xa0 ? derKids(b, T[k++])[0] : null;
    const serial = T[k++], sig = T[k++], issuer = T[k++], validity = T[k++], subject = T[k++], spki = T[k++];
    const exts = T[k] && T[k].tag === 0xa3 ? derKids(b, derKids(b, T[k])[0]) : [];
    const name = x => derKids(b, x).map(set => derKids(b, set).map(atv => { const [oid, val] = derKids(b, atv); return { oid: derOid(b, oid), val: derStr(b, val), tag: val.tag }; }));
    return { b, ver: ver ? b[ver.s] : 0, serial: derHex(b, serial), sigOid: derOid(b, derKids(b, sig)[0]), issuer: name(issuer), subject: name(subject), validity: derKids(b, validity).map(x => ({ tag: x.tag, s: String.fromCharCode.apply(null, b.slice(x.s, x.e)) })), spki: derKids(b, spki), exts, sigAlg: derOid(b, derKids(b, sigAlg)[0]), sigVal };
  }
  const rdnTxt = rdn => rdn.map(x => `${oidN(x.oid)}=${x.val}`).join('+');
  const nameTxt = nm => nm.slice().reverse().map(rdnTxt).join(',');

  /* rótulo do Wireshark: no máximo 239 caracteres, com " [truncated]" quando corta */
  const lab = (name, val) => {
    const s = name == null ? val : name + ': ' + val;
    if (s.length < 240) return s;
    return (name == null ? ' [truncated]' + val : name + ' [truncated]: ' + val).slice(0, 239);
  };
  /* duração em texto: 300 → "5 minutes", 3661 → "1 hour, 1 minute, 1 second" */
  const durTxt = v => { const u = [[86400, 'day'], [3600, 'hour'], [60, 'minute'], [1, 'second']], o = []; u.forEach(([n, w]) => { const q = Math.floor(v / n); v %= n; if (q) o.push(q + ' ' + w + (q > 1 ? 's' : '')); }); return o.join(', ') || '0 seconds'; };
  const macName = m => m === 'ff:ff:ff:ff:ff:ff' ? 'Broadcast' : m === '00:00:00:00:00:00' ? '00:00:00_00:00:00' : m;
  const macFull = m => `${macName(m)} (${m})`;
  /* hexadecimal do -x, também usado dentro da árvore para "Data (N bytes)" */
  const expert = (add, d, sev, grp, msg) => { add(d, `[Expert Info (${sev}/${grp}): ${msg}]`); add(d + 1, `[${msg}]`); add(d + 1, `[Severity level: ${sev}]`); add(d + 1, `[Group: ${grp}]`); };
  const dataBlock = (L, add, d, bytes) => { add(d, `Data (${bytes.length} bytes)`); L.push(''); wsHex(bytes).split('\n').forEach(l => L.push(l)); add(d + 1, lab('Data', bytes.map(h2).join(''))); add(d + 1, `[Length: ${bytes.length}]`); };
  const COMPN = { 1: 'Incomplete, SYN_SENT', 3: 'Incomplete, CLIENT_ESTABLISHED', 7: 'Incomplete, ESTABLISHED', 15: 'Incomplete, DATA', 31: 'Complete, WITH_DATA', 47: 'Complete, WITH_DATA', 63: 'Complete, WITH_DATA', 23: 'Complete, NO_DATA', 39: 'Complete, NO_DATA', 55: 'Complete, NO_DATA' };
  const SIGALG = { 0x0403: 'ecdsa_secp256r1_sha256', 0x0503: 'ecdsa_secp384r1_sha384', 0x0603: 'ecdsa_secp521r1_sha512', 0x0804: 'rsa_pss_rsae_sha256', 0x0805: 'rsa_pss_rsae_sha384', 0x0806: 'rsa_pss_rsae_sha512', 0x0401: 'rsa_pkcs1_sha256', 0x0501: 'rsa_pkcs1_sha384', 0x0601: 'rsa_pkcs1_sha512', 0x0807: 'ed25519' };
  const SIGH = { 1: 'MD5', 2: 'SHA1', 3: 'SHA224', 4: 'SHA256', 5: 'SHA384', 6: 'SHA512' }, SIGS = { 1: 'RSA', 2: 'DSA', 3: 'ECDSA', 4: 'SM2' };
  const GROUPS = { 0x1d: 'x25519', 0x17: 'secp256r1', 0x18: 'secp384r1', 0x19: 'secp521r1', 0x1e: 'x448' };
  const EXTN = { 0: 'server_name', 11: 'ec_point_formats', 10: 'supported_groups', 16: 'application_layer_protocol_negotiation', 13: 'signature_algorithms', 43: 'supported_versions', 45: 'psk_key_exchange_modes', 51: 'key_share', 0xff01: 'renegotiation_info', 23: 'extended_master_secret' };
  /* registros TLS lidos dos bytes da carga TCP */
  function tlsRecords(pk) {
    const b = pk.pl, out = [];
    for (let o = 0, k = 0; o + 5 <= b.length; k++) { const len = rd16(b, o + 3); out.push({ ct: b[o], ver: rd16(b, o + 1), body: b.slice(o + 5, o + 5 + len), info: pk.tls[k] }); o += 5 + len; }
    return out;
  }
  /* ClientHello/ServerHello dissecados: suites, extensões (tipo, bytes) */
  function hello(body) {
    const t = body[0], h = body.slice(4);
    let o = 2 + 32;
    const sid = h.slice(o + 1, o + 1 + h[o]); o += 1 + h[o];
    const r = { t, ver: rd16(h, 0), rand: h.slice(2, 34), sid };
    if (t === 1) { const n = rd16(h, o); r.suites = []; for (let k = 0; k < n; k += 2) r.suites.push(rd16(h, o + 2 + k)); o += 2 + n; r.comp = h.slice(o + 1, o + 1 + h[o]); o += 1 + h[o]; }
    else { r.cs = rd16(h, o); o += 2; r.comp = [h[o]]; o += 1; }
    r.extLen = rd16(h, o); o += 2;
    r.exts = []; const end = o + r.extLen;
    while (o + 4 <= end) { const ty = rd16(h, o), len = rd16(h, o + 2); r.exts.push({ ty, d: h.slice(o + 4, o + 4 + len) }); o += 4 + len; }
    return r;
  }
  const extData = (r, ty) => (r.exts.find(e => e.ty === ty) || {}).d;
  function ja(r) {
    const hx4 = v => v.toString(16).padStart(4, '0');
    if (r.t === 1) {
      const sv = extData(r, 43), sni = extData(r, 0), alpn = extData(r, 16), sa = extData(r, 13), gr = extData(r, 10), pf = extData(r, 11);
      const vers = []; if (sv) for (let k = 1; k < sv.length; k += 2) vers.push(rd16(sv, k));
      const top = vers.length ? Math.max(...vers) : r.ver, vs = { 0x0304: '13', 0x0303: '12', 0x0302: '11', 0x0301: '10' }[top] || '00';
      const a1 = alpn ? String.fromCharCode.apply(null, alpn.slice(3, 3 + alpn[2])) : '';
      const head = 't' + vs + (sni ? 'd' : 'i') + String(Math.min(99, r.suites.length)).padStart(2, '0') + String(Math.min(99, r.exts.length)).padStart(2, '0') + (a1 ? a1[0] + a1[a1.length - 1] : '00');
      const cs = r.suites.map(hx4).sort().join(','), ex = r.exts.map(e => e.ty).filter(t => t !== 0 && t !== 16).map(hx4).sort().join(',');
      const sigs = []; if (sa) for (let k = 2; k < sa.length; k += 2) sigs.push(hx4(rd16(sa, k)));
      const c2 = ex + '_' + sigs.join(',');
      const groups = []; if (gr) for (let k = 2; k < gr.length; k += 2) groups.push(rd16(gr, k));
      const full = [r.ver, r.suites.join('-'), r.exts.map(e => e.ty).join('-'), groups.join('-'), pf ? Array.from(pf.slice(1)).join('-') : ''].join(',');
      return [['JA4', `${head}_${sha256hex(cs).slice(0, 12)}_${sha256hex(c2).slice(0, 12)}`], ['JA4_r', `${head}_${cs}_${c2}`], ['JA3 Fullstring', full], ['JA3', md5hex(full)]];
    }
    const full = [r.ver, r.cs, r.exts.map(e => e.ty).join('-')].join(',');
    return [['JA3S Fullstring', full], ['JA3S', md5hex(full)]];
  }
  /* certificados de um pacote (DER), para a árvore, os campos e o "Protocols in frame" */
  const derCerts = pk => tlsRecords(pk).filter(r => r.ct === 22 && r.info && r.info.hs && r.info.hs.t === 11).flatMap(r => r.info.hs.certs.map(c => c.der));
  const x509Of = pk => pk.x509 || (pk.x509 = derCerts(pk).map(x509));
  const certProtos = pk => x509Of(pk).flatMap(c => c.issuer.flat().concat(c.subject.flat()).map(() => 'x509sat').concat(['pkcs-1']).concat(c.exts.map(() => 'x509ce')));

  function certTree(add, d, c) {
    const b = c.b;
    add(d, 'signedCertificate');
    add(d + 1, `version: v${c.ver + 1} (${c.ver})`);
    add(d + 1, `serialNumber: 0x${c.serial}`);
    add(d + 1, `signature (${oidN(c.sigOid)})`); add(d + 2, `Algorithm Id: ${c.sigOid} (${oidN(c.sigOid)})`);
    const nameT = (label, nm) => {
      add(d + 1, `${label}: rdnSequence (0)`);
      add(d + 2, `rdnSequence: ${nm.length} item${nm.length === 1 ? '' : 's'} (${nameTxt(nm)})`);
      nm.forEach(rdn => {
        add(d + 3, `RDNSequence item: ${rdn.length} item${rdn.length === 1 ? '' : 's'} (${rdnTxt(rdn)})`);
        rdn.forEach(x => {
          add(d + 4, `RelativeDistinguishedName item (${oidN(x.oid)}=${x.val})`);
          add(d + 5, `Object Id: ${x.oid} (${oidN(x.oid)})`);
          if (x.oid === '2.5.4.6') add(d + 5, `CountryName: ${x.val}`);
          else { const ds = { 12: ['uTF8String', 4], 19: ['printableString', 1], 20: ['teletexString', 0] }[x.tag] || ['uTF8String', 4]; add(d + 5, `DirectoryString: ${ds[0]} (${ds[1]})`); add(d + 6, `${ds[0]}: ${x.val}`); }
        });
      });
    };
    nameT('issuer', c.issuer);
    add(d + 1, 'validity');
    const tv = v => { const s = v.s, y = v.tag === 23 ? (+s.slice(0, 2) < 50 ? '20' : '19') + s.slice(0, 2) : s.slice(0, 4), r = v.tag === 23 ? s.slice(2) : s.slice(4); return `${y}-${r.slice(0, 2)}-${r.slice(2, 4)} ${r.slice(4, 6)}:${r.slice(6, 8)}:${r.slice(8, 10)} (UTC)`; };
    ['notBefore', 'notAfter'].forEach((nm, k) => { const v = c.validity[k], ty = v.tag === 23 ? 'utcTime' : 'generalTime'; add(d + 2, `${nm}: ${ty} (${v.tag === 23 ? 0 : 1})`); add(d + 3, `${ty}: ${tv(v)}`); });
    nameT('subject', c.subject);
    add(d + 1, 'subjectPublicKeyInfo');
    const [alg, pub] = c.spki, ak = derKids(b, alg), aoid = derOid(b, ak[0]);
    add(d + 2, `algorithm (${oidN(aoid)})`); add(d + 3, `Algorithm Id: ${aoid} (${oidN(aoid)})`);
    if (ak[1] && ak[1].tag === 6) { const curve = derOid(b, ak[1]); add(d + 3, 'ECParameters: namedCurve (1)'); add(d + 4, `namedCurve: ${curve} (${oidN(curve)})`); }
    add(d + 2, `Padding: ${b[pub.s]}`); add(d + 2, lab('subjectPublicKey', b.slice(pub.s + 1, pub.e).map(h2).join('')));
    if (c.exts.length) {
      add(d + 1, `extensions: ${c.exts.length} item${c.exts.length === 1 ? '' : 's'}`);
      c.exts.forEach(e => {
        const ek = derKids(b, e), oid = derOid(b, ek[0]), crit = ek.length > 2 && ek[1].tag === 1 && b[ek[1].s] !== 0, val = ek[ek.length - 1], inner = der(b, val.s);
        add(d + 2, `Extension (${oidN(oid)})`); add(d + 3, `Extension Id: ${oid} (${oidN(oid)})`);
        if (crit) add(d + 3, 'critical: True');
        if (oid === '2.5.29.19') {
          const kids = derKids(b, inner);
          if (!kids.length) add(d + 3, 'BasicConstraintsSyntax [0 length]');
          else { add(d + 3, 'BasicConstraintsSyntax'); kids.forEach(x => { if (x.tag === 1) add(d + 4, `cA: ${b[x.s] ? 'True' : 'False'}`); else if (x.tag === 2) add(d + 4, `pathLenConstraint: ${b[x.s]}`); }); }
        } else if (oid === '2.5.29.15') {
          const bits = b.slice(inner.s + 1, inner.e), v0 = bits[0] || 0, v1 = bits[1] || 0;
          add(d + 3, `Padding: ${b[inner.s]}`); add(d + 3, `KeyUsage: ${bits.map(h2).join('')}`);
          ['digitalSignature', 'contentCommitment', 'keyEncipherment', 'dataEncipherment', 'keyAgreement', 'keyCertSign', 'cRLSign', 'encipherOnly'].forEach((nm, j) => { const s = '........'.split(''); s[j] = (v0 >> (7 - j)) & 1; add(d + 4, `${s.slice(0, 4).join('')} ${s.slice(4).join('')} = ${nm}: ${(v0 >> (7 - j)) & 1 ? 'True' : 'False'}`); });
          add(d + 4, `${(v1 >> 7) & 1}... .... = decipherOnly: ${(v1 >> 7) & 1 ? 'True' : 'False'}`);
        } else if (oid === '2.5.29.37') {
          const ids = derKids(b, inner); add(d + 3, `KeyPurposeIDs: ${ids.length} item${ids.length === 1 ? '' : 's'}`); ids.forEach(x => { const o = derOid(b, x); add(d + 4, `KeyPurposeId: ${o} (${oidN(o)})`); });
        } else if (oid === '2.5.29.14') add(d + 3, `SubjectKeyIdentifier: ${derHex(b, inner)}`);
        else if (oid === '2.5.29.35') { add(d + 3, 'AuthorityKeyIdentifier'); derKids(b, inner).forEach(x => { if (x.tag === 0x80) add(d + 4, `keyIdentifier: ${derHex(b, x)}`); }); }
        else if (oid === '2.5.29.17') {
          const gn = derKids(b, inner); add(d + 3, `GeneralNames: ${gn.length} item${gn.length === 1 ? '' : 's'}`);
          gn.forEach(x => { if (x.tag === 0x82) { add(d + 4, 'GeneralName: dNSName (2)'); add(d + 5, `dNSName: ${derStr(b, x)}`); } else if (x.tag === 0x87) { add(d + 4, 'GeneralName: iPAddress (7)'); add(d + 5, `iPAddress: ${b.slice(x.s, x.e).join('.')}`); } });
        }
      });
    }
    add(d, `algorithmIdentifier (${oidN(c.sigAlg)})`); add(d + 1, `Algorithm Id: ${c.sigAlg} (${oidN(c.sigAlg)})`);
    add(d, `Padding: ${b[c.sigVal.s]}`); add(d, lab('encrypted', b.slice(c.sigVal.s + 1, c.sigVal.e).map(h2).join('')));
  }

  function tlsTree(L, add, pk) {
    add(0, 'Transport Layer Security');
    tlsRecords(pk).forEach(rec => {
      const r = rec.info, v13 = r.lv === 0x0304, vname = TLSN[r.lv];
      const what = r.ct === 22 ? (r.enc ? 'Encrypted Handshake Message' : 'Handshake Protocol: ' + HST[r.hs.t]) : r.ct === 20 ? 'Change Cipher Spec Protocol: Change Cipher Spec' : r.ct === 23 ? 'Application Data Protocol: Hypertext Transfer Protocol' : CT[r.ct];
      add(1, `${vname} Record Layer: ${r.ct === 22 && r.enc ? 'Handshake Protocol: Encrypted Handshake Message' : what}`);
      add(2, `${r.ct === 23 && v13 ? 'Opaque Type' : 'Content Type'}: ${CT[r.ct]} (${r.ct})`); add(2, `Version: ${TLSV[rec.ver]} (${hx(rec.ver, 4)})`); add(2, `Length: ${rec.body.length}`);
      if (r.ct === 20) { add(2, 'Change Cipher Spec Message'); return; }
      if (r.ct === 23) { add(2, lab('Encrypted Application Data', rec.body.map(h2).join(''))); add(2, '[Application Data Protocol: Hypertext Transfer Protocol]'); return; }
      if (r.enc) { add(2, 'Handshake Protocol: Encrypted Handshake Message'); return; }
      const body = rec.body, t = body[0], hl = (body[1] << 16) | (body[2] << 8) | body[3];
      add(2, `Handshake Protocol: ${HST[t]}`);
      add(3, `Handshake Type: ${HST[t]} (${t})`); add(3, `Length: ${hl}`);
      if (t === 1 || t === 2) {
        const h = hello(body), sh13 = t === 2 && extData(h, 43);
        add(3, `Version: ${TLSV[h.ver]} (${hx(h.ver, 4)})`);
        add(3, `Random: ${h.rand.map(h2).join('')}`);
        if (!sh13) { add(4, `GMT Unix Time: ${wsTime(rd32(h.rand, 0) * 1e6)}`); add(4, `Random Bytes: ${h.rand.slice(4).map(h2).join('')}`); }
        add(3, `Session ID Length: ${h.sid.length}`); if (h.sid.length) add(3, `Session ID: ${h.sid.map(h2).join('')}`);
        if (t === 1) {
          add(3, `Cipher Suites Length: ${h.suites.length * 2}`); add(3, `Cipher Suites (${h.suites.length} suites)`);
          h.suites.forEach(c => add(4, `Cipher Suite: ${CS[c]} (${hx(c, 4)})`));
          add(3, `Compression Methods Length: ${h.comp.length}`); add(3, `Compression Methods (${h.comp.length} method${h.comp.length === 1 ? '' : 's'})`); h.comp.forEach(() => add(4, 'Compression Method: null (0)'));
        } else { add(3, `Cipher Suite: ${CS[h.cs]} (${hx(h.cs, 4)})`); add(3, 'Compression Method: null (0)'); }
        add(3, `Extensions Length: ${h.extLen}`);
        h.exts.forEach(({ ty, d }) => {
          const nm = EXTN[ty] || 'Unknown type ' + ty;
          let extra = '';
          if (ty === 0) extra = ' name=' + String.fromCharCode.apply(null, d.slice(5));
          if (ty === 43) { const vs = []; if (t === 1) for (let k = 1; k < d.length; k += 2) vs.push(TLSV[rd16(d, k)]); else vs.push(TLSV[rd16(d, 0)]); extra = ' ' + vs.join(', '); }
          if (ty === 51) extra = ' ' + GROUPS[rd16(d, t === 1 ? 2 : 0)];
          add(3, `Extension: ${nm} (len=${d.length})${extra}`);
          add(4, `Type: ${nm} (${ty})`); add(4, `Length: ${d.length}`);
          if (ty === 0) { add(4, 'Server Name Indication extension'); add(5, `Server Name list length: ${rd16(d, 0)}`); add(5, 'Server Name Type: host_name (0)'); add(5, `Server Name length: ${rd16(d, 3)}`); add(5, `Server Name: ${String.fromCharCode.apply(null, d.slice(5))}`); }
          else if (ty === 11) { add(4, `EC point formats Length: ${d[0]}`); add(4, `Elliptic curves point formats (${d[0]})`); for (let k = 1; k <= d[0]; k++) add(5, `EC point format: ${['uncompressed', 'ansiX962_compressed_prime', 'ansiX962_compressed_char2'][d[k]]} (${d[k]})`); }
          else if (ty === 10) { const n = rd16(d, 0) / 2; add(4, `Supported Groups List Length: ${n * 2}`); add(4, `Supported Groups (${n} groups)`); for (let k = 0; k < n; k++) { const g = rd16(d, 2 + k * 2); add(5, `Supported Group: ${GROUPS[g]} (${hx(g, 4)})`); } }
          else if (ty === 16) { add(4, `ALPN Extension Length: ${rd16(d, 0)}`); add(4, 'ALPN Protocol'); for (let k = 2; k < d.length;) { add(5, `ALPN string length: ${d[k]}`); add(5, `ALPN Next Protocol: ${String.fromCharCode.apply(null, d.slice(k + 1, k + 1 + d[k]))}`); k += 1 + d[k]; } }
          else if (ty === 13) { const n = rd16(d, 0) / 2; add(4, `Signature Hash Algorithms Length: ${n * 2}`); add(4, `Signature Hash Algorithms (${n} algorithms)`); for (let k = 0; k < n; k++) { const s = rd16(d, 2 + k * 2); add(5, `Signature Algorithm: ${SIGALG[s]} (${hx(s, 4)})`); add(6, `Signature Hash Algorithm Hash: ${SIGH[s >> 8] || 'Unknown'} (${s >> 8})`); add(6, `Signature Hash Algorithm Signature: ${SIGS[s & 255] || 'Unknown'} (${s & 255})`); } }
          else if (ty === 43) { if (t === 1) { add(4, `Supported Versions length: ${d[0]}`); for (let k = 1; k < d.length; k += 2) add(4, `Supported Version: ${TLSV[rd16(d, k)]} (${hx(rd16(d, k), 4)})`); } else add(4, `Supported Version: ${TLSV[rd16(d, 0)]} (${hx(rd16(d, 0), 4)})`); }
          else if (ty === 45) { add(4, `PSK Key Exchange Modes Length: ${d[0]}`); for (let k = 1; k <= d[0]; k++) add(4, d[k] === 1 ? 'PSK Key Exchange Mode: PSK with (EC)DHE key establishment (psk_dhe_ke) (1)' : `PSK Key Exchange Mode: PSK-only key establishment (psk_ke) (${d[k]})`); }
          else if (ty === 51) {
            add(4, 'Key Share extension');
            let k = 0; if (t === 1) { add(5, `Client Key Share Length: ${rd16(d, 0)}`); k = 2; }
            while (k < d.length) { const g = rd16(d, k), n = rd16(d, k + 2); add(5, `Key Share Entry: Group: ${GROUPS[g]}, Key Exchange length: ${n}`); add(6, `Group: ${GROUPS[g]} (${g})`); add(6, `Key Exchange Length: ${n}`); add(6, `Key Exchange: ${d.slice(k + 4, k + 4 + n).map(h2).join('')}`); k += 4 + n; }
          } else if (ty === 0xff01) { add(4, 'Renegotiation Info extension'); add(5, `Renegotiation info extension length: ${d[0]}`); }
        });
        ja(h).forEach(([k, v]) => add(3, `[${k}: ${v}]`));
      } else if (t === 11) {
        const listLen = (body[4] << 16) | (body[5] << 8) | body[6];
        add(3, `Certificates Length: ${listLen}`); add(3, `Certificates (${listLen} bytes)`);
        const xs = x509Of(pk), ders = r.hs.certs.map(c => c.der);
        ders.forEach((dd, j) => { add(4, `Certificate Length: ${dd.length}`); add(4, lab('Certificate', dd.map(h2).join(''))); certTree(add, 5, xs[derCerts(pk).indexOf(dd)] || x509(dd)); });
      } else if (t === 12) {
        const p = body.slice(4), n = p[3], sg = rd16(p, 4 + n), sl = rd16(p, 6 + n);
        add(3, 'EC Diffie-Hellman Server Params'); add(4, `Curve Type: named_curve (${hx(p[0], 2)})`); add(4, `Named Curve: ${GROUPS[rd16(p, 1)]} (${hx(rd16(p, 1), 4)})`); add(4, `Pubkey Length: ${n}`); add(4, `Pubkey: ${p.slice(4, 4 + n).map(h2).join('')}`);
        add(4, `Signature Algorithm: ${SIGALG[sg]} (${hx(sg, 4)})`); add(5, `Signature Hash Algorithm Hash: ${SIGH[sg >> 8] || 'Unknown'} (${sg >> 8})`); add(5, `Signature Hash Algorithm Signature: ${SIGS[sg & 255] || 'Unknown'} (${sg & 255})`);
        add(4, `Signature Length: ${sl}`); add(4, `Signature: ${p.slice(8 + n, 8 + n + sl).map(h2).join('')}`);
      } else if (t === 16) { const p = body.slice(4); add(3, 'EC Diffie-Hellman Client Params'); add(4, `Pubkey Length: ${p[0]}`); add(4, `Pubkey: ${p.slice(1, 1 + p[0]).map(h2).join('')}`); }
    });
  }

  /* JSON (application/json), como o dissector do Wireshark */
  function jsonTree(add, d, txt) {
    let v; try { v = JSON.parse(txt); } catch (e) { return; }
    const val = (x, dd, path, key) => {
      const pv = s => { if (key != null) { add(dd, `[Path with value: ${path}:${s}]`); add(dd, `[Member with value: ${key}:${s}]`); } };
      if (x === null) { pv('null'); add(dd, 'Null value'); }
      else if (x === true || x === false) { pv(String(x)); add(dd, x ? 'True value' : 'False value'); }
      else if (typeof x === 'number') { pv(String(x)); add(dd, `Number value: ${x}`); }
      else if (typeof x === 'string') { pv(x); add(dd, `String value: ${x}`); }
      else if (Array.isArray(x)) { add(dd, 'Array'); x.forEach(y => val(y, dd + 1, path + '/[]', null)); }
      else { add(dd, 'Object'); Object.keys(x).forEach(k => { add(dd + 1, `Member: ${k}`); val(x[k], dd + 2, path + '/' + k, k); add(dd + 2, `Key: ${k}`); add(dd + 2, `[Path: ${path}/${k}]`); }); }
    };
    val(v, d, '', null);
  }

  /* -V: a árvore de camadas do Wireshark, linha a linha como o tshark 4.2 */
  function verbose(pk, a, prevDispUs) {
    const L = [], add = (d, s) => L.push('    '.repeat(d) + s);
    const n = pk.b.length, I = pk.ip;
    add(0, `Frame ${pk.no}: ${n} bytes on wire (${n * 8} bits), ${n} bytes captured (${n * 8} bits)`);
    add(1, 'Encapsulation type: Ethernet (1)');
    add(1, 'Arrival Time: ' + wsTime(pk.us));
    add(1, 'UTC Arrival Time: ' + wsTime(pk.us, true));
    add(1, `Epoch Arrival Time: ${s9(pk.us)}`);
    add(1, '[Time shift for this packet: 0.000000000 seconds]');
    add(1, `[Time delta from previous captured frame: ${s9(pk.us - a.prevUs)} seconds]`);
    add(1, `[Time delta from previous displayed frame: ${s9(pk.us - (prevDispUs == null ? pk.us : prevDispUs))} seconds]`);
    add(1, `[Time since reference or first frame: ${s9(pk.rel)} seconds]`);
    add(1, `Frame Number: ${pk.no}`);
    add(1, `Frame Length: ${n} bytes (${n * 8} bits)`);
    add(1, `Capture Length: ${n} bytes (${n * 8} bits)`);
    add(1, '[Frame is marked: False]');
    add(1, '[Frame is ignored: False]');
    add(1, `[Protocols in frame: ${protos(pk).join(':')}]`);
    const lg = m => (parseInt(m.slice(0, 2), 16) & 2) ? '1' : '0', ig = m => (parseInt(m.slice(0, 2), 16) & 1) ? '1' : '0';
    add(0, `Ethernet II, Src: ${macFull(pk.eth.src)}, Dst: ${macFull(pk.eth.dst)}`);
    [['Destination', pk.eth.dst], ['Source', pk.eth.src]].forEach(([k, m]) => {
      add(1, `${k}: ${macFull(m)}`); add(2, `Address: ${macFull(m)}`);
      add(2, `.... ..${lg(m)}. .... .... .... .... = LG bit: ${lg(m) === '1' ? 'Locally administered address (this is NOT the factory default)' : 'Globally unique address (factory default)'}`);
      add(2, `.... ...${ig(m)} .... .... .... .... = IG bit: ${ig(m) === '1' ? 'Group address (multicast/broadcast)' : 'Individual address (unicast)'}`);
    });
    add(1, `Type: ${pk.arp ? 'ARP (0x0806)' : 'IPv4 (0x0800)'}`);
    if (pk.arp) {
      const x = pk.arp;
      add(0, `Address Resolution Protocol (${x.op === 1 ? 'request' : 'reply'})`);
      ['Hardware type: Ethernet (1)', 'Protocol type: IPv4 (0x0800)', 'Hardware size: 6', 'Protocol size: 4', `Opcode: ${x.op === 1 ? 'request' : 'reply'} (${x.op})`,
        `Sender MAC address: ${macFull(x.sha)}`, `Sender IP address: ${x.spa}`, `Target MAC address: ${macFull(x.tha)}`, `Target IP address: ${x.tpa}`].forEach(s => add(1, s));
      return L.join('\n');
    }
    const pn = { 1: 'ICMP', 6: 'TCP', 17: 'UDP' }[I.proto];
    add(0, `Internet Protocol Version 4, Src: ${I.src}, Dst: ${I.dst}`);
    ['0100 .... = Version: 4', '.... 0101 = Header Length: 20 bytes (5)', 'Differentiated Services Field: 0x00 (DSCP: CS0, ECN: Not-ECT)'].forEach(s => add(1, s));
    add(2, '0000 00.. = Differentiated Services Codepoint: Default (0)'); add(2, '.... ..00 = Explicit Congestion Notification: Not ECN-Capable Transport (0)');
    add(1, `Total Length: ${I.len}`); add(1, `Identification: ${hx(I.id, 4)} (${I.id})`);
    add(1, I.df ? '010. .... = Flags: 0x2, Don\'t fragment' : '000. .... = Flags: 0x0');
    add(2, '0... .... = Reserved bit: Not set'); add(2, `.${I.df ? 1 : 0}.. .... = Don't fragment: ${I.df ? 'Set' : 'Not set'}`); add(2, '..0. .... = More fragments: Not set');
    ['...0 0000 0000 0000 = Fragment Offset: 0', `Time to Live: ${I.ttl}`, `Protocol: ${pn} (${I.proto})`, `Header Checksum: ${hx(I.ck, 4)} [validation disabled]`, '[Header checksum status: Unverified]',
      `Source Address: ${I.src}`, `Destination Address: ${I.dst}`].forEach(s => add(1, s));
    if (pk.icmp) {
      const c = pk.icmp, sw = v => ((v & 255) << 8) | (v >> 8);
      add(0, 'Internet Control Message Protocol');
      [`Type: ${c.type} (${c.type === 8 ? 'Echo (ping) request' : 'Echo (ping) reply'})`, 'Code: 0', `Checksum: ${hx(c.ck, 4)} [correct]`, '[Checksum Status: Good]',
        `Identifier (BE): ${c.id} (${hx(c.id, 4)})`, `Identifier (LE): ${sw(c.id)} (${hx(sw(c.id), 4)})`, `Sequence Number (BE): ${c.seq} (${hx(c.seq, 4)})`, `Sequence Number (LE): ${sw(c.seq)} (${hx(sw(c.seq), 4)})`,
        `Timestamp from icmp data: ${wsTime(pk.us)}`, '[Timestamp from icmp data (relative): 0.000000000 seconds]'].forEach(s => add(1, s));
      dataBlock(L, add, 1, pk.b.slice(14 + 20 + 8 + 16));
      return L.join('\n');
    }
    if (pk.udp) {
      const u = pk.udp;
      add(0, `User Datagram Protocol, Src Port: ${u.sp}, Dst Port: ${u.dp}`);
      [`Source Port: ${u.sp}`, `Destination Port: ${u.dp}`, `Length: ${u.len}`, `Checksum: ${hx(u.ck, 4)} [unverified]`, '[Checksum Status: Unverified]', `[Stream index: ${a.stream}]`, '[Timestamps]'].forEach(s => add(1, s));
      add(2, `[Time since first frame: ${s9(a.tFirst)} seconds]`); add(2, `[Time since previous frame: ${s9(a.tPrev)} seconds]`);
      add(1, `UDP payload (${u.len - 8} bytes)`);
      if (pk.dns) {
        const d = pk.dns, q = d.q, labels = q.split('.').length;
        add(0, `Domain Name System (${d.resp ? 'response' : 'query'})`);
        add(1, `Transaction ID: ${hx(d.id, 4)}`);
        if (d.resp) {
          add(1, 'Flags: 0x8180 Standard query response, No error');
          ['1... .... .... .... = Response: Message is a response', '.000 0... .... .... = Opcode: Standard query (0)', '.... .0.. .... .... = Authoritative: Server is not an authority for domain', '.... ..0. .... .... = Truncated: Message is not truncated',
            '.... ...1 .... .... = Recursion desired: Do query recursively', '.... .... 1... .... = Recursion available: Server can do recursive queries', '.... .... .0.. .... = Z: reserved (0)',
            '.... .... ..0. .... = Answer authenticated: Answer/authority portion was not authenticated by the server', '.... .... ...0 .... = Non-authenticated data: Unacceptable', '.... .... .... 0000 = Reply code: No error (0)'].forEach(s => add(2, s));
        } else {
          add(1, 'Flags: 0x0100 Standard query');
          ['0... .... .... .... = Response: Message is a query', '.000 0... .... .... = Opcode: Standard query (0)', '.... ..0. .... .... = Truncated: Message is not truncated', '.... ...1 .... .... = Recursion desired: Do query recursively',
            '.... .... .0.. .... = Z: reserved (0)', '.... .... ...0 .... = Non-authenticated data: Unacceptable'].forEach(s => add(2, s));
        }
        add(1, 'Questions: 1'); add(1, `Answer RRs: ${d.a.length}`); add(1, 'Authority RRs: 0'); add(1, 'Additional RRs: 0');
        add(1, 'Queries'); add(2, `${q}: type A, class IN`); add(3, `Name: ${q}`); add(3, `[Name Length: ${q.length}]`); add(3, `[Label Count: ${labels}]`); add(3, 'Type: A (1) (Host Address)'); add(3, 'Class: IN (0x0001)');
        if (d.resp) {
          add(1, 'Answers');
          d.a.forEach(x => { add(2, `${q}: type A, class IN, addr ${x}`); add(3, `Name: ${q}`); add(3, 'Type: A (1) (Host Address)'); add(3, 'Class: IN (0x0001)'); add(3, `Time to live: ${d.ttl} (${durTxt(d.ttl)})`); add(3, 'Data length: 4'); add(3, `Address: ${x}`); });
          if (a.dnsReq) { add(1, `[Request In: ${a.dnsReq}]`); add(1, `[Time: ${s9(a.dnsTime)} seconds]`); }
        }
      }
      return L.join('\n');
    }
    const t = pk.tcp, fl = t.fl;
    add(0, `Transmission Control Protocol, Src Port: ${t.sp}, Dst Port: ${t.dp}, Seq: ${t.rseq}` + ((fl & FL.A) ? `, Ack: ${t.rack}` : '') + `, Len: ${t.len}`);
    add(1, `Source Port: ${t.sp}`); add(1, `Destination Port: ${t.dp}`); add(1, `[Stream index: ${a.stream}]`);
    add(1, `[Conversation completeness: ${COMPN[a.comp] || 'Incomplete'} (${a.comp})]`);
    [[5, '..', '. .... = RST'], [4, '...', ' .... = FIN'], [3, '.... ', '... = Data'], [2, '.... .', '.. = ACK'], [1, '.... ..', '. = SYN-ACK'], [0, '.... ...', ' = SYN']].forEach(([k, pre, post]) => add(2, `${pre}${(a.comp >> k) & 1}${post}: ${(a.comp >> k) & 1 ? 'Present' : 'Absent'}`));
    add(2, `[Completeness Flags: ${a.comp ? ['R', 'F', 'D', 'A', 'S', 'S'].map((c, k) => (a.comp >> (5 - k)) & 1 ? c : '·').join('') : '[ Null ]'}]`);
    add(1, `[TCP Segment Len: ${t.len}]`);
    add(1, `Sequence Number: ${t.rseq}    (relative sequence number)`); add(1, `Sequence Number (raw): ${t.seq}`);
    add(1, `[Next Sequence Number: ${(t.rseq + t.len + ((fl & (FL.S | FL.F)) ? 1 : 0)) >>> 0}    (relative sequence number)]`);
    add(1, `Acknowledgment Number: ${(fl & FL.A) ? t.rack + '    (relative ack number)' : 0}`); add(1, `Acknowledgment number (raw): ${t.ack}`);
    add(1, `${(t.hl / 4).toString(2).padStart(4, '0')} .... = Header Length: ${t.hl} bytes (${t.hl / 4})`);
    add(1, `Flags: ${hx(fl, 3)} (${tcpFlagNames(fl)})`);
    const bit = (k, name) => { const v = (fl >> k) & 1, s = '............'.split(''); s[11 - k] = String(v); const str = s.join(''); return `${str.slice(0, 4)} ${str.slice(4, 8)} ${str.slice(8)} = ${name}: ${v ? 'Set' : 'Not set'}`; };
    add(2, '000. .... .... = Reserved: Not set');
    [[8, 'Accurate ECN'], [7, 'Congestion Window Reduced'], [6, 'ECN-Echo'], [5, 'Urgent'], [4, 'Acknowledgment'], [3, 'Push'], [2, 'Reset'], [1, 'Syn'], [0, 'Fin']].forEach(([k, nm]) => {
      add(2, bit(k, nm));
      if (k === 2 && (fl & FL.R)) expert(add, 3, 'Warning', 'Sequence', 'Connection reset (RST)');
      if (k === 1 && (fl & FL.S)) expert(add, 3, 'Chat', 'Sequence', (fl & FL.A) ? `Connection establish acknowledge (SYN+ACK): server port ${t.sp}` : `Connection establish request (SYN): server port ${t.dp}`);
      if (k === 0 && (fl & FL.F)) expert(add, 3, 'Chat', 'Sequence', 'Connection finish (FIN)');
    });
    add(2, `[TCP Flags: ${FIELDS['tcp.flags.str'][1](pk)}]`);
    if (a.fin) expert(add, 3, 'Note', 'Sequence', `This frame ${a.fin} the connection closing`);
    add(1, `Window: ${t.win}`); add(1, `[Calculated window size: ${winCalc(pk)}]`);
    if (a.wsf != null) add(1, `[Window size scaling factor: ${a.wsf === -2 ? '-2 (no window scaling used)' : a.wsf === -1 ? '-1 (unknown)' : a.wsf}]`);
    add(1, `Checksum: ${hx(t.ck, 4)} [unverified]`); add(1, '[Checksum Status: Unverified]'); add(1, 'Urgent Pointer: 0');
    if (t.opts.length) {
      const nm = { mss: 'Maximum segment size', sackOK: 'SACK permitted', TS: 'Timestamps', nop: 'No-Operation (NOP)', wscale: 'Window scale' };
      add(1, `Options: (${t.hl - 20} bytes), ${t.opts.map(x => nm[x[0]]).join(', ')}`);
      t.opts.forEach(x => {
        if (x[0] === 'mss') { add(2, `TCP Option - Maximum segment size: ${x[1]} bytes`); add(3, 'Kind: Maximum Segment Size (2)'); add(3, 'Length: 4'); add(3, `MSS Value: ${x[1]}`); }
        else if (x[0] === 'sackOK') { add(2, 'TCP Option - SACK permitted'); add(3, 'Kind: SACK Permitted (4)'); add(3, 'Length: 2'); }
        else if (x[0] === 'TS') { add(2, 'TCP Option - Timestamps'); add(3, 'Kind: Time Stamp Option (8)'); add(3, 'Length: 10'); add(3, `Timestamp value: ${x[1]}: TSval ${x[1]}, TSecr ${x[2]}`); add(3, `Timestamp echo reply: ${x[2]}`); }
        else if (x[0] === 'nop') { add(2, 'TCP Option - No-Operation (NOP)'); add(3, 'Kind: No-Operation (1)'); }
        else { add(2, `TCP Option - Window scale: ${x[1]} (multiply by ${1 << x[1]})`); add(3, 'Kind: Window Scale (3)'); add(3, 'Length: 3'); add(3, `Shift count: ${x[1]}`); add(3, `[Multiplier: ${1 << x[1]}]`); }
      });
      if ((fl & FL.S) && !t.opts.some(x => x[0] === 'sackOK')) expert(add, 2, 'Note', 'Protocol', 'The SYN packet does not contain a SACK PERM option');
    }
    add(1, '[Timestamps]');
    add(2, `[Time since first frame in this TCP stream: ${s9(a.tFirst)} seconds]`); add(2, `[Time since previous frame in this TCP stream: ${s9(a.tPrev)} seconds]`);
    const sa = [];
    if (a.ackFrame) { sa.push(`[This is an ACK to the segment in frame: ${a.ackFrame}]`); sa.push(`[The RTT to ACK the segment was: ${s9(a.rtt)} seconds]`); }
    if (a.irtt != null) sa.push(`[iRTT: ${s9(a.irtt)} seconds]`);
    if (a.bif) sa.push(`[Bytes in flight: ${a.bif}]`);
    if (a.psh) sa.push(`[Bytes sent since last PSH flag: ${a.psh}]`);
    /* o tshark só abre [SEQ/ACK analysis] quando há algo além do iRTT */
    if (a.ackFrame || a.bif || a.psh) { add(1, '[SEQ/ACK analysis]'); sa.forEach(s => add(2, s)); }
    if (t.len) add(1, `TCP payload (${t.len} bytes)`);
    if (pk.http) {
      const h = pk.http, ha = a.http || {};
      add(0, 'Hypertext Transfer Protocol');
      add(1, h.first + '\\r\\n');
      expert(add, 2, 'Chat', 'Sequence', h.first + '\\r\\n');
      if (h.req) { add(2, `Request Method: ${h.method}`); add(2, `Request URI: ${h.uri}`); add(2, `Request Version: ${h.ver}`); }
      else { add(2, `Response Version: ${h.ver}`); add(2, `Status Code: ${h.code}`); add(2, `[Status Code Description: ${h.phrase}]`); add(2, `Response Phrase: ${h.phrase}`); }
      h.hd.forEach(x => {
        add(1, x[2] + '\\r\\n');
        const k = x[0].toLowerCase();
        if (k === 'content-length') add(2, `[Content length: ${x[1]}]`);
        const b = /^basic\s+(\S+)/i.exec(k === 'authorization' ? x[1] : '');
        if (b) add(2, 'Credentials: ' + String.fromCharCode.apply(null, unb64(b[1])));
        if (k === 'cookie') x[1].split(/;\s*/).forEach(c => add(2, `Cookie pair: ${c}`));
      });
      add(1, '\\r\\n');
      if (h.req) { add(1, `[Full request URI: http://${h.get('host') || I.dst}${h.uri}]`); add(1, `[HTTP request ${ha.n}/${ha.n}]`); if (ha.prevReq) add(1, `[Prev request in frame: ${ha.prevReq}]`); }
      else {
        add(1, `[HTTP response ${ha.n}/${ha.n}]`);
        if (ha.since != null) add(1, `[Time since request: ${s9(ha.since)} seconds]`);
        if (ha.prevReq) add(1, `[Prev request in frame: ${ha.prevReq}]`);
        if (ha.prevResp) add(1, `[Prev response in frame: ${ha.prevResp}]`);
        if (ha.req) { add(1, `[Request in frame: ${ha.req}]`); add(1, `[Request URI: ${ha.uri}]`); }
      }
      if (h.raw.length) add(1, `File Data: ${h.raw.length} bytes`);
      const f = formItems(h);
      if (f.length) {
        add(0, 'HTML Form URL Encoded: application/x-www-form-urlencoded');
        f.forEach(([k, v]) => { add(1, `Form item: "${k}" = "${v}"`); add(2, `Key: ${k}`); add(2, `Value: ${v}`); });
      } else if (h.raw.length && h.ctype === 'application/json') { add(0, 'JavaScript Object Notation: application/json'); jsonTree(add, 1, h.body); }
      else if (h.raw.length && /^text\//.test(h.ctype)) {
        const ls = h.body.split('\n'), last = ls.pop();
        if (last !== '') ls.push(last + '\u0000');
        add(0, `Line-based text data: ${h.ctype} (${ls.length} lines)`);
        ls.forEach(l => add(1, lab(null, /\u0000$/.test(l) ? l.slice(0, -1) : l + '\\n')));
      }
    } else if (pk.tls) tlsTree(L, add, pk);
    else if (t.len) dataBlock(L, add, 0, pk.pl);
    return L.join('\n');
  }
  /* -x: o quadro e, quando o dissector cria outra fonte de dados (Basic auth decodificado), cada uma com título */
  function hexSources(pk) {
    const src = [['Frame', pk.b]];
    if (pk.http) pk.http.hd.forEach(x => { const m = /^basic\s+(\S+)/i.exec(x[0].toLowerCase() === 'authorization' ? x[1] : ''); if (m) src.push(['Basic Credentials', unb64(m[1])]); });
    return src.length === 1 ? wsHex(pk.b) : src.map(([k, b]) => `${k} (${b.length} bytes):\n` + wsHex(b)).join('\n');
  }
  function tsSummary(pk, numeric) {
    const [a, b] = addrs(pk).map(x => numeric && x === 'Broadcast' ? 'ff:ff:ff:ff:ff:ff' : x);
    return `${pad(pk.no, 5, true)} ${pad(sec(pk.rel), 10, true)} ${pad(a, 12, true)} → ${pad(b, 12)} ${proto(pk)} ${pk.b.length} ${info(pk)}`.replace(/\s+$/, '');
  }

  /* ---------- estado da máquina (plugin do CVShell) ---------- */
  Shell.plugins.push(function (cfg) {
    if (!cfg.caps && !cfg.ifaces && !cfg.x509) return;
    const net = this.net = { specs: cfg.caps || {}, built: {}, ifs: {}, now: cfg.now || 1796301000 };
    this.cmds = Object.assign({}, this.cmds, NETHELP);
    const ifs = Object.assign({ lo: { lo: true } }, cfg.ifaces || {});
    let idx = 1;
    Object.keys(ifs).forEach(k => { const x = ifs[k]; net.ifs[k] = Object.assign({ idx: idx++, up: x.up !== false, promisc: false, type: x.wifi ? 'managed' : null }, x); });
    /* arquivos de captura e binários de captura */
    Object.keys(net.specs).filter(k => k.startsWith('/')).forEach(path => {
      const owner = (net.specs[path].owner) || (path.startsWith('/home/') ? path.split('/')[2] : 'root');
      this.addFile(path, { c: '', owner, mt: net.specs[path].mt || 'Dec  3 09:25' });
      const n = this.node(path); n.cap = path; n.sz = this.capBytes(path).length;
    });
    const bins = Object.assign({ '/usr/bin/tcpdump': {}, '/usr/bin/tshark': {}, '/usr/bin/dumpcap': { mode: '750', group: 'wireshark' }, '/usr/bin/ping': { caps: 'cap_net_raw=ep' } }, cfg.bins || {});
    Object.keys(bins).forEach(p => { if (!this.node(p)) { const b = bins[p]; this.addFile(p, { c: 'ELF', owner: 'root', group: b.group || 'root', mode: b.mode || '755', size: 1123456 }); this.node(p).caps = b.caps || ''; } });
  });
  P.capPkts = function (path) {
    const net = this.net;
    if (net.built[path]) return net.built[path];
    const spec = net.specs[path];
    const getCert = p => { const n = this.node(p); const t = (this.cfg.x509 || {})[p]; if (!n || !t) throw new Error('netcap: certificado ' + p + ' sem texto em cfg.x509'); return certInfo(t, n.c); };
    return (net.built[path] = Array.isArray(spec) ? spec : build(spec, getCert));
  };
  P.capBytes = function (path) { return pcapFile(this.capPkts(path)); };
  P.netNames = function (spec) {
    const H = (spec && spec.h) || {}, byIp = {};
    Object.values(this.net.specs).forEach(s => Object.values(s.h || {}).forEach(x => { if (x[2]) byIp[x[0]] = x[2]; }));
    Object.values(H).forEach(x => { if (x[2]) byIp[x[0]] = x[2]; });
    return { host: ip => byIp[ip], resolve: n => { const k = Object.keys(byIp).find(ip => byIp[ip] === n || byIp[ip].split('.')[0] === n); return k || null; } };
  };
  const noNet = (cmd) => ({ e: `${cmd}: command not found`, c: 127 });
  /* o bash troca ~ pela home antes de chamar o programa; as mensagens mostram o caminho já expandido */
  P.tilde = function (p) { return String(p).replace(/^~(?=\/|$)/, this.users[this.user].home); };
  /* abre um .pcap do sistema de arquivos simulado */
  P.openCap = function (cmd, p0) {
    const p = this.tilde(p0), w = this.walk(p);
    if (w.err) return { err: cmd === 'tshark' ? `tshark: The file "${p}" doesn't exist.` : `tcpdump: ${p}: ${w.err}` };
    if (!this.can(w.n, 4)) return { err: cmd === 'tshark' ? `tshark: The file "${p}" could not be opened due to a file permission error.` : `tcpdump: ${p}: Permission denied` };
    if (!w.n.cap) return { err: cmd === 'tshark' ? `tshark: The file "${p}" isn't a capture file in a format TShark understands.` : `tcpdump: ${p}: unknown file format` };
    return { pkts: this.capPkts(w.n.cap), spec: this.net.specs[w.n.cap] };
  };
  /* captura ao vivo: confere interface e permissão; devolve os pacotes que a interface "vê" */
  P.liveCap = function (tool, iface) {
    const net = this.net, x = net.ifs[iface];
    if (!x) return { err: tool === 'tcpdump' ? `tcpdump: ${iface}: No such device exists\n(SIOCGIFHWADDR: No such device)` : `tshark: The capture session could not be initiated on capture device "${iface}" (No such device exists).\nPlease check that you have the proper interface specified.`, c: 1 };
    if (this.euid !== 'root') {
      if (tool === 'tcpdump') return { err: `tcpdump: ${iface}: You don't have permission to perform this capture on that device\n(socket: Operation not permitted)`, c: 1 };
      const dc = this.node('/usr/bin/dumpcap');
      if (dc && !this.can(dc, 1)) return { err: `Couldn't run /usr/bin/dumpcap in child process: Permission denied\nAre you a member of the 'wireshark' group? Try running\n'usermod -a -G wireshark _your_username_' as root.`, c: 1 };
      const caps = (dc && dc.caps) || '';
      if (!/cap_net_raw/.test(caps) || !/cap_net_admin/.test(caps)) return { err: `tshark: The capture session could not be initiated on capture device "${iface}" (You don't have permission to perform this capture on that device).\nPlease check to make sure you have sufficient permissions.`, c: 1 };
    }
    if (!x.up) return { err: tool === 'tcpdump' ? `tcpdump: ${iface}: That device is not up` : `tshark: The capture session could not be initiated on capture device "${iface}" (That device is not up).`, c: 1 };
    if (x.wifi && x.type === 'monitor') return { wifi: x.mon || [], x };
    const key = x.live || '@' + iface;
    return { pkts: net.specs[key] ? this.capPkts(key) : [], spec: net.specs[key], x };
  };

  /* ---------- tcpdump ---------- */
  NETHELP.tcpdump = 'captura e lê pacotes (-r arquivo, -i interface, -n/-nn, -A texto, -X hex, -e MACs, -v, -c N, filtro BPF no fim)';
  P.c_tcpdump = function (a, stdin, tty) {
    if (!this.net) return noNet('tcpdump');
    const o = { n: 0, v: 0, t: 0, A: 0, X: 0, x: 0 }, rest = [];
    for (let i = 0; i < a.length; i++) {
      const x = a[i];
      if (x === '--help' || x === '-h') return { o: 'tcpdump version 4.99.4\nlibpcap version 1.10.4 (with TPACKET_V3)\nUsage: tcpdump [-AbdDefhHIJKlLnNOpqStuUvxX#] [ -B size ] [ -c count ]\n\t\t[ -i interface ] [ -r file ] [ -s snaplen ] [ -w file ] [ expression ]', c: 0 };
      if (/^-[A-Za-z#]+$/.test(x)) {
        for (let j = 1; j < x.length; j++) {
          const ch = x[j];
          if ('crwis'.includes(ch)) { const v = x.slice(j + 1) || a[++i]; if (v == null) return { e: `tcpdump: option requires an argument -- '${ch}'`, c: 1 }; o[ch] = v; break; }
          if ('nvtAXx'.includes(ch)) o[ch]++;
          else if ('eSDpIlq'.includes(ch)) o[ch] = true;
          else if (ch === '#') o.num = true;
          else return { e: `tcpdump: invalid option -- '${ch}'\nUsage: tcpdump [-AbdDefhHIJKlLnNOpqStuUvxX#] [ -c count ] [ -i interface ] [ -r file ] [ -w file ] [ expression ]`, c: 1 };
        }
      } else rest.push(x);
    }
    if (o.D) return { o: Object.keys(this.net.ifs).filter(k => !this.net.ifs[k].lo).concat(['any', 'lo']).map((k, i) => `${i + 1}.${k} ${k === 'any' ? '(Pseudo-device that captures on all interfaces) [Up, Running]' : k === 'lo' ? '[Up, Running, Loopback]' : this.net.ifs[k].wifi ? '[Up, Running, Wireless, Associated]' : '[Up, Running, Connected]'}`).join('\n'), c: 0 };
    const count = o.c != null ? parseInt(o.c, 10) : Infinity;
    if (o.c != null && !(count > 0)) return { e: `tcpdump: invalid packet count ${o.c}`, c: 1 };
    let src, head = [], foot = [], live = false;
    if (o.r) {
      const r = this.openCap('tcpdump', o.r);
      if (r.err) return { e: r.err, c: 1 };
      src = r;
      head.push(`reading from file ${this.tilde(o.r)}, link-type EN10MB (Ethernet), snapshot length ${SNAP}`);
    } else {
      const iface = o.i || Object.keys(this.net.ifs).find(k => !this.net.ifs[k].lo && this.net.ifs[k].up) || 'eth0';
      const r = this.liveCap('tcpdump', iface);
      if (r.err) return { e: r.err, c: r.c || 1 };
      src = r; live = true;
      if (!o.v && !o.w) head.push('tcpdump: verbose output suppressed, use -v[v]... for full protocol decode');
      head.push(`${o.w ? 'tcpdump: ' : ''}listening on ${iface}, link-type ${r.wifi ? 'IEEE802_11_RADIO (802.11 plus radiotap header)' : 'EN10MB (Ethernet)'}, snapshot length ${SNAP} bytes`);
    }
    const nm = this.netNames(src.spec);
    let f;
    try { f = bpfCompile(rest.join(' '), nm.resolve); } catch (e) { if (e instanceof BpfErr) return { o: tty && o.r ? head.join('\n') : '', e: 'tcpdump: ' + e.message, c: 1 }; throw e; }
    let lines = [], n = 0, seen = 0;
    if (src.wifi) {
      src.wifi.forEach(l => { if (n >= count) return; seen++; n++; lines.push(o.t === 1 ? l.replace(/^\S+ /, '') : l); });
    } else {
      const seqT = {}, sel = [];
      for (const pk of src.pkts) {
        if (n >= count) break;
        seen++;
        if (!f(pk)) continue;
        n++; sel.push(pk);
        if (!o.w) lines.push((o.num ? pad(n, 5, true) + '  ' : '') + tdPacket(pk, o, seqT, nm));
      }
      if (o.w) {
        const p = this.abs(o.w), dir = this.parent(o.w);
        if (!dir) return { e: `tcpdump: ${o.w}: No such file or directory`, c: 1 };
        if (!this.can(dir, 2)) return { e: `tcpdump: ${o.w}: Permission denied`, c: 1 };
        const copy = sel.map((x, k) => Object.assign({}, x, { no: k + 1, rel: x.us - sel[0].us }));
        this.net.specs[p] = copy; this.net.built[p] = copy;
        this.addFile(p, { c: '', owner: this.euid, group: this.euid === 'root' ? 'root' : (this.users[this.euid].groups || [this.euid])[0] });
        const node = this.node(p); node.cap = p; node.sz = pcapFile(copy).length; node.mode = 0o644;
      }
    }
    if (live) foot = [(count === Infinity ? '^C' : '') + `${n} packet${n === 1 ? '' : 's'} captured`, `${seen} packet${seen === 1 ? '' : 's'} received by filter`, '0 packets dropped by kernel'];
    const out = (tty ? head : []).concat(lines).concat(tty && live ? foot : []);
    return { o: out.join('\n'), c: 0 };
  };

  /* ---------- tshark ---------- */
  NETHELP.tshark = 'o Wireshark no terminal (-r arquivo, -Y filtro de exibição, -V camadas, -x hex, -T fields -e campo, -c N, -i interface)';
  P.c_tshark = function (a, stdin, tty) {
    if (!this.net) return noNet('tshark');
    const o = { e: [] };
    for (let i = 0; i < a.length; i++) {
      const x = a[i];
      const val = () => { const v = a[++i]; if (v == null) throw new Error(`option requires an argument -- '${x.slice(1)}'`); return v; };
      if (x === '-r' || x === '-Y' || x === '-T' || x === '-c' || x === '-i' || x === '-f' || x === '-R' || x === '-E' || x === '-o') { const k = x.slice(1); if (k === 'E' || k === 'o') { val(); continue; } o[k] = val(); }
      else if (/^-[rYTci]./.test(x)) o[x[1]] = x.slice(2);
      else if (x === '-e') o.e.push(val());
      else if (/^-e./.test(x)) o.e.push(x.slice(2));
      else if (/^-[VxnqD2lN]+$/.test(x)) { for (const ch of x.slice(1)) o[ch] = true; }
      else if (x === '-v' || x === '--version') return { o: 'TShark (Wireshark) 4.2.2 (Git v4.2.2 packaged as 4.2.2-1.1build3).', c: 0 };
      else if (x.startsWith('-')) return { e: `tshark: invalid option -- '${x.replace(/^-+/, '')}'\ntshark: option requires an argument or is not supported here.\nSee 'tshark -h' for help.`, c: 1 };
      else return { e: `tshark: "${x}" não é uma opção. Neste simulador, o filtro de exibição vai com -Y (ex.: -Y 'tcp.port == 443') e o de captura com -f.`, c: 1 };
    }
    if (o.D) return { o: Object.keys(this.net.ifs).filter(k => !this.net.ifs[k].lo).concat(['any', 'lo (Loopback)']).map((k, i) => `${i + 1}. ${k}`).join('\n'), c: 0 };
    if (o.e.length && o.T !== 'fields') return { e: 'tshark: Output fields were specified with "-e", but "-Tfields" was not specified.', c: 1 };
    if (o.T === 'fields' && !o.e.length) return { e: 'tshark: "-Tfields" was specified, but no fields were specified with "-e".', c: 1 };
    if (o.T && !/^(fields|text)$/.test(o.T)) return { e: `tshark: Invalid -T parameter "${o.T}"; it must be one of:\n\t"fields"  The values of fields specified with the -e option, in a form specified by the -E option.\n\t"text"    Text of a human-readable one-line summary of each of the packets, or a multi-line view of the details of each of the packets, depending on whether the -V flag was specified.`, c: 1 };
    const bad = o.e.find(f => !FIELDS[f]);
    if (bad) return { e: `tshark: Some fields aren't valid:\n\t${bad}`, c: 1 };
    if (o.R && !o['2']) return { e: 'tshark: -R without -2 is deprecated. For single-pass filtering use -Y.', c: 1 };
    let src, live = false, head = [];
    if (o.r) {
      if (o.f) return { e: 'tshark: Only read filters, not capture filters, can be specified when reading a capture file.', c: 1 };
      const r = this.openCap('tshark', o.r);
      if (r.err) return { e: r.err, c: 2 };
      src = r;
    } else {
      const iface = o.i || 'eth0';
      const r = this.liveCap('tshark', iface);
      if (r.err) return { e: r.err, c: r.c || 1 };
      if (r.wifi) return { e: 'tshark: este simulador mostra quadros 802.11 só no tcpdump (sudo tcpdump -i ' + iface + ' -c 6).', c: 1 };
      src = r; live = true; head.push(`Capturing on '${iface}'`);
    }
    let pkts = src.pkts;
    if (live && o.f) { try { const bf = bpfCompile(o.f, this.netNames(src.spec).resolve); pkts = pkts.filter(bf); } catch (e) { return { e: `tshark: Invalid capture filter "${o.f}" for interface '${o.i || 'eth0'}'.\n\nThat string isn't a valid capture filter (${e.message.replace(/^can't parse filter expression: /, '')}).\nSee the User's Guide for a description of the capture filter syntax.`, c: 1 }; } }
    let df;
    const flt = o.Y || o.R;
    if (flt != null) { try { df = dfCompile(flt); } catch (e) { if (e instanceof DfErr) return { e: 'tshark: ' + e.message, c: 4 }; throw e; } }
    const max = o.c != null ? parseInt(o.c, 10) : Infinity;
    if (o.c != null && !(max > 0)) return { e: `tshark: The specified packet count "${o.c}" isn't a valid number.`, c: 1 };
    const out = [];
    let n = 0, read = 0, prevDisp = null;
    CUR = anaOf(pkts);
    for (const pk of pkts) {
      /* como o tshark: -c conta os pacotes LIDOS, não os que passaram no -Y */
      if (read++ >= max) break;
      if (df && !df(pk)) continue;
      n++;
      if (o.q) continue;
      if (o.T === 'fields') out.push(o.e.map(f => fieldVals(pk, f).map(v => fmtField(FIELDS[f][0], v)).join(',')).join('\t'));
      else if (o.V) out.push(verbose(pk, CUR.get(pk), prevDisp) + (o.x ? '\n\n' + hexSources(pk) : '') + '\n');
      else if (o.x) out.push(hexSources(pk) + '\n');
      else out.push(tsSummary(pk, o.n));
      prevDisp = pk.us;
    }
    const res = (tty && live ? head : []).concat(out).concat(tty && live ? [`${n} packet${n === 1 ? '' : 's'} captured`] : []);
    return { o: res.join('\n').replace(/\n+$/, ''), c: 0 };
  };

  /* ---------- capinfos ---------- */
  NETHELP.capinfos = 'resumo de um arquivo de captura (pacotes, duração, tamanho)';
  P.c_capinfos = function (a) {
    if (!this.net) return noNet('capinfos');
    const files = a.filter(x => !x.startsWith('-'));
    if (!files.length) return { e: 'capinfos: No capture files specified.', c: 1 };
    const out = [], errs = [];
    files.forEach(p => {
      const r = this.openCap('tshark', p);
      if (r.err) { errs.push(r.err.replace(/^tshark/, 'capinfos').replace(/The file "(.*)" doesn't exist\./, 'Can\'t open $1: The file "$1" doesn\'t exist.')); return; }
      const pk = r.pkts, size = pcapFile(pk).length, data = pk.reduce((s, x) => s + x.b.length, 0);
      const dur = pk.length ? (pk[pk.length - 1].us - pk[0].us) / 1e6 : 0;
      const dt = us => wsTime(us).replace(/(\.\d{6})000 -03$/, '$1').replace(/^(\w{3}) +(\d+), (\d{4}) /, (m, mo, d, y) => `${y}-${String(MONS.indexOf(mo) / 3 + 1).padStart(2, '0')}-${String(d).padStart(2, '0')} `);
      out.push([`File name:           ${this.tilde(p)}`, 'File type:           Wireshark/tcpdump/... - pcap', 'File encapsulation:  Ethernet', `File timestamp precision:  microseconds (6)`,
        `Packet size limit:   file hdr: ${SNAP} bytes`, `Number of packets:   ${pk.length}`, `File size:           ${size} bytes`, `Data size:           ${data} bytes`,
        `Capture duration:    ${dur.toFixed(6)} seconds`, pk.length ? `First packet time:   ${dt(pk[0].us)}` : '', pk.length ? `Last packet time:    ${dt(pk[pk.length - 1].us)}` : '',
        `Data byte rate:      ${dur ? (data / dur).toFixed(0) : 0} bytes/s`, `Average packet size: ${pk.length ? (data / pk.length).toFixed(2) : 0} bytes`].filter(Boolean).join('\n'));
    });
    return { o: out.join('\n'), e: errs.join('\n'), c: errs.length ? 1 : 0 };
  };

  /* ---------- ip link / ip addr ---------- */
  NETHELP.ip = 'interfaces de rede: ip link (estado, PROMISC), ip addr, ip link set eth0 promisc on|off, up|down';
  P.ifLine = function (k, addr) {
    const x = this.net.ifs[k];
    const flags = x.lo ? ['LOOPBACK'] : ['BROADCAST', 'MULTICAST'];
    if (x.promisc) flags.push('PROMISC');
    if (x.up) flags.push('UP', 'LOWER_UP');
    const st = x.lo ? 'UNKNOWN' : x.up ? (x.wifi && x.type === 'monitor' ? 'UNKNOWN' : 'UP') : 'DOWN';
    const link = x.lo ? 'link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00' : x.wifi && x.type === 'monitor' ? `link/ieee802.11/radiotap ${x.mac} brd ff:ff:ff:ff:ff:ff` : `link/ether ${x.mac} brd ff:ff:ff:ff:ff:ff`;
    let s = `${x.idx}: ${k}: <${flags.join(',')}> mtu ${x.lo ? 65536 : 1500} qdisc ${x.lo ? 'noqueue' : x.wifi ? 'noqueue' : 'fq_codel'} state ${st}${addr ? '' : ' mode ' + (x.wifi && x.up && x.type !== 'monitor' ? 'DORMANT' : 'DEFAULT')} group default qlen 1000\n    ${link}`;
    if (addr) {
      if (x.lo) s += '\n    inet 127.0.0.1/8 scope host lo\n       valid_lft forever preferred_lft forever';
      else if (x.ip && x.up && x.type !== 'monitor') s += `\n    inet ${x.ip} brd ${x.brd || x.ip.replace(/\.\d+\/24$/, '.255')} scope global ${x.dhcp ? 'dynamic noprefixroute ' : ''}${k}\n       valid_lft forever preferred_lft forever`;
    }
    return s;
  };
  P.c_ip = function (a) {
    if (!this.net) return noNet('ip');
    let args = a.filter(x => x !== '-c' && x !== '-color');
    const br = args[0] === '-br' || args[0] === '-brief';
    if (br) args = args.slice(1);
    const obj = args[0] || '', verb = args[1] || 'show';
    const isLink = /^l(i(nk?)?)?$/.test(obj), isAddr = /^(a|ad|add|addr|addre|addres|address)$/.test(obj);
    if (!isLink && !isAddr) return { e: obj ? `Object "${obj}" is unknown, try "ip help".` : 'Usage: ip [ OPTIONS ] OBJECT { COMMAND | help }\nwhere  OBJECT := { link | address | route | neigh | ... }', c: obj ? 1 : 255 };
    if (verb === 'set') {
      if (!isLink) return { e: 'Command "set" is unknown, try "ip address help".', c: 1 };
      let k = args[2]; if (k === 'dev') k = args[3];
      const rest = args.slice(args[2] === 'dev' ? 4 : 3);
      if (!k || !this.net.ifs[k]) return { e: `Cannot find device "${k || ''}"`, c: 1 };
      if (!rest.length) return { e: 'Not enough information: "dev" argument is required.', c: 255 };
      if (this.euid !== 'root') return { e: 'RTNETLINK answers: Operation not permitted', c: 2 };
      const x = this.net.ifs[k];
      for (let i = 0; i < rest.length; i++) {
        const w = rest[i];
        if (w === 'up') x.up = true; else if (w === 'down') x.up = false;
        else if (w === 'promisc') { const v = rest[++i]; if (v !== 'on' && v !== 'off') return { e: `Error: argument "${v || ''}" is wrong: "promisc" must be "on" or "off"`, c: 255 }; x.promisc = v === 'on'; }
        else return { e: `Error: either "dev" is duplicate, or "${w}" is a garbage.`, c: 255 };
      }
      return { o: '', c: 0 };
    }
    if (verb !== 'show' && verb !== 'list' && verb !== 'ls') return { e: `Command "${verb}" is unknown, try "ip ${isLink ? 'link' : 'address'} help".`, c: 1 };
    let ks = Object.keys(this.net.ifs);
    let k = args[2] === 'dev' ? args[3] : args[2];
    if (k) { if (!this.net.ifs[k]) return { e: `Device "${k}" does not exist.`, c: 1 }; ks = [k]; }
    if (br) return { o: ks.map(n => { const x = this.net.ifs[n]; const st = x.lo ? 'UNKNOWN' : x.up ? 'UP' : 'DOWN'; return isLink ? `${pad(n, 16)} ${pad(st, 14)} ${x.lo ? '00:00:00:00:00:00' : x.mac} <${this.ifLine(n).match(/<([^>]*)>/)[1]}>` : `${pad(n, 16)} ${pad(st, 14)} ${x.lo ? '127.0.0.1/8' : x.ip && x.up && x.type !== 'monitor' ? x.ip : ''}`.replace(/\s+$/, ''); }).join('\n'), c: 0 };
    return { o: ks.map(n => this.ifLine(n, isAddr)).join('\n'), c: 0 };
  };

  /* ---------- iw (Wi-Fi) ---------- */
  NETHELP.iw = 'interfaces Wi-Fi: iw dev (lista e mostra o modo), iw dev wlan0 set type monitor|managed';
  P.c_iw = function (a) {
    if (!this.net) return noNet('iw');
    const W = Object.keys(this.net.ifs).filter(k => this.net.ifs[k].wifi);
    const show = k => { const x = this.net.ifs[k], mon = x.type === 'monitor', w = x.wifi; return `\tInterface ${k}\n\t\tifindex ${x.idx}\n\t\twdev 0x1\n\t\taddr ${x.mac}\n` + (!mon && x.up && w.ssid ? `\t\tssid ${w.ssid}\n` : '') + `\t\ttype ${x.type}\n` + (x.up ? `\t\tchannel ${w.ch} (${w.freq} MHz), width: 20 MHz${mon ? ' (no HT)' : ''}, center1: ${w.freq} MHz\n` : '') + `\t\ttxpower 22.00 dBm`; };
    if (!a.length) return { e: 'Usage:\tiw [options] command\n\tdev\t\tList all network interfaces for wireless hardware.\n\tdev <devname> info\n\tdev <devname> set type <type>', c: 1 };
    if (a[0] === 'dev' && a.length === 1) return { o: W.length ? 'phy#0\n' + W.map(show).join('\n') : '', c: 0 };
    if (a[0] === 'dev' && a[1]) {
      const k = a[1], x = this.net.ifs[k];
      if (!x || !x.wifi) return { e: `command failed: No such device (-19)`, c: 237 };
      if (a[2] === 'info' || a.length === 2) return { o: show(k).replace(/^\t/gm, '').replace(/^\t/gm, '\t') + '', c: 0 };
      if (a[2] === 'set' && a[3] === 'type') {
        const t = a[4];
        if (!/^(monitor|managed)$/.test(t || '')) return { e: `invalid interface type ${t || ''}`, c: 1 };
        if (this.euid !== 'root') return { e: 'command failed: Operation not permitted (-1)', c: 255 };
        if (x.up && x.type !== t) return { e: 'command failed: Device or resource busy (-16)', c: 240 };
        x.type = t; return { o: '', c: 0 };
      }
      return { e: `Usage:\tiw [options] dev <devname> set type <type>`, c: 1 };
    }
    if (a[0] === 'list' || a[0] === 'phy') return { o: 'Wiphy phy0\n\tSupported interface modes:\n\t\t * IBSS\n\t\t * managed\n\t\t * AP\n\t\t * monitor', c: 0 };
    return { e: `command failed: Invalid argument (-22)`, c: 1 };
  };

  /* ---------- capabilities ---------- */
  const CAPN = ['chown', 'dac_override', 'dac_read_search', 'fowner', 'fsetid', 'kill', 'setgid', 'setuid', 'setpcap', 'linux_immutable', 'net_bind_service', 'net_broadcast', 'net_admin', 'net_raw', 'ipc_lock', 'ipc_owner', 'sys_module', 'sys_rawio', 'sys_chroot', 'sys_ptrace', 'sys_pacct', 'sys_admin'];
  NETHELP.getcap = 'mostra as capabilities de um programa (getcap /usr/bin/dumpcap)';
  NETHELP.setcap = 'dá capabilities a um programa (precisa de root): setcap cap_net_raw,cap_net_admin=eip /usr/bin/dumpcap';
  P.c_getcap = function (a) {
    if (!this.net) return noNet('getcap');
    const files = a.filter(x => !x.startsWith('-')), rec = a.includes('-r');
    if (!files.length) return { e: 'usage: getcap [-h] [-l] [-n] [-r] [-v] <filename> [<filename> ...]\n\n\tdisplays the capabilities on the queried file(s).', c: 1 };
    const out = [], errs = [];
    files.forEach(p => {
      if (rec) { this.walkTree(p, (path, n) => { if (n && n.t === 'f' && n.caps) out.push(`${path} ${n.caps}`); }); return; }
      const n = this.node(p);
      if (!n) { errs.push(`${p} (No such file or directory)`); return; }
      if (n.caps) out.push(`${p} ${n.caps}`);
    });
    return { o: out.join('\n'), e: errs.join('\n'), c: 0 };
  };
  P.c_setcap = function (a) {
    if (!this.net) return noNet('setcap');
    if (a[0] === '-r') {
      const p = a[1]; const n = p && this.node(p);
      if (this.euid !== 'root') return { e: 'unable to set CAP_SETFCAP effective capability: Operation not permitted', c: 1 };
      if (!n) return { e: `Failed to set capabilities on file '${p || ''}': No such file or directory`, c: 1 };
      n.caps = ''; return { o: '', c: 0 };
    }
    const [spec, p] = a;
    if (!spec || !p) return { e: 'usage: setcap [-h] [-q] [-v] [-n <rootid>] (-r|-|<caps>) <filename> [ ... (-r|-|<capsN>) <filenameN> ]\n\n Note <filename> must be a regular (non-symlink) file.', c: 1 };
    const m = /^([a-z_,]+)([=+])([eip]*)$/.exec(spec);
    const names = m ? m[1].split(',').map(x => x.replace(/^cap_/, '')) : [];
    if (!m || names.some(x => !CAPN.includes(x))) return { e: `fatal error: Invalid argument\nusage: setcap [-q] [-v] [-n <rootid>] (-r|-|<caps>) <filename>\n\nNote <filename> must be a regular (non-symlink) file.`, c: 1 };
    if (this.euid !== 'root') return { e: 'unable to set CAP_SETFCAP effective capability: Operation not permitted', c: 1 };
    const n = this.node(p);
    if (!n) return { e: `Failed to set capabilities on file '${p}': No such file or directory`, c: 1 };
    const fl = m[3].split('').sort((x, y) => 'eip'.indexOf(x) - 'eip'.indexOf(y)).join('');
    n.caps = names.sort((x, y) => CAPN.indexOf(x) - CAPN.indexOf(y)).map(x => 'cap_' + x).join(',') + '=' + fl;
    return { o: '', c: 0 };
  };

  /* ---------- usermod -aG (grupos), sem mexer no usermod do shell ---------- */
  const usermod0 = P.c_usermod;
  P.c_usermod = function (a) {
    const g = a.findIndex(x => /^-a?G$/.test(x) || x === '-aG');
    if (this.net && g >= 0) {
      const grp = a[g + 1], u = a[a.length - 1];
      if (!this.users[u]) return { e: `usermod: user '${u}' does not exist`, c: 6 };
      if (this.euid !== 'root') return { e: 'usermod: Permission denied.\nusermod: cannot lock /etc/passwd; try again later.', c: 1 };
      grp.split(',').forEach(x => { if (!this.users[u].groups.includes(x)) this.users[u].groups.push(x); });
      return { o: '', c: 0 };
    }
    return usermod0.call(this, a);
  };

  /* ---------- file e strings sabem o que é um .pcap ou um .pem ---------- */
  const file0 = P.c_file, strings0 = P.c_strings;
  P.c_file = function (a) {
    if (!this.net) return file0.call(this, a);
    const out = [];
    a.forEach(p0 => {
      const n = this.node(p0), p = this.tilde(p0);
      if (n && n.cap && this.can(n, 4)) out.push(`${p}: pcap capture file, microsecond ts (little-endian) - version 2.4 (Ethernet, capture length ${SNAP})`);
      else if (n && n.t === 'f' && /^-----BEGIN CERTIFICATE-----/.test(n.c)) out.push(`${p}: PEM certificate`);
      else out.push(file0.call(this, [p0]).o);
    });
    return { o: out.join('\n'), c: 0 };
  };
  P.c_strings = function (a, stdin) {
    if (!this.net) return strings0.call(this, a, stdin);
    const files = a.filter(x => !x.startsWith('-'));
    const n = files.length === 1 ? this.node(files[0]) : null;
    if (!n || !n.cap) return strings0.call(this, a, stdin);
    if (!this.can(n, 4)) return { e: `strings: ${files[0]}: Permission denied`, c: 1 };
    const b = this.capBytes(n.cap), out = []; let cur = '';
    b.forEach(c => { if ((c >= 32 && c < 127) || c === 9) cur += String.fromCharCode(c); else { if (cur.length >= 4) out.push(cur); cur = ''; } });
    if (cur.length >= 4) out.push(cur);
    return { o: out.join('\n'), c: 0 };
  };

  /* ---------- openssl x509 e openssl verify (certificados salvos) ---------- */
  NETHELP.openssl = 'certificados: openssl x509 -in cert.pem -noout -subject -issuer -dates (-text, -serial, -fingerprint -sha256, -ext subjectAltName); openssl verify -CAfile raiz.pem -untrusted inter.pem cert.pem';
  P.loadCert = function (p0, what) {
    const p = this.tilde(p0), r = this.read('openssl', p);
    if (r.err) return { err: `Could not open file or uri for loading ${what || 'certificate'} from ${p}\n${/denied/.test(r.err) ? 'Permission denied' : 'No such file or directory'}${what ? '' : '\nUnable to load certificate'}` };
    const t = (this.cfg.x509 || {})[this.abs(p)];
    if (!t || !/BEGIN CERTIFICATE/.test(r.c)) return { err: `Could not read ${what || 'certificate'} from ${p}${what ? '' : '\nUnable to load certificate'}` };
    return { cert: certInfo(t, r.c), pem: r.c };
  };
  P.c_openssl = function (a) {
    if (!this.net) return noNet('openssl');
    const sub = a[0];
    if (!sub) return { e: 'openssl: este simulador entende openssl x509 e openssl verify.', c: 1 };
    if (sub === 'version') return { o: 'OpenSSL 3.0.13 30 Jan 2024 (Library: OpenSSL 3.0.13 30 Jan 2024)', c: 0 };
    if (sub === 'x509') {
      let inp = null, noout = false, dg = 'sha1';
      const prints = [];
      for (let i = 1; i < a.length; i++) {
        const x = a[i];
        if (x === '-in') inp = a[++i];
        else if (x === '-noout') noout = true;
        else if (/^-(sha1|sha256)$/.test(x)) dg = x.slice(1);
        else if (x === '-ext') prints.push(['ext', a[++i] || '']);
        else if (x === '-checkend') prints.push(['checkend', a[++i] || '']);
        else if (/^-(subject|issuer|dates|startdate|enddate|serial|fingerprint|text|pubkey|email)$/.test(x)) prints.push([x.slice(1)]);
        else if (x === '-inform' || x === '-outform' || x === '-nameopt') i++;
        else return { e: `x509: Unknown option or message digest: ${x.replace(/^-/, '')}\nx509: Use -help for summary.`, c: 1 };
      }
      if (!inp) return { e: 'openssl x509: neste simulador, informe o arquivo com -in (ex.: openssl x509 -in cert.pem -noout -subject).', c: 1 };
      const L = this.loadCert(inp);
      if (L.err) return { e: L.err, c: 1 };
      const c = L.cert, out = [];
      let code = 0;
      prints.forEach(([k, v]) => {
        if (k === 'subject') out.push('subject=' + c.subject);
        else if (k === 'issuer') out.push('issuer=' + c.issuer);
        else if (k === 'dates') out.push('notBefore=' + c.nb, 'notAfter=' + c.na);
        else if (k === 'startdate') out.push('notBefore=' + c.nb);
        else if (k === 'enddate') out.push('notAfter=' + c.na);
        else if (k === 'serial') out.push('serial=' + c.serial);
        else if (k === 'fingerprint') out.push(`${dg === 'sha1' ? 'SHA1' : dg} Fingerprint=` + (dg === 'sha256' ? sha256b(c.der) : sha1b(c.der)).map(x => h2(x).toUpperCase()).join(':'));
        else if (k === 'text') out.push(c.text.replace(/\n$/, ''));
        else if (k === 'ext') {
          const want = v.split(','), blocks = [];
          want.forEach(w => {
            const label = { subjectAltName: 'X509v3 Subject Alternative Name', basicConstraints: 'X509v3 Basic Constraints', keyUsage: 'X509v3 Key Usage', extendedKeyUsage: 'X509v3 Extended Key Usage' }[w];
            if (!label) return;
            const m = new RegExp(label + ':(.*)\\n\\s+(.*)').exec(c.text);
            if (m) blocks.push(label + ':' + m[1] + '\n    ' + m[2]);
          });
          out.push(blocks.length ? blocks.join('\n') : 'No extensions in certificate');
        } else if (k === 'checkend') {
          const left = certDate(c.na) - this.net.now;
          if (left > +v) out.push('Certificate will not expire'); else { out.push('Certificate will expire'); code = 1; }
        } else if (k === 'pubkey') out.push('-----BEGIN PUBLIC KEY-----\n(chave pública EC P-256; veja -text)\n-----END PUBLIC KEY-----');
      });
      if (!noout) out.push(L.pem.replace(/\n$/, ''));
      return { o: out.join('\n'), c: code };
    }
    if (sub === 'verify') {
      let caf = null, unt = null; const certs = [];
      for (let i = 1; i < a.length; i++) {
        if (a[i] === '-CAfile') caf = a[++i]; else if (a[i] === '-untrusted') unt = a[++i];
        else if (a[i] === '-show_chain' || a[i] === '-verbose') { /* ignorado */ }
        else if (a[i].startsWith('-')) return { e: `verify: Unknown option: ${a[i].replace(/^-/, '')}\nverify: Use -help for summary.`, c: 1 };
        else certs.push(a[i]);
      }
      if (!certs.length) return { e: 'openssl verify: informe o certificado (ex.: openssl verify -CAfile raiz.pem -untrusted intermediaria.pem folha.pem).', c: 1 };
      const pool = { ca: [], mid: [] };
      if (caf) { const r = this.loadCert(caf, 'CA certificates'); if (r.err) return { e: `Error loading file ${caf}`, c: 2 }; pool.ca.push(r.cert); }
      if (unt) { const r = this.loadCert(unt, 'certs of untrusted certificates'); if (r.err) return { e: r.err, c: 2 }; pool.mid.push(r.cert); }
      const out = [], errs = []; let code = 0;
      certs.forEach(p => {
        const L = this.loadCert(p);
        if (L.err) { errs.push(L.err); code = 2; return; }
        const chain = [L.cert]; let cur = L.cert, err = null;
        for (let d = 0; d < 5; d++) {
          if (cur.subject === cur.issuer) { if (!pool.ca.some(x => x.subject === cur.subject)) err = [d, 18, 'self-signed certificate']; break; }
          const up = pool.mid.concat(pool.ca).find(x => x.subject === cur.issuer);
          if (!up) { err = [d, d === 0 ? 20 : 2, d === 0 ? 'unable to get local issuer certificate' : 'unable to get issuer certificate']; break; }
          chain.push(up); cur = up;
          if (pool.ca.includes(up)) break;
        }
        if (!err) { const k = chain.findIndex(x => certDate(x.na) < this.net.now); if (k >= 0) err = [k, 10, 'certificate has expired']; else { const f = chain.findIndex(x => certDate(x.nb) > this.net.now); if (f >= 0) err = [f, 9, 'certificate is not yet valid']; } }
        if (err) { errs.push(`${chain[err[0]].subject}\nerror ${err[1]} at ${err[0]} depth lookup: ${err[2]}\nerror ${this.tilde(p)}: verification failed`); code = 2; }
        else out.push(`${this.tilde(p)}: OK`);
      });
      return { o: out.join('\n'), e: errs.join('\n'), c: code };
    }
    return { e: `Invalid command '${sub}'; type "help" for a list.`, c: 1 };
  };

  /* ---------- wireshark: abre a captura no visualizador de pacotes do navegador (js/pktview.js) ---------- */
  NETHELP.wireshark = 'abre uma captura no visualizador de pacotes, no estilo do Wireshark (wireshark ~/capturas/arquivo.pcap)';
  P.c_wireshark = function (a) {
    if (!this.net) return noNet('wireshark');
    const files = [];
    for (let i = 0; i < a.length; i++) { if (a[i] === '-r') files.push(a[++i]); else if (!a[i].startsWith('-')) files.push(a[i]); }
    if (!files[0]) return { e: 'wireshark: informe o arquivo de captura, por exemplo: wireshark ~/capturas/arquivo.pcap', c: 1 };
    const r = this.openCap('tshark', files[0]);
    if (r.err) return { e: r.err.replace(/^tshark/, 'wireshark'), c: 2 };
    const w = this.walk(this.tilde(files[0]));
    return { o: `Abrindo ${this.tilde(files[0])} no visualizador de pacotes (${r.pkts.length} pacote${r.pkts.length === 1 ? '' : 's'}).`, c: 0, wire: { key: w.n.cap, name: this.tilde(files[0]).split('/').pop() } };
  };

  /* Visualizador de pacotes (js/pktview.js): as MESMAS funções do tshark simulado, sem passar pelo terminal.
     rows: as colunas do resumo do tshark; tree: o texto do -V; filter: o -Y (com a mesma mensagem de erro). */
  const view = {
    rows(pkts) { CUR = anaOf(pkts); return pkts.map(pk => { const [s, d] = addrs(pk); return { no: pk.no, time: sec(pk.rel), src: s, dst: d, proto: proto(pk), len: pk.b.length, info: info(pk).replace(/\s+$/, '') }; }); },
    tree(pkts, pk, prevDispUs) { CUR = anaOf(pkts); return verbose(pk, CUR.get(pk), prevDispUs); },
    filter(pkts, src) {
      let f;
      try { f = dfCompile(src); } catch (e) { if (e instanceof DfErr) return { err: 'tshark: ' + e.message }; throw e; }
      CUR = anaOf(pkts);
      return { list: pkts.filter(pk => f(pk)) };
    },
    hex: wsHex,
    FL
  };

  /* para scripts/pcap.mjs, para o visualizador de pacotes e para os testes */
  G.CVNet = { build, pcapFile, bpfCompile, dfCompile, tdPacket, tsSummary, verbose, certInfo, sha256b, view };
})(typeof window !== 'undefined' ? window : globalThis);
