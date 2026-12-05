/* Cyber Visual — scripts/pcap.mjs
   Gera os arquivos .pcap dos labs de captura de tráfego para baixar e abrir no Wireshark de verdade.
   Usa os MESMOS dados e o MESMO código do terminal simulado: as capturas de cada lab (cfg.caps com "dl")
   são montadas por js/netcap.js, byte a byte, e gravadas como pcap clássico (magic a1b2c3d4, versão 2.4,
   microssegundos, link-type 1 = Ethernet). Depois cada arquivo é relido por um leitor simples daqui, que
   confere o cabeçalho, os registros e os checksums de IP, TCP, UDP e ICMP.
   Chamado por scripts/build.mjs (grava em dist/pcap/); também roda sozinho: node scripts/pcap.mjs [pasta]. */
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';

const ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..');
const read = f => fs.readFileSync(path.join(ROOT, f), 'utf8');

/* Lê um pcap e confere a estrutura; devolve o número de pacotes ou lança erro. */
export function checkPcap(buf) {
  const u32 = o => buf.readUInt32LE(o);
  if (buf.length < 24 || u32(0) !== 0xa1b2c3d4) throw new Error('magic inválido');
  if (buf.readUInt16LE(4) !== 2 || buf.readUInt16LE(6) !== 4) throw new Error('versão diferente de 2.4');
  if (u32(20) !== 1) throw new Error('link-type diferente de Ethernet (1)');
  const sum = (o, n, init) => { let s = init || 0; for (let i = 0; i < n; i += 2) s += (buf[o + i] << 8) + (i + 1 < n ? buf[o + i + 1] : 0); while (s >> 16) s = (s & 0xffff) + (s >> 16); return s; };
  let o = 24, n = 0, last = 0;
  const tlsState = {};
  while (o < buf.length) {
    if (o + 16 > buf.length) throw new Error(`registro ${n + 1} cortado`);
    const ts = u32(o) * 1e6 + u32(o + 4), incl = u32(o + 8), orig = u32(o + 12);
    if (incl !== orig || incl > 262144 || o + 16 + incl > buf.length) throw new Error(`registro ${n + 1} com tamanho inválido`);
    if (ts < last) throw new Error(`pacote ${n + 1} fora de ordem no tempo`);
    if (u32(o + 4) >= 1e6) throw new Error(`pacote ${n + 1}: microssegundos inválidos`);
    last = ts;
    const f = o + 16, type = buf.readUInt16BE(f + 12);
    if (type === 0x0800) {
      const ip = f + 14, ihl = (buf[ip] & 15) * 4, tot = buf.readUInt16BE(ip + 2), proto = buf[ip + 9];
      if (buf[ip] >> 4 !== 4 || 14 + tot !== incl) throw new Error(`pacote ${n + 1}: tamanho IP não bate com o quadro`);
      if (sum(ip, ihl) !== 0xffff) throw new Error(`pacote ${n + 1}: checksum IP errado`);
      const l4 = ip + ihl, len = tot - ihl;
      let pseudo = 0;
      for (let k = 12; k < 20; k += 2) pseudo += buf.readUInt16BE(ip + k);
      pseudo += proto + len;
      if (proto === 6 && sum(l4, len, pseudo) !== 0xffff) throw new Error(`pacote ${n + 1}: checksum TCP errado`);
      if (proto === 17 && buf.readUInt16BE(l4 + 6) && sum(l4, len, pseudo) !== 0xffff) throw new Error(`pacote ${n + 1}: checksum UDP errado`);
      if (proto === 1 && sum(l4, len) !== 0xffff) throw new Error(`pacote ${n + 1}: checksum ICMP errado`);
      if (proto === 6) {
        const sp = buf.readUInt16BE(l4), dp = buf.readUInt16BE(l4 + 2), hl = (buf[l4 + 12] >> 4) * 4, pl = buf.subarray(l4 + hl, ip + tot);
        if (pl.length && (sp === 443 || dp === 443)) tls(pl, `${buf.readUInt32BE(ip + 12)}:${sp}`, n + 1, tlsState);
      }
    } else if (type !== 0x0806) throw new Error(`pacote ${n + 1}: ethertype ${type.toString(16)} inesperado`);
    o += 16 + incl; n++;
  }
  return n;
}

/* Confere os registros TLS de um segmento: tipo, versão e tamanhos batendo byte a byte; nas mensagens de
   handshake em claro, os tamanhos internos (Client/Server Hello, extensões, SNI, lista de certificados e o
   cabeçalho DER de cada certificado). Depois do Change Cipher Spec de um lado, o handshake daquele lado é cifrado. */
function tls(b, side, no, st) {
  const bad = m => { throw new Error(`pacote ${no}: TLS ${m}`); };
  let o = 0;
  while (o < b.length) {
    if (o + 5 > b.length) bad('registro cortado');
    const ct = b[o], ver = b.readUInt16BE(o + 1), len = b.readUInt16BE(o + 3), body = b.subarray(o + 5, o + 5 + len);
    if (![20, 21, 22, 23].includes(ct)) bad(`tipo de registro ${ct} inválido`);
    if (ver !== 0x0301 && ver !== 0x0303) bad(`versão de registro ${ver.toString(16)}`);
    if (body.length !== len || len === 0) bad('tamanho de registro não bate');
    if (ct === 20) { if (len !== 1 || body[0] !== 1) bad('Change Cipher Spec inválido'); st[side] = true; }
    if (ct === 22 && !st[side]) {
      let h = 0;
      while (h < body.length) {
        const t = body[h], hl = body.readUIntBE(h + 1, 3), m = body.subarray(h + 4, h + 4 + hl);
        if (m.length !== hl) bad(`handshake tipo ${t} com tamanho errado`);
        if (t === 1 || t === 2) {
          if (m.readUInt16BE(0) !== 0x0303) bad('versão do Hello');
          let k = 34; k += 1 + m[k];
          if (t === 1) { k += 2 + m.readUInt16BE(k); k += 1 + m[k]; } else k += 3;
          const el = m.readUInt16BE(k); k += 2;
          if (k + el !== m.length) bad('extensões não fecham com o Hello');
          for (let e = k; e < m.length;) {
            const et = m.readUInt16BE(e), elen = m.readUInt16BE(e + 2);
            if (et === 0) { const nl = m.readUInt16BE(e + 7); if (m.readUInt16BE(e + 4) !== nl + 3 || elen !== nl + 5 || m[e + 6] !== 0) bad('SNI malformado'); }
            e += 4 + elen;
            if (e > m.length) bad('extensão passa do fim');
          }
        } else if (t === 11) {
          const total = m.readUIntBE(0, 3);
          if (total + 3 !== m.length) bad('lista de certificados');
          for (let c = 3; c < m.length;) {
            const cl = m.readUIntBE(c, 3), der = m.subarray(c + 3, c + 3 + cl);
            if (der[0] !== 0x30 || der[1] !== 0x82 || der.readUInt16BE(2) + 4 !== cl) bad('certificado DER malformado');
            c += 3 + cl;
          }
        } else if (![12, 14, 16].includes(t)) bad(`tipo de handshake ${t} inesperado`);
        h += 4 + hl;
      }
    }
    o += 5 + len;
  }
}

export function makePcaps(outDir) {
  const ctx = { window: {}, TextEncoder };
  vm.createContext(ctx);
  const html = read('index.html');
  const srcs = [...html.matchAll(/<script src="([^"]+)"/g)].map(m => m[1]);
  ['js/shell.js', 'js/netcap.js'].concat(srcs.filter(s => s.startsWith('data/labs/'))).forEach(f => vm.runInContext(read(f), ctx, { filename: f }));
  const W = ctx.window, out = [];
  fs.mkdirSync(outDir, { recursive: true });
  (W.LABS || []).forEach(lab => {
    const caps = (lab.cfg && lab.cfg.caps) || {};
    const dls = Object.keys(caps).filter(k => caps[k].dl);
    if (!dls.length) return;
    const sh = new W.CVShell(JSON.parse(JSON.stringify(lab.cfg)));
    dls.forEach(k => {
      const buf = Buffer.from(sh.capBytes(k));
      const n = checkPcap(buf);
      const file = path.join(outDir, caps[k].dl + '.pcap');
      fs.writeFileSync(file, buf);
      out.push({ lab: lab.id, file, packets: n, bytes: buf.length });
    });
  });
  return out;
}

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(new URL(import.meta.url).pathname)) {
  const dir = path.resolve(process.argv[2] || path.join(ROOT, 'dist', 'pcap'));
  makePcaps(dir).forEach(r => console.log(`✓ ${path.relative(ROOT, r.file)}: ${r.packets} pacotes, ${r.bytes} bytes (lab ${r.lab})`));
}
