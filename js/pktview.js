/* Cyber Visual — js/pktview.js
   Visualizador de pacotes no estilo do Wireshark, para as capturas dos labs de redes.
   Três painéis: lista de pacotes (as mesmas colunas e valores do resumo do tshark simulado), detalhes em
   árvore (o texto do tshark -V, que js/netcap.js já gera igual ao tshark 4.2.2) e bytes em hexadecimal + ASCII.
   Clicar num campo da árvore destaca os bytes dele; clicar num byte (ou andar com as setas nos bytes) seleciona
   o campo mais específico que contém aquele byte. O filtro de exibição é o mesmo motor do -Y do tshark simulado.

   Onde aparece:
   - #pacotes (lista das capturas que têm .pcap para baixar) e #pacotes-<nome> (uma captura), dentro da aba Labs;
   - no lab, o botão "Abrir no visualizador" e o comando "wireshark arquivo.pcap" abrem uma janela com a captura.
   Os pacotes são montados por js/netcap.js a partir dos dados do lab (cfg.caps); nada é enviado a servidor.
   Vai no mesmo arquivo sob demanda dos labs (scripts/build.mjs), então não pesa a página inicial. */
(function () {
  'use strict';
  const esc = s => String(s).replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
  const V = () => window.CVNet && window.CVNet.view;
  const h2 = v => (v < 16 ? '0' : '') + v.toString(16);
  const rd16 = (b, i) => (b[i] << 8) | b[i + 1];
  const rd24 = (b, i) => (b[i] << 16) | (b[i + 1] << 8) | b[i + 2];
  let uid = 0;

  /* ---------- capturas publicadas (cfg.caps com "dl", as mesmas de dist/pcap/) ---------- */
  let CAPS = null;
  function caps() {
    if (CAPS) return CAPS;
    CAPS = [];
    (window.LABS || []).forEach(lab => {
      const c = lab.cfg && lab.cfg.caps;
      if (!c) return;
      Object.keys(c).forEach(k => { if (c[k].dl) CAPS.push({ dl: c[k].dl, key: k, lab, file: c[k].dl + '.pcap', live: !k.startsWith('/') }); });
    });
    return CAPS;
  }
  const shells = {};
  const shellOf = lab => shells[lab.id] || (shells[lab.id] = new window.CVShell(JSON.parse(JSON.stringify(lab.cfg))));
  const pktsOf = cap => shellOf(cap.lab).capPkts(cap.key);

  /* ---------- cores das linhas: regras padrão do Wireshark, na mesma ordem (a primeira que casa vale) ---------- */
  function color(pk) {
    const FL = V().FL, t = pk.tcp;
    if (t && (t.fl & FL.R)) return 'rst';
    if (pk.http || (t && (t.sp === 80 || t.dp === 80))) return 'http';
    if (t && (t.fl & (FL.S | FL.F))) return 'synfin';
    if (t) return 'tcp';
    if (pk.udp) return 'udp';
    if (pk.arp) return 'arp';
    if (pk.icmp) return 'icmp';
    return '';
  }
  const LEGEND = [['http', 'HTTP (e porta 80)'], ['synfin', 'TCP SYN ou FIN'], ['rst', 'TCP RST'], ['tcp', 'TCP'], ['udp', 'UDP e DNS'], ['arp', 'ARP'], ['icmp', 'ICMP']];

  /* ---------- árvore: o texto do tshark -V vira nós (4 espaços por nível) ---------- */
  function parseTree(txt) {
    const roots = [], stack = [];
    txt.split('\n').forEach(line => {
      if (!line.trim() || /^[0-9a-f]{4} {2}[0-9a-f]{2}( |$)/.test(line)) return; /* linha em branco e o hexadecimal de "Data" */
      const m = /^( *)(.*)$/.exec(line), d = Math.floor(m[1].length / 4);
      const n = { d, t: m[2], k: [], r: null, p: null };
      while (stack.length && stack[stack.length - 1].d >= d) stack.pop();
      const par = stack[stack.length - 1];
      if (par) { n.p = par; par.k.push(n); } else roots.push(n);
      stack.push(n);
    });
    return roots;
  }

  /* Bytes de cada campo: a posição de cada campo no quadro, calculada a partir da estrutura do pacote
     (Ethernet 14 bytes, IPv4 20, TCP 20 + opções, UDP 8, DNS, HTTP linha a linha, registros TLS). */
  const R = (n, s, e) => { if (n && s != null && e > s) n.r = [s, e]; };
  const all = (n, s, e) => { if (!n) return; R(n, s, e); n.k.forEach(x => all(x, s, e)); };
  const kid = (n, re) => n && n.k.find(x => re.test(x.t));
  const kids = (n, re) => (n ? n.k.filter(x => re.test(x.t)) : []);
  const fields = (n, list) => { if (n) n.k.forEach(x => { const f = list.find(l => l[0].test(x.t)); if (f) all(x, f[1], f[2]); }); };
  function annotate(roots, pk) {
    const b = pk.b, n = b.length, top = re => roots.find(x => re.test(x.t));
    R(top(/^Frame \d/), 0, n);
    const eth = top(/^Ethernet II/);
    if (eth) {
      R(eth, 0, 14);
      fields(eth, [[/^Destination:/, 0, 6], [/^Source:/, 6, 12], [/^Type:/, 12, 14]]);
      /* os bits LG e IG ficam no 1º byte do endereço; o Wireshark destaca os 3 bytes do fabricante (OUI) */
      [[/^Destination:/, 0], [/^Source:/, 6]].forEach(([re, s]) => { const x = kid(eth, re); if (x) x.k.forEach(y => { if (/= (LG|IG) bit/.test(y.t)) R(y, s, s + 3); }); });
    }
    const arp = top(/^Address Resolution Protocol/);
    if (arp) {
      R(arp, 14, 42);
      fields(arp, [[/^Hardware type/, 14, 16], [/^Protocol type/, 16, 18], [/^Hardware size/, 18, 19], [/^Protocol size/, 19, 20], [/^Opcode/, 20, 22], [/^Sender MAC/, 22, 28], [/^Sender IP/, 28, 32], [/^Target MAC/, 32, 38], [/^Target IP/, 38, 42]]);
    }
    const ip = top(/^Internet Protocol Version 4/);
    if (ip) {
      R(ip, 14, 34);
      fields(ip, [[/= Version:/, 14, 15], [/= Header Length:/, 14, 15], [/^Differentiated Services Field/, 15, 16], [/^Total Length/, 16, 18], [/^Identification/, 18, 20], [/= Flags:/, 20, 21],
        [/= Fragment Offset/, 20, 22], [/^Time to Live/, 22, 23], [/^Protocol:/, 23, 24], [/^Header Checksum:/, 24, 26], [/^Source Address/, 26, 30], [/^Destination Address/, 30, 34]]);
    }
    const icmp = top(/^Internet Control Message Protocol/);
    if (icmp) {
      R(icmp, 34, n);
      fields(icmp, [[/^Type:/, 34, 35], [/^Code:/, 35, 36], [/^Checksum:/, 36, 38], [/^Identifier/, 38, 40], [/^Sequence Number/, 40, 42], [/^Timestamp from icmp data:/, 42, 50], [/^Data \(/, 50, n]]);
    }
    const udp = top(/^User Datagram Protocol/);
    if (udp) {
      R(udp, 34, 42);
      fields(udp, [[/^Source Port/, 34, 36], [/^Destination Port/, 36, 38], [/^Length/, 38, 40], [/^Checksum:/, 40, 42], [/^UDP payload/, 42, n]]);
    }
    const dns = top(/^Domain Name System/);
    if (dns && pk.dns) {
      R(dns, 42, n);
      const ql = pk.dns.q.length + 2, qe = 54 + ql + 4;
      fields(dns, [[/^Transaction ID/, 42, 44], [/^Flags:/, 44, 46], [/^Questions/, 46, 48], [/^Answer RRs/, 48, 50], [/^Authority RRs/, 50, 52], [/^Additional RRs/, 52, 54], [/^Queries$/, 54, qe], [/^Answers$/, qe, n]]);
      kid(dns, /^Queries$/) && kid(dns, /^Queries$/).k.forEach(q => fields(q, [[/^Name:/, 54, 54 + ql], [/^\[Name Length/, 54, 54 + ql], [/^\[Label Count/, 54, 54 + ql], [/^Type:/, 54 + ql, 56 + ql], [/^Class:/, 56 + ql, 58 + ql]]));
      kids(kid(dns, /^Answers$/), /type A/).forEach((a, i) => {
        const s = qe + 16 * i;
        all(a, s, s + 16);
        fields(a, [[/^Name:/, s, s + 2], [/^Type:/, s + 2, s + 4], [/^Class:/, s + 4, s + 6], [/^Time to live/, s + 6, s + 10], [/^Data length/, s + 10, s + 12], [/^Address:/, s + 12, s + 16]]);
      });
    }
    const tcp = top(/^Transmission Control Protocol/);
    if (tcp && pk.tcp) {
      const hl = pk.tcp.hl, P = 34 + hl;
      R(tcp, 34, P);
      fields(tcp, [[/^Source Port/, 34, 36], [/^Destination Port/, 36, 38], [/^Sequence Number/, 38, 42], [/^Acknowledgment [Nn]umber/, 42, 46], [/= Header Length/, 46, 47], [/^Flags:/, 46, 48],
        [/^Window:/, 48, 50], [/^Checksum:/, 50, 52], [/^Urgent Pointer/, 52, 54], [/^Options:/, 54, P], [/^TCP payload/, P, n]]);
      const SZ = { mss: 4, sackOK: 2, TS: 10, nop: 1, wscale: 3 };
      let o = 54;
      kids(kid(tcp, /^Options:/), /^TCP Option - /).forEach((x, i) => {
        const op = pk.tcp.opts[i], len = op ? SZ[op[0]] || 1 : 1;
        all(x, o, o + len);
        fields(x, [[/^Kind:/, o, o + 1], [/^Length:/, o + 1, o + 2]]);
        x.k.forEach(y => { if (!/^(Kind|Length):/.test(y.t) && len > 2) R(y, o + 2, o + len); });
        o += len;
      });
      if (pk.http) http(roots, pk, P);
      else if (pk.tls) tls(top(/^Transport Layer Security/), pk, P);
      else all(top(/^Data \(/), P, n);
    }
    return roots;
  }
  function http(roots, pk, P) {
    const b = pk.b, n = b.length, txt = String.fromCharCode.apply(null, pk.pl), h = pk.http;
    const node = roots.find(x => /^Hypertext Transfer Protocol/.test(x.t));
    if (!node) return;
    const hEnd = txt.indexOf('\r\n\r\n'), bs = hEnd < 0 ? txt.length : hEnd + 4;
    R(node, P, n);
    let pos = 0;
    node.k.forEach(x => {
      if (/^\[/.test(x.t)) return;
      if (/^File Data:/.test(x.t)) { all(x, P + bs, n); return; }
      if (!/\\r\\n$/.test(x.t)) return;
      const len = x.t.length - 4;
      all(x, P + pos, P + pos + len + 2);
      if (pos === 0) {
        const s = P;
        if (h.req) fields(x, [[/^Request Method/, s, s + h.method.length], [/^Request URI/, s + h.method.length + 1, s + h.method.length + 1 + h.uri.length], [/^Request Version/, s + h.method.length + h.uri.length + 2, s + len]]);
        else fields(x, [[/^Response Version/, s, s + h.ver.length], [/^Status Code/, s + h.ver.length + 1, s + h.ver.length + 4], [/^Response Phrase/, s + h.ver.length + 5, s + len]]);
      }
      pos += len + 2;
    });
    /* corpo: formulário, JSON ou texto linha a linha */
    const B = P + bs;
    const form = roots.find(x => /^HTML Form URL Encoded/.test(x.t));
    if (form) {
      R(form, B, n);
      const raw = txt.slice(bs), items = kids(form, /^Form item:/);
      let p = 0;
      raw.split('&').forEach((it, i) => {
        const x = items[i], s = B + p, e = s + it.length, eq = it.indexOf('=');
        if (x) { all(x, s, e); if (eq >= 0) fields(x, [[/^Key:/, s, s + eq], [/^Value:/, s + eq + 1, e]]); }
        p += it.length + 1;
      });
    }
    all(roots.find(x => /^JavaScript Object Notation/.test(x.t)), B, n);
    const lines = roots.find(x => /^Line-based text data/.test(x.t));
    if (lines) {
      R(lines, B, n);
      let s = B;
      lines.k.forEach(x => { let e = s; while (e < n && b[e] !== 10) e++; if (e < n) e++; R(x, s, e); s = e; });
    }
  }
  function tls(node, pk, P) {
    if (!node) return;
    const b = pk.b, n = b.length;
    R(node, P, n);
    let o = P;
    kids(node, /Record Layer:/).forEach(rec => {
      if (o + 5 > n) return;
      const len = rd16(b, o + 3), e = Math.min(n, o + 5 + len);
      all(rec, o, e);
      fields(rec, [[/^(Content|Opaque) Type:/, o, o + 1], [/^Version:/, o + 1, o + 3], [/^Length:/, o + 3, o + 5]]);
      rec.k.forEach(x => { if (/^(Handshake Protocol|Change Cipher Spec Message|Encrypted Application Data)/.test(x.t)) all(x, o + 5, e); });
      const hs = kid(rec, /^Handshake Protocol: (?!Encrypted)/);
      if (hs) hsFields(hs, b, o + 5, e);
      o = e;
    });
  }
  function hsFields(hs, b, s, end) {
    const t = b[s], hl = rd24(b, s + 1);
    fields(hs, [[/^Handshake Type:/, s, s + 1], [/^Length:/, s + 1, s + 4]]);
    let q = s + 4;
    if (t === 1 || t === 2) {
      fields(hs, [[/^Version:/, q, q + 2], [/^Random:/, q + 2, q + 34]]);
      fields(kid(hs, /^Random:/), [[/^GMT Unix Time/, q + 2, q + 6], [/^Random Bytes/, q + 6, q + 34]]);
      q += 34;
      const sl = b[q];
      fields(hs, [[/^Session ID Length/, q, q + 1], [/^Session ID:/, q + 1, q + 1 + sl]]);
      q += 1 + sl;
      if (t === 1) {
        const cl = rd16(b, q);
        fields(hs, [[/^Cipher Suites Length/, q, q + 2], [/^Cipher Suites \(/, q + 2, q + 2 + cl]]);
        kids(kid(hs, /^Cipher Suites \(/), /^Cipher Suite:/).forEach((x, i) => R(x, q + 2 + 2 * i, q + 4 + 2 * i));
        q += 2 + cl;
        const ml = b[q];
        fields(hs, [[/^Compression Methods Length/, q, q + 1], [/^Compression Methods \(/, q + 1, q + 1 + ml]]);
        kids(kid(hs, /^Compression Methods \(/), /^Compression Method:/).forEach((x, i) => R(x, q + 1 + i, q + 2 + i));
        q += 1 + ml;
      } else {
        fields(hs, [[/^Cipher Suite:/, q, q + 2], [/^Compression Method:/, q + 2, q + 3]]);
        q += 3;
      }
      fields(hs, [[/^Extensions Length/, q, q + 2]]);
      q += 2;
      kids(hs, /^Extension: /).forEach(x => {
        const el = rd16(b, q + 2), d = q + 4;
        all(x, q, d + el);
        x.k.forEach(y => { if (!/^(Type|Length):/.test(y.t)) all(y, d, d + el); });
        fields(x, [[/^Type:/, q, q + 2], [/^Length:/, q + 2, q + 4]]);
        const sni = kid(x, /^Server Name Indication extension/);
        if (sni) fields(sni, [[/^Server Name list length/, d, d + 2], [/^Server Name Type/, d + 2, d + 3], [/^Server Name length/, d + 3, d + 5], [/^Server Name:/, d + 5, d + el]]);
        q = d + el;
      });
    } else if (t === 11) {
      fields(hs, [[/^Certificates Length/, q, q + 3], [/^Certificates \(/, q + 3, Math.min(end, s + 4 + hl)]]);
      let c = q + 3, len = 0;
      (kid(hs, /^Certificates \(/) || { k: [] }).k.forEach(x => {
        if (/^Certificate Length/.test(x.t)) { len = rd24(b, c); R(x, c, c + 3); c += 3; }
        else if (/^Certificate( \[truncated\])?:/.test(x.t)) { all(x, c, c + len); c += len; }
      });
    } else if (t === 12) {
      const p = q, kl = b[p + 3], sl = rd16(b, p + 6 + kl);
      const x = kid(hs, /^EC Diffie-Hellman Server Params/);
      all(x, p, Math.min(end, s + 4 + hl));
      fields(x, [[/^Curve Type/, p, p + 1], [/^Named Curve/, p + 1, p + 3], [/^Pubkey Length/, p + 3, p + 4], [/^Pubkey:/, p + 4, p + 4 + kl],
        [/^Signature Algorithm/, p + 4 + kl, p + 6 + kl], [/^Signature Length/, p + 6 + kl, p + 8 + kl], [/^Signature:/, p + 8 + kl, p + 8 + kl + sl]]);
      fields(kid(x, /^Signature Algorithm/), [[/./, p + 4 + kl, p + 6 + kl]]);
    } else if (t === 16) {
      const x = kid(hs, /^EC Diffie-Hellman Client Params/);
      all(x, q, Math.min(end, s + 4 + hl));
      fields(x, [[/^Pubkey Length/, q, q + 1], [/^Pubkey:/, q + 1, q + 1 + b[q]]]);
    }
  }

  /* ---------- o visualizador ---------- */
  const COLS = [['no', 'No.'], ['time', 'Time'], ['src', 'Source'], ['dst', 'Destination'], ['proto', 'Protocol'], ['len', 'Length'], ['info', 'Info']];
  function mount(el, o) {
    const id = 'pv' + (++uid), v = V();
    const pkts = o.pkts, rows = v.rows(pkts), cls = pkts.map(color);
    const st = { list: pkts.map((p, i) => i), sel: pkts.length ? 0 : -1, flt: '', roots: [], nodes: [], cur: null, open: new Set(), cursor: -1 };
    el.innerHTML =
      `<div class="pv" id="${id}">` +
      `<form class="pv-flt" role="search" aria-label="Filtro de exibição"><label for="${id}F">Filtro de exibição</label>` +
      `<div class="pv-fi"><input id="${id}F" type="text" autocomplete="off" autocapitalize="off" autocorrect="off" spellcheck="false" placeholder="ex.: http.request, tls.handshake.type == 1, ip.addr == 10.20.0.66" aria-describedby="${id}Fh ${id}E">` +
      `<button type="submit" class="hb sm pri">Aplicar</button><button type="button" class="hb sm" data-pv="clear">Limpar</button></div>` +
      `<p class="pv-fh" id="${id}Fh">O mesmo filtro do <code>tshark -Y</code>. Enter aplica; vazio mostra todos os pacotes.</p>` +
      `<pre class="pv-err" id="${id}E" role="alert"></pre></form>` +
      `<p class="pv-st" role="status" aria-live="polite" id="${id}S"></p>` +
      `<div class="pv-panes">` +
      `<div class="pv-list"><table role="grid" aria-readonly="true" aria-label="Lista de pacotes" aria-describedby="${id}Lh"><thead><tr>${COLS.map(c => `<th scope="col" class="pv-c-${c[0]}">${c[1]}</th>`).join('')}</tr></thead><tbody></tbody></table></div>` +
      `<p class="sr-only" id="${id}Lh">Setas para cima e para baixo trocam o pacote; Home e End vão ao primeiro e ao último.</p>` +
      `<div class="pv-low"><section class="pv-det" aria-labelledby="${id}Th"><h3 class="pv-ph" id="${id}Th">Detalhes do pacote</h3><div class="pv-tree-w"><ul class="pv-tree" role="tree" aria-labelledby="${id}Th" aria-describedby="${id}Tt"></ul></div>` +
      `<p class="sr-only" id="${id}Tt">Setas para cima e para baixo andam pelos campos; seta para a direita abre e para a esquerda fecha. O campo escolhido destaca os bytes ao lado.</p></section>` +
      `<section class="pv-bytes" aria-labelledby="${id}Bh"><h3 class="pv-ph" id="${id}Bh">Bytes</h3><div class="pv-hex" tabindex="0" role="group" aria-labelledby="${id}Bh" aria-describedby="${id}Bt"></div>` +
      `<p class="pv-bs" id="${id}Bt" aria-live="polite"></p></section></div>` +
      `</div>` +
      `<ul class="pv-leg" aria-label="Cores das linhas">${LEGEND.map(([k, t]) => `<li><i class="pvr-${k}" aria-hidden="true"></i>${esc(t)}</li>`).join('')}</ul>` +
      `</div>`;
    const $ = s => el.querySelector(s);
    const tb = $('tbody'), treeEl = $('.pv-tree'), hexEl = $('.pv-hex'), inp = $('#' + id + 'F');
    const listW = $('.pv-list'), treeW = $('.pv-tree-w');
    /* rola só o painel (nunca a página) para mostrar o elemento */
    const reveal = (x, pane) => {
      if (!x || !pane) return;
      const a = x.getBoundingClientRect(), p = pane.getBoundingClientRect(), head = pane === listW ? ($('thead').offsetHeight || 0) : 0;
      if (a.top < p.top + head) pane.scrollTop -= p.top + head - a.top;
      else if (a.bottom > p.bottom) pane.scrollTop += a.bottom - p.bottom;
    };

    function status() {
      const N = pkts.length, D = st.list.length;
      $('#' + id + 'S').textContent = `Pacotes: ${N} · Exibidos: ${D} (${N ? (D / N * 100).toFixed(1).replace('.', ',') : '0,0'}%)` + (st.flt ? ` · Filtro: ${st.flt}` : '');
    }
    function drawList() {
      if (!st.list.length) { tb.innerHTML = `<tr><td colspan="7" class="pv-none">Nenhum pacote corresponde ao filtro.</td></tr>`; return; }
      tb.innerHTML = st.list.map(i => {
        const r = rows[i], on = i === st.sel;
        return `<tr id="${id}r${i}" data-i="${i}" class="pvr-${cls[i] || 'none'}${on ? ' on' : ''}" aria-selected="${on}" tabindex="${on ? 0 : -1}">` +
          COLS.map(c => `<td class="pv-c-${c[0]}">${esc(r[c[0]])}</td>`).join('') + '</tr>';
      }).join('');
    }
    function pick(i, focus) {
      if (i == null || i < 0) return;
      const old = tb.querySelector('tr.on');
      if (old) { old.classList.remove('on'); old.setAttribute('aria-selected', 'false'); old.tabIndex = -1; }
      st.sel = i;
      const tr = $('#' + id + 'r' + i);
      if (tr) { tr.classList.add('on'); tr.setAttribute('aria-selected', 'true'); tr.tabIndex = 0; reveal(tr, listW); if (focus) tr.focus({ preventScroll: true }); }
      detail();
    }

    /* ---------- detalhes e bytes ---------- */
    const keyOf = nd => (nd.p ? keyOf(nd.p) + '>' : '') + nd.t.replace(/[:(=].*$/, '').trim();
    function detail() {
      st.cur = null; st.cursor = -1;
      if (st.sel < 0 || !st.list.includes(st.sel)) { treeEl.innerHTML = ''; hexEl.innerHTML = ''; $('#' + id + 'Bt').textContent = ''; return; }
      const pk = pkts[st.sel], k = st.list.indexOf(st.sel), prev = k > 0 ? pkts[st.list[k - 1]].us : null;
      st.roots = annotate(parseTree(v.tree(pkts, pk, prev)), pk);
      st.nodes = [];
      const walk = (ns, lvl) => ns.map(nd => {
        const i = st.nodes.push(nd) - 1, has = nd.k.length > 0, op = has && st.open.has(keyOf(nd));
        nd.i = i;
        return `<li role="treeitem" id="${id}n${i}" data-n="${i}" aria-level="${lvl}" aria-selected="false" tabindex="-1"${has ? ` aria-expanded="${op}"` : ''}>` +
          `<span class="pv-tl${nd.r ? '' : ' pv-gen'}"><span class="pv-tw" aria-hidden="true"></span><span id="${id}n${i}l">${esc(nd.t)}</span></span>` +
          (has ? `<ul role="group"${op ? '' : ' hidden'}>${walk(nd.k, lvl + 1)}</ul>` : '') + '</li>';
      }).join('');
      treeEl.innerHTML = walk(st.roots, 1);
      const first = treeEl.querySelector('[role="treeitem"]');
      if (first) first.tabIndex = 0;
      /* bytes: 16 por linha, como o painel de bytes do Wireshark */
      const b = pk.b;
      let hx = '';
      for (let o2 = 0; o2 < b.length; o2 += 16) {
        let hs = '', as = '';
        for (let j = 0; j < 16; j++) {
          const p = o2 + j;
          if (p < b.length) {
            /* o espaço depois de cada byte também acende quando o campo continua (destaque contínuo, como no Wireshark) */
            hs += `<span data-o="${p}">${h2(b[p])}</span>` + (j < 15 ? `<span data-s="${p}">${j === 7 ? '  ' : ' '}</span>` : '');
            as += `<span data-o="${p}">${b[p] >= 32 && b[p] < 127 ? esc(String.fromCharCode(b[p])) : '.'}</span>` + (j === 7 ? `<span data-s="${p}"> </span>` : '');
          } else { hs += '  ' + (j === 7 ? '  ' : j < 15 ? ' ' : ''); }
        }
        hx += `<div class="pv-hr"><span class="pv-ho">${o2.toString(16).padStart(4, '0')}</span><span class="pv-hb">${hs}</span><span class="pv-ha">${as}</span></div>`;
      }
      hexEl.innerHTML = hx;
      st.bytes = [];
      st.gaps = [];
      hexEl.querySelectorAll('[data-o]').forEach(s => { const o3 = +s.dataset.o; (st.bytes[o3] = st.bytes[o3] || []).push(s); });
      hexEl.querySelectorAll('[data-s]').forEach(s => { const o3 = +s.dataset.s; (st.gaps[o3] = st.gaps[o3] || []).push(s); });
      $('#' + id + 'Bt').textContent = `${b.length} bytes. Escolha um campo nos detalhes, ou clique num byte, para ver onde ele fica.`;
    }
    const nodeEl = i => $('#' + id + 'n' + i);
    function light(r) {
      hexEl.querySelectorAll('.on').forEach(s => s.classList.remove('on'));
      if (!r) return;
      for (let o2 = r[0]; o2 < r[1]; o2++) { (st.bytes[o2] || []).forEach(s => s.classList.add('on')); if (o2 < r[1] - 1) (st.gaps[o2] || []).forEach(s => s.classList.add('on')); }
      const f = st.bytes[r[0]] && st.bytes[r[0]][0];
      if (f) reveal(f.parentNode.parentNode, hexEl);
    }
    function select(i, focus, fromHex) {
      const nd = st.nodes[i];
      if (!nd) return;
      for (let p = nd.p; p; p = p.p) setOpen(p, true);
      treeEl.querySelectorAll('[aria-selected="true"]').forEach(x => { x.setAttribute('aria-selected', 'false'); x.tabIndex = -1; });
      treeEl.querySelectorAll('[role="treeitem"][tabindex="0"]').forEach(x => { x.tabIndex = -1; });
      const li = nodeEl(i);
      li.setAttribute('aria-selected', 'true'); li.tabIndex = 0;
      st.cur = nd;
      reveal(li.firstElementChild, treeW);
      if (focus) li.focus({ preventScroll: true });
      light(nd.r);
      if (!fromHex) st.cursor = nd.r ? nd.r[0] : -1;
      const r = nd.r;
      $('#' + id + 'Bt').textContent = r ? `${nd.t.replace(/\s+/g, ' ').slice(0, 90)} · ${r[1] - r[0] === 1 ? `byte ${r[0]} (0x${r[0].toString(16).padStart(4, '0')})` : `bytes ${r[0]} a ${r[1] - 1} (${r[1] - r[0]} bytes, a partir de 0x${r[0].toString(16).padStart(4, '0')})`}` : `${nd.t.replace(/\s+/g, ' ').slice(0, 90)} · campo calculado pelo Wireshark, sem bytes próprios no pacote.`;
    }
    function setOpen(nd, on) {
      if (!nd.k.length) return;
      const li = nodeEl(nd.i);
      if (!li) return;
      li.setAttribute('aria-expanded', String(on));
      li.querySelector(':scope > ul').hidden = !on;
      if (on) st.open.add(keyOf(nd)); else st.open.delete(keyOf(nd));
    }
    const visible = () => [...treeEl.querySelectorAll('[role="treeitem"]')].filter(x => !x.closest('ul[hidden]'));
    /* byte → o campo mais específico (menor faixa) que contém aquele byte */
    function byByte(o2) {
      let best = null;
      st.nodes.forEach(nd => { if (nd.r && nd.r[0] <= o2 && o2 < nd.r[1] && (!best || nd.r[1] - nd.r[0] < best.r[1] - best.r[0] || (nd.r[1] - nd.r[0] === best.r[1] - best.r[0] && nd.d > best.d))) best = nd; });
      return best;
    }
    function hexAt(o2) {
      const pk = pkts[st.sel];
      if (!pk) return;
      st.cursor = Math.max(0, Math.min(pk.b.length - 1, o2));
      hexEl.querySelectorAll('.cur').forEach(s => s.classList.remove('cur'));
      (st.bytes[st.cursor] || []).forEach(s => s.classList.add('cur'));
      const nd = byByte(st.cursor);
      if (nd) select(nd.i, false, true);
    }

    function apply() {
      const src = inp.value.trim(), err = $('#' + id + 'E');
      if (!src) { st.list = pkts.map((p, i) => i); st.flt = ''; err.textContent = ''; inp.removeAttribute('aria-invalid'); inp.classList.remove('bad', 'ok'); }
      else {
        const r = v.filter(pkts, src);
        if (r.err) { err.textContent = r.err; inp.setAttribute('aria-invalid', 'true'); inp.classList.add('bad'); inp.classList.remove('ok'); return; }
        err.textContent = ''; inp.removeAttribute('aria-invalid'); inp.classList.remove('bad'); inp.classList.add('ok');
        st.list = r.list.map(p => pkts.indexOf(p)); st.flt = src;
      }
      if (!st.list.includes(st.sel)) st.sel = st.list.length ? st.list[0] : -1;
      drawList(); status(); detail();
    }

    /* ---------- eventos ---------- */
    $('form').addEventListener('submit', e => { e.preventDefault(); apply(); });
    $('[data-pv="clear"]').addEventListener('click', () => { inp.value = ''; apply(); inp.focus(); });
    /* enquanto digita: verde se o filtro é válido, vermelho se não é (como a barra do Wireshark) */
    inp.addEventListener('input', () => {
      const s = inp.value.trim();
      inp.classList.remove('ok', 'bad');
      if (s) inp.classList.add(v.filter([], s).err ? 'bad' : 'ok');
    });
    tb.addEventListener('click', e => { const tr = e.target.closest('tr[data-i]'); if (tr) pick(+tr.dataset.i, true); });
    tb.addEventListener('keydown', e => {
      const k = st.list.indexOf(st.sel);
      if (k < 0) return;
      const to = { ArrowDown: k + 1, ArrowUp: k - 1, Home: 0, End: st.list.length - 1, PageDown: k + 10, PageUp: k - 10 }[e.key];
      if (to == null) return;
      e.preventDefault(); e.stopPropagation();
      pick(st.list[Math.max(0, Math.min(st.list.length - 1, to))], true);
    });
    treeEl.addEventListener('click', e => {
      const li = e.target.closest('[role="treeitem"]');
      if (!li) return;
      const nd = st.nodes[+li.dataset.n];
      if (e.target.closest('.pv-tw') && nd.k.length) setOpen(nd, li.getAttribute('aria-expanded') !== 'true');
      select(nd.i, true);
    });
    treeEl.addEventListener('dblclick', e => {
      const li = e.target.closest('[role="treeitem"]');
      if (!li) return;
      const nd = st.nodes[+li.dataset.n];
      if (nd.k.length) { setOpen(nd, li.getAttribute('aria-expanded') !== 'true'); getSelection().removeAllRanges(); }
    });
    treeEl.addEventListener('keydown', e => {
      const li = e.target.closest('[role="treeitem"]');
      if (!li) return;
      const nd = st.nodes[+li.dataset.n], vis = visible(), k = vis.indexOf(li), exp = li.getAttribute('aria-expanded');
      const go = x => { if (x) select(+x.dataset.n, true); };
      let used = true;
      if (e.key === 'ArrowDown') go(vis[k + 1]);
      else if (e.key === 'ArrowUp') go(vis[k - 1]);
      else if (e.key === 'Home') go(vis[0]);
      else if (e.key === 'End') go(vis[vis.length - 1]);
      else if (e.key === 'ArrowRight') { if (exp === 'false') setOpen(nd, true); else if (exp === 'true') go(nodeEl(nd.k[0].i)); }
      else if (e.key === 'ArrowLeft') { if (exp === 'true') setOpen(nd, false); else if (nd.p) go(nodeEl(nd.p.i)); }
      else if (e.key === 'Enter' || e.key === ' ') { if (nd.k.length) setOpen(nd, exp !== 'true'); select(nd.i, true); }
      else if (e.key === '*') { (nd.p ? nd.p.k : st.roots).forEach(x => setOpen(x, true)); }
      else used = false;
      if (used) { e.preventDefault(); e.stopPropagation(); }
    });
    hexEl.addEventListener('click', e => { const s = e.target.closest('[data-o]'); if (s) { hexAt(+s.dataset.o); hexEl.focus({ preventScroll: true }); } });
    hexEl.addEventListener('keydown', e => {
      const d = { ArrowRight: 1, ArrowLeft: -1, ArrowDown: 16, ArrowUp: -16 }[e.key];
      if (d == null && e.key !== 'Home' && e.key !== 'End') return;
      e.preventDefault(); e.stopPropagation();
      const pk = pkts[st.sel]; if (!pk) return;
      hexAt(e.key === 'Home' ? 0 : e.key === 'End' ? pk.b.length - 1 : st.cursor < 0 ? 0 : st.cursor + d);
    });

    drawList(); status(); detail();
    if (o.filter) { inp.value = o.filter; apply(); }
    return { el, apply, pick, select, st };
  }

  /* ---------- telas: #pacotes e #pacotes-<nome> ---------- */
  function page(root, dl) {
    const list = caps(), cap = list.find(c => c.dl === dl);
    const head = (t, sub) => `<div class="lab-head t-net"><a href="${cap ? '#pacotes' : '#labs'}" class="lab-back">← ${cap ? 'Capturas' : 'Labs'}</a><div><small>Redes e captura de tráfego · visualizador de pacotes</small><h1>${t}</h1><p>${sub}</p></div></div>`;
    if (!cap) {
      root.innerHTML = head('Visualizador de pacotes', 'Abra as capturas dos labs num painel como o do Wireshark: a lista de pacotes, as camadas de cada um em árvore e os bytes em hexadecimal. Filtre com a mesma sintaxe do <code>tshark -Y</code>, clique num campo para ver onde ele fica nos bytes e baixe o .pcap para conferir no Wireshark de verdade.') +
        `<div class="pv-caps">` + list.map(c => {
          const n = pktsOf(c).length;
          return `<article class="pv-cap"><small>Lab ${c.lab.n} · ${esc(c.lab.title)}</small><h2>${esc(c.file)}</h2><p>${n} pacotes${c.live ? ', o que a porta espelhada (SPAN) mostrou' : ''}.</p>` +
            `<div class="lab-acts"><a class="hb sm pri" href="#pacotes-${esc(c.dl)}">Abrir no visualizador</a><a class="hb sm" href="pcap/${esc(c.file)}" download>Baixar .pcap</a></div></article>`;
        }).join('') + `</div>` +
        `<p class="pv-note">No terminal dos labs de redes, o comando <code>wireshark ~/capturas/arquivo.pcap</code> abre a captura neste mesmo visualizador, inclusive as que você gravar com <code>tcpdump -w</code>. Abrir um .pcap do seu computador ficou de fora: o simulador monta os pacotes a partir dos dados do lab e não interpreta arquivos de captura quaisquer.</p>`;
      return;
    }
    root.innerHTML = head(esc(cap.file), `Captura do lab <a href="#lab-${esc(cap.lab.id)}">${esc(cap.lab.title)}</a>. Selecione um pacote na lista, abra as camadas nos detalhes e veja os bytes de cada campo.`) +
      `<div class="pv-bar"><label for="pvCap">Captura</label><select id="pvCap">${list.map(c => `<option value="${esc(c.dl)}"${c === cap ? ' selected' : ''}>${esc(c.file)}</option>`).join('')}</select>` +
      `<a class="hb sm" href="pcap/${esc(cap.file)}" download>Baixar .pcap</a></div><div class="pv-host"></div>`;
    document.title = cap.file + ' · Visualizador de pacotes · Labs · Cyber Visual';
    root.querySelector('#pvCap').addEventListener('change', e => { location.hash = '#pacotes-' + e.target.value; });
    mount(root.querySelector('.pv-host'), { pkts: pktsOf(cap) });
  }

  /* ---------- janela (no lab): botão "Abrir no visualizador" e comando wireshark ---------- */
  let dlg = null;
  function dialog(sh, key, name) {
    if (!dlg) {
      dlg = document.createElement('dialog');
      dlg.className = 'pvdlg';
      dlg.setAttribute('aria-labelledby', 'pvdlgT');
      dlg.innerHTML = '<div class="pvdlg-h"><h2 id="pvdlgT"></h2><button type="button" class="hb sm" data-pvx>Fechar</button></div><div class="pvdlg-b"></div>';
      dlg.addEventListener('click', e => { if (e.target.closest('[data-pvx]') || e.target === dlg) dlg.close(); });
      dlg.addEventListener('close', () => { dlg.querySelector('.pvdlg-b').innerHTML = ''; if (dlg.back && dlg.back.focus) dlg.back.focus(); });
      document.body.appendChild(dlg);
    }
    dlg.querySelector('#pvdlgT').textContent = 'Visualizador de pacotes · ' + name;
    dlg.back = document.activeElement;
    mount(dlg.querySelector('.pvdlg-b'), { pkts: sh.capPkts(key) });
    dlg.showModal();
    const tr = dlg.querySelector('tbody tr[tabindex="0"]');
    (tr || dlg.querySelector('input')).focus();
  }
  /* quadro do lab com as capturas que têm .pcap: abrir na janela e baixar */
  function labBox(lab) {
    const c = (lab.cfg && lab.cfg.caps) || {}, ks = Object.keys(c).filter(k => c[k].dl);
    if (!ks.length) return '';
    return `<div class="lab-ref lab-caps"><small>Capturas deste lab</small>` + ks.map(k => `<div class="lab-cap"><code>${esc(c[k].dl)}.pcap</code><button type="button" data-lab="pv" data-cap="${esc(k)}">Abrir no visualizador</button><a href="pcap/${esc(c[k].dl)}.pcap" download>Baixar .pcap</a></div>`).join('') + `</div>`;
  }

  window.CVPkt = { mount, page, dialog, labBox, caps, annotate, parseTree, title: dl => { const c = caps().find(x => x.dl === dl); return c ? c.file + ' · Visualizador de pacotes' : 'Visualizador de pacotes'; } };
})();
