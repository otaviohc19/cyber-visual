/* Cyber Visual — js/formacoes.js
   Aba Formações: cursos estruturados (data/formacoes.js) montados com as lições, os labs e os
   flashcards que já existem. Nada é bloqueado: a ementa só mostra a ordem recomendada.
   Endereços: #formacoes (lista), #formacao-<id> (ementa e progresso) e #certificado-<id> (certificado).
   Progresso lido do que já existe: lições (cv-done), labs (cv-labs) e, guardado aqui, em cv-forms:
   { fc: { formação: { módulo: data } }, exams: { formação: [{ ok, n, pct, at }] },
     done: { formação: data }, cert: { formação: { name, date, code } } }.
   O certificado é de conclusão e autodeclarado: tudo fica no navegador de quem estudou, sem validação
   externa. O código de verificação é um hash de nome + formação + data, que qualquer pessoa pode
   recalcular no quadro "Conferir um certificado" (só mostra que esses três dados batem entre si).
   js/app.js chama CVForm.init(api) antes de tratar o endereço. */
(function () {
  'use strict';
  const esc = s => String(s == null ? '' : s).replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
  const F = window.FORMACOES || [];
  const byId = id => F.find(f => f.id === id);
  const KEY = 'cv-forms';
  const load = () => { try { return Object.assign({ fc: {}, exams: {}, done: {}, cert: {} }, JSON.parse(localStorage.getItem(KEY)) || {}); } catch (e) { return { fc: {}, exams: {}, done: {}, cert: {} }; } };
  const save = st => { try { localStorage.setItem(KEY, JSON.stringify(st)); } catch (e) { /* sem storage */ } };
  const labsDone = () => { try { return JSON.parse(localStorage.getItem('cv-labs')) || {}; } catch (e) { return {}; } };
  const LABS = () => window.LABS || [];
  const labOf = id => LABS().find(l => l.id === id);
  let API = null, root = null;

  /* ---------- SHA-256 (para o código de verificação; igual em qualquer navegador, sem depender de HTTPS) ---------- */
  function sha256(str) {
    const bytes = Array.from(new TextEncoder().encode(str));
    const K = [], H = [];
    const frac = x => (x - Math.floor(x)) * 4294967296 | 0;
    for (let n = 2, c = 0; c < 64; n++) {
      let p = true;
      for (let d = 2; d * d <= n; d++) if (n % d === 0) { p = false; break; }
      if (!p) continue;
      if (c < 8) H[c] = frac(Math.pow(n, 1 / 2));
      K[c++] = frac(Math.pow(n, 1 / 3));
    }
    const len = bytes.length * 8;
    bytes.push(0x80);
    while (bytes.length % 64 !== 56) bytes.push(0);
    for (let i = 7; i >= 0; i--) bytes.push(i > 3 ? 0 : (len >>> (i * 8)) & 255);
    const rr = (v, a) => (v >>> a) | (v << (32 - a));
    for (let o = 0; o < bytes.length; o += 64) {
      const w = [];
      for (let i = 0; i < 16; i++) w[i] = (bytes[o + i * 4] << 24) | (bytes[o + i * 4 + 1] << 16) | (bytes[o + i * 4 + 2] << 8) | bytes[o + i * 4 + 3];
      for (let i = 16; i < 64; i++) {
        const s0 = rr(w[i - 15], 7) ^ rr(w[i - 15], 18) ^ (w[i - 15] >>> 3), s1 = rr(w[i - 2], 17) ^ rr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
      }
      let [a, b, c, d, e, f, g, h] = H;
      for (let i = 0; i < 64; i++) {
        const t1 = (h + (rr(e, 6) ^ rr(e, 11) ^ rr(e, 25)) + ((e & f) ^ (~e & g)) + K[i] + w[i]) | 0;
        const t2 = ((rr(a, 2) ^ rr(a, 13) ^ rr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) | 0;
        h = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
      }
      [a, b, c, d, e, f, g, h].forEach((v, i) => { H[i] = (H[i] + v) | 0; });
    }
    return H.map(v => (v >>> 0).toString(16).padStart(8, '0')).join('');
  }
  const normName = s => String(s || '').replace(/\s+/g, ' ').trim();
  /* CV-XXXX-XXXX-XXXX: os 12 primeiros dígitos do SHA-256 de "nome|formação|AAAA-MM-DD". */
  const codeOf = (name, fid, date) => { const h = sha256(normName(name) + '|' + fid + '|' + date).slice(0, 12).toUpperCase(); return `CV-${h.slice(0, 4)}-${h.slice(4, 8)}-${h.slice(8, 12)}`; };
  const isoToday = () => { const d = new Date(); return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`; };
  const dateBR = iso => { const [y, m, d] = iso.split('-').map(Number); return new Date(y, m - 1, d).toLocaleDateString('pt-BR', { day: '2-digit', month: 'long', year: 'numeric' }); };

  /* ---------- carga horária e progresso ---------- */
  const carga = f => window.FORMACAO_CARGA(f, API.LES, LABS());
  const hm = min => { const h = Math.floor(min / 60), m = Math.round(min % 60); return h ? `${h} h${m ? ' ' + m + ' min' : ''}` : `${m} min`; };

  /* Itens da formação, na ordem recomendada. */
  function items(f) {
    const st = load(), L = labsDone(), done = API.done, out = [];
    f.modulos.forEach((m, mi) => {
      m.lessons.filter(id => API.LES[id]).forEach(id => out.push({ k: 'les', mi, id, t: API.LES[id].title, min: API.LES[id].min, ok: !!done[id], href: `#${id}-1` }));
      m.labs.forEach(id => { const l = labOf(id); out.push({ k: 'lab', mi, id, t: l ? l.title : id, min: l ? l.min : 0, ok: !!(L[id] && L[id].done), missing: !l, href: `#lab-${id}` }); });
      const ls = m.lessons.filter(id => API.LES[id]);
      if (ls.length) out.push({ k: 'rev', mi, t: `Revisão com flashcards: ${m.t}`, n: window.CVCards ? CVCards.count(ls) : 0, ok: !!((st.fc[f.id] || {})[mi]) });
    });
    const pl = labOf(f.projeto.lab);
    out.push({ k: 'proj', mi: -1, id: f.projeto.lab, t: f.projeto.t, min: pl ? pl.min : 60, ok: !!(L[f.projeto.lab] && L[f.projeto.lab].done), missing: !pl, href: `#lab-${f.projeto.lab}` });
    const ex = st.exams[f.id] || [];
    const best = ex.reduce((b, x) => Math.max(b, x.pct), -1);
    out.push({ k: 'aval', mi: -1, t: 'Avaliação final', ok: best >= f.aval.min, best, tries: ex.length });
    return out;
  }
  function status(f) {
    const it = items(f), n = it.filter(x => x.ok).length;
    return { it, n, total: it.length, pct: Math.round(n / it.length * 100), complete: n === it.length, aval: it[it.length - 1], proj: it[it.length - 2] };
  }

  /* Formação concluída pela primeira vez: registra, dá XP e libera a conquista (js/game.js lê cv-forms.done). */
  function sync() {
    F.forEach(f => {
      const st = load();
      if (st.done[f.id] || !status(f).complete) return;
      st.done[f.id] = Date.now();
      save(st);
      if (window.CVGame) CVGame.award('form:' + f.id, 200, 'Formação concluída: ' + f.short);
    });
  }

  /* ---------- ícones ---------- */
  const IC = {
    les: '<path d="M2 5h7a3 3 0 0 1 3 3v12a2 2 0 0 0-2-2H2ZM22 5h-7a3 3 0 0 0-3 3v12a2 2 0 0 1 2-2h8Z"/>',
    lab: '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="m7 9 3 3-3 3M12 15h5"/>',
    rev: '<rect x="3" y="6" width="14" height="14" rx="2"/><path d="M7 2h12a2 2 0 0 1 2 2v12"/>',
    proj: '<path d="M14 3H6a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9z"/><path d="M14 3v6h6M8 13h8M8 17h5"/>',
    aval: '<path d="M9 11l2 2 4-4"/><rect x="4" y="3" width="16" height="18" rx="2"/>',
    cap: '<path d="M2 9 12 4l10 5-10 5Z"/><path d="M6 11v5c0 1.7 2.7 3 6 3s6-1.3 6-3v-5M22 9v6"/>',
    clock: '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
    check: '<path d="m5 12 5 5 9-10"/>',
    arrow: '<path d="M5 12h14M13 6l6 6-6 6"/>',
    print: '<path d="M7 9V3h10v6"/><rect x="3" y="9" width="18" height="8" rx="2"/><path d="M7 14h10v7H7z"/>'
  };
  const ico = (k, cls) => `<svg class="${cls || 'fm-i'}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${IC[k]}</svg>`;
  const KLABEL = { les: 'Lição', lab: 'Lab', rev: 'Revisão', proj: 'Projeto final', aval: 'Avaliação' };
  const prepLinks = f => f.certs.map(c => { const C = API.CERTS.find(x => x.id === c); return C ? `<a href="${c === 'secplus' ? '#security-plus' : '#cert-' + c}">${esc(C.short)}</a>` : ''; }).filter(Boolean).join(' e ');

  /* ---------- lista ---------- */
  function list() {
    sync();
    let h = `<div class="sph-head fm-head"><small>Formações</small><h1>Cursos completos, do começo ao certificado</h1>` +
      `<p>Cada formação organiza as lições, os labs e os flashcards do Cyber Visual numa ementa com ordem recomendada, objetivos de aprendizagem, carga horária estimada, projeto final e avaliação. Nada fica bloqueado: siga a ordem ou pule para o que você precisa. Ao concluir tudo, você emite um certificado de conclusão.</p></div>`;
    h += `<div class="fm-grid">` + F.map(card).join('') + `</div>`;
    h += `<div class="fm-honest">${ico('cap', 'fm-i lg')}<div><b>Como funciona o certificado</b><p>O certificado das formações é de conclusão e autodeclarado: o progresso fica salvo no seu navegador e não passa por validação externa. Ele mostra o que você estudou, com carga horária e ementa, mas não substitui as certificações oficiais (ISC2, CompTIA, Microsoft), que só são obtidas com a aprovação nas provas delas.</p></div></div>`;
    h += verifyBox();
    root.innerHTML = h;
  }
  function card(f) {
    const s = status(f), c = carga(f);
    return `<a class="fm-card c-${f.cor}" href="#formacao-${f.id}"><span class="fm-lv">${esc(f.nivel)}</span><h2>${esc(f.t)}</h2><p>${esc(f.resumo)}</p>` +
      `<ul class="fm-meta"><li>${ico('clock')}<b>${c.horas} h</b> estimadas</li><li>${ico('les')}${c.lessons} lições · ${c.labs} labs</li><li>${ico('cap')}${esc(f.prepara)}</li></ul>` +
      `<span class="fm-prog"><span class="pbar"><i style="width:${s.pct}%"></i></span><em>${s.complete ? 'Concluída' : s.n ? `${s.n} de ${s.total} itens` : 'Não iniciada'}</em></span>` +
      `<span class="fm-go">${s.n ? 'Continuar' : 'Ver a ementa'} ${ico('arrow', 'fm-i sm')}</span></a>`;
  }
  function verifyBox() {
    return `<details class="fm-verify"><summary>Conferir um certificado</summary><p>Recebeu um certificado de formação do Cyber Visual? Digite os dados dele. O código é calculado a partir do nome, da formação e da data, então esta conferência mostra só se esses três dados batem com o código, não se a pessoa estudou.</p>` +
      `<form class="fm-vf" data-fv><label>Nome no certificado<input name="n" type="text" maxlength="60" required autocomplete="off"></label>` +
      `<label>Formação<select name="f">${F.map(f => `<option value="${f.id}">${esc(f.t)}</option>`).join('')}</select></label>` +
      `<label>Data de emissão<input name="d" type="date" required></label><label>Código<input name="c" type="text" maxlength="20" placeholder="CV-XXXX-XXXX-XXXX" required autocomplete="off"></label>` +
      `<button type="submit" class="hb sm pri">Conferir</button><p class="fm-vr" role="status" aria-live="polite"></p></form></details>`;
  }

  /* ---------- página da formação ---------- */
  function detail(f) {
    sync();
    const s = status(f), c = carga(f), st = load(), cert = st.cert[f.id];
    const next = s.it.find(x => !x.ok && !x.missing) || s.it.find(x => !x.ok);
    const contBtn = !next ? '' : actBtn(next, true);
    let h = `<a class="fm-back" href="#formacoes">← Todas as formações</a>` +
      `<header class="fm-hero c-${f.cor}"><div class="fm-hero-tx"><small>Formação · ${esc(f.nivel)}</small><h1>${esc(f.t)}</h1><p>${esc(f.resumo)}</p>` +
      `<div class="fm-facts"><div><small>Carga horária estimada</small><b>${c.horas} horas</b></div><div><small>Nível</small><b>${esc(f.nivel)}</b></div><div><small>Ementa</small><b>${f.modulos.length} módulos</b></div><div><small>Prepara para</small><b>${f.certs.length ? prepLinks(f) : esc(f.prepara)}</b></div></div></div>` +
      `<div class="fm-hero-prog"><div class="fm-ring" style="--p:${s.pct}"><b>${s.pct}%</b><span>${s.n} de ${s.total}</span></div>` +
      (s.complete ? `<a class="hb pri" href="#certificado-${f.id}">${cert ? 'Ver meu certificado' : 'Emitir o certificado'}</a>` : contBtn) +
      `<small>${s.n ? 'Seu progresso fica salvo neste navegador.' : 'A ordem é uma recomendação: nada fica bloqueado.'}</small></div></header>`;

    h += `<div class="fm-cols"><section class="fm-box"><h2>Objetivos de aprendizagem</h2><p class="fm-sub">Ao terminar, você será capaz de:</p><ul class="fm-obj">${f.objetivos.map(o => `<li>${esc(o)}</li>`).join('')}</ul></section>` +
      `<section class="fm-box"><h2>Para quem é</h2><p>${esc(f.publico)}</p><h2>Pré-requisitos</h2><p>${esc(f.pre)}</p>` +
      (f.preLessons.length ? `<p class="fm-pre">Lições recomendadas antes: ${f.preLessons.filter(id => API.LES[id]).map(id => `<a href="#${id}-1">${esc(API.LES[id].title)}</a>${API.done[id] ? ' ✓' : ''}`).join(' · ')}</p>` : '') + `</section></div>`;

    h += `<section class="fm-box fm-carga"><h2>Carga horária estimada: ${c.horas} horas</h2><p class="fm-sub">Calculada a partir do conteúdo real da formação, e não de um número redondo escolhido antes. Cada parte soma:</p><ul>` +
      `<li><span>${c.lessons} lições (tempo de cada lição)</span><b>${hm(c.lessonMin)}</b></li>` +
      `<li><span>Exercícios de fixação (15 min por lição)</span><b>${hm(c.exMin)}</b></li>` +
      `<li><span>${c.labs} labs práticos (tempo de cada lab)</span><b>${hm(c.labMin)}</b></li>` +
      `<li><span>Revisão de ${c.cards} flashcards (30 s por cartão)</span><b>${hm(c.revMin)}</b></li>` +
      `<li><span>Projeto final${labOf(f.projeto.lab) ? '' : ' (estimativa até o lab ser publicado)'}</span><b>${hm(c.projMin)}</b></li>` +
      `<li><span>Avaliação final (${f.aval.n} questões, 1 min e meio cada)</span><b>${hm(c.avalMin)}</b></li>` +
      `<li class="tot"><span>Total, arredondado para cima</span><b>${hm(c.total)} ≈ ${c.horas} h</b></li></ul></section>`;

    h += `<section class="fm-ementa"><h2>Ementa e progresso</h2><p class="fm-sub">Ordem recomendada. Clique em qualquer item para abrir; o progresso vem das lições concluídas, dos labs e das revisões feitas.</p>`;
    f.modulos.forEach((m, mi) => {
      const its = s.it.filter(x => x.mi === mi), nd = its.filter(x => x.ok).length;
      h += `<article class="fm-mod"><header><span class="fm-mn">${String(mi + 1).padStart(2, '0')}</span><div><h3>${esc(m.t)}</h3><p>${esc(m.about)}</p></div><span class="fm-mp"><span class="pbar"><i style="width:${nd / its.length * 100}%"></i></span>${nd}/${its.length}</span></header><ol>` +
        its.map(row).join('') + `</ol></article>`;
    });
    h += `<article class="fm-mod fm-final"><header><span class="fm-mn">${ico('proj')}</span><div><h3>Encerramento</h3><p>${esc(f.projeto.about)}</p></div></header><ol>${row(s.proj)}${row(s.aval)}</ol>` +
      `<p class="fm-rule">Avaliação final: ${f.aval.n} questões sorteadas das lições desta formação, no modo prova (1 minuto por questão). Nota mínima: ${f.aval.min}%. Você pode tentar quantas vezes quiser; vale a melhor nota.${s.aval.tries ? ` Tentativas até agora: ${s.aval.tries}. Melhor nota: ${s.aval.best}%.` : ''}</p></article></section>`;

    h += `<section class="fm-box fm-certbox${s.complete ? ' ok' : ''}"><div class="fm-cb-ic">${ico('cap', 'fm-i lg')}</div><div><h2>Certificado de conclusão</h2>` +
      `<p>Liberado quando todos os itens da ementa, o projeto final e a avaliação final (${f.aval.min}% ou mais) estiverem concluídos. ${s.complete ? 'Você já cumpriu tudo.' : `Faltam ${s.total - s.n} ${s.total - s.n === 1 ? 'item' : 'itens'}.`}</p>` +
      `<p class="fm-small">Certificado de conclusão autodeclarado: o progresso fica no seu navegador e não há validação externa. Não substitui as certificações oficiais.</p></div>` +
      (s.complete ? `<a class="hb pri sm" href="#certificado-${f.id}">${cert ? 'Ver meu certificado' : 'Emitir o certificado'}</a>` : '') + `</section>`;
    root.innerHTML = h;
  }
  function row(x) {
    const tag = x.missing ? '<small class="fm-soon">em preparação</small>' : '';
    const meta = x.k === 'rev' ? `${x.n} cartões` : x.k === 'aval' ? (x.tries ? `melhor nota: ${x.best}%` : 'ainda não feita') : x.min ? `${x.min} min` : '';
    const inner = `<i class="fm-st">${x.ok ? '✓' : ''}</i>${ico(x.k)}<span class="fm-t"><small>${KLABEL[x.k]}</small>${esc(x.t)}${tag}</span><em>${meta}</em>`;
    const cls = `fm-it${x.ok ? ' ok' : ''}${x.missing ? ' soon' : ''}`;
    if (x.k === 'rev') return `<li><button type="button" class="${cls}" data-fa="rev" data-mi="${x.mi}">${inner}</button></li>`;
    if (x.k === 'aval') return `<li><button type="button" class="${cls}" data-fa="aval">${inner}</button></li>`;
    if (x.missing) return `<li><span class="${cls}" aria-disabled="true">${inner}</span></li>`;
    return `<li><a class="${cls}" href="${x.href}">${inner}</a></li>`;
  }
  /* Botão "Continuar de onde parei": o primeiro item não concluído, na ordem da ementa. */
  function actBtn(x, big) {
    const lbl = `<span>Continuar de onde parei<small>${KLABEL[x.k]}: ${esc(x.t)}</small></span>${ico('arrow', 'fm-i sm')}`;
    const cls = `hb pri fm-cont${big ? '' : ' sm'}`;
    if (x.k === 'rev') return `<button type="button" class="${cls}" data-fa="rev" data-mi="${x.mi}">${lbl}</button>`;
    if (x.k === 'aval') return `<button type="button" class="${cls}" data-fa="aval">${lbl}</button>`;
    if (x.k === 'les') { const last = (() => { try { return JSON.parse(localStorage.getItem('cv-last')); } catch (e) { return null; } })(); return `<a class="${cls}" href="#${x.id}-${last && last.id === x.id ? last.i + 1 : 1}">${lbl}</a>`; }
    return `<a class="${cls}" href="${x.href}">${lbl}</a>`;
  }

  /* ---------- certificado ---------- */
  function certPage(f) {
    const s = status(f), st = load(), cert = st.cert[f.id];
    if (!cert) {
      if (!s.complete) { location.replace('#formacao-' + f.id); return; }
      root.innerHTML = `<a class="fm-back" href="#formacao-${f.id}">← ${esc(f.t)}</a><div class="fm-box fm-certbox ok"><div class="fm-cb-ic">${ico('cap', 'fm-i lg')}</div><div><h2>Tudo pronto para o certificado</h2><p>Você concluiu todos os itens, o projeto final e a avaliação. Digite o nome que deve aparecer no certificado.</p></div><button type="button" class="hb pri sm" data-fa="issue">Emitir o certificado</button></div>`;
      issue(f);
      return;
    }
    const c = carga(f), best = s.aval.best;
    root.innerHTML = `<div class="fm-tools"><a class="fm-back" href="#formacao-${f.id}">← ${esc(f.t)}</a><div class="fm-tact"><button type="button" class="hb pri sm" data-fa="print">${ico('print', 'fm-i sm')} Imprimir ou salvar em PDF</button><a class="hb sm fm-li" href="${esc(liAdd(f, cert))}" target="_blank" rel="noopener noreferrer">${LI_ICO} Adicionar ao perfil do LinkedIn</a><a class="hb sm fm-li" href="${esc(liShare(f))}" target="_blank" rel="noopener noreferrer">${LI_ICO} Compartilhar</a><button type="button" class="hb sm" data-fa="rename">Corrigir o nome</button></div>` +
      `<p class="fm-small">No LinkedIn, o certificado entra em “Licenças e certificados”, com a Cyber Visual como emissora e o código de verificação; confira os campos antes de salvar. Na janela de impressão, escolha “Salvar como PDF”, papel A4 e orientação paisagem. O certificado é de conclusão e autodeclarado: o progresso fica no seu navegador, sem validação externa.</p></div>` +
      `<article class="fcert" aria-label="Certificado de conclusão"><div class="fcert-in">` +
      `<header class="fcert-h"><span class="fcert-logo"><svg viewBox="0 0 32 32" aria-hidden="true"><path d="M16 2 4 6.5v8.6C4 22.4 9.1 28 16 30c6.9-2 12-7.6 12-14.9V6.5Z" fill="#0b111b"/><path d="m16 9 6 3.4v6.8L16 22.6l-6-3.4v-6.8Z" fill="#2fd189"/><path d="m16 9 6 3.4-6 3.4-6-3.4Z" fill="#8ff0c2"/><path d="M16 15.8v6.8l-6-3.4v-6.8Z" fill="#1f9d66"/></svg>Cyber<b>Visual</b></span><span class="fcert-k">Certificado de conclusão autodeclarado</span></header>` +
      `<div class="fcert-body"><p class="fcert-l">Certificamos que</p><p class="fcert-name">${esc(cert.name)}</p>` +
      `<p class="fcert-l">concluiu a formação</p><p class="fcert-f">${esc(f.t)}</p>` +
      `<p class="fcert-d">Nível ${esc(f.nivel.toLowerCase())} · carga horária estimada de <b>${c.horas} horas</b> · ${c.lessons} lições, ${c.labs} labs, projeto final e avaliação final${best >= 0 ? ` (nota ${best}%)` : ''} · concluída em ${esc(dateBR(cert.date))}</p>` +
      `<div class="fcert-em"><b>Conteúdo</b><ol>${f.modulos.map(m => `<li>${esc(m.t)}</li>`).join('')}<li>${esc(f.projeto.t.replace(/^Projeto final: /, 'Projeto final: '))}</li></ol></div></div>` +
      `<footer class="fcert-f2"><div><small>Código de verificação</small><b>${esc(cert.code)}</b><span>Confira em ${esc((API.C.site || '').replace(/^https?:\/\//, ''))}/#formacoes</span></div>` +
      `<p>Certificado de conclusão autodeclarado, emitido pelo navegador de quem estudou: o progresso fica salvo no próprio navegador e não passa por validação externa. O código apenas confirma que nome, formação e data não foram alterados. Não substitui certificações oficiais${f.certs.length ? ' (' + f.certs.map(id => (API.CERTS.find(x => x.id === id) || {}).short).filter(Boolean).join(', ') + ')' : ''}. Curso gratuito Cyber Visual, criado por ${esc((API.C.author || {}).name || '')}.</p></footer>` +
      `</div></article>`;
  }
  /* LinkedIn: formulário "Adicionar licença ou certificado" já preenchido, e o compartilhamento da página pública da formação */
  const LI_ICO = '<svg class="fm-i sm" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M20.45 20.45h-3.56v-5.57c0-1.33-.03-3.04-1.85-3.04-1.85 0-2.14 1.45-2.14 2.94v5.67H9.34V9h3.42v1.56h.05c.48-.9 1.64-1.85 3.37-1.85 3.6 0 4.27 2.37 4.27 5.46v6.28ZM5.34 7.43a2.06 2.06 0 1 1 0-4.13 2.06 2.06 0 0 1 0 4.13ZM7.12 20.45H3.56V9h3.56v11.45ZM22.22 0H1.77C.79 0 0 .77 0 1.73v20.54C0 23.23.79 24 1.77 24h20.45c.98 0 1.78-.77 1.78-1.73V1.73C24 .77 23.2 0 22.22 0Z"/></svg>';
  const pubUrl = f => (API.C.site || 'https://cyber-visual.pages.dev').replace(/\/$/, '') + '/formacao/' + f.id + '/';
  function liAdd(f, cert) {
    const d = String(cert.date || '').split('-');
    const q = new URLSearchParams({ startTask: 'CERTIFICATION_NAME', name: `Formação ${f.t} (certificado de conclusão)`, organizationName: 'Cyber Visual', issueYear: d[0] || '', issueMonth: String(+d[1] || ''), certUrl: pubUrl(f), certId: cert.code });
    return 'https://www.linkedin.com/profile/add?' + q.toString();
  }
  const liShare = f => 'https://www.linkedin.com/sharing/share-offsite/?url=' + encodeURIComponent(pubUrl(f));

  async function issue(f, rename) {
    const st = load(), old = st.cert[f.id];
    if (!rename && old) return;
    if (!status(f).complete) return;
    let prev = old ? old.name : '';
    try { prev = prev || localStorage.getItem('cv-certName') || ''; } catch (e) { /* ignora */ }
    const name = await CVDlg.prompt(`Formação ${f.t}. Digite seu nome completo como deve aparecer no certificado. Ele fica salvo só neste navegador.`, { title: 'Seu certificado', label: 'Nome completo', value: prev, ok: 'Emitir o certificado', min: 3, max: 60, err: 'Digite seu nome completo (de 3 a 60 caracteres).' });
    if (!name) return;
    const n = normName(name), date = old && !rename ? old.date : isoToday();
    const s2 = load();
    s2.cert[f.id] = { name: n, date, code: codeOf(n, f.id, date) };
    save(s2);
    try { localStorage.setItem('cv-certName', n); } catch (e) { /* ignora */ }
    if (window.CVGame && CVGame.award('formcert:' + f.id, 100, 'Certificado: ' + f.short)) CVGame.bump('certs');
    if (location.hash === '#certificado-' + f.id) certPage(f); else location.hash = '#certificado-' + f.id;
  }

  /* ---------- ações ---------- */
  let cur = null;
  function onClick(e) {
    const b = e.target.closest('[data-fa]');
    if (!b || !cur) return;
    const a = b.dataset.fa, f = cur;
    if (a === 'rev') {
      const mi = +b.dataset.mi, m = f.modulos[mi], ls = m.lessons.filter(id => API.LES[id]);
      CVCards.open(ls, `${f.short} · revisão do módulo ${mi + 1}`, null, () => {
        const st = load(); (st.fc[f.id] = st.fc[f.id] || {})[mi] = Date.now(); save(st);
        if (root && !root.hidden && cur === f && /^#formacao-/.test(location.hash)) detail(f);
      });
    } else if (a === 'aval') CVQuiz.formacao(f.id);
    else if (a === 'issue') issue(f);
    else if (a === 'rename') issue(f, true);
    else if (a === 'print') window.print();
  }
  function onSubmit(e) {
    const fm = e.target.closest('[data-fv]');
    if (!fm) return;
    e.preventDefault();
    const n = normName(fm.n.value), fid = fm.f.value, d = fm.d.value, c = fm.c.value.trim().toUpperCase(), out = fm.querySelector('.fm-vr');
    if (!n || !d || !c) return;
    const ok = codeOf(n, fid, d) === c;
    out.className = 'fm-vr ' + (ok ? 'ok' : 'bad');
    out.textContent = ok ? `O código confere: ele corresponde a ${n}, formação ${byId(fid).t}, emitido em ${dateBR(d)}. Lembre que o certificado é autodeclarado: isto não comprova o estudo, só que os dados não foram alterados.`
      : 'O código não confere com estes dados. Confira se o nome está escrito exatamente como no certificado (com acentos) e se a data é a da emissão.';
  }

  window.CVForm = {
    list: () => F,
    get: byId,
    carga: f => carga(typeof f === 'string' ? byId(f) : f),
    status: id => status(byId(id)),
    codeOf, sha256,
    init(api) {
      API = api; root = document.getElementById('formsv');
      if (!root) return;
      root.addEventListener('click', onClick);
      root.addEventListener('submit', onSubmit);
      sync();
    },
    /* sel: null (lista), 'f:<id>' (formação) ou 'c:<id>' (certificado) */
    show(sel) {
      const [k, id] = (sel || '').split(':'), f = id && byId(id);
      cur = f || null;
      document.body.classList.toggle('fcert-on', k === 'c' && !!f);
      if (!f) list(); else if (k === 'c') certPage(f); else detail(f);
    },
    title(sel) { const [k, id] = (sel || '').split(':'), f = id && byId(id); return f ? (k === 'c' ? 'Certificado: ' + f.t : 'Formação ' + f.t) : 'Formações'; },
    has: id => !!byId(id),
    /* Avaliação final terminou (js/quiz.js). Devolve o aviso mostrado no resultado. */
    onExam(id, ok, n) {
      const f = byId(id);
      if (!f) return;
      const pct = Math.round(ok / n * 100), st = load();
      (st.exams[id] = st.exams[id] || []).push({ ok, n, pct, at: Date.now() });
      st.exams[id] = st.exams[id].slice(-30);
      save(st);
      if (pct >= f.aval.min && window.CVGame) CVGame.award('formaval:' + id, 50, 'Avaliação final aprovada: ' + f.short);
      sync();
    },
    banner(id, pct) {
      const f = byId(id);
      if (!f) return '';
      const pass = pct >= f.aval.min, s = status(f);
      return `<div class="fm-qb ${pass ? 'ok' : 'bad'}"><b>${pass ? `Aprovado(a) na avaliação final de ${esc(f.t)}` : `Ainda não foi desta vez: a nota mínima é ${f.aval.min}%`}</b>` +
        `<span>${pass ? (s.complete ? 'Você concluiu todos os itens da formação e já pode emitir o certificado.' : `Faltam ${s.total - s.n} ${s.total - s.n === 1 ? 'item' : 'itens'} da ementa para liberar o certificado.`) : 'Revise as lições indicadas abaixo e tente de novo: vale a melhor nota.'}</span>` +
        `<a class="hb sm${pass ? ' pri' : ''}" href="${pass && s.complete ? '#certificado-' + id : '#formacao-' + id}">${pass && s.complete ? 'Emitir o certificado' : 'Voltar à formação'}</a></div>`;
    },
    /* Bloco "formação recomendada" na página de uma certificação. */
    forCert(cid) {
      const fs = F.filter(f => f.certs.includes(cid));
      if (!fs.length) return '';
      return `<div class="fm-rec"><span class="fm-rec-ic">${ico('cap', 'fm-i')}</span><div><small>Formação recomendada</small>` +
        fs.map(f => `<a href="#formacao-${f.id}"><b>${esc(f.t)}</b> · ${esc(f.nivel)} · ${carga(f).horas} h estimadas →</a>`).join('') + `</div></div>`;
    },
    /* Cartões para a página inicial. */
    homeCards() { sync(); return F.map(card).join(''); }
  };
})();
