/* Cyber Visual — js/cert.js
   1) Certificado de conclusão por certificação: liberado quando a pessoa conclui todas as
      lições da trilha e tira 80% ou mais num simulado dela com 20 questões ou mais.
      Gera um PNG no próprio navegador (canvas), com o nome digitado pela pessoa.
      Não é a certificação oficial, e o próprio certificado diz isso.
   2) Exportar e importar o progresso (arquivo .json com as chaves cv-* do localStorage).
   js/app.js chama CVCert.init(api) antes de tratar o endereço. */
(function () {
  'use strict';
  const esc = s => String(s).replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
  const MIN_Q = 20, MIN_PCT = 80;
  const SITE = 'cyber-visual.pages.dev';
  let API = null;

  const hist = () => { try { return JSON.parse(localStorage.getItem('cv-quizHist')) || []; } catch (e) { return []; } };

  /* Situação da pessoa numa certificação. */
  function status(id) {
    const c = API.CERTS.find(x => x.id === id);
    const ls = [...new Set(c.domains.flatMap(d => d.lessons))].filter(l => API.LES[l]);
    const nd = ls.filter(l => API.done[l]).length;
    const best = hist().filter(h => h.src === 'cert:' + id && h.n >= MIN_Q).reduce((b, h) => Math.max(b, Math.round(h.ok / h.n * 100)), -1);
    return { c, total: ls.length, nd, best, lessonsOk: nd === ls.length, quizOk: best >= MIN_PCT, ok: nd === ls.length && best >= MIN_PCT };
  }

  /* Bloco mostrado na página da certificação. */
  function block(id) {
    const s = status(id);
    const it = (ok, t) => `<li class="${ok ? 'ok' : ''}"><i>${ok ? '✓' : ''}</i>${t}</li>`;
    const act = s.ok
      ? `<div class="ccert-act"><button type="button" class="hb pri sm" data-cert="${id}">Gerar meu certificado</button>` +
        `<a class="hb sm" href="${esc(linkedin(s))}" target="_blank" rel="noopener" title="Abre o LinkedIn com o curso já preenchido na seção Licenças e certificados"><span class="li-ic" aria-hidden="true">in</span> Adicionar ao LinkedIn</a></div>`
      : !s.lessonsOk
        ? `<a class="hb sm" href="#${(API.all.find(l => API.LES[l.id] && !API.done[l.id] && s.c.domains.some(d => d.lessons.includes(l.id))) || {}).id || 'cia'}-1">Continuar as lições</a>`
        : `<button type="button" class="hb sm" data-cq="${id}">Fazer o simulado</button>`;
    return `<div class="ccert${s.ok ? ' ok' : ''}"><div class="ccert-ic" aria-hidden="true">🎓</div><div class="ccert-tx"><b>Certificado de conclusão</b>` +
      `<ul>${it(s.lessonsOk, `Concluir as ${s.total} lições da trilha <em>${s.nd}/${s.total}</em>`)}` +
      it(s.quizOk, `Tirar ${MIN_PCT}% ou mais num simulado de ${esc(s.c.short)} com ${MIN_Q}+ questões <em>${s.best >= 0 ? 'melhor: ' + s.best + '%' : 'ainda não feito'}</em>`) +
      `</ul><small>É um certificado do curso Cyber Visual, para mostrar seu estudo. Não substitui a certificação oficial.</small></div>${act}</div>`;
  }

  /* Link "Adicionar ao perfil" do LinkedIn: abre a seção Licenças e certificados já preenchida.
     O nome deixa claro que é o curso, não a certificação oficial. */
  function linkedin(s) {
    const d = new Date(), site = (API.C.site || 'https://' + SITE);
    const p = new URLSearchParams({
      startTask: 'CERTIFICATION_NAME',
      name: `Cyber Visual: trilha de estudos para o ${s.c.short} (${s.c.code})`,
      organizationName: 'Cyber Visual',
      issueYear: String(d.getFullYear()), issueMonth: String(d.getMonth() + 1),
      certUrl: site
    });
    return 'https://www.linkedin.com/profile/add?' + p.toString();
  }

  /* ---------- desenho do certificado ---------- */
  const W = 1600, H = 1131;
  async function draw(name, s) {
    const fonts = ['700 64px "Space Grotesk"', '600 28px "Space Grotesk"', '500 24px "IBM Plex Mono"'];
    try { await Promise.all(fonts.map(f => document.fonts.load(f))); } catch (e) { /* segue com a fonte padrão */ }
    const cv = document.createElement('canvas');
    cv.width = W; cv.height = H;
    const g = cv.getContext('2d');
    const SG = '"Space Grotesk", system-ui, sans-serif', MONO = '"IBM Plex Mono", ui-monospace, monospace';
    const center = (t, y, font, color) => { g.font = font; g.fillStyle = color; g.textAlign = 'center'; g.fillText(t, W / 2, y); };
    /* fundo e moldura */
    g.fillStyle = '#fbfcfe'; g.fillRect(0, 0, W, H);
    const grad = g.createLinearGradient(0, 0, W, 0); grad.addColorStop(0, '#08754a'); grad.addColorStop(1, '#2fd189');
    g.fillStyle = grad; g.fillRect(0, 0, W, 18); g.fillRect(0, H - 18, W, 18);
    g.strokeStyle = '#dbe2ec'; g.lineWidth = 2; g.strokeRect(48, 58, W - 96, H - 116);
    /* logo (o mesmo escudo do site, em escala) */
    g.save(); g.translate(W / 2 - 150, 112); g.scale(2.6, 2.6);
    g.fillStyle = '#0b111b'; g.fill(new Path2D('M16 2 4 6.5v8.6C4 22.4 9.1 28 16 30c6.9-2 12-7.6 12-14.9V6.5Z'));
    g.fillStyle = '#2fd189'; g.fill(new Path2D('m16 9 6 3.4v6.8L16 22.6l-6-3.4v-6.8Z'));
    g.fillStyle = '#8ff0c2'; g.fill(new Path2D('m16 9 6 3.4-6 3.4-6-3.4Z'));
    g.fillStyle = '#1f9d66'; g.fill(new Path2D('M16 15.8v6.8l-6-3.4v-6.8Z'));
    g.restore();
    g.font = `700 48px ${SG}`; g.textAlign = 'left'; g.fillStyle = '#0f1b2d'; g.fillText('Cyber', W / 2 - 60, 170);
    const cw = g.measureText('Cyber').width; g.fillStyle = '#08754a'; g.fillText('Visual', W / 2 - 60 + cw, 170);
    /* texto */
    center('CERTIFICADO DE CONCLUSÃO', 290, `600 26px ${MONO}`, '#5d6c83');
    center('Certificamos que', 380, `500 30px ${SG}`, '#2c3a50');
    let size = 76; g.font = `700 ${size}px ${SG}`;
    while (g.measureText(name).width > W - 320 && size > 40) { size -= 4; g.font = `700 ${size}px ${SG}`; }
    center(name, 480, `700 ${size}px ${SG}`, '#0f1b2d');
    g.fillStyle = '#2fd189'; g.fillRect(W / 2 - 160, 512, 320, 4);
    center('concluiu a trilha de estudos para a certificação', 590, `500 30px ${SG}`, '#2c3a50');
    center(`${s.c.name} (${s.c.code})`, 660, `700 44px ${SG}`, '#08754a');
    center(`${s.total} lições concluídas  ·  simulado com ${s.best}% de acertos`, 735, `500 26px ${MONO}`, '#2c3a50');
    const d = new Date().toLocaleDateString('pt-BR', { day: '2-digit', month: 'long', year: 'numeric' });
    center(`Emitido em ${d}`, 800, `500 24px ${SG}`, '#5d6c83');
    /* rodapé */
    g.strokeStyle = '#dbe2ec'; g.beginPath(); g.moveTo(160, 900); g.lineTo(W - 160, 900); g.stroke();
    center(`Curso gratuito Cyber Visual · ${SITE} · criado por ${(API.C.author && API.C.author.name) || ''}`, 950, `500 22px ${SG}`, '#2c3a50');
    center(`Certificado de conclusão do curso, emitido pelo navegador de quem estudou, sem validação externa. Não é a certificação oficial`, 995, `400 19px ${SG}`, '#5d6c83');
    center(`da ${s.c.org}, que só é obtida com a aprovação na prova oficial.`, 1025, `400 19px ${SG}`, '#5d6c83');
    return cv;
  }

  /* ---------- janela para digitar o nome ---------- */
  function ask(s) {
    const dlg = document.getElementById('certDlg');
    dlg.querySelector('.cd-cert').textContent = s.c.name;
    const inp = dlg.querySelector('input');
    inp.value = localStorage.getItem('cv-certName') || '';
    dlg.querySelector('.cd-err').textContent = '';
    dlg.showModal();
    inp.focus();
    return new Promise(res => {
      const done = v => { dlg.close(); dlg.onsubmit = dlg.oncancel = null; dlg.querySelector('[data-x]').onclick = null; res(v); };
      dlg.onsubmit = e => {
        e.preventDefault();
        const v = inp.value.replace(/\s+/g, ' ').trim();
        if (v.length < 3 || v.length > 60) { dlg.querySelector('.cd-err').textContent = 'Digite seu nome completo (de 3 a 60 caracteres).'; return; }
        try { localStorage.setItem('cv-certName', v); } catch (er) { /* sem storage */ }
        done(v);
      };
      dlg.oncancel = () => done(null);
      dlg.querySelector('[data-x]').onclick = () => done(null);
    });
  }

  async function issue(id) {
    const s = status(id);
    if (!s.ok) return;
    const name = await ask(s);
    if (!name) return;
    const cv = await draw(name, s);
    if (window.CVGame && CVGame.award('cert:' + id, 100, 'Certificado ' + s.c.short)) CVGame.bump('certs');
    cv.toBlob(b => {
      const a = document.createElement('a');
      a.href = URL.createObjectURL(b);
      a.download = `certificado-cyber-visual-${id}.png`;
      document.body.appendChild(a); a.click(); a.remove();
      setTimeout(() => URL.revokeObjectURL(a.href), 4000);
    }, 'image/png');
  }

  /* ---------- exportar e importar o progresso ---------- */
  const KEYS = ['done', 'last', 'tourSeen', 'sidecol', 'theme', 'quizHist', 'quizSeen', 'quizCfg', 'quizRun', 'review', 'certName', 'game', 'labs', 'forms'];
  function exportProgress() {
    const data = {};
    KEYS.forEach(k => { try { const v = localStorage.getItem('cv-' + k); if (v != null) data[k] = v; } catch (e) { /* ignora */ } });
    const blob = new Blob([JSON.stringify({ app: 'cyber-visual', v: 1, at: new Date().toISOString(), data }, null, 1)], { type: 'application/json' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = `cyber-visual-progresso-${new Date().toISOString().slice(0, 10)}.json`;
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 4000);
  }
  function importProgress(file) {
    if (!file || file.size > 2e6) { CVDlg.alert('Escolha o arquivo .json exportado pelo botão “Exportar” do Cyber Visual.', { title: 'Arquivo inválido' }); return; }
    const r = new FileReader();
    r.onload = () => {
      let j;
      try { j = JSON.parse(r.result); } catch (e) { j = null; }
      if (!j || j.app !== 'cyber-visual' || typeof j.data !== 'object' || !j.data) { CVDlg.alert('Este arquivo não é um progresso exportado pelo Cyber Visual. Escolha o .json criado pelo botão “Exportar”.', { title: 'Arquivo não reconhecido' }); return; }
      const ok = {};
      for (const k of KEYS) {
        const v = j.data[k];
        if (typeof v !== 'string' || v.length > 1e6) continue;
        if (k === 'theme') { if (v === 'light' || v === 'dark') ok[k] = v; continue; }
        try { JSON.parse(v); ok[k] = v; } catch (e) { /* ignora valor estragado */ }
      }
      const n = (() => { try { return Object.keys(JSON.parse(ok.done || '{}')).length; } catch (e) { return 0; } })();
      CVDlg.confirm(`Progresso salvo em ${j.at ? new Date(j.at).toLocaleDateString('pt-BR') : 'data desconhecida'}, com ${n} ${n === 1 ? 'lição concluída' : 'lições concluídas'}. O progresso atual deste navegador será substituído.`, { title: 'Importar o progresso?', ok: 'Importar', danger: true }).then(y => {
        if (!y) return;
        try { KEYS.forEach(k => localStorage.removeItem('cv-' + k)); Object.entries(ok).forEach(([k, v]) => localStorage.setItem('cv-' + k, v)); }
        catch (e) { CVDlg.alert('O navegador não deixou salvar os dados (pode ser o modo anônimo ou o armazenamento cheio).', { title: 'Não foi possível importar' }); return; }
        location.reload();
      });
    };
    r.readAsText(file);
  }

  window.CVCert = {
    init(api) {
      API = api;
      const inp = document.getElementById('progIn');
      if (inp) inp.addEventListener('change', () => { importProgress(inp.files[0]); inp.value = ''; });
    },
    status, block, issue,
    exportProgress,
    importProgress: () => document.getElementById('progIn').click()
  };
})();
