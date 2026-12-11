/* Cyber Visual — testes de ponta a ponta do site publicado (dist/).
   Cobrem o caminho principal: página inicial, lição (carregada sob demanda), busca, simulado,
   caderno de erros, flashcards, janelas de confirmação, importação de progresso e modo offline. */
import { test, expect } from '@playwright/test';

/* Falha o teste se a página lançar erro de JavaScript. */
test.beforeEach(async ({ page }) => {
  page.errors = [];
  page.on('pageerror', e => page.errors.push(e.message));
  /* não conta visita de teste no Web Analytics */
  await page.route(/cloudflareinsights\.com/, r => r.abort());
  await page.addInitScript(() => { if (!sessionStorage.getItem('cv-test')) { localStorage.clear(); localStorage.setItem('cv-tourSeen', 'true'); sessionStorage.setItem('cv-test', '1'); } });
});
test.afterEach(async ({ page }) => { expect(page.errors, 'erros de JavaScript na página').toEqual([]); });

const lessonTitle = page => page.locator('#title');

test('página inicial abre e leva à primeira lição', async ({ page }) => {
  await page.goto('/');
  await expect(page).toHaveTitle(/Cyber Visual/);
  await expect(page.locator('#home')).toBeVisible();
  await page.locator('[data-act="start"]').first().click();
  await expect(lessonTitle(page)).toHaveText('Tríade CIA e não-repúdio');
});

test('endereço de lição abre a lição pedida e navega entre lições', async ({ page }) => {
  await page.goto('/#ir-3');
  await expect(lessonTitle(page)).toHaveText(/Resposta a incidentes/);
  await expect(page).toHaveURL(/#ir-3$/);
  await page.goto('/#cia-9');
  await expect(lessonTitle(page)).toHaveText('Tríade CIA e não-repúdio');
  await expect(page.locator('#dots .dt.now b')).toHaveText('9');
  await page.keyboard.press('ArrowRight');
  await expect(page).toHaveURL(/#risco-1$/);
  await expect(lessonTitle(page)).toHaveText(/risco/i);
});

test('busca encontra o texto de um passo', async ({ page, isMobile }) => {
  await page.goto('/#cia-1');
  if (await page.locator('#srchB').isVisible()) await page.locator('#srchB').click(); else await page.locator('#q').click();
  await page.locator('#q').fill('negação implícita');
  await expect(page.locator('#sres')).toContainText('Filtro de pacotes');
  await page.locator('#sres .sr').filter({ hasText: 'Filtro de pacotes' }).first().click();
  await expect(page).toHaveURL(/#firewall-1$/);
});

test('simulado da lição: responde, vê o resultado e alimenta o caderno de erros', async ({ page }) => {
  await page.goto('/#cia-1');
  await page.locator('#exq').click();
  await expect(page.locator('.qz-top')).toBeVisible();
  for (let i = 0; i < 30; i++) {
    if (await page.locator('.qz-pbq').count()) await page.locator('[data-act="pbq-ok"]').click();
    else await page.locator('.qz-o').first().click();
    const end = page.locator('[data-act="end"]');
    if (await end.count()) { await end.click(); break; }
    await page.locator('[data-act="next"]').click();
  }
  await expect(page.locator('.qz-ring')).toBeVisible();
  const n = await page.evaluate(() => Object.keys(JSON.parse(localStorage.getItem('cv-review') || '{}')).length);
  const wrong = await page.locator('#qzList > li.bad').count();
  expect(n).toBe(wrong);
  await page.locator('[data-act="new"]').click();
  await expect(page.locator('.qz-cad')).toContainText('Caderno de erros');
});

test('questão prática de firewall corrige campo a campo', async ({ page }) => {
  await page.goto('/#firewall-1');
  await page.locator('#exq').click();
  /* a ordem das questões é sorteada: responde o que vier (alternativa ou prática) até chegar à de firewall */
  for (let i = 0; i < 40 && !(await page.locator('.pb-fw').count()); i++) {
    const opt = page.locator('.qz-o').first();
    if (await opt.count()) await opt.click();
    const sels = page.locator('.qz-pbq select');
    for (let j = 0; j < await sels.count(); j++) await sels.nth(j).selectOption({ index: 1 });
    if (await page.locator('[data-act="pbq-ok"]').count()) await page.locator('[data-act="pbq-ok"]').click();
    const next = page.locator('[data-act="next"]');
    if (!(await next.count()) || await next.isDisabled()) break;
    await next.click();
  }
  const sels = page.locator('[data-fw]');
  await expect(sels.first()).toBeVisible();
  for (let j = 0; j < await sels.count(); j++) await sels.nth(j).selectOption({ index: 1 });
  await page.locator('[data-act="pbq-ok"]').click();
  await expect(page.locator('.qz-fb')).toContainText(/campos|Correto/);
});

test('flashcards abrem, viram e terminam a rodada', async ({ page }) => {
  await page.goto('/#cia-1');
  await page.locator('#exf').click();
  const dlg = page.locator('.fcdlg');
  await expect(dlg.locator('.fc-term')).toBeVisible();
  const total = await page.evaluate(() => CV.LES.cia.exam.terms.length);
  for (let i = 0; i < total; i++) {
    await dlg.locator('.fc-card').click();
    await expect(dlg.locator('.fc-def')).not.toBeEmpty();
    await dlg.locator('[data-fc="yes"]').click();
  }
  await expect(dlg.locator('.fc-end')).toContainText('Você sabia todos');
  await page.keyboard.press('Escape');
  await expect(dlg).toBeHidden();
});

test('sair do simulado pede confirmação na janela do site', async ({ page }) => {
  let native = 0; page.on('dialog', d => { native++; d.dismiss(); });
  await page.goto('/#cia-1');
  await page.locator('#exq').click();
  await page.locator('.qz-o').first().click();
  await page.locator('[data-act="quit"]').click();
  await expect(page.locator('.cvdlg')).toBeVisible();
  await page.keyboard.press('Escape');
  await expect(page.locator('.qz-top')).toBeVisible();
  await page.locator('[data-act="quit"]').click();
  await page.locator('.cvdlg [data-r="1"]').click();
  await expect(page.locator('[data-act="start"]')).toBeVisible();
  expect(native).toBe(0);
});

test('importar arquivo inválido mostra aviso', async ({ page }) => {
  await page.goto('/#cia-1');
  await page.locator('#progIn').setInputFiles({ name: 'x.json', mimeType: 'application/json', buffer: Buffer.from('{"x":1}') });
  await expect(page.locator('.cvdlg')).toContainText('Arquivo não reconhecido');
});

test('funciona sem internet depois da primeira visita', async ({ page, context }) => {
  await page.goto('/#cia-1');
  await page.evaluate(async () => {
    const reg = await navigator.serviceWorker.ready;
    const sw = reg.installing || reg.waiting || reg.active;
    if (sw.state !== 'activated') await new Promise(r => sw.addEventListener('statechange', () => sw.state === 'activated' && r()));
  });
  await context.setOffline(true);
  await page.reload();
  await expect(lessonTitle(page)).toHaveText('Tríade CIA e não-repúdio');
  await page.evaluate(() => { location.hash = '#purview-2'; });
  await expect(lessonTitle(page)).toHaveText(/Purview/);
  await context.setOffline(false);
});

test('todos os labs podem ser concluídos digitando no terminal', async ({ page }) => {
  test.setTimeout(240000); /* são centenas de comandos digitados; o limite cresce com o número de labs */
  await page.goto('/#labs');
  const labs = await page.evaluate(async () => { await CVLoad.labs(); return window.LABS.filter(l => l.mod !== 'desafio').map(l => ({ id: l.id, sol: l.tasks.map(t => [].concat(t.sol)) })); });
  expect(labs.length).toBeGreaterThanOrEqual(12);
  for (const lab of labs) {
    await page.goto('/#lab-' + lab.id);
    const inp = page.locator('#ltIn');
    for (const sols of lab.sol) for (const s of sols) { await inp.fill(s); await inp.press('Enter'); }
    await expect(page.locator('.lab-mis.done')).toBeVisible();
  }
  await page.goto('/#labs');
  await expect(page.locator('.lbc.done')).toHaveCount(labs.length);
});

test('XP, nível e conquistas aparecem no painel', async ({ page }) => {
  await page.goto('/#lab-terminal');
  const inp = page.locator('#ltIn');
  await inp.fill('pwd'); await inp.press('Enter');
  await expect(page.locator('.toast').first()).toContainText('+10 XP');
  await page.locator('#xpB').click();
  await expect(page.locator('.xpdlg')).toContainText('XP');
  await expect(page.locator('.xp-bd li')).toHaveCount(24);
  await page.keyboard.press('Escape');
  const xp = await page.evaluate(() => JSON.parse(localStorage.getItem('cv-game')).xp);
  expect(xp).toBe(15);
});

test('Tab no terminal dos labs completa como no bash', async ({ page }) => {
  await page.goto('/#lab-terminal');
  const inp = page.locator('#ltIn');
  const tab = async (txt, n = 1) => { await inp.fill(txt); for (let i = 0; i < n; i++) await inp.press('Tab'); return inp.inputValue(); };
  expect(await tab('pw')).toBe('pwd ');
  expect(await tab('sudo ca')).toBe('sudo cat ');
  expect(await tab('ls | gr')).toBe('ls | grep ');
  expect(await tab('cd pro')).toBe('cd projetos/');
  expect(await tab('cat .an')).toBe('cat .anotacoes ');
  expect(await tab('c')).toBe('c');
  await tab('c', 2);
  await expect(page.locator('.lt-l').last()).toContainText('chmod');
  expect(await tab('cd ~/pro')).toBe('cd ~/projetos/');
  expect(await tab('ls /et')).toBe('ls /etc/');
  /* linha vazia: o Tab não sai do terminal e o 2º Tab lista os comandos */
  await tab('', 2);
  await expect(inp).toBeFocused();
  await expect(page.locator('.lt-l').last()).toContainText('pwd');
  /* completa a palavra onde está o cursor, mesmo no meio da linha */
  await inp.fill('ca .anotacoes'); await inp.evaluate(e => e.setSelectionRange(2, 2)); await inp.press('Tab');
  expect(await inp.inputValue()).toBe('cat .anotacoes');
});

test('Tab no console da lição completa os comandos do passo', async ({ page }) => {
  await page.goto('/#cia-1');
  const inp = page.locator('#term input');
  await inp.fill('wh'); await inp.press('Tab');
  await expect(inp).toHaveValue('whoami ');
  await expect(inp).toBeFocused();
  await inp.fill(''); await inp.press('Tab'); await inp.press('Tab');
  await expect(page.locator('#term .tout')).toContainText('help');
});

test('desafio da semana aparece e pode ser concluído', async ({ page }) => {
  await page.goto('/#labs');
  const card = page.locator('.lbx-week');
  await expect(card).toContainText('Desafio da semana');
  await card.click();
  const id = page.url().split('#lab-')[1];
  const sol = await page.evaluate(async i => { await CVLoad.labs(); return window.LABS.find(l => l.id === i).tasks.map(t => [].concat(t.sol)); }, id);
  const inp = page.locator('#ltIn');
  for (const ss of sol) for (const x of ss) { await inp.fill(x); await inp.press('Enter'); }
  await expect(page.locator('.lab-mis.done')).toBeVisible();
});

test('lição mostra o lab para praticar', async ({ page }) => {
  await page.goto('/#ir-1');
  await expect(page.locator('#exam .exl').first()).toContainText('Pratique no lab');
  await page.locator('#exam .exl').first().click();
  await expect(page.locator('#ltIn')).toBeVisible();
});

/* trilha Segurança web (OWASP Top 10) */
test('trilha de segurança web: lab do access.log conclui missões e a lição liga ao lab', async ({ page }) => {
  await page.goto('/#labs');
  const trk = page.locator('.lbx-trk.t-web');
  await expect(trk).toContainText('Segurança web (OWASP Top 10)');
  await expect(trk.locator('.lbc')).toHaveCount(4);
  await trk.locator('a[href="#lab-web-logs"]').click();
  await expect(page.locator('.lab-head.t-web h1')).toHaveText('O access.log conta o ataque');
  const inp = page.locator('#ltIn');
  await inp.fill('head -n 5 /var/log/nginx/access.log'); await inp.press('Enter');
  await expect(page.locator('#ltOut')).toContainText('✓ Missão 1 concluída');
  await inp.fill("awk '{print $1}' /var/log/nginx/access.log | sort | uniq -c | sort -rn"); await inp.press('Enter');
  await expect(page.locator('#ltOut')).toContainText('8 203.0.113.140');
  await expect(page.locator('.lab-tasks li.ok')).toHaveCount(2);
  await inp.fill("grep -iE 'union|select|%27' /var/log/nginx/access.log"); await inp.press('Enter');
  await expect(page.locator('#ltOut')).toContainText('✓ Missão 3 concluída');
  await inp.fill('submit CV{198.51.100.23}'); await inp.press('Enter');
  await expect(page.locator('#ltOut')).toContainText('✗ Resposta incorreta');
  await inp.fill('submit CV{203.0.113.77}'); await inp.press('Enter');
  await expect(page.locator('#ltOut')).toContainText('✓ Resposta certa');
  await page.goto('/#web-1');
  await expect(page.locator('#exam .exl').first()).toContainText('O access.log conta o ataque');
});

test('labs de captura: Tab completa tcpdump e o .pcap para baixar é um pcap válido', async ({ page, request }) => {
  await page.goto('/#lab-net-sniffing');
  const inp = page.locator('#ltIn');
  await inp.fill('tcpd'); await inp.press('Tab');
  expect(await inp.inputValue()).toBe('tcpdump ');
  await inp.fill('tcpdump -nn -r ~/capturas/cha'); await inp.press('Tab');
  expect(await inp.inputValue()).toBe('tcpdump -nn -r ~/capturas/chamados-http.pcap ');
  await inp.press('Enter');
  await expect(page.locator('.lt-l').last()).toContainText('Flags [S.]');
  const links = await page.evaluate(async () => { await CVLoad.labs(); return window.LABS.filter(l => l.mod === 'net').flatMap(l => [...l.end.matchAll(/href="(pcap\/[^"]+)"/g)].map(m => m[1])); });
  expect(links.length).toBeGreaterThanOrEqual(6);
  for (const href of links) {
    const r = await request.get('/' + href);
    expect(r.ok(), href).toBeTruthy();
    const b = await r.body();
    expect(b.readUInt32LE(0), href).toBe(0xa1b2c3d4);
    expect(b.readUInt32LE(20), href).toBe(1);
  }
});

/* ---------- formações ---------- */
test('formações: lista, página da formação e continuar de onde parei', async ({ page }) => {
  await page.goto('/#formacoes');
  await expect(page.locator('.fm-card')).toHaveCount(4);
  await page.locator('.fm-card').filter({ hasText: 'Analista de SOC' }).click();
  await expect(page).toHaveURL(/#formacao-soc$/);
  await expect(page.locator('.fm-hero h1')).toHaveText(/Analista de SOC/);
  await expect(page.locator('.fm-ementa .fm-mod')).toHaveCount(6);
  await expect(page.locator('.fm-carga')).toContainText('Carga horária estimada');
  await expect(page.locator('.fm-obj li')).toHaveCount(6);
  await page.locator('.fm-cont').first().click();
  await expect(page.locator('#title')).toHaveText(/Logs, SIEM/);
});

test('formações: avaliação final aprovando registra a nota', async ({ page }) => {
  await page.goto('/#formacao-pentest');
  await page.locator('.fm-it[data-fa="aval"]').click();
  await expect(page.locator('.qz-top')).toContainText('Avaliação final');
  for (let i = 0; i < 40; i++) {
    if (await page.locator('.qz-pbq').count()) {
      const sels = page.locator('.qz-pbq select');
      for (let j = 0; j < await sels.count(); j++) await sels.nth(j).selectOption({ index: 1 });
      await page.locator('[data-act="pbq-ok"]').click();
    } else {
      const j = await page.evaluate(async () => {
        await CVLoad.quiz();
        const r = JSON.parse(localStorage.getItem('cv-quizRun')), [l, n] = r.ids[r.i].split(':');
        return r.ord[r.i].indexOf(window.QUIZ[l][+n].a);
      });
      await page.locator(`.qz-o[data-o="${j}"]`).click();
    }
    if (await page.locator('[data-act="next"]').count()) await page.locator('[data-act="next"]').click();
    else { await page.locator('.qz-nav .pri[data-act="end"]').click(); break; }
  }
  if (await page.locator('.cvdlg[open]').count()) await page.locator('.cvdlg [data-r="1"]').click();
  await expect(page.locator('.fm-qb.ok')).toContainText('Aprovado');
  const ex = await page.evaluate(() => JSON.parse(localStorage.getItem('cv-forms')).exams.pentest);
  expect(ex.length).toBe(1);
  expect(ex[0].pct).toBeGreaterThanOrEqual(70);
  await page.goto('/#formacao-pentest');
  await expect(page.locator('.fm-it[data-fa="aval"]')).toHaveClass(/ok/);
});

test('formações: certificado liberado com o progresso completo', async ({ page }) => {
  await page.goto('/#formacoes');
  await page.evaluate(() => {
    const f = CVForm.get('fundamentos'), done = {}, labs = {}, fc = {};
    f.modulos.forEach((m, i) => { m.lessons.forEach(l => { done[l] = true; }); m.labs.forEach(l => { labs[l] = { k: 9, done: true, hist: [] }; }); fc[i] = Date.now(); });
    labs[f.projeto.lab] = { k: 9, done: true, hist: [] };
    localStorage.setItem('cv-done', JSON.stringify(done));
    localStorage.setItem('cv-labs', JSON.stringify(labs));
    localStorage.setItem('cv-forms', JSON.stringify({ fc: { fundamentos: fc }, exams: { fundamentos: [{ ok: 27, n: 30, pct: 90, at: Date.now() }] }, done: {}, cert: {} }));
  });
  await page.goto('/#formacao-fundamentos');
  await page.reload();
  await expect(page.locator('.fm-certbox.ok')).toBeVisible();
  await page.locator('.fm-certbox.ok a').click();
  const dlg = page.locator('.cvdlg');
  await expect(dlg.locator('#cvdlgIn')).toBeVisible();
  await dlg.locator('#cvdlgIn').fill('Maria da Silva');
  await dlg.locator('[data-r="1"]').click();
  await expect(page).toHaveURL(/#certificado-fundamentos$/);
  const cert = page.locator('.fcert');
  await expect(cert).toContainText('Maria da Silva');
  await expect(cert).toContainText('Fundamentos de Cibersegurança');
  await expect(cert).toContainText(/autodeclarado/i);
  await expect(cert.locator('.fcert-f2 b')).toHaveText(/^CV-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}$/);
  /* LinkedIn: formulário de certificação preenchido com nome da formação, emissora, data e código */
  const li = new URL(await page.locator('a.fm-li[href*="profile/add"]').getAttribute('href'));
  expect(li.searchParams.get('startTask')).toBe('CERTIFICATION_NAME');
  expect(li.searchParams.get('name')).toContain('Fundamentos de Cibersegurança');
  expect(li.searchParams.get('organizationName')).toBe('Cyber Visual');
  expect(li.searchParams.get('certId')).toMatch(/^CV-/);
  expect(li.searchParams.get('certUrl')).toMatch(/\/formacao\/fundamentos\/$/);
  expect(Number(li.searchParams.get('issueYear'))).toBeGreaterThan(2025);
  await expect(page.locator('a.fm-li[href*="share-offsite"]')).toBeVisible();
  const st = await page.evaluate(() => ({ g: JSON.parse(localStorage.getItem('cv-game')).badges, f: JSON.parse(localStorage.getItem('cv-forms')) }));
  expect(st.g['form-fundamentos']).toBeTruthy();
  expect(st.f.done.fundamentos).toBeTruthy();
  /* o código confere no quadro de verificação */
  await page.goto('/#formacoes');
  await page.locator('.fm-verify summary').click();
  await page.locator('.fm-vf [name="n"]').fill('Maria da Silva');
  await page.locator('.fm-vf [name="f"]').selectOption('fundamentos');
  await page.locator('.fm-vf [name="d"]').fill(st.f.cert.fundamentos.date);
  await page.locator('.fm-vf [name="c"]').fill(st.f.cert.fundamentos.code);
  await page.locator('.fm-vf button').click();
  await expect(page.locator('.fm-vr')).toHaveClass(/ok/);
});

test('página de certificação indica a formação recomendada', async ({ page }) => {
  await page.goto('/#cert-cysa');
  await expect(page.locator('.fm-rec')).toContainText('Analista de SOC');
});

test('páginas estáticas: formações, parceiros, PDF e sitemap', async ({ request }) => {
  const idx = await request.get('/formacoes/');
  expect(idx.ok()).toBeTruthy();
  expect(await idx.text()).toContain('/formacao/pentest/');
  const f = await (await request.get('/formacao/soc/')).text();
  expect(f).toContain('<link rel="canonical" href="https://cyber-visual.pages.dev/formacao/soc/">');
  expect(f).toContain('Carga horária estimada');
  const p = await request.get('/parceiros/');
  expect(p.ok()).toBeTruthy();
  const ph = await p.text();
  expect(ph).toContain('linkedin.com');
  expect(ph).not.toContain('mailto:');
  expect(ph).toContain('/assets/cyber-visual-parceiros.pdf');
  const pdf = await request.get('/assets/cyber-visual-parceiros.pdf');
  expect(pdf.status()).toBe(200);
  expect((await pdf.body()).subarray(0, 4).toString()).toBe('%PDF');
  const sm = await (await request.get('/sitemap.xml')).text();
  expect(sm).toContain('/formacao/fundamentos/');
  expect(sm).toContain('/parceiros/');
});

test('feedback da lição e do lab vai para /api/feedback', async ({ page }) => {
  const sent = [];
  await page.route('**/api/feedback', async r => { sent.push(r.request().postDataJSON()); await r.fulfill({ status: 201, json: { ok: true } }); });
  await page.goto('/#cia-1');
  const fb = page.locator('#exam .fb');
  await fb.getByRole('button', { name: /Não muito/ }).click();
  await fb.locator('textarea').fill('O passo 3 ficou confuso');
  await fb.getByRole('button', { name: 'Enviar' }).click();
  await expect(fb).toContainText('Obrigado');
  expect(sent[0]).toMatchObject({ tipo: 'licao', id: 'cia', ok: false, msg: 'O passo 3 ficou confuso' });
  /* não pergunta de novo nesta lição */
  await page.reload();
  await expect(page.locator('#exam .fb')).toContainText('Obrigado');
  /* no lab: o bloco sobrevive à conclusão de uma missão (não apaga o que foi digitado) */
  await page.goto('/#lab-terminal');
  await page.locator('#labSide .fb [data-fbok="1"]').click();
  await page.locator('#labSide .fb textarea').fill('Gostei');
  const inp = page.locator('#ltIn');
  await inp.fill('pwd'); await inp.press('Enter');
  await expect(page.locator('#labSide .fb textarea')).toHaveValue('Gostei');
  await page.locator('#labSide .fb').getByRole('button', { name: 'Enviar' }).click();
  await expect(page.locator('#labSide .fb')).toContainText('Obrigado');
  expect(sent[1]).toMatchObject({ tipo: 'lab', id: 'terminal', ok: true, msg: 'Gostei' });
});

test('feedback sem servidor mostra aviso em vez de quebrar', async ({ page }) => {
  await page.route('**/api/feedback', r => r.fulfill({ status: 503, json: { erro: 'sem banco' } }));
  await page.goto('/#cia-1');
  const fb = page.locator('#exam .fb');
  await fb.getByRole('button', { name: /Sim/ }).click();
  await fb.getByRole('button', { name: 'Enviar' }).click();
  await expect(fb.locator('.fb-s')).toContainText('Não deu para enviar');
});

test('ranking do time: criar turma, ver o ranking, convite e sair', async ({ page }) => {
  const db = { turma: null, membros: [] };
  await page.route('**/api/turma**', async r => {
    const q = r.request(), u = new URL(q.url()), m = q.method();
    if (u.pathname === '/api/turma' && m === 'POST') { db.turma = { codigo: 'ABCD-EFGH', nome: q.postDataJSON().nome }; return r.fulfill({ status: 201, json: db.turma }); }
    if (u.pathname === '/api/turma/ABCD-EFGH' && m === 'GET') return r.fulfill({ json: Object.assign({}, db.turma, { membros: db.membros }) });
    if (u.pathname === '/api/turma/ABCD-EFGH/eu' && m === 'PUT') {
      const b = q.postDataJSON(), tok = q.headers()['x-cv-token'];
      const me = db.membros.find(x => x.token === tok);
      if (me) { Object.assign(me, b); return r.fulfill({ json: { id: me.id } }); }
      db.membros.push(Object.assign({ id: 'id' + db.membros.length, token: 'tk' + db.membros.length }, b));
      return r.fulfill({ status: 201, json: { id: 'id' + (db.membros.length - 1), token: 'tk' + (db.membros.length - 1) } });
    }
    if (u.pathname === '/api/turma/ABCD-EFGH/eu' && m === 'DELETE') { db.membros = db.membros.filter(x => x.token !== q.headers()['x-cv-token']); return r.fulfill({ json: { ok: true } }); }
    return r.fulfill({ status: 404, json: { erro: 'Turma não encontrada. Confira o código.' } });
  });
  await page.goto('/#cia-1');
  await page.locator('#xpB').click();
  await page.locator('.xpdlg [data-turma]').click();
  const d = page.locator('.tmdlg');
  await expect(d).toBeVisible();
  await d.locator('#tmN').fill('Time de suporte');
  await d.locator('#tmA2').fill('Otávio');
  await d.getByRole('button', { name: 'Criar e entrar' }).click();
  await expect(d.locator('.tm-ok')).toContainText('Turma criada');
  await expect(d.locator('.tm-code')).toContainText('ABCD-EFGH');
  await expect(d.locator('tbody tr')).toHaveCount(1);
  await expect(d.locator('tbody tr').first()).toContainText('Otávio (você)');
  expect(db.membros[0]).toMatchObject({ apelido: 'Otávio', nivel: 1 });
  /* ganhar XP manda a atualização sozinho */
  await page.evaluate(() => CVGame.award('teste:turma', 50, 'teste'));
  await expect.poll(() => db.membros[0].xp, { timeout: 8000 }).toBeGreaterThanOrEqual(50);
  /* código errado avisa sem quebrar */
  await page.evaluate(() => localStorage.removeItem('cv-turma'));
  await page.goto('/#turma-zzzz-zzzz');
  await expect(d.locator('#tmC')).toHaveValue('ZZZZ-ZZZZ');
  await d.locator('#tmA').fill('Bruno');
  await d.getByRole('button', { name: 'Entrar', exact: true }).click();
  await expect(d.locator('.tm-err')).toContainText('Turma não encontrada');
  /* link de convite entra direto */
  await page.goto('/#turma-abcd-efgh');
  await expect(d.locator('#tmA')).toBeFocused();
  await d.locator('#tmA').fill('Bruno');
  await d.getByRole('button', { name: 'Entrar', exact: true }).click();
  await expect(d.locator('tbody tr')).toHaveCount(2);
  /* sair apaga o registro */
  await d.getByRole('button', { name: 'Sair da turma' }).click();
  await page.locator('.cvdlg').getByRole('button', { name: 'Sair' }).click();
  await expect(d.locator('#tmC')).toBeVisible();
  expect(db.membros.map(x => x.apelido)).toEqual(['Otávio']);
});

/* trilha Identidade (Entra ID e Active Directory) */
test('trilha Identidade: aparece na aba Labs e conclui missões no KQL e no PowerShell com AD', async ({ page }) => {
  await page.goto('/#labs');
  await expect(page.locator('.lbx-chips').first()).toContainText('Identidade');
  await page.locator('a.lbc[href="#lab-id-mfa-ca"]').click();
  await expect(page.locator('.lab-head h1')).toHaveText('MFA e acesso condicional');
  const inp = page.locator('#ltIn');
  await inp.fill('SigninLogs | where ResultType == 0 | summarize Entradas = count() by AuthenticationRequirement'); await inp.press('Enter');
  await expect(page.locator('#ltOut')).toContainText('singleFactorAuthentication');
  await expect(page.locator('#ltOut')).toContainText('Missão 1 concluída');
  await expect(page.locator('.lab-tasks li.ok')).toHaveCount(1);
  await page.goto('/#lab-id-ad');
  await expect(page.locator('.lab-head h1')).toHaveText('Revisão de acessos no Active Directory');
  await inp.fill('Get-ADUser -Identity ana.souza'); await inp.press('Enter');
  await expect(page.locator('#ltOut')).toContainText('UserPrincipalName : ana.souza@aurora-tech.com');
  await expect(page.locator('#ltOut')).toContainText('Missão 1 concluída');
  await inp.fill('Get-Help Search-ADAccount'); await inp.press('Enter');
  await expect(page.locator('#ltOut')).toContainText('-AccountInactive');
});
/* fim da trilha Identidade */
