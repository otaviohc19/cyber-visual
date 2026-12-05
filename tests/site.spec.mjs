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
  if (isMobile) await page.locator('#srchB').click(); else await page.locator('#q').click();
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
  for (let i = 0; i < 6 && !(await page.locator('.pb-fw').count()); i++) {
    const sels = page.locator('.qz-pbq select');
    for (let j = 0; j < await sels.count(); j++) await sels.nth(j).selectOption({ index: 1 });
    if (await page.locator('[data-act="pbq-ok"]').count()) await page.locator('[data-act="pbq-ok"]').click();
    await page.locator('[data-act="next"]').click();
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
  await expect(page.locator('.xp-bd li')).toHaveCount(20);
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
