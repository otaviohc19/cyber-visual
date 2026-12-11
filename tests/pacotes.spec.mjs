/* Cyber Visual — visualizador de pacotes (js/pktview.js), no estilo do Wireshark.
   Abre uma captura, filtra com o motor do tshark -Y, seleciona um pacote, abre um nó da árvore e confere
   os bytes destacados; também o caminho inverso (byte → campo) e o comando wireshark no terminal do lab.
   npm run build && npx playwright test tests/pacotes.spec.mjs */
import { test, expect } from '@playwright/test';

test.beforeEach(async ({ page }) => {
  page.errors = [];
  page.on('pageerror', e => page.errors.push(e.message));
  await page.route(/cloudflareinsights\.com/, r => r.abort());
  await page.addInitScript(() => { if (!sessionStorage.getItem('cv-test')) { localStorage.clear(); localStorage.setItem('cv-tourSeen', 'true'); sessionStorage.setItem('cv-test', '1'); } });
});
test.afterEach(async ({ page }) => { expect(page.errors, 'erros de JavaScript na página').toEqual([]); });

/* texto dos bytes destacados na coluna ASCII */
/* item da árvore pelo texto da própria linha (o nome acessível inclui os filhos quando o nó está aberto) */
const item = (page, re) => page.locator('.pv-tree [role="treeitem"]').filter({ has: page.locator(':scope > .pv-tl', { hasText: re }) }).first();
const litAscii = page => page.locator('.pv-ha [data-o].on').allTextContents().then(t => t.join(''));

test('abre uma captura, filtra, seleciona um pacote, abre um nó e destaca os bytes', async ({ page }) => {
  await page.goto('/#labs');
  await page.locator('a[href="#pacotes"]').first().click();
  await expect(page).toHaveURL(/#pacotes$/);
  await expect(page.locator('.pv-cap')).toHaveCount(6);
  await page.locator('a[href="#pacotes-chamados-http"]').click();
  await expect(page).toHaveURL(/#pacotes-chamados-http$/);
  await expect(page.locator('#labs h1')).toContainText('chamados-http.pcap');
  const rows = page.locator('.pv-list tbody tr');
  const total = await rows.count();
  expect(total).toBeGreaterThan(5);
  /* as colunas são as do resumo do tshark simulado */
  await expect(page.locator('.pv-list thead th')).toHaveText(['No.', 'Time', 'Source', 'Destination', 'Protocol', 'Length', 'Info']);
  await expect(rows.first().locator('.pv-c-proto')).toHaveText('DNS');
  await expect(rows.first()).toHaveClass(/pvr-udp/);

  /* filtro inválido: a mesma mensagem do tshark, com o marcador */
  const f = page.getByRole('textbox', { name: 'Filtro de exibição' });
  await f.fill('ip.addr = 1');
  await f.press('Enter');
  await expect(page.locator('.pv-err')).toContainText('tshark: "=" was unexpected in this context.');
  await expect(f).toHaveAttribute('aria-invalid', 'true');
  await expect(rows).toHaveCount(total);

  /* filtro válido */
  await f.fill('http.request');
  await f.press('Enter');
  await expect(page.locator('.pv-err')).toBeEmpty();
  await expect(rows).toHaveCount(2);
  await expect(page.locator('.pv-st')).toContainText(`Pacotes: ${total} · Exibidos: 2`);
  await expect(rows.nth(0).locator('.pv-c-info')).toContainText('POST /login HTTP/1.1');
  await expect(rows.nth(0)).toHaveClass(/pvr-http/);

  /* seleciona o pacote (as setas trocam a seleção) */
  await rows.nth(0).click();
  await expect(rows.nth(0)).toHaveAttribute('aria-selected', 'true');
  await page.keyboard.press('ArrowDown');
  await expect(rows.nth(1)).toHaveAttribute('aria-selected', 'true');
  await expect(rows.nth(1)).toBeFocused();
  await page.keyboard.press('ArrowUp');
  await expect(rows.nth(0)).toHaveAttribute('aria-selected', 'true');

  /* abre o HTTP na árvore e escolhe a URI: os bytes destacados são "/login" */
  const http = item(page, /^Hypertext Transfer Protocol$/);
  await expect(http).toHaveAttribute('aria-expanded', 'false');
  await http.locator('> .pv-tl').click();
  await page.keyboard.press('ArrowRight');
  await expect(http).toHaveAttribute('aria-expanded', 'true');
  await page.keyboard.press('ArrowRight'); /* vai para a linha do pedido */
  await page.keyboard.press('ArrowRight'); /* e abre */
  const uri = item(page, /^Request URI: \/login$/);
  await expect(uri).toBeVisible();
  await uri.locator('> .pv-tl').click();
  await expect(uri).toHaveAttribute('aria-selected', 'true');
  expect(await litAscii(page)).toBe('/login');
  await expect(page.locator('.pv-bs')).toContainText('6 bytes');

  /* camada de rede: o endereço de origem são 4 bytes a partir do 26 */
  const ip = item(page, /^Internet Protocol Version 4/);
  await ip.locator('> .pv-tl .pv-tw').click();
  await item(page, /^Source Address:/).locator('> .pv-tl').click();
  await expect(page.locator('.pv-hb [data-o].on')).toHaveText(['0a', '14', '00', '0f']);
  await expect(page.locator('.pv-bs')).toContainText('bytes 26 a 29');

  /* caminho inverso: clicar num byte do TCP seleciona o campo (porta de destino, bytes 36 e 37) */
  await page.locator('.pv-hb [data-o="37"]').click();
  await expect(item(page, /^Destination Port: 80$/)).toHaveAttribute('aria-selected', 'true');
  await page.keyboard.press('ArrowLeft'); /* nos bytes, as setas andam e o campo acompanha */
  await page.keyboard.press('ArrowLeft');
  await expect(item(page, /^Source Port:/)).toHaveAttribute('aria-selected', 'true');

  /* limpar o filtro volta a mostrar todos */
  await page.getByRole('button', { name: 'Limpar' }).click();
  await expect(rows).toHaveCount(total);
});

test('TLS: o Client Hello destaca o nome do servidor (SNI)', async ({ page }) => {
  await page.goto('/#pacotes-erp-tls12');
  const f = page.getByRole('textbox', { name: 'Filtro de exibição' });
  await f.fill('tls.handshake.type == 1');
  await f.press('Enter');
  const rows = page.locator('.pv-list tbody tr');
  await expect(rows).toHaveCount(1);
  await expect(rows.first().locator('.pv-c-info')).toHaveText('Client Hello (SNI=erp.aurora-tech.com)');
  await item(page, /^Transport Layer Security$/).locator('> .pv-tl').click();
  await page.keyboard.press('*'); /* abre os irmãos */
  await page.keyboard.press('ArrowRight');
  await page.keyboard.press('ArrowRight'); /* registro */
  await page.keyboard.press('ArrowRight');
  const hs = item(page, /^Handshake Protocol: Client Hello$/);
  await hs.locator('> .pv-tl .pv-tw').click();
  const ext = item(page, /^Extension: server_name/);
  await ext.locator('> .pv-tl .pv-tw').click();
  await item(page, /^Server Name Indication extension/).locator('> .pv-tl .pv-tw').click();
  await item(page, /^Server Name: erp\.aurora-tech\.com$/).locator('> .pv-tl').click();
  expect(await litAscii(page)).toBe('erp.aurora-tech.com');
});

test('lab: botão e comando wireshark abrem a captura numa janela', async ({ page }) => {
  await page.goto('/#lab-net-handshakes');
  const inp = page.locator('#ltIn');
  await inp.fill('wireshark ~/capturas/portal-tls13.pcap');
  await inp.press('Enter');
  const dlg = page.locator('.pvdlg');
  await expect(dlg).toBeVisible();
  await expect(dlg.locator('h2')).toHaveText('Visualizador de pacotes · portal-tls13.pcap');
  await expect(dlg.locator('.pv-list tbody tr').first()).toBeFocused();
  await page.keyboard.press('Escape');
  await expect(dlg).toBeHidden();
  await expect(inp).toBeFocused();
  await expect(page.locator('#ltOut')).toContainText('no visualizador de pacotes');
  /* arquivo que não existe: erro como o do tshark */
  await inp.fill('wireshark ~/nada.pcap');
  await inp.press('Enter');
  await expect(page.locator('#ltOut')).toContainText("wireshark: The file \"/home/ana/nada.pcap\" doesn't exist.");
  /* botão no quadro de capturas */
  await page.locator('[data-lab="pv"]').first().click();
  await expect(dlg).toBeVisible();
  await dlg.getByRole('button', { name: 'Fechar' }).click();
  await expect(dlg).toBeHidden();
});

test('celular: painéis empilhados e sem rolagem lateral da página', async ({ page }) => {
  await page.setViewportSize({ width: 375, height: 760 });
  await page.goto('/#pacotes-escritorio');
  await expect(page.locator('.pv-list tbody tr').first()).toBeVisible();
  const r = await page.evaluate(() => ({ sw: document.documentElement.scrollWidth, cw: document.documentElement.clientWidth, lw: document.querySelector('.pv-list').scrollWidth > document.querySelector('.pv-list').clientWidth }));
  expect(r.sw).toBeLessThanOrEqual(r.cw);
  expect(r.lw, 'a lista rola na horizontal dentro do próprio painel').toBe(true);
  const [a, b] = await Promise.all(['.pv-det', '.pv-bytes'].map(s => page.locator(s).boundingBox()));
  expect(b.y).toBeGreaterThan(a.y + a.height - 1);
});
