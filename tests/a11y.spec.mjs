/* Cyber Visual — acessibilidade (meta: WCAG 2.1 AA, exigida por parceiros e pelo e-MAG).
   1) axe-core nas telas principais, nos temas claro e escuro, em desktop e celular (projetos do playwright.config);
   2) verificações que o axe não cobre: navegação só por teclado (Tab/Shift+Tab/Enter/Esc), foco preso só nos
      diálogos e devolvido ao fechar, combobox da busca, abas, terminais operáveis por teclado e com saída
      anunciada, prefers-reduced-motion e zoom de 200% (viewport de 640 px).
   npm run build && npx playwright test tests/a11y.spec.mjs */
import { test, expect } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';

const TAGS = ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'];

/* Exceções registradas
   - #sv e #heroSv (diagramas isométricos animados): ficam fora da análise. São role="img" com nome que muda a cada
     passo ("Diagrama do passo N de M: <título>") e aria-describedby apontando para "Neste passo" (#cap, aria-live);
     o texto equivalente completo está no painel do passo, nos indicadores e na legenda (texto ao lado do desenho).
     As cores dentro do SVG são ilustrativas; o axe não mede contraste de forma confiável em SVG desenhado por script.
   - scrollable-region-focusable em #sres (lista de resultados da busca): a lista rola, mas é operada pelo padrão de
     combobox (setas ↑ ↓ com aria-activedescendant, e a opção ativa rola para a vista). O foco fica no campo, como
     manda o padrão ARIA; tornar a lista tabulável criaria uma parada de Tab sem função. Testado em "busca" abaixo. */
const EXCLUDE = ['#sv', '#heroSv'];
const ALLOWED = [{ id: 'scrollable-region-focusable', target: '#sres' }];

test.beforeEach(async ({ page }) => {
  page.errors = [];
  page.on('pageerror', e => page.errors.push(e.message));
  page.setDefaultTimeout(10000);
  await page.route(/cloudflareinsights\.com|fonts\.(googleapis|gstatic)\.com/, r => r.abort());
});
test.afterEach(async ({ page }) => { expect(page.errors, 'erros de JavaScript na página').toEqual([]); });

const fresh = (page, theme) => page.addInitScript(t => {
  if (location.protocol === 'about:') return;
  if (!sessionStorage.getItem('cv-a11y')) { localStorage.clear(); sessionStorage.setItem('cv-a11y', '1'); }
  localStorage.setItem('cv-tourSeen', 'true');
  if (t) localStorage.setItem('cv-theme', t);
}, theme || null);

async function axe(page, label) {
  await page.waitForTimeout(450); /* deixa as animações de entrada terminarem para medir as cores finais */
  let b = new AxeBuilder({ page }).withTags(TAGS);
  EXCLUDE.forEach(s => { b = b.exclude(s); });
  const r = await b.analyze();
  return r.violations.map(v => ({
    where: label, id: v.id, impact: v.impact, help: v.help,
    nodes: v.nodes.filter(n => !ALLOWED.some(a => a.id === v.id && n.target.join(' ') === a.target)).slice(0, 6).map(n => {
      const d = n.any[0] && n.any[0].data;
      return n.target.join(' ') + (d && d.contrastRatio ? ` (${d.contrastRatio}:1 ${d.fgColor} sobre ${d.bgColor})` : '');
    })
  })).filter(v => v.nodes.length);
}
const fmt = vs => vs.map(v => `[${v.where}] ${v.id} (${v.impact}): ${v.help}\n    ${v.nodes.join('\n    ')}`).join('\n');

const openSearch = async p => { if (await p.locator('#srchB').isVisible()) await p.locator('#srchB').click(); else await p.locator('#q').click(); };

/* Telas do app (SPA): cada função deixa a página no estado a medir. */
const SCREENS = [
  ['início', async p => { await p.goto('/'); await expect(p.locator('#home h1')).toBeVisible(); }],
  ['lição', async p => { await p.goto('/#cia-1'); await expect(p.locator('#step h2')).toBeVisible(); }],
  ['aba Aprender (passo com comando)', async p => { await p.goto('/#siem-3'); await p.locator('#tabs [data-v="learn"]').click(); await expect(p.locator('#step h2')).toBeVisible(); }],
  ['trilha aberta', async p => { await p.goto('/#cia-1'); await p.setViewportSize({ width: 900, height: 900 }); await p.locator('#menuB').click(); await expect(p.locator('#side .mh').first()).toBeVisible(); }],
  ['formações', async p => { await p.goto('/#formacoes'); await expect(p.locator('.fm-card').first()).toBeVisible(); }],
  ['formação', async p => { await p.goto('/#formacao-soc'); await expect(p.locator('.fm-hero h1')).toBeVisible(); }],
  ['certificações', async p => { await p.goto('/#security-plus'); await expect(p.locator('.cpick')).toBeVisible(); }],
  ['simulado', async p => { await p.goto('/#simulado'); await expect(p.locator('#quiz [data-act="start"]')).toBeVisible(); }],
  ['simulado: questão', async p => { await p.goto('/#cia-1'); await p.locator('#exq').click(); await expect(p.locator('.qz-top')).toBeVisible(); const o = p.locator('.qz-o'); if (await o.count()) await o.first().click(); }],
  ['labs', async p => { await p.goto('/#labs'); await expect(p.locator('.lbc').first()).toBeVisible(); }],
  ['lab aberto', async p => { await p.goto('/#lab-terminal'); const i = p.locator('#ltIn'); await i.fill('ls'); await i.press('Enter'); await expect(p.locator('.lt-l').last()).not.toBeEmpty(); }],
  ['capturas (visualizador de pacotes)', async p => { await p.goto('/#pacotes'); await expect(p.locator('.pv-cap').first()).toBeVisible(); }],
  ['visualizador de pacotes', async p => { await p.goto('/#pacotes-chamados-http'); await p.locator('.pv-list tbody tr').nth(5).click(); await p.locator('.pv-tree > [role="treeitem"]').last().locator('> .pv-tl .pv-tw').click(); await p.locator('.pv-hb [data-o="70"]').click(); const f = p.locator('.pv-fi input'); await f.fill('ip.addr = 1'); await f.press('Enter'); await expect(p.locator('.pv-err')).not.toBeEmpty(); }],
  ['visualizador de pacotes no lab (wireshark)', async p => { await p.goto('/#lab-net-handshakes'); const i = p.locator('#ltIn'); await i.fill('wireshark ~/capturas/erp-tls12.pcap'); await i.press('Enter'); await expect(p.locator('.pvdlg')).toBeVisible(); }],
  ['flashcards', async p => { await p.goto('/#cia-1'); await p.locator('#exf').click(); await expect(p.locator('.fcdlg .fc-term')).toBeVisible(); await p.locator('.fcdlg .fc-card').click(); }],
  ['ranking do time', async p => {
    await p.route('**/api/turma/**', r => r.fulfill({ json: { codigo: 'ABCD-EFGH', nome: 'Time de suporte', membros: [{ id: 'a1', apelido: 'Ana', xp: 420, nivel: 3, licoes: 6, labs: 2, seq: 4 }, { id: 'b2', apelido: 'Bruno', xp: 120, nivel: 2, licoes: 2, labs: 0, seq: 0 }] } }));
    await p.goto('/#cia-1');
    await p.evaluate(() => localStorage.setItem('cv-turma', JSON.stringify({ codigo: 'ABCD-EFGH', nome: 'Time de suporte', apelido: 'Ana', id: 'a1', token: 't' })));
    await p.goto('/#turma'); await expect(p.locator('.tm-t tbody tr')).toHaveCount(2);
  }],
  ['entrar numa turma', async p => { await p.goto('/#cia-1'); await p.evaluate(() => localStorage.removeItem('cv-turma')); await p.goto('/#turma'); await expect(p.locator('#tmC')).toBeVisible(); }],
  ['painel de XP', async p => { await p.goto('/#cia-1'); await p.locator('#xpB').click(); await expect(p.locator('.xpdlg')).toBeVisible(); }],
  ['diálogo de confirmação', async p => { await p.goto('/#cia-1'); await p.evaluate(() => { CVDlg.confirm('Tem certeza?', { title: 'Sair do simulado', danger: true }); }); await expect(p.locator('.cvdlg')).toBeVisible(); }],
  ['diálogo com campo', async p => { await p.goto('/#cia-1'); await p.evaluate(() => { CVDlg.prompt('Seu nome', { title: 'Certificado', label: 'Nome completo' }); }); await expect(p.locator('#cvdlgIn')).toBeVisible(); }],
  ['busca aberta', async p => { await p.goto('/#cia-1'); await openSearch(p); await p.locator('#q').fill('phishing'); await expect(p.locator('#sres .sr').first()).toBeVisible(); }]
];
const STATIC = ['/licao/cia/', '/lab/terminal/', '/formacoes/', '/formacao/soc/', '/parceiros/'];

for (const theme of ['light', 'dark']) {
  test.describe(`axe · tema ${theme === 'light' ? 'claro' : 'escuro'}`, () => {
    test.beforeEach(async ({ page }) => { await page.emulateMedia({ colorScheme: theme }); await fresh(page, theme); });
    test('telas do app sem violações WCAG 2.1 AA', async ({ page }) => {
      test.setTimeout(150000);
      const all = [];
      for (const [name, open] of SCREENS) { await page.goto('about:blank'); await open(page); all.push(...await axe(page, name)); } /* about:blank: recarrega de verdade (só trocar o # não fecha janelas abertas) */
      expect(all, fmt(all)).toEqual([]);
    });
    test('páginas estáticas sem violações WCAG 2.1 AA', async ({ page }) => {
      const all = [];
      for (const u of STATIC) { await page.goto(u); all.push(...await axe(page, u)); }
      expect(all, fmt(all)).toEqual([]);
    });
  });
}

/* ---------- teclado ---------- */

/* Percorre a página com Tab (ou Shift+Tab) e devolve as paradas; falha se o foco ficar preso
   ou se algum elemento focado não tiver indicador visível. */
async function tabWalk(page, key = 'Tab', max = 260) {
  const stops = [];
  let same = 0;
  for (let i = 0; i < max; i++) {
    /* nos terminais o Tab completa; Esc com a linha vazia libera o próximo Tab para sair */
    if (key === 'Tab' && await page.evaluate(() => !!document.activeElement && document.activeElement.matches('#ltIn, #term input'))) await page.keyboard.press('Escape');
    await page.keyboard.press(key);
    const s = await page.evaluate(() => {
      const e = document.activeElement;
      if (!e || e === document.body || e === document.documentElement) return null;
      const cs = getComputedStyle(e), has = x => x && getComputedStyle(x).boxShadow !== 'none';
      const ring = (cs.outlineStyle !== 'none' && parseFloat(cs.outlineWidth) > 0) || cs.boxShadow !== 'none' || has(e.closest('label')) || has(e.closest('.srch'));
      return { id: (e.id ? '#' + e.id : e.tagName.toLowerCase() + '.' + [...e.classList].join('.')) + ' "' + (e.getAttribute('aria-label') || e.textContent || '').trim().slice(0, 30) + '"', ring };
    });
    if (!s) { if (stops.length) break; continue; }
    if (stops.length && s.id === stops[stops.length - 1].id) { if (++same > 2) throw new Error('foco preso em ' + s.id); } else same = 0;
    if (stops.length > 2 && s.id === stops[0].id) break; /* deu a volta */
    stops.push(s);
  }
  const noRing = stops.filter(s => !s.ring).map(s => s.id);
  expect(noRing, 'elementos focados sem indicador de foco visível').toEqual([]);
  return stops.map(s => s.id);
}

test.describe('teclado', () => {
  test.beforeEach(async ({ page }) => { await fresh(page); });

  test('Tab e Shift+Tab percorrem as telas principais sem prender o foco', async ({ page }) => {
    test.setTimeout(120000);
    const cases = [
      ['/', ['Pular para o conteúdo', 'Começar pela primeira lição', 'Abrir os labs']],
      ['/#cia-1', ['Pular para o conteúdo', '#next', 'Digite um comando', 'Flashcards']],
      ['/#formacoes', ['Analista de SOC']],
      ['/#formacao-soc', ['Todas as formações']],
      ['/#security-plus', ['Security+']],
      ['/#simulado', ['Começar:']],
      ['/#labs', ['Desafio da semana']],
      ['/licao/cia/', []],
      ['/parceiros/', []]
    ];
    for (const [url, want] of cases) {
      await page.goto(url);
      await page.waitForTimeout(300);
      const fw = await tabWalk(page);
      for (const w of want) expect(fw.some(s => s.includes(w)), `${url}: Tab chega em "${w}"`).toBe(true);
      expect(fw.length, url).toBeGreaterThan(3);
      const bw = await tabWalk(page, 'Shift+Tab');
      expect(bw.length, url + ' (Shift+Tab)').toBeGreaterThan(3);
    }
  });

  test('"Pular para o conteúdo" leva o foco à área principal', async ({ page }) => {
    await page.goto('/#cia-1');
    await page.keyboard.press('Tab');
    await expect(page.locator('#skipL')).toBeFocused();
    await expect(page.locator('#skipL')).toBeInViewport();
    await page.keyboard.press('Enter');
    await expect(page.locator('#app .main')).toBeFocused();
  });

  test('lição: passos, console e flashcards só com teclado', async ({ page }) => {
    await page.goto('/#cia-1');
    await page.locator('#next').focus();
    await page.keyboard.press('Enter');
    await expect(page).toHaveURL(/#cia-2$/);
    await expect(page.locator('#sv')).toHaveAttribute('aria-label', /passo 2 de/);
    /* console simulado: digita, Enter roda, a saída vai para um log anunciado (aria-live polido) */
    const out = page.locator('#term .tout');
    await expect(out).toHaveAttribute('role', 'log');
    await expect(out).toHaveAttribute('aria-live', 'polite');
    const inp = page.locator('#term input');
    await inp.focus();
    await page.keyboard.type('help');
    await page.keyboard.press('Enter');
    await expect(out).toContainText('Comandos que funcionam');
    await page.keyboard.type('he');
    await page.keyboard.press('Tab'); /* Tab completa o comando */
    await expect(inp).toHaveValue('help ');
    await page.keyboard.press('Escape'); /* Esc apaga a linha; Esc de novo e Tab saem do console */
    await page.keyboard.press('Escape');
    await page.keyboard.press('Tab');
    await expect(inp).not.toBeFocused();
    /* flashcards: abre com Enter, o foco fica preso na janela e volta ao botão com Esc */
    await page.locator('#exf').focus();
    await page.keyboard.press('Enter');
    const dlg = page.locator('.fcdlg');
    await expect(dlg.locator('.fc-term')).toBeVisible();
    for (let i = 0; i < 8; i++) {
      await page.keyboard.press('Tab');
      expect(await page.evaluate(() => !!document.activeElement.closest('.fcdlg') || document.activeElement === document.body), 'foco dentro da janela').toBe(true);
    }
    await page.keyboard.press('Escape');
    await expect(dlg).toBeHidden();
    await expect(page.locator('#exf')).toBeFocused();
  });

  test('janelas (XP e confirmação) prendem o foco e devolvem ao fechar', async ({ page }) => {
    await page.goto('/#cia-1');
    await page.locator('#xpB').focus();
    await page.keyboard.press('Enter');
    await expect(page.locator('.xpdlg')).toBeVisible();
    await expect(page.locator('.xpdlg [data-xpx]')).toBeFocused();
    await page.keyboard.press('Tab');
    expect(await page.evaluate(() => !!document.activeElement.closest('.xpdlg') || document.activeElement === document.body)).toBe(true);
    await page.keyboard.press('Escape');
    await expect(page.locator('.xpdlg')).toBeHidden();
    await expect(page.locator('#xpB')).toBeFocused();

    await page.locator('#exq').focus();
    await page.keyboard.press('Enter');
    await expect(page.locator('.qz-top')).toBeVisible();
    const quit = page.locator('[data-act="quit"]');
    await page.locator('.qz-o').first().focus();
    await page.keyboard.press('Enter');
    await quit.focus();
    await page.keyboard.press('Enter');
    const cv = page.locator('.cvdlg');
    await expect(cv).toBeVisible();
    await expect(cv).toHaveAttribute('aria-labelledby', 'cvdlgT');
    for (let i = 0; i < 4; i++) {
      await page.keyboard.press('Tab');
      expect(await page.evaluate(() => !!document.activeElement.closest('.cvdlg') || document.activeElement === document.body)).toBe(true);
    }
    await page.keyboard.press('Escape');
    await expect(cv).toBeHidden();
    await expect(quit).toBeFocused();
  });

  test('busca: combobox com setas, Enter e Esc', async ({ page }) => {
    await page.goto('/#cia-1');
    await page.keyboard.press('/');
    const q = page.locator('#q');
    await expect(q).toBeFocused();
    await expect(q).toHaveAttribute('role', 'combobox');
    await expect(q).toHaveAttribute('aria-expanded', 'true');
    await page.keyboard.type('mfa');
    await expect(page.locator('#sresL [role="option"]').first()).toBeVisible();
    await expect(page.locator('#srchSt')).toContainText('resultado');
    await page.keyboard.press('ArrowDown');
    const ad = await q.getAttribute('aria-activedescendant');
    await expect(page.locator('#' + ad)).toHaveAttribute('aria-selected', 'true');
    await page.keyboard.press('Escape'); /* 1º Esc limpa o campo */
    await page.keyboard.press('Escape'); /* 2º fecha */
    await expect(q).toHaveAttribute('aria-expanded', 'false');
    await page.keyboard.press('/');
    await page.keyboard.type('negação implícita');
    await expect(page.locator('#sres')).toContainText('Filtro de pacotes');
    await page.keyboard.press('Enter');
    await expect(page).toHaveURL(/#firewall-1$/);
  });

  test('certificações: abas com setas (padrão ARIA)', async ({ page }) => {
    await page.goto('/#security-plus');
    await page.locator('.cpick [role="tab"][aria-selected="true"]').focus();
    await expect(page.locator('#cdet')).toHaveAttribute('role', 'tabpanel');
    await page.keyboard.press('ArrowRight');
    await expect(page).toHaveURL(/#cert-/);
    const now = page.locator('.cpick [role="tab"][aria-selected="true"]');
    await expect(now).toBeFocused();
    await expect(page.locator('#cdet')).toHaveAttribute('aria-labelledby', await now.getAttribute('id'));
    await expect(page.locator('.cpick [role="tab"][tabindex="0"]')).toHaveCount(1);
  });

  test('lab: terminal operável só por teclado, Tab completa e não prende o foco', async ({ page }) => {
    await page.goto('/#lab-terminal');
    const inp = page.locator('#ltIn'), out = page.locator('#ltOut');
    await expect(out).toHaveAttribute('role', 'log');
    await expect(out).toHaveAttribute('aria-live', 'polite');
    await inp.focus();
    await page.keyboard.type('pw');
    await page.keyboard.press('Tab');
    await expect(inp).toHaveValue('pwd ');
    await page.keyboard.press('Enter');
    await expect(out).toContainText('/home');
    await page.keyboard.type('ls');
    await page.keyboard.press('Escape'); /* Esc apaga a linha */
    await expect(inp).toHaveValue('');
    await page.keyboard.press('Tab'); /* linha vazia: o Tab fica no terminal (2º Tab lista os comandos) */
    await expect(inp).toBeFocused();
    await page.keyboard.press('Escape'); /* Esc com a linha vazia e depois Tab: sai do terminal */
    await page.keyboard.press('Tab');
    await expect(inp).not.toBeFocused();
    await inp.focus();
    await page.keyboard.press('Shift+Tab');
    await expect(inp).not.toBeFocused();
  });

  test('trilha (gaveta): abre com o foco dentro e Esc devolve ao botão', async ({ page }) => {
    await page.setViewportSize({ width: 900, height: 800 });
    await page.goto('/#cia-1');
    await page.locator('#menuB').focus();
    await page.keyboard.press('Enter');
    await expect(page.locator('#menuB')).toHaveAttribute('aria-expanded', 'true');
    expect(await page.evaluate(() => document.getElementById('side').contains(document.activeElement))).toBe(true);
    await page.keyboard.press('Escape');
    await expect(page.locator('#menuB')).toHaveAttribute('aria-expanded', 'false');
    await expect(page.locator('#menuB')).toBeFocused();
  });
});

/* ---------- movimento e zoom ---------- */

test('prefers-reduced-motion: diagramas começam pausados e animações de CSS são desligadas', async ({ page }) => {
  await fresh(page);
  await page.emulateMedia({ reducedMotion: 'reduce' });
  await page.goto('/#cia-1');
  await expect(page.locator('#pauseB')).toHaveAttribute('aria-label', /Continuar/);
  for (const u of ['/', '/#cia-1', '/#labs']) {
    await page.goto(u);
    await page.waitForTimeout(300);
    const long = await page.evaluate(() => [...document.querySelectorAll('*')].filter(e => {
      const cs = getComputedStyle(e);
      const d = s => Math.max(...s.split(',').map(x => parseFloat(x) * (x.trim().endsWith('ms') ? 0.001 : 1)));
      return (cs.animationName !== 'none' && d(cs.animationDuration) > 0.01) || d(cs.transitionDuration) > 0.01;
    }).map(e => e.tagName + '.' + e.className.toString()).slice(0, 5));
    expect(long, u).toEqual([]);
  }
});

test('zoom de 200% (viewport de 640 px): sem rolagem lateral e com o conteúdo à mão', async ({ page }) => {
  test.setTimeout(90000);
  await fresh(page);
  await page.setViewportSize({ width: 640, height: 400 });
  for (const u of ['/', '/#cia-1', '/#formacoes', '/#formacao-soc', '/#security-plus', '/#simulado', '/#labs', '/#lab-terminal', '/#pacotes', '/#pacotes-erp-tls12', ...STATIC]) {
    await page.goto(u);
    await page.waitForTimeout(300);
    const r = await page.evaluate(() => ({ sw: document.documentElement.scrollWidth, cw: document.documentElement.clientWidth }));
    expect(r.sw, `${u}: o conteúdo cabe na largura da tela`).toBeLessThanOrEqual(r.cw);
  }
  /* as peças principais da lição continuam alcançáveis */
  await page.goto('/#cia-1');
  for (const s of ['#title', '#step h2', '#next', '#term input', '#exq']) { await page.locator(s).scrollIntoViewIfNeeded(); await expect(page.locator(s)).toBeInViewport(); }
  await page.locator('#menuB').click();
  await expect(page.locator('#side .mh').first()).toBeInViewport();
});
