/* Cyber Visual — scripts/pdf.mjs
   Gera o PDF da apresentação para parceiros (assets/cyber-visual-parceiros.pdf) a partir da página
   estática dist/parceiros/index.html, com o Chromium do Playwright (page.pdf, A4).
   Rode depois do build:  node scripts/build.mjs && node scripts/pdf.mjs
   O PDF fica em assets/ (vai para o repositório) e é copiado para dist/assets/, e cada build seguinte
   leva a versão salva. Rode de novo quando o conteúdo das formações ou os números do curso mudarem. */
import fs from 'node:fs';
import path from 'node:path';
import { chromium } from 'playwright';

const ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..');
const SRC = path.join(ROOT, 'dist', 'parceiros', 'index.html');
const NAME = 'cyber-visual-parceiros.pdf';
if (!fs.existsSync(SRC)) { console.error('✗ dist/parceiros/index.html não existe: rode antes  node scripts/build.mjs'); process.exit(1); }

const browser = await chromium.launch();
const page = await browser.newPage({ viewport: { width: 794, height: 1123 } });
/* a página não tem scripts e traz o CSS embutido: abre direto do disco (as fontes vêm do Google, se houver rede) */
await page.goto('file://' + SRC, { waitUntil: 'networkidle' }).catch(() => page.goto('file://' + SRC));
await page.evaluate(() => document.fonts.ready);
await page.emulateMedia({ media: 'print' });
const pdf = await page.pdf({ format: 'A4', printBackground: true, preferCSSPageSize: true });
await browser.close();

fs.mkdirSync(path.join(ROOT, 'assets'), { recursive: true });
fs.writeFileSync(path.join(ROOT, 'assets', NAME), pdf);
if (fs.existsSync(path.join(ROOT, 'dist'))) { fs.mkdirSync(path.join(ROOT, 'dist', 'assets'), { recursive: true }); fs.writeFileSync(path.join(ROOT, 'dist', 'assets', NAME), pdf); }
console.log(`✓ assets/${NAME} (${Math.round(pdf.length / 1024)} KB)`);
