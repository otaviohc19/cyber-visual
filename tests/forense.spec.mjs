/* Cyber Visual — trilha "Análise de malware e forense" (js/forense.js).
   1) Os comandos novos do terminal simulado (md5sum, sha1sum, sha256sum sobre bytes, file, strings, xxd, zcat, zgrep,
      stat, ls --full-time, find -newer*, yara e o redirecionamento >) comparados com as ferramentas reais: os mesmos
      bytes são gravados num diretório temporário e, quando o comando existe na máquina, a saída real é a referência.
      Sem o comando (o yara costuma não estar instalado), a referência é a saída documentada do yara 4.x.
   2) No navegador: um lab da trilha aberto e missões concluídas digitando no terminal.
   npm run build && npx playwright test tests/forense.spec.mjs */
import { test, expect } from '@playwright/test';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { execFileSync, spawnSync } from 'node:child_process';

const ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..');
const has = cmd => spawnSync('sh', ['-c', `command -v ${cmd}`]).status === 0;
const real = (cmd, args, cwd) => execFileSync(cmd, args, { cwd, encoding: 'utf8', env: Object.assign({}, process.env, { TZ: 'America/Sao_Paulo', LC_ALL: 'C' }) }).replace(/\n$/, '');

/* máquina simulada com uma amostra PE, um ELF, um .gz e textos com datas conhecidas */
function machine() {
  const ctx = { window: {}, TextEncoder };
  vm.createContext(ctx);
  ['js/shell.js', 'js/forense.js'].forEach(f => vm.runInContext(fs.readFileSync(path.join(ROOT, f), 'utf8'), ctx));
  return new ctx.window.CVShell({
    forense: true, user: 'lia', host: 'teste', sudo: true, cwd: '/home/lia/t',
    users: { lia: { uid: 1000, groups: ['lia'], home: '/home/lia' } },
    dirs: { '/home/lia/t': { owner: 'lia' } },
    files: {
      '/home/lia/t/amostra.exe': { pe: { ts: 1795812044, str: ['http://cdn-update.example.net/gate.php', '203.0.113.77', 'Software\\Microsoft\\Windows\\CurrentVersion\\Run', 'Global\\nl-7f3a9c'], pad: 2048, seed: 5 }, ts: '2026-12-02 22:51:37.482913540' },
      '/home/lia/t/helper': { elf: { str: ['UPX!', 'hello from elf'], pad: 512 }, ts: '2024-04-08 15:21:44.000000000' },
      '/home/lia/t/auth.log.2.gz': { gz: 'Nov 25 03:12:15 srv sshd[1]: Invalid user oracle from 198.51.100.61\nlinha com acentuação: ação\nNov 25 03:12:33 srv sshd[2]: Failed password for suporte from 198.51.100.61\n', ts: '2026-11-29 00:00:01.879004261' },
      '/home/lia/t/notas.txt': { c: 'primeira linha\n\tcom tab e espaço\nabc\nfim do arquivo\n', ts: { m: '2026-12-03 08:05:40.310992114', a: '2026-12-03 09:00:00.5' } },
      '/home/lia/t/vazio.txt': { c: '', ts: '2026-12-01 10:00:00' },
      '/home/lia/t/boleto.pdf': { c: '%PDF-1.7\n%\n1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n2 0 obj << /Type /Pages /Kids [] /Count 0 >> endobj\n% Boleto (documento de exemplo)\n%%EOF\n', ts: '2026-11-30 10:00:00' }
    }
  });
}
/* grava os mesmos bytes num diretório de verdade, com as mesmas datas de acesso e modificação */
function mirror(sh, dir) {
  const n = sh.node('/home/lia/t');
  for (const name of Object.keys(n.ch)) {
    const f = n.ch[name], p = path.join(dir, name);
    fs.writeFileSync(p, Buffer.from(f.c, f.bin ? 'latin1' : 'utf8'));
    fs.chmodSync(p, f.mode & 0o777);
    real('touch', ['-m', '-d', sh.exec(`stat -c %y ${name}`).out, p]);
    real('touch', ['-a', '-d', sh.exec(`stat -c %x ${name}`).out, p]);
  }
}
const FILES = ['amostra.exe', 'helper', 'auth.log.2.gz', 'notas.txt', 'vazio.txt', 'boleto.pdf'];

test.describe('comandos forenses iguais aos reais', () => {
  test.skip(({ isMobile }) => isMobile, 'só precisa rodar uma vez');
  let sh, dir;
  test.beforeAll(() => {
    sh = machine();
    dir = fs.mkdtempSync(path.join(fs.realpathSync(process.env.TMPDIR || '/tmp'), 'cv-forense-'));
    mirror(sh, dir);
  });
  test.afterAll(() => { if (dir) fs.rmSync(dir, { recursive: true, force: true }); });
  const sim = line => { const r = sh.exec(line); return [r.out, r.err].filter(Boolean).join('\n'); };

  for (const cmd of ['md5sum', 'sha1sum', 'sha256sum']) {
    test(`${cmd} calcula sobre os bytes, como o real`, () => {
      test.skip(!has(cmd), `${cmd} não instalado`);
      expect(sim(`${cmd} ${FILES.join(' ')}`)).toBe(real(cmd, FILES, dir));
      expect(sim(`${cmd} --tag amostra.exe`)).toBe(real(cmd, ['--tag', 'amostra.exe'], dir));
      fs.writeFileSync(path.join(dir, 'lista'), real(cmd, ['amostra.exe', 'notas.txt'], dir) + '\n');
      const ls = sh.exec(`${cmd} amostra.exe notas.txt`).out;
      sh.addFile('/home/lia/t/lista', { c: ls + '\n' });
      expect(sim(`${cmd} -c lista`)).toBe(real(cmd, ['-c', 'lista'], dir));
    });
  }
  test('file reconhece PE, ELF, gzip, PDF e texto e alinha as colunas', () => {
    test.skip(!has('file'), 'file não instalado');
    expect(sim(`file ${FILES.join(' ')}`)).toBe(real('file', FILES, dir));
    expect(sim('file amostra.exe')).toBe(real('file', ['amostra.exe'], dir));
  });
  test('strings extrai o texto dos bytes (-n, -t x)', () => {
    test.skip(!has('strings'), 'strings não instalado');
    for (const args of [['amostra.exe'], ['-n', '8', 'amostra.exe'], ['-t', 'x', 'helper'], ['notas.txt']]) expect(sim('strings ' + args.join(' ')), args.join(' ')).toBe(real('strings', args, dir));
  });
  test('xxd mostra os bytes do binário', () => {
    test.skip(!has('xxd'), 'xxd não instalado');
    expect(sim('xxd -l 96 amostra.exe')).toBe(real('xxd', ['-l', '96', 'amostra.exe'], dir));
    expect(sim('xxd -p -l 40 helper')).toBe(real('xxd', ['-p', '-l', '40', 'helper'], dir));
  });
  test('zcat e zgrep abrem o gzip que o simulador monta', () => {
    test.skip(!has('zcat') || !has('zgrep'), 'gzip não instalado');
    expect(sim('zcat auth.log.2.gz')).toBe(real('zcat', ['auth.log.2.gz'], dir));
    expect(sim('zgrep 198.51.100.61 auth.log.2.gz')).toBe(real('zgrep', ['198.51.100.61', 'auth.log.2.gz'], dir));
    expect(sim('zgrep -c Failed auth.log.2.gz notas.txt')).toBe(real('zgrep', ['-c', 'Failed', 'auth.log.2.gz', 'notas.txt'], dir));
    expect(sim('zcat notas.txt')).toBe('gzip: notas.txt: not in gzip format');
  });
  test('stat: formato do coreutils e datas MAC', () => {
    test.skip(!has('stat'), 'stat não instalado');
    for (const f of ['notas.txt', 'vazio.txt', 'amostra.exe']) {
      const a = sim(`stat ${f}`).split('\n'), b = real('stat', [f], dir).split('\n');
      expect(a[0]).toBe(b[0]);
      const nb = l => l.replace(/Blocks: \d+ +IO Block: \d+ +/, 'B ');
      expect(nb(a[1])).toBe(nb(b[1])); /* Size e tipo (os blocos dependem do sistema de arquivos) */
      expect(a[3].replace(/Uid: .*/, '')).toBe(b[3].replace(/Uid: .*/, ''));
      /* a data de acesso real muda quando os testes leem o arquivo (relatime): confere só o formato */
      expect(a[4]).toMatch(/^Access: \d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d{9} -0300$/);
      expect(a[5]).toBe(b[5]); /* Modify */
      expect(a[3]).toMatch(/^Access: \(\d{4}\/[-rwx]{10}\)  Uid: \( {0,4}\d+\/ *\w+\)   Gid: \( {0,4}\d+\/ *\w+\)$/);
      expect(a[2]).toMatch(/^Device: \d+,\d+\tInode: \d+ +Links: 1$/);
      expect(a.slice(6).join('\n')).toMatch(/^Change: \d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d{9} -0300\n Birth: \d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d{9} -0300$/);
    }
    expect(sim('stat -c "%n|%s|%a|%A|%F|%y|%Y|%U" notas.txt vazio.txt helper')).toBe(real('stat', ['-c', '%n|%s|%a|%A|%F|%y|%Y|%U', 'notas.txt', 'vazio.txt', 'helper'], dir).replace(/\|[^|\n]+$/gm, '|lia'));
    expect(sim('stat nada')).toBe(real('sh', ['-c', 'stat nada 2>&1 || true'], dir));
  });
  test('ls --full-time, -t e -u ordenam e mostram as datas como o GNU ls', () => {
    const strip = s => s.split('\n').map(l => l.replace(/^(\S+ +\d+) \S+ +\S+/, '$1 U G').replace(/ +/g, ' ')).join('\n');
    const files = ['amostra.exe', 'helper', 'auth.log.2.gz', 'notas.txt', 'vazio.txt'];
    expect(strip(sim('ls -l --full-time ' + files.join(' ')))).toBe(strip(real('ls', ['-l', '--full-time', ...files], dir)));
    expect(strip(sim('ls -lt --full-time ' + files.join(' ')))).toBe(strip(real('ls', ['-lt', '--full-time', ...files], dir)));
    expect(sim('ls -l helper')).toMatch(/ Apr  8  2024 helper$/);
    /* -u: data de acesso (a real muda quando o teste lê o arquivo, então a referência aqui é a do simulador) */
    expect(sim('ls -tu ' + files.join(' ')).split(/\s+/)).toEqual(['notas.txt', 'amostra.exe', 'vazio.txt', 'auth.log.2.gz', 'helper']);
    expect(sim('ls -ltu notas.txt')).toMatch(/ Dec  3 09:00 notas\.txt$/);
  });
  test('find -newer, -newermt, -mtime e -mmin filtram pela data', () => {
    test.skip(!has('find'), 'find não instalado');
    const only = o => o.split('\n').filter(p => FILES.includes(p.replace(/^\.\//, ''))).sort().join('\n');
    const run = args => only(real('find', ['.', '-type', 'f', ...args], dir));
    const s = args => only(sim('find . -type f ' + args));
    expect(s("-newermt '2026-12-02 22:00'")).toBe(run(['-newermt', '2026-12-02 22:00']));
    expect(s('-newer helper')).toBe(run(['-newer', 'helper']));
    expect(s('-newer amostra.exe')).toBe(run(['-newer', 'amostra.exe']));
    expect(s('-newer amostra.exe')).toBe('./notas.txt');
    expect(s('-mtime +300')).toBe('./helper');
    expect(s('-mmin -70')).toBe('./notas.txt'); /* 68 minutos antes do "agora" do simulador (09:14:07) */
  });
  test('yara: saída igual à do yara 4.x (regra arquivo, -s, -g, -m, -n, erros)', () => {
    const rule = 'rule NotaLoader : loader { meta: author = "SOC" strings: $mz = { 4D 5A 90 00 } $url = "gate.php" $ip = /203\\.0\\.113\\.[0-9]+/ $mtx = "NL-7F3A9C" nocase condition: uint16(0) == 0x5A4D and $mz at 0 and 3 of ($url, $ip, $mtx) and filesize < 100KB } rule Texto { strings: $a = "acentua" condition: #a == 1 }';
    expect(sim(`echo '${rule}' > r.yar`)).toBe('');
    const exp = has('yara') ? null : {
      plain: 'NotaLoader amostra.exe',
      s: 'NotaLoader amostra.exe\n0x0:$mz: 4D 5A 90 00\n0x402:$url: gate.php\n0x40d:$ip: 203.0.113.77\n0x43b:$mtx: nl-7f3a9c',
      gm: 'NotaLoader [loader] [author="SOC"] amostra.exe',
      dir: 'NotaLoader ./amostra.exe\nTexto ./r.yar', /* a própria regra contém o texto */
      n: 'Texto amostra.exe'
    };
    const got = { plain: sim('yara r.yar amostra.exe'), s: sim('yara -s r.yar amostra.exe'), gm: sim('yara -g -m r.yar amostra.exe'), dir: sim('yara r.yar .'), n: sim('yara -n r.yar amostra.exe') };
    if (exp) {
      /* o deslocamento depende das strings; confere com o que está nos bytes */
      const b = sh.node('/home/lia/t/amostra.exe').c;
      exp.s = exp.s.replace('0x402', '0x' + b.indexOf('gate.php').toString(16)).replace('0x40d', '0x' + b.indexOf('203.0.113.77').toString(16)).replace('0x43b', '0x' + b.indexOf('nl-7f3a9c').toString(16));
      expect(got).toEqual(exp);
    } else {
      fs.writeFileSync(path.join(dir, 'r.yar'), rule + '\n');
      expect(got.plain).toBe(real('yara', ['r.yar', 'amostra.exe'], dir));
      expect(got.s).toBe(real('yara', ['-s', 'r.yar', 'amostra.exe'], dir));
      expect(got.gm).toBe(real('yara', ['-g', '-m', 'r.yar', 'amostra.exe'], dir));
    }
    /* erros de compilação no formato arquivo(linha): error: ... */
    sim(`echo 'rule A { strings: $a = "x" $b = "y" condition: $a }' > e.yar`);
    expect(sim('yara e.yar amostra.exe')).toBe('e.yar(1): error: unreferenced string "$b"');
    sim(`echo 'rule A { strings: $a = "x" condition: $c }' > e.yar`);
    expect(sim('yara e.yar amostra.exe')).toBe('e.yar(1): error: undefined string identifier "$c"');
    expect(sim('yara nada.yar amostra.exe')).toBe('error: could not open file: nada.yar');
    expect(sim('yara r.yar')).toMatch(/^yara: wrong number of arguments/);
  });
  test('redirecionamento: > grava, >> acrescenta e respeita permissões', () => {
    sim('echo um > saida.txt'); sim('echo dois >> saida.txt');
    expect(sh.node('/home/lia/t/saida.txt').c).toBe('um\ndois\n');
    expect(sim('echo x > /etc/proibido')).toBe('bash: /etc/proibido: Permission denied');
    expect(sim('sudo echo x > /etc/proibido')).toBe('bash: /etc/proibido: Permission denied');
  });
});

test('lab da trilha forense: missões concluídas digitando no terminal', async ({ page }) => {
  await page.goto('/#labs');
  await expect(page.locator('.lbx-trk.t-forense')).toContainText('Análise de malware e forense');
  await page.goto('/#lab-forense-triagem');
  const inp = page.locator('#ltIn');
  await inp.fill('ls -l ~/quarentena'); await inp.press('Enter');
  await expect(page.locator('.lt-l.t-g').last()).toContainText('Missão 1 concluída');
  await inp.fill('file ~/quarentena/nota_fiscal_8841.pdf.exe'); await inp.press('Enter');
  await expect(page.locator('#ltOut')).toContainText('PE32 executable (GUI) Intel 80386, for MS Windows, 4 sections');
  await expect(page.locator('.lt-l.t-g').last()).toContainText('Missão 2 concluída');
  /* YARA: grava a regra com echo > e varre a pasta */
  await page.goto('/#lab-forense-yara');
  for (const l of ['cat ~/regras/notaloader-v1.yar', 'yara -r ~/regras/notaloader-v1.yar /srv/coleta', 'yara -s ~/regras/notaloader-v1.yar /srv/coleta/pc-ti-01/Programas/AuroraInventario.exe']) { await inp.fill(l); await inp.press('Enter'); }
  await inp.fill(`echo 'rule Minha { strings: $m = "nl-7f3a9c" $u = "NotaLoader/" condition: uint16(0) == 0x5A4D and all of them }' > ~/regras/minha.yar`); await inp.press('Enter');
  await expect(page.locator('.lt-l.t-g').last()).toContainText('Missão 4 concluída');
  await inp.fill('yara -r ~/regras/minha.yar /srv/coleta'); await inp.press('Enter');
  await expect(page.locator('#ltOut')).toContainText('Minha /srv/coleta/pc-rh-07/AppData/Roaming/Adobe/AdobeUpdater.exe');
  await expect(page.locator('.lt-l.t-g').last()).toContainText('Missão 5 concluída');
});
