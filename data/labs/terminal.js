/* Cyber Visual — data/labs/terminal.js
   Lab 1 do módulo Linux: primeiros passos no terminal (pwd, ls, cd, cat, arquivos ocultos).
   Formato dos labs (vale para todos):
   - cfg: o computador simulado (js/shell.js): usuários, arquivos, pastas, processos, conexões;
   - tasks: missões em ordem. d = explicação (HTML), hint = dica, sol = comando que resolve
     (o validador roda todos para garantir que cada missão pode ser concluída),
     ok(c) = confere a missão depois de cada comando. c = { line, argv, out, err, code, ok, sh, flag };
   - flag: resposta final, enviada com  submit CV{...}. */
window.LABS = window.LABS || [];
window.LABS.push({
  id: 'terminal', mod: 'linux', n: 1,
  title: 'Primeiros passos no terminal',
  lede: 'Seu primeiro dia no time de segurança: entre no servidor, descubra onde está, ande pelas pastas e ache o recado escondido.',
  min: 10, lvl: 'Iniciante',
  cmds: ['pwd', 'ls', 'cd', 'cat', 'ls -la', 'submit'],
  cfg: {
    user: 'ana', host: 'srv-web', sudo: false,
    users: { ana: { uid: 1000, groups: ['ana'], home: '/home/ana' }, bruno: { uid: 1001, groups: ['bruno'], home: '/home/bruno' } },
    dirs: { '/home/ana/projetos': { owner: 'ana' }, '/home/ana/projetos/scripts': { owner: 'ana' } },
    files: {
      '/home/ana/boas-vindas.txt': `
Bem-vinda ao time de segurança da Aurora Tech, Ana!

Este é o srv-web, o servidor que roda o site da loja.
Antes de mexer em qualquer coisa, aprenda a se localizar:
  - pwd mostra em que pasta você está;
  - ls lista o que tem nela;
  - cd entra numa pasta.

Deixei um recado para você nesta pasta, mas ele está bem guardado.
Dica: em Linux, arquivo que começa com ponto fica escondido.

Bruno (líder de segurança)
`,
      '/home/ana/projetos/checklist.txt': `
Checklist do primeiro dia
[x] receber o acesso ao srv-web
[ ] aprender pwd, ls, cd e cat
[ ] achar o recado do Bruno
[ ] amanhã: investigar o log de autenticação
`,
      '/home/ana/projetos/scripts/limpa-tmp.sh': { c: '#!/bin/sh\n# apaga arquivos temporários com mais de 7 dias\nfind /tmp -type f -mtime +7 -delete\n', mode: '755' },
      '/home/ana/.anotacoes': `
Recado do Bruno:
Achou! Arquivos ocultos aparecem com ls -a (ou ls -la, com detalhes).
Atacantes adoram esconder coisas assim: .cache, .k, .x...
Sua primeira flag: CV{primeiros-passos}
`,
      '/home/ana/.bash_history': { c: 'ls\ncd projetos\n', mode: '600' },
      '/home/bruno/plano.txt': { c: 'só o Bruno lê isto\n', mode: '600', owner: 'bruno' }
    }
  },
  tasks: [
    { t: 'Onde estou?', sol: 'pwd',
      d: 'Todo terminal está sempre “dentro” de uma pasta. Digite <code>pwd</code> (print working directory) e aperte Enter para ver qual é.',
      hint: 'Digite exatamente pwd e aperte Enter.',
      ok: c => c.ok && /^pwd$/.test(c.line) },
    { t: 'O que tem aqui?', sol: 'ls',
      d: 'Você está em <code>/home/ana</code>, a sua pasta pessoal (a “home”, também escrita <code>~</code>). Use <code>ls</code> para listar o que tem nela. As pastas aparecem em azul.',
      hint: 'Digite ls.',
      ok: c => c.ok && /^ls$/.test(c.line) },
    { t: 'Ler um arquivo', sol: 'cat boas-vindas.txt',
      d: 'Para ver o conteúdo de um arquivo de texto, use <code>cat</code> seguido do nome: <code>cat boas-vindas.txt</code>. Dica: digite <code>cat bo</code> e aperte <kbd>Tab</kbd>; o terminal completa o nome.',
      hint: 'cat boas-vindas.txt',
      ok: c => c.ok && /^cat (\.\/)?boas-vindas\.txt$/.test(c.line) },
    { t: 'Entrar numa pasta', sol: 'cd projetos',
      d: 'Use <code>cd projetos</code> para entrar na pasta <b>projetos</b>. Repare que o prompt muda para <code>~/projetos</code>. Lá dentro, <code>ls</code> e <code>cat</code> funcionam do mesmo jeito.',
      hint: 'cd projetos',
      ok: c => c.ok && c.sh.cwd === '/home/ana/projetos' },
    { t: 'Voltar uma pasta', sol: 'cd ..',
      d: '<code>..</code> quer dizer “a pasta de cima”. Volte para a home com <code>cd ..</code> (ou <code>cd ~</code>, ou só <code>cd</code>). Caminhos que começam com <code>/</code> são <b>absolutos</b> (partem da raiz); os outros são <b>relativos</b> à pasta atual.',
      hint: 'cd ..',
      ok: c => c.ok && /^cd\b/.test(c.line) && c.sh.cwd === '/home/ana' },
    { t: 'Achar o que está escondido', sol: 'ls -la',
      d: 'O <code>ls</code> esconde arquivos que começam com ponto. Use <code>ls -la</code>: <code>-a</code> mostra todos e <code>-l</code> mostra detalhes (permissões, dono, tamanho e data).',
      hint: 'ls -la (as opções podem vir juntas: -la é o mesmo que -l -a).',
      ok: c => c.ok && /^ls\b/.test(c.line) && /\s-\w*a/.test(c.line) },
    { t: 'Ler o recado', sol: 'cat .anotacoes',
      d: 'Apareceu um arquivo oculto que não estava na lista antes. Leia com <code>cat</code>.',
      hint: 'cat .anotacoes',
      ok: c => c.ok && /^cat .*\.anotacoes$/.test(c.line) },
    { t: 'Enviar a flag', sol: 'submit CV{primeiros-passos}', flag: true,
      d: 'O recado tem uma flag no formato <code>CV{...}</code>. Envie com <code>submit</code> seguido da flag, por exemplo <code>submit CV{exemplo}</code>.',
      hint: 'Copie a flag que está no fim do recado e digite submit antes dela.',
      ok: c => c.flag === 'CV{primeiros-passos}' }
  ],
  end: 'Você já anda pelo sistema como quem trabalha nele: sabe onde está (<code>pwd</code>), o que tem (<code>ls -la</code>), como se mover (<code>cd</code>, caminhos absolutos e relativos) e como ler (<code>cat</code>). Arquivos ocultos são um dos primeiros lugares onde um analista procura sinais de invasão.'
});
