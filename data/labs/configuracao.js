/* Cyber Visual — data/labs/configuracao.js
   Red team, lab 3: revisão autenticada (conta comum dada pelo cliente) em busca de más configurações.
   A pessoa encontra e registra a evidência; o simulador não executa o script nem explora nada.
   Formato: ver data/labs/terminal.js e data/labs/escopo.js (perguntas com ans: true). */
(function () {
  const norm = s => String(s || '').normalize('NFD').replace(/[̀-ͯ]/g, '').toLowerCase().replace(/^cv\{|\}$/g, '').trim();
  window.LABS = window.LABS || [];
  window.LABS.push({
    id: 'configuracao', mod: 'red', n: 3, ic: 'key',
    title: 'Más configurações por dentro',
    lede: 'O cliente deu uma conta comum no servidor da API de homologação para responder: o que um funcionário mal-intencionado, ou um invasor com essa conta, conseguiria? Ache as más configurações e registre as evidências.',
    min: 20, lvl: 'Intermediário',
    cmds: ['id', 'sudo -l', 'ls -l', 'grep -ri', 'submit'],
    cfg: {
      user: 'teste', host: 'api-hml', sudo: ['/opt/app/manutencao.sh'],
      users: { teste: { uid: 1001, groups: ['teste'], home: '/home/teste' }, app: { uid: 1002, groups: ['app'], home: '/opt/app' } },
      dirs: { '/opt/app': { owner: 'app', mode: '755' }, '/opt/app/config': { owner: 'app', mode: '755' }, '/var/backups': { owner: 'root', mode: '755' } },
      files: {
        '/opt/app/manutencao.sh': { c: '#!/bin/sh\n# limpeza semanal da API (roda como root via sudo)\nfind /opt/app/tmp -type f -mtime +7 -delete\nsystemctl restart api\n', owner: 'root', mode: '777' },
        '/opt/app/config/.env': { c: 'APP_ENV=homologacao\nDB_HOST=192.0.2.10\nDB_USER=api\nDB_PASSWORD=Aurora@2026\nJWT_SECRET=troque-isto\n', owner: 'app', mode: '644' },
        '/opt/app/config/app.yml': { c: 'porta: 8080\nlog: /var/log/api.log\n', owner: 'app', mode: '644' },
        '/opt/app/server.js': { c: '// API da loja\nconst db = require("./db");\n', owner: 'app', mode: '644' },
        '/var/backups/api-db-2026-12-07.sql.gz': { c: 'gzip', owner: 'root', mode: '644', size: 48211904 },
        '/var/backups/api-db-2026-12-06.sql.gz': { c: 'gzip', owner: 'root', mode: '600', size: 48198340 },
        '/home/teste/LEIA-ME.txt': 'Conta de teste fornecida pela Aurora Tech para a revisão autenticada.\nObjetivo: listar o que um usuário comum consegue além do que deveria.\nNão altere nem execute nada que mude o sistema; registre as evidências.\n'
      }
    },
    tasks: [
      { t: 'Quem sou eu aqui', sol: 'id',
        d: 'Comece sempre entendendo seu acesso: <code>id</code>. Uma conta comum, sem grupos especiais: é o ponto de partida de um funcionário qualquer.',
        hint: 'id',
        ok: c => c.ok && /^id$/.test(c.line) },
      { t: 'O que o sudo permite', sol: 'sudo -l',
        d: '<code>sudo -l</code> lista o que sua conta pode rodar como root. Aqui aparece um único script, sem senha (<b>NOPASSWD</b>). Parece inofensivo, mas a segurança dessa regra depende de quem pode mudar esse script.',
        hint: 'sudo -l',
        ok: c => c.ok && /^sudo -l$/.test(c.line) },
      { t: 'Quem pode mudar o script', sol: 'ls -l /opt/app/manutencao.sh',
        d: 'Veja as permissões: <code>ls -l /opt/app/manutencao.sh</code>. Se qualquer usuário pode <b>escrever</b> num arquivo que roda como root, qualquer usuário pode decidir o que o root faz. Num pentest você <b>registra</b> a evidência (a saída do <code>sudo -l</code> e do <code>ls -l</code>); não precisa executar nada para provar.',
        hint: 'ls -l /opt/app/manutencao.sh',
        ok: c => c.ok && /^ls\b.*-\w*l.*manutencao\.sh$/.test(c.line) },
      { t: 'Qual é o risco?', sol: 'submit CV{sim}', flag: true, ans: true,
        d: 'Com essa combinação (sudo sem senha num script gravável por todos), um usuário comum conseguiria agir como root? Responda <code>submit CV{sim}</code> ou <code>submit CV{nao}</code>. Esse tipo de achado se chama <b>escalada de privilégio local</b>.',
        hint: 'Quem escreve no script decide o que o root executa.',
        ok: c => norm(c.flag) === 'sim' },
      { t: 'Segredos esquecidos', sol: 'grep -ri password /opt/app',
        d: 'Senhas em arquivos de configuração são outro achado clássico. Procure em toda a aplicação, ignorando maiúsculas: <code>grep -ri password /opt/app</code>. Repare nas permissões do arquivo que aparecer (<code>ls -la /opt/app/config</code>): ele é legível por qualquer usuário.',
        hint: 'grep -ri password /opt/app',
        ok: c => c.ok && /^grep\b.*-\w*r.*password.*\/opt\/app/i.test(c.line) && /DB_PASSWORD/.test(c.out) },
      { t: 'Backups abertos', sol: 'ls -l /var/backups',
        d: 'Backups costumam ter tudo o que o banco tem. Veja quem pode ler: <code>ls -l /var/backups</code>. Um dos arquivos está protegido (<code>-rw-------</code>); o outro, não. Os dois são do mesmo banco: um descuido no processo de backup.',
        hint: 'ls -l /var/backups',
        ok: c => c.ok && /^ls\b.*-\w*l.*\/var\/backups\/?$/.test(c.line) },
      { t: 'Enviar a flag', sol: 'submit CV{.env}', flag: true,
        d: 'Qual arquivo expõe a senha do banco de dados? Envie só o nome do arquivo: <code>submit CV{nome}</code>.',
        hint: 'É um arquivo oculto dentro de /opt/app/config.',
        ok: c => norm(c.flag) === '.env' }
    ],
    end: 'Três achados com evidência, sem explorar nada: <b>escalada de privilégio</b> (sudo sem senha num script gravável por todos), <b>credencial em texto claro</b> num arquivo legível por todos e <b>backup do banco legível</b>. Correções: script com dono root e permissão 755 (ou tirar a regra do sudo), segredos num cofre (ou arquivo 600 do usuário da aplicação) com a senha trocada, e backups com permissão 600 por padrão. No próximo lab, esses achados viram o relatório.'
  });
})();
