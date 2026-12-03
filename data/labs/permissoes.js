/* Cyber Visual — data/labs/permissoes.js
   Lab 3 do módulo Linux: usuários, permissões, sudo e SUID (id, ls -l, chmod, sudo, find -perm).
   Formato: ver data/labs/terminal.js. */
window.LABS = window.LABS || [];
window.LABS.push({
  id: 'permissoes', mod: 'linux', n: 3,
  title: 'Permissões, sudo e SUID',
  lede: 'Uma auditoria achou problemas de permissão no srv-web. Entenda quem pode o quê, corrija um script perigoso e encontre a porta dos fundos que o atacante deixou.',
  min: 20, lvl: 'Intermediário',
  cmds: ['id', 'ls -l', 'sudo', 'chmod', 'find -perm', 'rm'],
  cfg: {
    user: 'ana', host: 'srv-web', sudo: true,
    users: {
      ana: { uid: 1000, groups: ['ana', 'adm', 'sudo'], home: '/home/ana' },
      deploy: { uid: 1002, groups: ['deploy'], home: '/home/deploy' }
    },
    files: {
      '/etc/passwd': { c: 'root:x:0:0:root:/root:/bin/bash\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\nana:x:1000:1000:Ana Souza:/home/ana:/bin/bash\ndeploy:x:1002:1002::/home/deploy:/bin/bash\n', mode: '644' },
      '/etc/shadow': { c: 'root:$y$j9T$Lr0...:20425:0:99999:7:::\nana:$y$j9T$9xQ...:20425:0:99999:7:::\ndeploy:$y$j9T$a1B...:20380:0:99999:7:::\n', mode: '640', group: 'shadow' },
      '/etc/crontab': '# /etc/crontab: tarefas agendadas do sistema\n# m h dom mon dow user  command\n17 *  * * *  root  cd / && run-parts --report /etc/cron.hourly\n0  2  * * *  root  /opt/scripts/backup.sh\n',
      '/opt/scripts/backup.sh': { c: '#!/bin/sh\n# backup noturno do banco do site\ntar czf /var/backups/site-$(date +%F).tgz /var/www/site\n', mode: '777' },
      '/opt/scripts/LEIA-ME.txt': 'Scripts de manutenção. Rodam como root pelo cron. NÃO deixar ninguém além do root alterar.\n',
      '/usr/bin/bash': { c: 'ELF', mode: '755', size: 1446024 },
      '/usr/bin/passwd': { c: 'ELF', mode: '4755', size: 64152 },
      '/usr/bin/sudo': { c: 'ELF', mode: '4755', size: 277936 },
      '/usr/bin/su': { c: 'ELF', mode: '4755', size: 55680 },
      '/usr/bin/mount': { c: 'ELF', mode: '4755', size: 51584 },
      '/usr/bin/ls': { c: 'ELF', mode: '755', size: 138216 },
      '/var/tmp/.cache/rootshell': { c: 'ELF (cópia do /bin/bash)', mode: '4755', size: 1446024 },
      '/home/ana/auditoria.txt': 'Achados da auditoria no srv-web:\n1. Script rodado pelo root com permissão de escrita para todos.\n2. Possível binário SUID fora das pastas do sistema.\n'
    }
  },
  tasks: [
    { t: 'Quem sou eu?', sol: 'id',
      d: '<code>id</code> mostra seu usuário, seu número (uid) e seus <b>grupos</b>. Grupos dão acesso coletivo: quem está no <b>adm</b> lê logs; quem está no <b>sudo</b> pode virar root.',
      hint: 'id',
      ok: c => c.ok && /^id$/.test(c.line) },
    { t: 'Ler permissões', sol: 'ls -l /etc/passwd /etc/shadow',
      d: 'Compare dois arquivos: <code>ls -l /etc/passwd /etc/shadow</code>. Em <code>-rw-r-----</code>, o 1º caractere é o tipo (<code>-</code> arquivo, <code>d</code> pasta) e depois vêm três trios <b>rwx</b> (ler, escrever, executar): do <b>dono</b>, do <b>grupo</b> e dos <b>outros</b>. O <code>shadow</code> guarda os hashes das senhas, por isso os “outros” não leem.',
      hint: 'ls -l /etc/passwd /etc/shadow',
      ok: c => c.ok && /^ls\b.*-\w*l.*\/etc\/shadow/.test(c.line) },
    { t: 'Ver o “acesso negado”', sol: 'cat /etc/shadow',
      d: 'Tente ler o arquivo: <code>cat /etc/shadow</code>. Você não é o dono (root) nem está no grupo <b>shadow</b>, então cai em “outros”, que não têm <b>r</b>. O resultado é <code>Permission denied</code>: é assim que o Linux aplica o <b>menor privilégio</b>.',
      hint: 'cat /etc/shadow (o erro é o esperado).',
      ok: c => /^cat \/etc\/shadow$/.test(c.line) && /Permission denied/.test(c.err) },
    { t: 'O que roda como root', sol: 'cat /etc/crontab',
      d: 'O <b>cron</b> roda tarefas agendadas. Veja as do sistema: <code>cat /etc/crontab</code>. Cada linha diz quando roda, <b>com qual usuário</b> e o quê. Repare no script que o root executa às 2h.',
      hint: 'cat /etc/crontab',
      ok: c => c.ok && /^cat \/etc\/crontab$/.test(c.line) },
    { t: 'Achar o problema', sol: 'ls -l /opt/scripts',
      d: 'Veja as permissões do script: <code>ls -l /opt/scripts</code>. <code>rwxrwxrwx</code> (777) quer dizer que <b>qualquer usuário</b> pode alterar um arquivo que o root executa toda noite. Quem mudar o conteúdo ganha poder de root: é uma <b>escalada de privilégio</b> esperando para acontecer.',
      hint: 'ls -l /opt/scripts',
      ok: c => c.ok && /^ls\b.*-\w*l.*\/opt\/scripts/.test(c.line) },
    { t: 'Corrigir com chmod', sol: 'sudo chmod 755 /opt/scripts/backup.sh',
      d: 'Tire a escrita do grupo e dos outros. Em números, cada trio soma r=4, w=2, x=1: <b>755</b> = rwx para o dono e r-x para os demais. Como o arquivo é do root, você precisa do <code>sudo</code>: <code>sudo chmod 755 /opt/scripts/backup.sh</code>. Também funciona <code>sudo chmod go-w ...</code>.',
      hint: 'Sem sudo dá “Operation not permitted”. Use: sudo chmod 755 /opt/scripts/backup.sh',
      ok: c => { const n = c.sh.node('/opt/scripts/backup.sh'); return !!n && (n.mode & 0o022) === 0 && (n.mode & 0o100) !== 0; } },
    { t: 'Caçar binários SUID', sol: 'find / -perm -4000 -type f 2>/dev/null',
      d: 'Um programa com o bit <b>SUID</b> roda com o poder do <b>dono</b>, não de quem o executa. O <code>passwd</code> precisa disso para gravar senhas; uma cópia do bash com SUID do root é uma porta dos fundos (rodada com <code>-p</code>, ela abre um shell de root para qualquer usuário). Procure todos: <code>find / -perm -4000 -type f 2>/dev/null</code>. O <code>-perm -4000</code> quer dizer “com o bit SUID ligado” e o <code>2>/dev/null</code> esconde os avisos de pastas sem permissão.',
      hint: 'find / -perm -4000 -type f 2>/dev/null',
      ok: c => /^find\b/.test(c.line) && /-perm\s+[-/]?(4000|u\+s|u=s)/.test(c.line) && /rootshell/.test(c.out) },
    { t: 'Remover a porta dos fundos', sol: 'sudo rm /var/tmp/.cache/rootshell',
      d: 'Os SUID em <code>/usr/bin</code> são do sistema. O que está numa pasta oculta dentro de <code>/var/tmp</code> não tem motivo para existir. Confira com <code>ls -la /var/tmp/.cache</code> (compare o tamanho com o de <code>/usr/bin/bash</code>) e apague com <code>sudo rm</code>. Numa investigação real, você guardaria uma cópia como evidência antes.',
      hint: 'sudo rm /var/tmp/.cache/rootshell',
      ok: c => !c.sh.exists('/var/tmp/.cache/rootshell') },
    { t: 'Enviar a flag', sol: 'submit CV{rootshell}', flag: true,
      d: 'Envie o nome do arquivo SUID suspeito que você removeu: <code>submit CV{nome-do-arquivo}</code>.',
      hint: 'Só o nome do arquivo, sem a pasta.',
      ok: c => c.flag === 'CV{rootshell}' }
  ],
  end: 'Você leu permissões (<code>rwx</code> de dono, grupo e outros), usou <code>sudo</code> só quando precisou, corrigiu um script gravável por todos que rodava como root e encontrou um bash com <b>SUID</b> escondido. São dois caminhos clássicos de <b>escalada de privilégio</b>, que aparecem no Security+, no CySA+ e em qualquer teste de invasão.'
});
