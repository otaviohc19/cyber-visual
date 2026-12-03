/* Cyber Visual — data/labs/logs.js
   Lab 2 do módulo Linux: caçando no log de autenticação (head, tail, grep, wc, pipes, awk, sort, uniq).
   Formato: ver data/labs/terminal.js. */
(function () {
  /* Monta um auth.log com ruído normal, força bruta de dois IPs e um login que deu certo. */
  const L = [];
  let t = 8 * 3600 + 2 * 60, pid = 1180;
  const ts = () => { const h = t / 3600 | 0, m = (t % 3600) / 60 | 0, s = t % 60; return `Dec  3 ${String(h).padStart(2, '0')}:${String(m).padStart(2, '0')}:${String(s).padStart(2, '0')} srv-web`; };
  const add = (gap, msg) => { t += gap; L.push(`${ts()} ${msg}`); };
  add(0, 'CRON[1102]: pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)');
  add(1, 'CRON[1102]: pam_unix(cron:session): session closed for user root');
  add(312, 'sshd[1175]: Accepted publickey for ana from 10.0.50.12 port 40122 ssh2: ED25519 SHA256:q3Xv8sKpLw0mN4tRb7YcE1uHf9dZ2aJ6gWkVx5oPiQs');
  add(0, 'sshd[1175]: pam_unix(sshd:session): session opened for user ana(uid=1000) by (uid=0)');
  const users = ['root', 'root', 'invalid user admin', 'root', 'invalid user test', 'root', 'invalid user oracle', 'root', 'invalid user ubuntu', 'root', 'deploy', 'root', 'invalid user admin', 'root', 'deploy', 'root', 'invalid user git', 'root'];
  /* Como o OpenSSH faz: usuário que não existe gera antes uma linha "Invalid user". */
  users.forEach((u, k) => {
    const port = 51200 + k * 7;
    if (u.startsWith('invalid user ')) add(k ? 3 : 640, `sshd[${pid + k}]: Invalid user ${u.slice(13)} from 203.0.113.45 port ${port}`);
    add(u.startsWith('invalid user ') ? 1 : k ? 3 : 640, `sshd[${pid + k}]: Failed password for ${u} from 203.0.113.45 port ${port} ssh2`);
  });
  add(41, 'sshd[1260]: Failed password for root from 203.0.113.77 port 60011 ssh2');
  add(2, 'sshd[1261]: Invalid user admin from 203.0.113.77 port 60019');
  add(1, 'sshd[1261]: Failed password for invalid user admin from 203.0.113.77 port 60019 ssh2');
  add(2, 'sshd[1262]: Failed password for root from 203.0.113.77 port 60027 ssh2');
  add(9, 'sshd[1270]: Failed password for deploy from 203.0.113.45 port 52004 ssh2');
  add(4, 'sshd[1271]: Accepted password for deploy from 203.0.113.45 port 52011 ssh2');
  add(0, 'sshd[1271]: pam_unix(sshd:session): session opened for user deploy(uid=1002) by (uid=0)');
  add(95, 'sudo:     ana : TTY=pts/0 ; PWD=/home/ana ; USER=root ; COMMAND=/usr/bin/apt update');
  add(0, 'sudo: pam_unix(sudo:session): session opened for user root(uid=0) by ana(uid=1000)');
  add(600, 'CRON[1302]: pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)');
  const AUTH = L.join('\n') + '\n';

  window.LABS = window.LABS || [];
  window.LABS.push({
    id: 'logs', mod: 'linux', n: 2,
    title: 'Caçando no log de autenticação',
    lede: 'O monitoramento do srv-web disparou um alerta hoje de manhã: tentativas de login demais. Use o log de autenticação do servidor para descobrir quem tentou entrar, de onde veio e se conseguiu.',
    min: 15, lvl: 'Iniciante',
    cmds: ['head', 'tail', 'grep', 'wc -l', '|', 'awk', 'sort', 'uniq -c'],
    cfg: {
      user: 'ana', host: 'srv-web', sudo: false,
      users: { ana: { uid: 1000, groups: ['ana', 'adm'], home: '/home/ana' }, deploy: { uid: 1002, groups: ['deploy'], home: '/home/deploy' } },
      dirs: { '/var/log/nginx': { owner: 'root', group: 'adm', mode: '755' } },
      files: {
        '/var/log/auth.log': { c: AUTH, owner: 'syslog', group: 'adm', mode: '640' },
        '/var/log/syslog': { c: 'Dec  3 08:00:01 srv-web systemd[1]: Started Daily apt download activities.\nDec  3 08:22:05 srv-web kernel: [ 8495.112233] [UFW AUDIT] IN=eth0 SRC=203.0.113.45 DST=10.0.20.5 PROTO=TCP DPT=22\n', owner: 'syslog', group: 'adm', mode: '640' },
        '/var/log/nginx/access.log': { c: '10.0.50.12 - - [03/Dec/2026:08:10:02 -0300] "GET / HTTP/1.1" 200 5120 "-" "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0"\n', owner: 'www-data', group: 'adm', mode: '640' },
        '/home/ana/tarefa.txt': 'Investigar o auth.log do srv-web.\nPerguntas: quem tentou entrar? de onde? alguma tentativa deu certo?\n'
      }
    },
    tasks: [
      { t: 'Achar os logs', sol: 'ls -l /var/log',
        d: 'No Linux, os logs ficam em <code>/var/log</code>. Liste a pasta com <code>ls -l /var/log</code>. O <code>auth.log</code> registra logins, sudo e SSH. Repare nas permissões <code>-rw-r-----</code> e no grupo <b>adm</b>: só o dono e esse grupo leem o arquivo. Você faz parte do <b>adm</b>, por isso consegue ler os logs.',
        hint: 'ls -l /var/log',
        ok: c => c.ok && /^ls\b.*\/var\/log\/?$/.test(c.line) },
      { t: 'Espiar o começo e o fim', sol: 'head -n 5 /var/log/auth.log',
        d: 'Log costuma ser grande. Em vez de <code>cat</code>, veja só o começo com <code>head -n 5 /var/log/auth.log</code> (as 5 primeiras linhas). O <code>tail</code> faz o mesmo com o fim do arquivo.',
        hint: 'head -n 5 /var/log/auth.log',
        ok: c => c.ok && /^(head|tail)\b.*auth\.log$/.test(c.line) },
      { t: 'Filtrar as falhas', sol: 'grep "Failed password" /var/log/auth.log',
        d: '<code>grep</code> mostra só as linhas que contêm um texto. Procure as senhas erradas: <code>grep "Failed password" /var/log/auth.log</code>. As aspas são necessárias porque o texto tem espaço.',
        hint: 'grep "Failed password" /var/log/auth.log',
        ok: c => c.ok && /^grep\b.*failed.*auth\.log$/i.test(c.line) && !/\|/.test(c.line) },
      { t: 'Contar as falhas', sol: 'grep "Failed password" /var/log/auth.log | wc -l',
        d: 'O <code>|</code> (pipe) manda a saída de um comando para o próximo. <code>wc -l</code> conta linhas. Junte: <code>grep "Failed password" /var/log/auth.log | wc -l</code>.',
        hint: 'grep "Failed password" /var/log/auth.log | wc -l',
        ok: c => c.ok && /^grep\b.*failed.*\|\s*wc -l$/i.test(c.line) },
      { t: 'Ranking dos IPs', sol: 'grep "Failed password" /var/log/auth.log | awk \'{print $(NF-3)}\' | sort | uniq -c | sort -rn',
        d: 'Quem mais tentou? O <code>awk</code> divide cada linha em palavras; <code>NF</code> é o número de palavras, então <code>$NF</code> é a última e <code>$(NF-3)</code> é a 4ª a contar do fim, que nessas linhas é sempre o IP. Depois, <code>sort</code> deixa os iguais lado a lado (o <code>uniq</code> só junta linhas repetidas vizinhas), <code>uniq -c</code> conta e <code>sort -rn</code> ordena pelo número, do maior para o menor:<br><code>grep "Failed password" /var/log/auth.log | awk \'{print $(NF-3)}\' | sort | uniq -c | sort -rn</code>',
        hint: 'Copie o comando inteiro da explicação. Cada | passa o resultado adiante.',
        ok: c => c.ok && /uniq -c/.test(c.line) && /^grep\b/.test(c.line) },
      { t: 'Alguma deu certo?', sol: 'grep "Accepted" /var/log/auth.log',
        d: 'Muitas falhas são <b>força bruta</b>. A pergunta que importa é se alguma tentativa funcionou. Logins bem-sucedidos aparecem como <code>Accepted</code>: <code>grep "Accepted" /var/log/auth.log</code>. Compare o IP de cada login com o ranking anterior.',
        hint: 'grep "Accepted" /var/log/auth.log',
        ok: c => c.ok && /^grep\b.*accepted.*auth\.log/i.test(c.line) },
      { t: 'Enviar a flag', sol: 'submit CV{deploy}', flag: true,
        d: 'Um dos logins aceitos veio do <b>mesmo IP</b> da força bruta. Qual conta o atacante conseguiu acessar? Envie no formato <code>submit CV{nome-da-conta}</code>.',
        hint: 'Procure a linha “Accepted password” vinda de 203.0.113.45 e veja o nome depois de “for”.',
        ok: c => c.flag === 'CV{deploy}' }
    ],
    end: 'Em poucos comandos você fez o trabalho de um analista de SOC: achou a força bruta (<code>grep</code> + <code>wc -l</code>), descobriu o IP mais ativo (<code>awk | sort | uniq -c</code>) e, o mais importante, o <b>login que deu certo</b>. Próximos passos de verdade: bloquear o IP, trocar a senha da conta <b>deploy</b>, exigir chave SSH em vez de senha e investigar o que essa sessão fez.'
  });
})();
