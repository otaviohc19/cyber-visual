/* Cyber Visual — data/labs/recon.js
   Red team, lab 2: reconhecimento e superfície de ataque, a partir de resultados já coletados
   (subdomínios por Certificate Transparency e um relatório de varredura de portas salvo em arquivo).
   A pessoa interpreta os resultados; nenhuma ferramenta de varredura funciona aqui.
   Formato: ver data/labs/terminal.js e data/labs/escopo.js (perguntas com ans: true). */
(function () {
  const norm = s => String(s || '').normalize('NFD').replace(/[̀-ͯ]/g, '').toLowerCase().replace(/^cv\{|\}$/g, '').trim();
  window.LABS = window.LABS || [];
  window.LABS.push({
    id: 'recon', mod: 'red', n: 2, ic: 'radar',
    title: 'Reconhecimento e superfície de ataque',
    lede: 'Com o escopo assinado, é hora de mapear o alvo. Leia o que foi coletado de forma passiva e o relatório da varredura de portas do site de homologação, e descubra o que está exposto demais.',
    min: 20, lvl: 'Intermediário',
    cmds: ['cat', 'grep', "awk '/open/'", 'grep -i', 'submit'],
    cfg: {
      user: 'ana', host: 'notebook-pentest', sudo: false,
      users: { ana: { uid: 1000, groups: ['ana'], home: '/home/ana' } },
      dirs: { '/home/ana/pentest': { owner: 'ana' } },
      files: {
        '/home/ana/pentest/subdominios.txt': `
# Subdomínios de aurora-tech.com encontrados nos registros públicos de
# Certificate Transparency (reconhecimento passivo: nenhum pacote foi enviado ao alvo)
loja.aurora-tech.com
loja-hml.aurora-tech.com
api-hml.aurora-tech.com
vpn.aurora-tech.com
pagamentos.aurora-tech.com
`,
        '/home/ana/pentest/varredura-192.0.2.10.txt': `
# Relatório da varredura de portas e versões (TCP) em 192.0.2.10
# feita em 08/12/2026 às 20:15, dentro da janela autorizada
Relatório de varredura de loja-hml.aurora-tech.com (192.0.2.10)
Host ativo (latência 0.012s).
Não mostradas: 994 portas tcp fechadas
PORT      STATE     SERVICE   VERSION
22/tcp    open      ssh       OpenSSH 9.6p1 Ubuntu 3ubuntu13.5
80/tcp    open      http      nginx 1.24.0
443/tcp   open      https     nginx 1.24.0
3306/tcp  open      mysql     MySQL 5.7.44
8080/tcp  open      http      Apache Tomcat 9.0.31 (/manager/html acessível)
8443/tcp  filtered  https-alt
`,
        '/home/ana/pentest/versoes-suportadas.txt': `
# Situação de suporte das versões encontradas (fonte: páginas oficiais de cada projeto)
OpenSSH 9.6p1 Ubuntu: recebe correções pela distribuição (Ubuntu 24.04 LTS)
nginx 1.24.0: versão estável antiga; o pacote do Ubuntu 24.04 recebe correções
MySQL 5.7: SEM SUPORTE desde outubro de 2023 (não recebe mais correções de segurança)
Apache Tomcat 9.0.31: versão de 2020, com muitas correções publicadas depois dela; atualizar para a última 9.0.x
`
      }
    },
    tasks: [
      { t: 'Reconhecimento passivo', sol: 'cat ~/pentest/subdominios.txt',
        d: 'Todo certificado TLS público fica registrado em logs de <b>Certificate Transparency</b>, que qualquer um pode consultar. Isso revela subdomínios <b>sem enviar nenhum pacote</b> ao alvo: é reconhecimento <b>passivo</b>. Veja o que foi achado: <code>cat ~/pentest/subdominios.txt</code>. Lembre do escopo: só os de homologação podem ser testados.',
        hint: 'cat ~/pentest/subdominios.txt',
        ok: c => c.ok && /^cat\b.*subdominios\.txt$/.test(c.line) },
      { t: 'O relatório da varredura', sol: 'cat ~/pentest/varredura-192.0.2.10.txt',
        d: 'A varredura de portas é reconhecimento <b>ativo</b>: envia pacotes ao alvo, por isso só pode ser feita dentro do escopo e da janela de horário. Leia o relatório salvo: <code>cat ~/pentest/varredura-192.0.2.10.txt</code>. <b>open</b> = um serviço respondeu na porta; <b>filtered</b> = não veio resposta (em geral, um firewall descartou os pacotes), então não dá para saber se há algo ali; <b>fechada</b> = o host respondeu que não há nada na porta.',
        hint: 'cat ~/pentest/varredura-192.0.2.10.txt',
        ok: c => c.ok && /^cat\b.*varredura-192\.0\.2\.10\.txt$/.test(c.line) },
      { t: 'Só as portas abertas', sol: "awk '/open/ {print $1, $3, $4, $5, $6}' ~/pentest/varredura-192.0.2.10.txt",
        d: 'Em relatórios grandes, filtre. Mostre só porta, serviço e versão das linhas com <b>open</b>: <code>awk \'/open/ {print $1, $3, $4, $5, $6}\' ~/pentest/varredura-192.0.2.10.txt</code>. Cada linha é uma parte da <b>superfície de ataque</b>: quanto menos coisa exposta, melhor.',
        hint: "awk '/open/ {print $1, $3, $4, $5, $6}' ~/pentest/varredura-192.0.2.10.txt (grep open também serve)",
        ok: c => c.ok && /\b(awk|grep)\b.*open/.test(c.line) && /varredura/.test(c.line) && /3306/.test(c.out) },
      { t: 'O que não devia estar exposto', sol: 'submit CV{3306}', flag: true, ans: true,
        d: 'Um site precisa expor 80 e 443; o SSH costuma ficar restrito à rede de administração. Mas uma das portas abertas é de um <b>banco de dados</b>, que nunca deveria responder para fora da rede interna. Qual porta? <code>submit CV{porta}</code>.',
        hint: 'Procure o serviço de banco de dados na lista.',
        ok: c => norm(c.flag) === '3306' },
      { t: 'Versões sem suporte', sol: 'grep -i "sem suporte" ~/pentest/versoes-suportadas.txt',
        d: 'Software sem suporte não recebe mais correções: qualquer falha nova fica aberta para sempre. Compare as versões com a lista: <code>grep -i "sem suporte" ~/pentest/versoes-suportadas.txt</code>.',
        hint: 'grep -i "sem suporte" ~/pentest/versoes-suportadas.txt',
        ok: c => c.ok && /^grep\b.*versoes-suportadas\.txt$/.test(c.line) && /MySQL/.test(c.out) },
      { t: 'Um painel exposto', sol: 'grep 8080 ~/pentest/varredura-192.0.2.10.txt',
        d: 'Veja de perto a porta 8080: <code>grep 8080 ~/pentest/varredura-192.0.2.10.txt</code>. Um <b>painel de administração</b> acessível pela rede, num servidor desatualizado, é um dos primeiros lugares que um atacante procura. No relatório, isso vira um achado com recomendação: restringir o acesso e atualizar.',
        hint: 'grep 8080 ~/pentest/varredura-192.0.2.10.txt',
        ok: c => c.ok && /\bgrep\b.*8080/.test(c.line) && /varredura/.test(c.line) && /Tomcat/.test(c.out) },
      { t: 'Enviar a flag', sol: 'submit CV{mysql}', flag: true,
        d: 'Qual serviço está numa versão <b>sem suporte</b>? Envie o nome em minúsculas: <code>submit CV{servico}</code>.',
        hint: 'Apareceu na missão de versões.',
        ok: c => norm(c.flag) === 'mysql' }
    ],
    end: 'Você mapeou a <b>superfície de ataque</b> sem explorar nada: subdomínios por reconhecimento passivo (CT logs), serviços e versões pela varredura autorizada, e três problemas para o relatório: <b>banco de dados exposto</b>, <b>versão sem suporte</b> e <b>painel de administração acessível</b>. Do lado da defesa, a lição é a mesma: expor só o necessário, manter inventário e atualizar.'
  });
})();
