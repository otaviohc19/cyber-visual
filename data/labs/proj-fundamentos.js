/* Cyber Visual — data/labs/proj-fundamentos.js
   Projeto final da formação Fundamentos de Cibersegurança: a triagem de um incidente simples, do chamado
   até a recomendação. Junta tríade CIA, leitura de log no Linux, captura de um login em HTTP (js/netcap.js),
   senha fraca e MFA, permissão errada num arquivo, impacto e tipo de controle.
   Formato dos labs: ver data/labs/terminal.js. Tarefas com ans: true são perguntas respondidas com submit CV{...}. */
(function () {
  const norm = s => String(s || '').normalize('NFD').replace(/[̀-ͯ]/g, '').toLowerCase().replace(/^cv\{|\}$/g, '').trim().replace(/[\s_]+/g, '-');
  const H = {
    intranet: ['10.20.0.80', '0a:16:3e:a0:00:80', 'intranet.aurora-tech.com'],
    gw: ['10.20.0.1', '0a:16:3e:a0:00:01', 'gw.aurora-tech.com'],
    fora: ['203.0.113.77', '0a:16:3e:a0:00:01', null, 49]
  };
  const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0';
  const form = 'usuario=rh.paula&senha=Paula2026';
  const html = '<html><body>\n<h1>Planilhas do RH</h1>\n<p>folha-dez.csv (editada por rh.paula)</p>\n</body></html>\n';
  const C = 'fora:51820', S = 'intranet:80';
  window.LABS = window.LABS || [];
  window.LABS.push({
    id: 'proj-fundamentos', mod: 'proj', n: 1, ic: 'shield',
    title: 'Projeto final: a primeira triagem',
    lede: 'Uma funcionária do RH da Aurora Tech recebeu de madrugada um aviso de acesso que não foi ela, e a folha de pagamento amanheceu alterada. Faça a triagem completa: entenda o que foi atingido, leia o log, veja o login na captura de tráfego, ache as falhas de senha e de permissão, classifique o impacto e recomende os controles.',
    min: 35, lvl: 'Iniciante',
    cmds: ['cat', 'grep', 'grep -c', 'tcpdump -nn -A -r', 'ls -l', 'sudo chmod', 'submit'],
    cfg: {
      user: 'ana', host: 'srv-intranet', sudo: true,
      users: { ana: { uid: 1000, groups: ['ana', 'adm', 'sudo'], home: '/home/ana' }, rh: { uid: 1010, groups: ['rh'], home: '/srv/rh' } },
      dirs: { '/home/ana/caso': { owner: 'ana' }, '/var/log/intranet': { owner: 'root', group: 'adm', mode: '750' }, '/srv/rh': { owner: 'rh', mode: '755' } },
      files: {
        '/home/ana/caso/chamado.txt': `
CHAMADO 7731, aberto em 03/12/2026 às 08:05
Solicitante: Paula Rocha, do Recursos Humanos
Sistema: intranet do RH (http://intranet.aurora-tech.com)

Às 2h14 da madrugada recebi um e-mail automático da intranet avisando
que houve um novo acesso à minha conta. Não fui eu: eu estava dormindo.
Hoje cedo abri a planilha da folha de pagamento de dezembro e o salário
de três pessoas está diferente do que eu lancei ontem à tarde.
A planilha fica na pasta /srv/rh do servidor da intranet.
`,
        '/home/ana/caso/LEIA-ME.txt': `
Ana, este caso é seu. O que deixei na pasta:

  chamado.txt              o relato da Paula
  intranet-0214.pcap       captura do sensor de rede da intranet, das 2h14
  contas-intranet.txt      como estão as contas da intranet
  politica-senhas.txt      a política de senhas da empresa
  matriz-risco.txt         como classificamos o impacto

O log de acesso da intranet fica em /var/log/intranet/acesso.log.
Você está no grupo adm, que pode ler os logs, e tem sudo para corrigir o que for preciso.

Bruno (líder de segurança)
`,
        '/var/log/intranet/acesso.log': { owner: 'root', group: 'adm', mode: '640', c: `
2026-12-02 17:58:11 SUCESSO usuario=rh.paula ip=10.20.0.31
2026-12-02 18:02:40 SAIDA usuario=rh.paula ip=10.20.0.31
2026-12-03 01:57:03 FALHA usuario=admin ip=203.0.113.77
2026-12-03 01:57:09 FALHA usuario=rh.carlos ip=203.0.113.77
2026-12-03 01:57:15 FALHA usuario=ti.bruno ip=203.0.113.77
2026-12-03 02:05:22 FALHA usuario=financeiro ip=203.0.113.77
2026-12-03 02:05:28 FALHA usuario=rh.carlos ip=203.0.113.77
2026-12-03 02:13:51 FALHA usuario=rh.paula ip=203.0.113.77
2026-12-03 02:14:02 SUCESSO usuario=rh.paula ip=203.0.113.77
2026-12-03 02:14:02 AVISO e-mail de novo acesso enviado para rh.paula
2026-12-03 02:16:37 EDICAO arquivo=/srv/rh/folha-dez.csv usuario=rh.paula ip=203.0.113.77
2026-12-03 02:19:05 SAIDA usuario=rh.paula ip=203.0.113.77
` },
        '/home/ana/caso/contas-intranet.txt': `
Contas da intranet do RH (exportado em 03/12/2026)
usuario      ultima troca de senha   MFA
rh.paula     10/01/2024              desativado
rh.carlos    22/08/2025              desativado
ti.bruno     02/11/2026              ativado
financeiro   15/03/2023              desativado
`,
        '/home/ana/caso/politica-senhas.txt': `
Política de senhas da Aurora Tech
1. Mínimo de 12 caracteres. Frases longas são melhores que palavras com símbolos.
2. Não usar nome, sobrenome, ano, estação do ano nem o nome da empresa.
3. Não repetir a senha de outro serviço.
4. MFA (segundo fator) é obrigatório em todo sistema com dados pessoais ou financeiros.
5. A conta é bloqueada por 15 minutos depois de 5 tentativas erradas seguidas.
`,
        '/srv/rh/folha-dez.csv': { owner: 'rh', group: 'rh', mode: '666', mt: 'Dec  3 02:16', c: 'matricula;nome;salario\n1001;Paula Rocha;7200\n1002;Carlos Dias;6800\n1003;Marina Alves;9100\n' },
        '/srv/rh/folha-nov.csv': { owner: 'rh', group: 'rh', mode: '640', mt: 'Nov  5 17:40', c: 'matricula;nome;salario\n1001;Paula Rocha;7200\n' },
        '/srv/rh/modelo-ferias.docx': { owner: 'rh', group: 'rh', mode: '644', mt: 'Mar 12 10:02', c: 'PK', size: 18422 },
        '/home/ana/caso/matriz-risco.txt': `
Como a Aurora Tech classifica o impacto de um incidente

ALTO   dados pessoais de muitas pessoas expostos ou alterados, perda de dinheiro,
       ou um sistema crítico parado
MÉDIO  dados internos sem dados pessoais, ou um setor parado por algumas horas
BAIXO  informação pública ou incômodo sem perda real

Risco = probabilidade x impacto. Incidente de impacto ALTO vai para a diretoria
no mesmo dia e passa pela análise do encarregado de dados (LGPD).
`
      },
      caps: {
        '/home/ana/caso/intranet-0214.pcap': {
          t0: 1796274841, seed: 'intranet0214', h: H,
          p: [
            { t: 0, s: C, d: S, f: 'S' },
            { t: 0.000412, s: S, d: C, f: 'SA' },
            { t: 0.138920, s: C, d: S, f: 'A' },
            { t: 0.139305, s: C, d: S, f: 'PA', x: `POST /login HTTP/1.1\r\nHost: intranet.aurora-tech.com\r\nUser-Agent: ${UA}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: ${form.length}\r\n\r\n${form}` },
            { t: 0.139711, s: S, d: C, f: 'A' },
            { t: 0.146022, s: S, d: C, f: 'PA', x: 'HTTP/1.1 302 Found\r\nServer: nginx\r\nLocation: /planilhas\r\nSet-Cookie: sessao=a91f03c7d2e8; Path=/; HttpOnly\r\nContent-Length: 0\r\n\r\n' },
            { t: 0.284518, s: C, d: S, f: 'A' },
            { t: 0.291030, s: C, d: S, f: 'PA', x: `GET /planilhas HTTP/1.1\r\nHost: intranet.aurora-tech.com\r\nUser-Agent: ${UA}\r\nCookie: sessao=a91f03c7d2e8\r\n\r\n` },
            { t: 0.297344, s: S, d: C, f: 'PA', x: `HTTP/1.1 200 OK\r\nServer: nginx\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: ${html.length}\r\n\r\n${html}` },
            { t: 0.435870, s: C, d: S, f: 'A' },
            { t: 3.902114, s: C, d: S, f: 'FA' },
            { t: 3.902530, s: S, d: C, f: 'FA' },
            { t: 4.041288, s: C, d: S, f: 'A' }
          ]
        }
      }
    },
    tasks: [
      { t: 'O chamado', sol: 'cat ~/caso/chamado.txt',
        d: 'Toda triagem começa entendendo o relato, antes de qualquer comando no servidor. Leia o chamado da Paula: <code>cat ~/caso/chamado.txt</code>. Se quiser saber o que mais está na pasta, o recado do Bruno está em <code>~/caso/LEIA-ME.txt</code>. Anote o que ela afirma: um acesso de madrugada que não foi dela e uma planilha alterada.',
        hint: 'cat ~/caso/chamado.txt',
        ok: c => c.ok && /^(cat|less)\b.*chamado\.txt$/.test(c.line) },
      { t: 'Qual pilar foi atingido?', sol: 'submit CV{integridade}', flag: true, ans: true,
        d: 'A tríade <b>CIA</b> resume o que a segurança protege: <b>confidencialidade</b> (só quem pode vê o dado), <b>integridade</b> (o dado não é alterado sem autorização) e <b>disponibilidade</b> (o dado e o sistema estão lá quando precisam). Os salários foram mudados por alguém sem autorização. Qual pilar isso fere em primeiro lugar? Responda <code>submit CV{pilar}</code>. Quem entrou também pôde ler os salários, o que fere a confidencialidade, mas a queixa principal do chamado é a alteração.',
        hint: 'O dado foi modificado sem autorização.',
        ok: c => norm(c.flag) === 'integridade' },
      { t: 'Quantas tentativas falharam?', sol: 'grep -c FALHA /var/log/intranet/acesso.log',
        d: 'O log de acesso da intranet registra cada login com data, hora, resultado, usuário e IP. Conte as tentativas que deram errado: <code>grep -c FALHA /var/log/intranet/acesso.log</code>. O <code>grep</code> mostra as linhas que contêm um texto, e o <code>-c</code> faz ele contar essas linhas em vez de mostrá-las. Você consegue ler esse arquivo porque está no grupo <b>adm</b>, que no Linux é o grupo dos logs.',
        hint: 'grep -c FALHA /var/log/intranet/acesso.log',
        ok: c => c.ok && /FALHA/.test(c.line) && /acesso\.log/.test(c.line) && /^\s*6\s*$/.test(c.out) },
      { t: 'Os logins que deram certo', sol: 'grep SUCESSO /var/log/intranet/acesso.log',
        d: 'Agora veja os acessos aceitos: <code>grep SUCESSO /var/log/intranet/acesso.log</code>. Compare as duas linhas da conta rh.paula: o horário e o IP de origem. O IP 10.20.0.31 é da rede interna do escritório. Repare também nas falhas que vieram antes: o mesmo IP tentou várias contas diferentes, poucas vezes cada uma, o padrão de quem testa senhas comuns.',
        hint: 'grep SUCESSO /var/log/intranet/acesso.log',
        ok: c => c.ok && /SUCESSO/.test(c.line) && /acesso\.log/.test(c.line) && /203\.0\.113\.77/.test(c.out) },
      { t: 'De onde veio o acesso?', sol: 'submit CV{203.0.113.77}', flag: true, ans: true,
        d: 'Qual IP fez o login de madrugada na conta da Paula? Responda <code>submit CV{IP}</code>. Esse endereço não pertence à empresa: é a primeira pista concreta de que outra pessoa usou a conta. Ele vai para a lista de indicadores do caso.',
        hint: 'É o IP da linha SUCESSO das 02:14.',
        ok: c => norm(c.flag) === '203.0.113.77' },
      { t: 'O login na captura de tráfego', sol: 'tcpdump -nn -A -r ~/caso/intranet-0214.pcap',
        d: 'A intranet ainda usa <b>HTTP</b>, sem criptografia, e o sensor de rede da empresa guardou o tráfego daquele horário. O <code>tcpdump</code> lê o arquivo de captura (<code>-r</code>), mostra endereços e portas como números (<code>-nn</code>) e exibe o conteúdo de cada pacote como texto (<code>-A</code>): <code>tcpdump -nn -A -r ~/caso/intranet-0214.pcap</code>. Procure o pacote <code>POST /login</code>: no fim dele está o formulário que o navegador enviou.',
        hint: 'tcpdump -nn -A -r ~/caso/intranet-0214.pcap',
        ok: c => c.ok && /^(tcpdump|tshark)\b/.test(c.line) && /intranet-0214\.pcap/.test(c.line) && /senha/.test(c.out) },
      { t: 'A senha usada', sol: 'submit CV{Paula2026}', flag: true, ans: true,
        d: 'Qual senha foi enviada no login? Responda <code>submit CV{senha}</code>. Dois problemas aparecem de uma vez. Primeiro, a senha passou pela rede em <b>texto claro</b>: qualquer pessoa no caminho conseguiria lê-la, como você acabou de fazer. Segundo, ela é fácil de adivinhar, porque junta o nome da pessoa e o ano.',
        hint: 'Está depois de senha= no POST.',
        ok: c => norm(c.flag) === 'paula2026' },
      { t: 'Como estão as contas', sol: 'cat ~/caso/contas-intranet.txt',
        d: 'Compare a conta com a política da empresa. Veja como estão as contas da intranet: <code>cat ~/caso/contas-intranet.txt</code>. Depois, se quiser, leia a política em <code>~/caso/politica-senhas.txt</code>. Repare na data da última troca de senha e na coluna MFA da conta rh.paula.',
        hint: 'cat ~/caso/contas-intranet.txt',
        ok: c => c.ok && /^(cat|less)\b.*contas-intranet\.txt$/.test(c.line) },
      { t: 'O controle que teria barrado o invasor', sol: 'submit CV{MFA}', flag: true, ans: true,
        d: 'O invasor tinha a senha certa. Que controle, exigido pela política e desligado na conta da Paula, teria impedido o login mesmo assim? Responda com a sigla: <code>submit CV{sigla}</code>. O <b>MFA</b> (autenticação multifator) pede algo além da senha, como um código no celular ou uma chave física. Saber a senha deixa de bastar.',
        hint: 'É a última coluna do arquivo de contas.',
        ok: c => /^(mfa|2fa|autenticacao-multifator)$/.test(norm(c.flag)) },
      { t: 'Quem pode mexer na planilha', sol: 'ls -l /srv/rh',
        d: 'Agora olhe o arquivo alterado. Veja as permissões da pasta do RH: <code>ls -l /srv/rh</code>. A primeira coluna tem três trios de letras: o do <b>dono</b>, o do <b>grupo</b> e o dos <b>outros</b> (todo o resto). <code>r</code> é ler, <code>w</code> é escrever. Compare a folha de dezembro com a de novembro: na de dezembro, qualquer usuário do servidor pode ler e escrever.',
        hint: 'ls -l /srv/rh',
        ok: c => c.ok && /^ls\b.*-\w*l.*\/srv\/rh\/?$/.test(c.line) && /folha-dez/.test(c.out) },
      { t: 'Corrigir a permissão', sol: 'sudo chmod 640 /srv/rh/folha-dez.csv',
        d: 'Mesmo que a alteração desta noite tenha vindo pela conta da Paula, a permissão aberta é um segundo problema: qualquer conta do servidor poderia mudar os salários sem deixar rastro na intranet. Aplique o <b>menor privilégio</b>: o dono lê e escreve, o grupo rh só lê e os outros não têm acesso. Em números, isso é 640 (6 = ler e escrever, 4 = ler, 0 = nada): <code>sudo chmod 640 /srv/rh/folha-dez.csv</code>. Confira depois com <code>ls -l /srv/rh</code>.',
        hint: 'sudo chmod 640 /srv/rh/folha-dez.csv',
        ok: c => { const n = c.sh.node('/srv/rh/folha-dez.csv'); return !!n && (n.mode & 0o007) === 0 && (n.mode & 0o600) === 0o600; } },
      { t: 'Como medir o impacto', sol: 'cat ~/caso/matriz-risco.txt',
        d: 'Nem todo incidente pesa igual. Para decidir quem avisar e com que pressa, a empresa usa uma régua de impacto. Leia: <code>cat ~/caso/matriz-risco.txt</code>.',
        hint: 'cat ~/caso/matriz-risco.txt',
        ok: c => c.ok && /^(cat|less)\b.*matriz-risco\.txt$/.test(c.line) },
      { t: 'Classificar o impacto', sol: 'submit CV{alto}', flag: true, ans: true,
        d: 'A planilha tem nome e salário dos funcionários (dados pessoais) e foi alterada, o que pode virar pagamento errado. Pela régua da empresa, qual é o impacto? Responda <code>submit CV{alto}</code>, <code>submit CV{medio}</code> ou <code>submit CV{baixo}</code>. Com dados pessoais envolvidos, a <b>LGPD</b> pede que o encarregado de dados avalie o caso e, se houver risco relevante para as pessoas, que a ANPD e os titulares sejam comunicados.',
        hint: 'Dados pessoais de várias pessoas, alterados, com efeito no pagamento.',
        ok: c => norm(c.flag) === 'alto' },
      { t: 'Que tipo de controle é o aviso?', sol: 'submit CV{detectivo}', flag: true, ans: true,
        d: 'Controles se dividem pelo momento em que agem. Um controle <b>preventivo</b> impede o incidente (MFA, permissão certa). Um <b>detectivo</b> percebe que algo aconteceu e avisa (alertas, logs monitorados). Um <b>corretivo</b> conserta depois (o seu <code>chmod</code>, restaurar a planilha do backup). O e-mail de novo acesso que a Paula recebeu às 2h14 é de que tipo? Responda <code>submit CV{tipo}</code>. Foi ele que permitiu descobrir o caso em poucas horas.',
        hint: 'Ele não impediu nada, mas avisou.',
        ok: c => /^detect(ivo|ive)$/.test(norm(c.flag)) },
      { t: 'Enviar a flag', sol: 'submit CV{https}', flag: true,
        d: 'Falta a recomendação que resolve a senha em texto claro na rede. Qual protocolo a intranet deve passar a usar no lugar do HTTP? Envie em minúsculas: <code>submit CV{protocolo}</code>.',
        hint: 'É o HTTP protegido por TLS.',
        ok: c => norm(c.flag) === 'https' }
    ],
    end: 'Você fez uma triagem completa, do chamado à recomendação. Competências demonstradas:' +
      '<br>• <b>Tríade CIA:</b> identificou que a alteração dos salários fere a integridade, e a leitura indevida fere a confidencialidade.' +
      '<br>• <b>Análise de logs no Linux:</b> usou o <code>grep</code> para contar as falhas e achar o login aceito, o horário e o IP de origem.' +
      '<br>• <b>Leitura de tráfego:</b> abriu a captura com o <code>tcpdump</code> e mostrou que o HTTP entrega a senha em texto claro.' +
      '<br>• <b>Autenticação:</b> reconheceu uma senha fraca e explicou por que o MFA teria barrado o invasor.' +
      '<br>• <b>Controle de acesso:</b> leu permissões com <code>ls -l</code> e corrigiu o arquivo com <code>chmod 640</code>, aplicando o menor privilégio.' +
      '<br>• <b>Risco e controles:</b> classificou o impacto como alto, lembrou a LGPD e diferenciou controle preventivo, detectivo e corretivo.' +
      '<br><br>No relatório da triagem, as recomendações ficam assim: ativar o MFA em todas as contas da intranet, trocar a senha da Paula, publicar a intranet só em HTTPS, bloquear o IP 203.0.113.77, restaurar a planilha a partir do backup e conferir as permissões de toda a pasta /srv/rh.'
  });
})();
