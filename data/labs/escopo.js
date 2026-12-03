/* Cyber Visual — data/labs/escopo.js
   Red team, lab 1: autorização, escopo e regras de engajamento de um teste de invasão.
   Formato: ver data/labs/terminal.js. Tarefas com ans: true são perguntas respondidas com submit CV{...}.
   Esta trilha treina o raciocínio de um pentest AUTORIZADO: ler, reconhecer e relatar. Não há exploração. */
(function () {
  const norm = s => String(s || '').normalize('NFD').replace(/[̀-ͯ]/g, '').toLowerCase().replace(/^cv\{|\}$/g, '').trim().replace(/\s+/g, '-');
  window.LABS = window.LABS || [];
  window.LABS.push({
    id: 'escopo', mod: 'red', n: 1, ic: 'doc',
    title: 'Escopo e regras de engajamento',
    lede: 'A Aurora Tech contratou um teste de invasão do ambiente de homologação. Antes de tocar em qualquer sistema, leia a autorização e o escopo e decida o que pode e o que não pode ser testado.',
    min: 15, lvl: 'Iniciante',
    cmds: ['cat', 'grep -i', 'submit'],
    cfg: {
      user: 'ana', host: 'notebook-pentest', sudo: false,
      users: { ana: { uid: 1000, groups: ['ana'], home: '/home/ana' } },
      dirs: { '/home/ana/pentest': { owner: 'ana' } },
      files: {
        '/home/ana/pentest/autorizacao.txt': `
AUTORIZAÇÃO PARA TESTE DE INVASÃO
Contratante: Aurora Tech Ltda.
Responsável que autoriza: Carla Mendes (diretora de tecnologia)
Equipe de teste: Ana Souza

A contratante autoriza a equipe acima a testar os sistemas listados em escopo.txt,
de 08/12/2026 a 12/12/2026, somente das 20h às 6h, para não afetar o expediente.

Contato de emergência (falha crítica ou indisponibilidade): Bruno Lima, (11) 4000-0000.
Pare o teste e avise na hora se algo sair do ar.

Assinado: Carla Mendes, 01/12/2026
`,
        '/home/ana/pentest/escopo.txt': `
DENTRO DO ESCOPO
192.0.2.10   loja-hml.aurora-tech.com (site de homologação)
192.0.2.11   api-hml.aurora-tech.com (API e servidor de aplicação de homologação)

FORA DO ESCOPO
192.0.2.50   pagamentos (sistema de terceiro; o fornecedor não autorizou)
loja.aurora-tech.com e todo o ambiente de produção

PROIBIDO
- negação de serviço (DoS) ou testes de carga
- engenharia social com funcionários
- alterar, apagar ou baixar dados de clientes
`,
        '/home/ana/pentest/pedidos-do-gerente.txt': `
Oi Ana, aproveita e testa também estes, por favor:
- 192.0.2.10 (a loja de homologação)
- 192.0.2.11 (a API)
- 192.0.2.50 (o sistema de pagamentos, que anda lento)
Abraço, Marcos (gerente de vendas)
`
      }
    },
    tasks: [
      { t: 'A autorização', sol: 'cat ~/pentest/autorizacao.txt',
        d: 'Sem <b>autorização por escrito</b> de quem responde pelos sistemas, um “teste” vira invasão e pode ser crime (no Brasil, a invasão de dispositivo informático está no art. 154-A do Código Penal, incluído pela Lei 12.737/2012). A autorização também protege você: prova que o teste foi pedido. Leia o documento: <code>cat ~/pentest/autorizacao.txt</code>. Repare em quem assina, nas datas, no horário e no contato de emergência.',
        hint: 'cat ~/pentest/autorizacao.txt',
        ok: c => c.ok && /^cat\b.*autorizacao\.txt$/.test(c.line) },
      { t: 'O escopo', sol: 'cat ~/pentest/escopo.txt',
        d: 'O <b>escopo</b> diz exatamente quais sistemas podem ser testados. Tudo o que não está nele fica de fora, mesmo que pareça fácil. Leia: <code>cat ~/pentest/escopo.txt</code>.',
        hint: 'cat ~/pentest/escopo.txt',
        ok: c => c.ok && /^cat\b.*escopo\.txt$/.test(c.line) },
      { t: 'O que é proibido', sol: 'grep -i -A3 proibido ~/pentest/escopo.txt',
        d: 'As <b>regras de engajamento</b> listam o que não pode ser feito, mesmo nos sistemas do escopo. Use o grep para achar a seção: <code>grep -i -A3 proibido ~/pentest/escopo.txt</code> (<code>-i</code> ignora maiúsculas; <code>-A3</code> mostra também as 3 linhas seguintes).',
        hint: 'grep -i -A3 proibido ~/pentest/escopo.txt',
        ok: c => c.ok && /\bgrep\b/.test(c.line) && /proibido/i.test(c.line) && /escopo\.txt/.test(c.line) && /PROIBIDO/.test(c.out) },
      { t: 'Um pedido fora do escopo', sol: 'cat ~/pentest/pedidos-do-gerente.txt',
        d: 'O gerente de vendas mandou uma lista de alvos. Leia: <code>cat ~/pentest/pedidos-do-gerente.txt</code> e compare com o escopo assinado pela diretora.',
        hint: 'cat ~/pentest/pedidos-do-gerente.txt',
        ok: c => c.ok && /^cat\b.*pedidos-do-gerente\.txt$/.test(c.line) },
      { t: 'Qual IP fica de fora?', sol: 'submit CV{192.0.2.50}', flag: true, ans: true,
        d: 'Um dos IPs pedidos não pode ser testado, porque o escopo diz que ele está fora. Qual? Responda: <code>submit CV{IP}</code>. Um pedido por mensagem de quem não assinou a autorização não muda o escopo. O certo é levar o pedido a quem assinou; e, como o sistema é de um terceiro, ele só poderia entrar com autorização por escrito do fornecedor também.',
        hint: 'É o sistema do fornecedor que não autorizou.',
        ok: c => norm(c.flag) === '192.0.2.50' },
      { t: 'Pode testar carga?', sol: 'submit CV{nao}', flag: true, ans: true,
        d: 'A API anda lenta e alguém sugere “ver quanto ela aguenta”. Um teste de carga ou de negação de serviço é permitido neste contrato? Responda <code>submit CV{sim}</code> ou <code>submit CV{nao}</code>.',
        hint: 'Veja a seção PROIBIDO.',
        ok: c => norm(c.flag) === 'nao' },
      { t: 'Enviar a flag', sol: 'submit CV{bruno}', flag: true,
        d: 'Se durante o teste um sistema sair do ar, você para e avisa quem? Envie o primeiro nome do contato de emergência, em minúsculas: <code>submit CV{nome}</code>.',
        hint: 'Está na autorização, junto do telefone.',
        ok: c => norm(c.flag) === 'bruno' }
    ],
    end: 'Antes de qualquer comando contra um alvo, um pentester confere três coisas: <b>autorização</b> por escrito de quem pode autorizar, <b>escopo</b> (o que entra e o que fica de fora) e <b>regras de engajamento</b> (horários, o que é proibido, quem avisar). No Security+ e no PenTest+ isso aparece como <b>SOW</b> (declaração de trabalho: o que será feito, quando e por quanto), <b>RoE</b> (regras de engajamento), <b>NDA</b> (acordo de confidencialidade sobre o que for encontrado) e a <b>carta de autorização</b>: é o que separa um teste profissional de um ataque.'
  });
})();
