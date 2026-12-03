/* Cyber Visual — data/labs/relatorio.js
   Red team, lab 4: o relatório do pentest (achados, CVSS, severidade, priorização e estrutura).
   Formato: ver data/labs/terminal.js e data/labs/escopo.js (perguntas com ans: true). */
(function () {
  const norm = s => String(s || '').normalize('NFD').replace(/[̀-ͯ]/g, '').toLowerCase().replace(/^cv\{|\}$/g, '').trim().replace(/[\s_]+/g, '-');
  window.LABS = window.LABS || [];
  window.LABS.push({
    id: 'relatorio', mod: 'red', n: 4, ic: 'report',
    title: 'O relatório do pentest',
    lede: 'O teste acabou. O que o cliente recebe é o relatório: achados com evidência, nota de severidade, prioridade e correção. Organize os achados da equipe e entregue o que a diretoria e o time técnico precisam.',
    min: 15, lvl: 'Intermediário',
    cmds: ['cat', "sort -t';' -k3 -rn", "awk -F';'", 'submit'],
    cfg: {
      user: 'ana', host: 'notebook-pentest', sudo: false,
      users: { ana: { uid: 1000, groups: ['ana'], home: '/home/ana' } },
      dirs: { '/home/ana/pentest': { owner: 'ana' } },
      files: {
        '/home/ana/pentest/achados.csv': `
F1;Banco MySQL 5.7 (sem suporte) acessível pela rede;8.1;192.0.2.10
F2;Script rodado como root via sudo e gravável por qualquer usuário;7.8;192.0.2.11
F3;Senha do banco em texto claro num arquivo legível por todos;5.5;192.0.2.11
F4;Backup do banco legível por qualquer usuário;5.5;192.0.2.11
F5;Painel de administração do Tomcat exposto e com senha padrão;9.8;192.0.2.10
F6;Cabeçalho do servidor revela a versão do nginx;5.3;192.0.2.10
`,
        '/home/ana/pentest/cvss.txt': `
Escala de severidade do CVSS (versões 3.x e 4.0)
0.0          Nenhuma
0.1 a 3.9    Baixa
4.0 a 6.9    Média
7.0 a 8.9    Alta
9.0 a 10.0   Crítica
`,
        '/home/ana/pentest/estrutura-relatorio.txt': `
Estrutura do relatório de teste de invasão
1. Sumário executivo: para a diretoria; risco para o negócio em linguagem simples, sem detalhes técnicos
2. Escopo e metodologia: o que foi testado, quando, com quais regras
3. Achados: um por um, com evidência, CVSS, impacto e como reproduzir
4. Recomendações: correção de cada achado, em ordem de prioridade
5. Anexos: saídas completas das ferramentas
`
      }
    },
    tasks: [
      { t: 'Os achados da equipe', sol: 'cat ~/pentest/achados.csv',
        d: 'Os achados estão num CSV separado por <code>;</code>, uma linha por achado, sem cabeçalho: id, descrição, nota <b>CVSS</b> e host. Leia: <code>cat ~/pentest/achados.csv</code>. O CVSS dá uma nota de 0 a 10 para a gravidade técnica de uma vulnerabilidade, calculada a partir de critérios como: dá para atacar pela rede? precisa de login? o que se perde (confidencialidade, integridade, disponibilidade)?',
        hint: 'cat ~/pentest/achados.csv',
        ok: c => c.ok && /^cat\b.*achados\.csv$/.test(c.line) },
      { t: 'Do mais grave ao menos grave', sol: "sort -t';' -k3 -rn ~/pentest/achados.csv",
        d: 'Ordene pela nota: <code>sort -t\';\' -k3 -rn ~/pentest/achados.csv</code>. <code>-t\';\'</code> diz que o separador é o ponto e vírgula, <code>-k3</code> usa a 3ª coluna, <code>-n</code> compara como número e <code>-r</code> inverte (maior primeiro).',
        hint: "sort -t';' -k3 -rn ~/pentest/achados.csv",
        ok: c => c.ok && /^sort\b.*-k\s*3.*achados\.csv/.test(c.line) && /^F5;/.test(c.out) },
      { t: 'A escala de severidade', sol: 'cat ~/pentest/cvss.txt',
        d: 'A nota vira uma palavra que todo mundo entende. Veja as faixas: <code>cat ~/pentest/cvss.txt</code>.',
        hint: 'cat ~/pentest/cvss.txt',
        ok: c => c.ok && /^cat\b.*cvss\.txt$/.test(c.line) },
      { t: 'Severidade do pior achado', sol: 'submit CV{critica}', flag: true, ans: true,
        d: 'O achado F5 tem CVSS 9.8. Qual é a severidade? Responda com a palavra da tabela: <code>submit CV{severidade}</code>.',
        hint: 'Veja a faixa de 9.0 a 10.0.',
        ok: c => norm(c.flag) === 'critica' },
      { t: 'Contar os altos e críticos', sol: "awk -F';' '$3 >= 7 {print $1, $2}' ~/pentest/achados.csv",
        d: 'Liste só os achados com nota 7.0 ou mais (alta ou crítica): <code>awk -F\';\' \'$3 >= 7 {print $1, $2}\' ~/pentest/achados.csv</code>. <code>-F\';\'</code> define o separador; <code>$3 >= 7</code> é a condição.',
        hint: "awk -F';' '$3 >= 7 {print $1, $2}' ~/pentest/achados.csv",
        ok: c => c.ok && /\bawk\b.*\$3\s*>=?\s*7/.test(c.line) && /F5/.test(c.out) },
      { t: 'Quantos?', sol: 'submit CV{3}', flag: true, ans: true,
        d: 'Quantos achados ficaram com severidade alta ou crítica? <code>submit CV{numero}</code>. Eles vão no topo das recomendações; a nota é um ponto de partida, e o contexto do negócio (o que o sistema guarda, se está exposto) também pesa na prioridade.',
        hint: 'Conte as linhas da missão anterior.',
        ok: c => norm(c.flag) === '3' },
      { t: 'A estrutura do relatório', sol: 'cat ~/pentest/estrutura-relatorio.txt',
        d: 'Um relatório tem leitores diferentes. Veja as partes: <code>cat ~/pentest/estrutura-relatorio.txt</code>.',
        hint: 'cat ~/pentest/estrutura-relatorio.txt',
        ok: c => c.ok && /^cat\b.*estrutura-relatorio\.txt$/.test(c.line) },
      { t: 'Enviar a flag', sol: 'submit CV{sumario-executivo}', flag: true,
        d: 'Qual parte do relatório é escrita para a diretoria, sem detalhes técnicos? Envie o nome com hífen no lugar do espaço: <code>submit CV{nome-da-parte}</code>.',
        hint: 'É a parte 1.',
        ok: c => norm(c.flag) === 'sumario-executivo' }
    ],
    end: 'O valor de um pentest está no relatório: achados com <b>evidência</b>, <b>CVSS</b> e severidade, <b>prioridade</b> que considera o negócio e <b>correção</b> clara para cada um, com um <b>sumário executivo</b> para quem decide. Depois das correções, o ciclo fecha com um <b>reteste</b> para confirmar que cada achado foi resolvido.'
  });
})();
