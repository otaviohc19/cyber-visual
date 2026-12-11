/* Cyber Visual — data/labs/forense-triagem.js
   Análise de malware e forense, lab 1: triagem de uma amostra (file, hashes MD5/SHA-1/SHA-256, strings, IOCs).
   Formato: ver data/labs/terminal.js. Usa js/forense.js (cfg.forense): a amostra é montada em bytes a partir de
   "pe" (cabeçalho MZ/PE sem código, ponto de entrada zero, só strings fictícias) e os hashes da lista de IOCs
   vêm de {{sha256:...}} e {{md5:...}}, calculados sobre esses bytes. Nada aqui roda em lugar nenhum. */
window.LABS = window.LABS || [];
(function () {
  /* strings da amostra: o que um loader de verdade costuma trazer, com endereços reservados para documentação */
  const NOTA = ['KERNEL32.dll', 'CreateMutexA', 'GetTempPathA', 'WININET.dll', 'InternetOpenA', 'InternetOpenUrlA', 'InternetReadFile', 'ADVAPI32.dll', 'RegSetValueExA', 'RegOpenKeyExA',
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64) NotaLoader/2.1', 'http://cdn-update.example.net/gate.php', '198.51.100.143', 'Software\\Microsoft\\Windows\\CurrentVersion\\Run', 'AdobeUpdater',
    '%APPDATA%\\Adobe\\AdobeUpdater.exe', 'Global\\nl-7f3a9c', 'cmd.exe /c timeout 3 & del "%s"', 'CyberVisual: amostra didatica, sem codigo executavel'];
  window.LABS.push({
    id: 'forense-triagem', mod: 'forense', n: 1, ic: 'flask',
    title: 'Triagem de uma amostra',
    lede: 'A Carla, do financeiro da Aurora Tech, recebeu por e-mail uma “nota fiscal” e o antivírus segurou o anexo. O arquivo está em quarentena na estação de análise do SOC. Descubra o que ele é sem executá-lo: tipo real, hashes, texto embutido e o que a base de IOCs diz.',
    min: 20, lvl: 'Intermediário',
    cmds: ['ls -l', 'file', 'sha256sum', 'md5sum', 'sha1sum', 'grep', 'strings', 'grep -E'],
    cfg: {
      user: 'lia', host: 'soc-analise', forense: true,
      users: { lia: { uid: 1000, groups: ['lia'], home: '/home/lia' } },
      dirs: { '/home/lia/quarentena': { owner: 'lia', mode: '700', ts: '2026-12-03 08:41:12.553120874' }, '/home/lia/intel': { owner: 'lia', ts: '2026-12-03 07:30:02.004417220' } },
      files: {
        '/home/lia/quarentena/nota_fiscal_8841.pdf.exe': { pe: { ts: 1795812044, str: NOTA, pad: 45056, seed: 8841 }, mode: '400', ts: { m: '2026-12-03 08:41:12.553120874', a: '2026-12-03 08:41:12.553120874' } },
        '/home/lia/chamado-4471.txt': { c: 'Chamado 4471 · prioridade alta · aberto às 08:37\nSolicitante: Carla Nunes (financeiro), estação pc-fin-03\nResumo: e-mail de "faturamento@nf-aurora.example.net" com o anexo nota_fiscal_8841.pdf.\nA Carla clicou duas vezes, nada abriu e o antivírus mostrou um alerta.\nO anexo foi copiado para a quarentena da estação de análise (~/quarentena), sem rede.\nPedido: identificar o arquivo e levantar indicadores para bloquear.\n', ts: '2026-12-03 08:43:55.190562118' },
        '/home/lia/intel/vt-offline.csv': { c: '# Base offline de reputação (espelho do VirusTotal do SOC, atualizado às 07:30)\nsha256;md5;familia;deteccoes;primeira_vez;observacao\n3b5d0c7f19a2e48b6c1d9f0e7a4b2c8d5e1f6a9b0c3d7e2f4a8b1c5d9e0f2a6b;9c1e4b7d2a5f8c0e3b6d9a2f5c8e1b4d;AgentTesla;55/72;2026-10-14;rouba senhas de navegadores\n{{sha256:/home/lia/quarentena/nota_fiscal_8841.pdf.exe}};{{md5:/home/lia/quarentena/nota_fiscal_8841.pdf.exe}};NotaLoader;48/72;2026-11-29;loader que baixa ransomware; chega como nota fiscal\n7e2a9c4f1b8d3e6a0c5f2b9d4e7a1c8f3b6d0e9a2c5f8b1d4e7a0c3f6b9d2e5a;0f3c6e9b2d5a8f1c4e7b0d3a6f9c2e5b;QakBot;61/72;2026-09-02;trojan bancário e porta de entrada para ransomware\n', ts: '2026-12-03 07:30:02.004417220' }
      }
    },
    tasks: [
      { t: 'A amostra em quarentena', sol: 'ls -l ~/quarentena',
        d: 'Primeira regra da análise de malware: <b>nunca execute a amostra</b>, nem “só para ver”. Ela fica numa pasta de <b>quarentena</b>, numa máquina isolada e sem rede, e você estuda o arquivo parado (<b>análise estática</b>). Liste a pasta com detalhes: <code>ls -l ~/quarentena</code>. Repare na permissão <code>-r--------</code> (só leitura, sem execução) e no nome: o Windows esconde extensões conhecidas, então a Carla viu só <code>nota_fiscal_8841.pdf</code>. É a <b>extensão dupla</b>.',
        hint: 'ls -l ~/quarentena',
        ok: c => c.ok && /^ls\b.*-\w*l.*quarentena\/?$/.test(c.line) && /nota_fiscal_8841\.pdf\.exe/.test(c.out) },
      { t: 'O tipo real do arquivo', sol: 'file ~/quarentena/nota_fiscal_8841.pdf.exe',
        d: 'O nome e a extensão quem escolhe é o atacante. O comando <code>file</code> lê os primeiros bytes (os <b>magic bytes</b>) e diz o tipo de verdade: <code>file ~/quarentena/nota_fiscal_8841.pdf.exe</code>. Um PDF começa com <code>%PDF</code>; um executável do Windows começa com <code>MZ</code> e traz um cabeçalho <b>PE</b> (Portable Executable).',
        hint: 'file ~/quarentena/nota_fiscal_8841.pdf.exe',
        ok: c => c.ok && /^file\b/.test(c.line) && /PE32 executable/.test(c.out) },
      { t: 'A impressão digital (SHA-256)', sol: 'sha256sum ~/quarentena/nota_fiscal_8841.pdf.exe',
        d: 'O <b>hash</b> é o identificador da amostra: o mesmo conteúdo sempre gera o mesmo hash, não importa o nome do arquivo. É assim que analistas do mundo todo falam da mesma amostra sem trocar o arquivo, e é o que se procura em bases como o VirusTotal. Calcule o SHA-256: <code>sha256sum ~/quarentena/nota_fiscal_8841.pdf.exe</code>.',
        hint: 'sha256sum ~/quarentena/nota_fiscal_8841.pdf.exe',
        ok: c => c.ok && /^sha256sum\b.*nota_fiscal/.test(c.line) && /^[0-9a-f]{64} /.test(c.out) },
      { t: 'MD5 e SHA-1 também', sol: 'md5sum ~/quarentena/nota_fiscal_8841.pdf.exe',
        d: 'Muitos relatórios, regras e ferramentas antigas ainda usam <b>MD5</b> (32 dígitos) e <b>SHA-1</b> (40). Os dois têm colisões conhecidas, então não servem para provar integridade, mas continuam úteis como identificador numa lista de IOCs. Calcule o MD5: <code>md5sum ~/quarentena/nota_fiscal_8841.pdf.exe</code> (e, se quiser, o <code>sha1sum</code>). Anote os três: um relatório de triagem costuma trazer todos.',
        hint: 'md5sum ~/quarentena/nota_fiscal_8841.pdf.exe',
        ok: c => c.ok && /^(md5sum|sha1sum)\b.*nota_fiscal/.test(c.line) && /^[0-9a-f]{32,40} /.test(c.out) },
      { t: 'Consultar a base de reputação', sol: 'grep 479e58ffafe8 ~/intel/vt-offline.csv',
        d: 'A estação não tem internet, mas o SOC mantém uma cópia offline da base de reputação em <code>~/intel/vt-offline.csv</code>. Procure o hash nela: copie o SHA-256 (ou os primeiros 12 caracteres, ou o MD5) e rode <code>grep COLE-AQUI ~/intel/vt-offline.csv</code>. Consultar pelo hash é seguro; enviar o arquivo para um site público, não: avisa o atacante e pode vazar dados da empresa que estejam dentro dele.',
        hint: 'grep seguido do começo do hash (copie da saída do sha256sum) e do arquivo ~/intel/vt-offline.csv',
        ok: c => { const n = c.sh.node('/home/lia/quarentena/nota_fiscal_8841.pdf.exe'), F = c.sh.constructor.fx, b = F.bytesOf(n), hs = [F.sha256(b), F.md5(b)]; const m = c.line.match(/[0-9a-f]{8,}/g) || []; return /vt-offline\.csv/.test(c.line) && /NotaLoader/.test(c.out) && (m.some(x => hs.some(h => h.includes(x))) || /\|\s*(cut|awk)\b.*grep\b.*-\w*f/.test(c.line)); } },
      { t: 'O texto escondido no binário', sol: 'strings ~/quarentena/nota_fiscal_8841.pdf.exe',
        d: 'Um <code>grep http</code> direto no executável só responde “binary file matches”: o arquivo tem bytes nulos e não é texto. O <code>strings</code> extrai as sequências legíveis (4 ou mais caracteres seguidos): <code>strings ~/quarentena/nota_fiscal_8841.pdf.exe</code>. Leia com olhos de analista: nomes de funções do Windows (<code>InternetOpenUrlA</code> baixa algo da web, <code>RegSetValueExA</code> grava no registro, <code>CreateMutexA</code> evita rodar duas vezes), um endereço, um IP, a chave <code>…\\CurrentVersion\\Run</code> (inicia junto com o Windows: <b>persistência</b>) e um mutex.',
        hint: 'strings ~/quarentena/nota_fiscal_8841.pdf.exe',
        ok: c => c.ok && /^strings\b.*nota_fiscal/.test(c.line) && /gate\.php/.test(c.out) },
      { t: 'Separar os indicadores', sol: "strings ~/quarentena/nota_fiscal_8841.pdf.exe | grep -E 'http|[0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+'",
        d: 'Agora filtre só o que vira bloqueio: URLs e IPs. Ligue o <code>strings</code> num <code>grep -E</code> com as duas expressões: <code>strings ~/quarentena/nota_fiscal_8841.pdf.exe | grep -E \'http|[0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+\'</code>. Esses são <b>IOCs de rede</b>: o servidor de comando e controle (<b>C2</b>) de onde o loader baixa a próxima etapa. Junto com o hash, eles vão para o firewall, o proxy e o SIEM.',
        hint: "strings ARQUIVO | grep -E 'http|[0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+'",
        ok: c => c.ok && /^strings\b.*\|\s*grep\b/.test(c.line) && /cdn-update\.example\.net/.test(c.out) && /198\.51\.100\.143/.test(c.out) && !/KERNEL32/.test(c.out) },
      { t: 'Enviar a flag', sol: 'submit CV{notaloader}', flag: true,
        d: 'Segundo a base de reputação, a que família de malware a amostra pertence? Envie em minúsculas: <code>submit CV{familia}</code>.',
        hint: 'É o nome na terceira coluna da linha que o grep encontrou, em minúsculas.',
        ok: c => /^CV\{notaloader\}$/i.test(c.flag) }
    ],
    end: 'Triagem completa, sem executar nada: o “PDF” é um <b>executável do Windows</b> (PE32) com extensão dupla; os hashes <b>SHA-256, SHA-1 e MD5</b> identificam a amostra; a base de reputação diz que é o <b>NotaLoader</b>, um loader que baixa ransomware; e o <code>strings</code> entregou os IOCs de rede (<b>cdn-update.example.net/gate.php</b> e <b>198.51.100.143</b>), a persistência na chave <b>Run</b> disfarçada de “AdobeUpdater” e o mutex. Executar a amostra, mesmo numa máquina “qualquer”, poderia criptografar arquivos, espalhar-se pela rede e avisar o atacante; a análise dinâmica, quando é necessária, acontece numa sandbox isolada. No próximo lab você transforma essas strings numa regra YARA para achar outras cópias.'
  });
})();
