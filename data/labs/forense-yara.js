/* Cyber Visual — data/labs/forense-yara.js
   Análise de malware e forense, lab 2: escrever e testar uma regra YARA (anatomia, varredura, -s, falsos positivos,
   variantes que o hash não pega). Usa js/forense.js: yara, redirecionamento "> arquivo" e binários montados em bytes
   ("pe": cabeçalho MZ/PE sem código, só strings fictícias). Formato: ver data/labs/terminal.js. */
window.LABS = window.LABS || [];
(function () {
  /* as mesmas strings da amostra do lab de triagem; a variante muda a versão, o servidor e o IP */
  const API = ['KERNEL32.dll', 'CreateMutexA', 'GetTempPathA', 'WININET.dll', 'InternetOpenA', 'InternetOpenUrlA', 'InternetReadFile', 'ADVAPI32.dll', 'RegSetValueExA', 'RegOpenKeyExA'];
  const tail = ['Software\\Microsoft\\Windows\\CurrentVersion\\Run', 'AdobeUpdater', '%APPDATA%\\Adobe\\AdobeUpdater.exe', 'Global\\nl-7f3a9c', 'cmd.exe /c timeout 3 & del "%s"', 'CyberVisual: amostra didatica, sem codigo executavel'];
  const V21 = API.concat(['Mozilla/5.0 (Windows NT 10.0; Win64; x64) NotaLoader/2.1', 'http://cdn-update.example.net/gate.php', '198.51.100.143'], tail);
  const V22 = API.concat(['Mozilla/5.0 (Windows NT 10.0; Win64; x64) NotaLoader/2.2', 'http://static.cdn-update.example.net/g2.php', '198.51.100.149'], tail);
  const INV = ['KERNEL32.dll', 'WININET.dll', 'ADVAPI32.dll', 'RegSetValueExA', 'Aurora Inventario 3.4', 'https://inventario.aurora-tech.com/api/v1/coleta', 'Software\\Microsoft\\Windows\\CurrentVersion\\Run', 'AuroraInventario', 'Copyright (C) 2026 Aurora Tech'];
  const V1 = 'rule NotaLoader_v1\n{\n    meta:\n        author = "SOC Aurora Tech"\n        description = "Primeira versao, com as strings da triagem"\n        date = "2026-12-03"\n\n    strings:\n        $url = "gate.php"\n        $run = "Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run"\n\n    condition:\n        any of them\n}\n';
  const T = '2026-12-03 09:02:';
  window.LABS.push({
    id: 'forense-yara', mod: 'forense', n: 2, ic: 'braces',
    title: 'Regras YARA: caçar a família',
    lede: 'Bloquear o hash do NotaLoader protege só contra aquela cópia exata. O SOC coletou os arquivos suspeitos de cinco estações da Aurora Tech em /srv/coleta. Escreva uma regra YARA a partir das strings da triagem, livre-se dos falsos positivos e descubra se alguma máquina tem uma variante que o hash não pegaria.',
    min: 25, lvl: 'Intermediário',
    cmds: ['cat', 'yara -r', 'yara -s', 'echo', 'sha256sum', 'grep'],
    cfg: {
      user: 'lia', host: 'soc-analise', forense: true,
      users: { lia: { uid: 1000, groups: ['lia'], home: '/home/lia' } },
      dirs: { '/home/lia/regras': { owner: 'lia', ts: '2026-12-03 09:01:40.220871514' }, '/home/lia/intel': { owner: 'lia', ts: '2026-12-03 07:30:02.004417220' }, '/srv/coleta': { owner: 'lia', ts: '2026-12-03 09:02:31.640118207' } },
      files: {
        '/home/lia/regras/notaloader-v1.yar': { c: V1, ts: '2026-12-03 09:01:40.220871514' },
        '/srv/coleta/pc-fin-03/Downloads/nota_fiscal_8841.pdf.exe': { pe: { ts: 1795812044, str: V21, pad: 45056, seed: 8841 }, owner: 'lia', mode: '400', ts: T + '05.118230941' },
        '/srv/coleta/pc-fin-03/Downloads/boleto_novembro.pdf': { c: '%PDF-1.7\n%\n1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n2 0 obj << /Type /Pages /Kids [] /Count 0 >> endobj\n% Boleto de novembro, Aurora Tech (documento de exemplo)\n%%EOF\n', owner: 'lia', mode: '400', ts: T + '05.204771392' },
        '/srv/coleta/pc-rh-07/AppData/Roaming/Adobe/AdobeUpdater.exe': { pe: { ts: 1796165700, str: V22, pad: 46080 }, owner: 'lia', mode: '400', ts: T + '12.880316702' },
        '/srv/coleta/pc-ti-01/Programas/AuroraInventario.exe': { pe: { ts: 1781010000, str: INV, pad: 30720, gui: false }, owner: 'lia', mode: '400', ts: T + '19.457713020' },
        '/srv/coleta/pc-mkt-05/Documentos/alerta-phishing.txt': { c: 'Comunicado do SOC (03/12): não abra anexos de "nota fiscal" que terminem em .exe.\nO golpe usa o endereço http://cdn-update.example.net/gate.php e se instala como "AdobeUpdater".\nSe você abriu, desligue o cabo de rede e ligue para o ramal 4400.\n', owner: 'lia', mode: '400', ts: T + '24.993104588' },
        '/srv/coleta/pc-jur-02/Desktop/contrato_revisado.docx.txt': { c: 'Contrato de prestação de serviços (minuta revisada)\nCláusula 4: o pagamento será feito por boleto até o dia 10.\n', owner: 'lia', mode: '400', ts: T + '31.640118207' },
        '/home/lia/intel/vt-offline.csv': { c: '# Base offline de reputação (espelho do VirusTotal do SOC, atualizado às 07:30)\nsha256;md5;familia;deteccoes;primeira_vez;observacao\n3b5d0c7f19a2e48b6c1d9f0e7a4b2c8d5e1f6a9b0c3d7e2f4a8b1c5d9e0f2a6b;9c1e4b7d2a5f8c0e3b6d9a2f5c8e1b4d;AgentTesla;55/72;2026-10-14;rouba senhas de navegadores\n{{sha256:/srv/coleta/pc-fin-03/Downloads/nota_fiscal_8841.pdf.exe}};{{md5:/srv/coleta/pc-fin-03/Downloads/nota_fiscal_8841.pdf.exe}};NotaLoader;48/72;2026-11-29;loader que baixa ransomware; chega como nota fiscal\n7e2a9c4f1b8d3e6a0c5f2b9d4e7a1c8f3b6d0e9a2c5f8b1d4e7a0c3f6b9d2e5a;0f3c6e9b2d5a8f1c4e7b0d3a6f9c2e5b;QakBot;61/72;2026-09-02;trojan bancário e porta de entrada para ransomware\n', ts: '2026-12-03 07:30:02.004417220' }
      }
    },
    tasks: [
      { t: 'Anatomia de uma regra', sol: 'cat ~/regras/notaloader-v1.yar',
        d: 'O <b>YARA</b> é a ferramenta padrão para descrever uma família de malware pelo que ela <b>contém</b>, não pelo hash. Leia a primeira versão que o time escreveu: <code>cat ~/regras/notaloader-v1.yar</code>. Toda regra tem um nome e três partes: <code>meta</code> (quem escreveu e por quê; não afeta o resultado), <code>strings</code> (os pedaços que procuramos, cada um com um <code>$nome</code>) e <code>condition</code> (a lógica que decide se o arquivo bate). Esta exige <code>any of them</code>: basta uma das duas strings.',
        hint: 'cat ~/regras/notaloader-v1.yar',
        ok: c => c.ok && /^(cat|less|more)\b.*notaloader-v1\.yar/.test(c.line) },
      { t: 'Varrer as estações', sol: 'yara -r ~/regras/notaloader-v1.yar /srv/coleta',
        d: 'Rode a regra em todos os arquivos coletados, entrando nas subpastas (<code>-r</code>, recursivo): <code>yara -r ~/regras/notaloader-v1.yar /srv/coleta</code>. Cada linha da saída é <b>regra que bateu</b> + <b>arquivo</b>. Quantas máquinas apareceram? Seriam todas infectadas?',
        hint: 'yara -r ~/regras/notaloader-v1.yar /srv/coleta',
        ok: c => c.ok && /^yara\b.*-\w*r.*notaloader-v1\.yar/.test(c.line) && (c.out.match(/^NotaLoader_v1 /gm) || []).length >= 4 },
      { t: 'Por que bateu?', sol: 'yara -s ~/regras/notaloader-v1.yar /srv/coleta/pc-ti-01/Programas/AuroraInventario.exe',
        d: 'O <code>-s</code> mostra quais strings casaram e onde (o deslocamento em hexadecimal, a partir do começo do arquivo). Investigue o agente de inventário da TI: <code>yara -s ~/regras/notaloader-v1.yar /srv/coleta/pc-ti-01/Programas/AuroraInventario.exe</code>. Só a chave <code>$run</code> casou, e muito programa legítimo usa essa chave para iniciar com o Windows. É um <b>falso positivo</b>. O alerta do SOC na pc-mkt-05 também cai, porque cita o <code>gate.php</code> em texto.',
        hint: 'yara -s ~/regras/notaloader-v1.yar /srv/coleta/pc-ti-01/Programas/AuroraInventario.exe',
        ok: c => c.ok && /^yara\b.*-\w*s/.test(c.line) && /\$run: Software/.test(c.out) && /AuroraInventario/.test(c.out) },
      { t: 'Uma regra melhor', sol: `echo 'rule NotaLoader_v2 { strings: $mutex = "nl-7f3a9c" $ua = "NotaLoader/" condition: uint16(0) == 0x5A4D and all of them }' > ~/regras/notaloader-v2.yar`,
        d: 'Boa regra usa o que é <b>característico da família</b> e raro no resto: o mutex <code>nl-7f3a9c</code> e o pedaço fixo do User-Agent, <code>NotaLoader/</code> (sem a versão, para pegar as próximas). E exige que o arquivo seja um executável do Windows: <code>uint16(0) == 0x5A4D</code> lê os 2 primeiros bytes, <code>MZ</code>, que em little-endian viram 0x5A4D. Grave a regra numa linha só com <code>echo</code> e <code>&gt;</code>:<br><code>echo \'rule NotaLoader_v2 { strings: $mutex = "nl-7f3a9c" $ua = "NotaLoader/" condition: uint16(0) == 0x5A4D and all of them }\' &gt; ~/regras/notaloader-v2.yar</code><br>Se errar algo, o yara avisa com o número da linha, como o de verdade (e reclama de string declarada que a condição não usa).',
        hint: "echo 'rule NotaLoader_v2 { strings: $mutex = \"nl-7f3a9c\" $ua = \"NotaLoader/\" condition: uint16(0) == 0x5A4D and all of them }' > ~/regras/notaloader-v2.yar",
        /* qualquer regra nova em ~/regras que compile */
        ok: c => { const m = /(?:^|[^>])>>?\s*(\S+\.yara?)\s*$/.exec(c.line); if (!c.ok || !m) return false; const p = c.sh.abs(m[1].replace(/^~/, '/home/lia')); return /^\/home\/lia\/regras\//.test(p) && !/notaloader-v1\.yar$/.test(p) && c.sh.exists(p) && c.sh.c_yara([p, p]).c === 0; } },
      { t: 'Testar a regra nova', sol: 'yara -r ~/regras/notaloader-v2.yar /srv/coleta',
        d: 'Varra de novo com a regra nova: <code>yara -r ~/regras/notaloader-v2.yar /srv/coleta</code> (ou o nome que você deu ao arquivo). O alvo é bater nos dois executáveis do NotaLoader e em mais nada. Se aparecer algo a mais ou a menos, ajuste a regra e grave de novo com <code>&gt;</code>.',
        hint: 'yara -r ~/regras/notaloader-v2.yar /srv/coleta',
        ok: c => { if (!c.ok || !/^yara\b.*-\w*r/.test(c.line)) return false; const f = c.out.split('\n').filter(Boolean).map(l => l.replace(/^\S+ /, '')).sort(); return f.length === 2 && f[0] === '/srv/coleta/pc-fin-03/Downloads/nota_fiscal_8841.pdf.exe' && f[1] === '/srv/coleta/pc-rh-07/AppData/Roaming/Adobe/AdobeUpdater.exe'; } },
      { t: 'O hash não pegaria', sol: 'sha256sum /srv/coleta/pc-fin-03/Downloads/nota_fiscal_8841.pdf.exe /srv/coleta/pc-rh-07/AppData/Roaming/Adobe/AdobeUpdater.exe',
        d: 'Calcule o SHA-256 dos dois arquivos que a regra encontrou: <code>sha256sum /srv/coleta/pc-fin-03/Downloads/nota_fiscal_8841.pdf.exe /srv/coleta/pc-rh-07/AppData/Roaming/Adobe/AdobeUpdater.exe</code>. Compare com a linha do NotaLoader em <code>~/intel/vt-offline.csv</code> (um <code>grep NotaLoader ~/intel/vt-offline.csv</code> ajuda). Um dos hashes não está na base: é uma <b>variante</b> recompilada, com outra versão, outro servidor e outro IP (veja com <code>strings</code>).',
        hint: 'sha256sum seguido dos dois caminhos que o yara mostrou',
        ok: c => c.ok && /^sha256sum\b/.test(c.line) && /pc-fin-03/.test(c.out) && /pc-rh-07/.test(c.out) },
      { t: 'Enviar a flag', sol: 'submit CV{pc-rh-07}', flag: true,
        d: 'Em qual estação está a variante que o bloqueio por hash deixaria passar? Envie o nome da máquina: <code>submit CV{pc-xxx-00}</code>.',
        hint: 'É a pasta da máquina cujo hash não aparece na base de reputação.',
        ok: c => /^CV\{pc-rh-07\}$/i.test(c.flag) }
    ],
    end: 'A primeira regra parecia boa e gerou dois <b>falsos positivos</b>: a chave <b>Run</b> aparece em software legítimo (o agente de inventário da TI) e o endereço aparece num comunicado do próprio SOC. A versão 2 usa o que é característico da família (o mutex e o User-Agent), exige o cabeçalho <b>MZ</b> e pega as duas cópias, inclusive a <b>variante da pc-rh-07</b>, que tem outro hash, outro servidor (static.cdn-update.example.net) e outro IP (203.0.113.79). É por isso que o hash é ótimo para identificar uma amostra e fraco para detectar uma família. Antes de publicar uma regra, o SOC testa contra um acervo de arquivos limpos, justamente para medir os falsos positivos. Novos IOCs para a lista: a variante, o domínio e o IP.'
  });
})();
