/* Cyber Visual — data/labs/win-powershell.js
   Windows, lab 1: primeiros passos no PowerShell (Get-Location, Get-ChildItem, Get-Content, Get-Help,
   Select-String, pipeline de objetos, arquivos ocultos). Terminal: js/pwsh.js (lab.shell = 'pwsh').
   Formato: ver data/labs/terminal.js. */
window.LABS = window.LABS || [];
window.LABS.push({
  id: 'win-powershell', mod: 'windows', n: 1, shell: 'pwsh', ic: 'win',
  title: 'Primeiros passos no PowerShell',
  lede: 'Agora no Windows: entre no servidor de arquivos da Aurora Tech pelo PowerShell, ande pelas pastas, leia e filtre um log e ache o recado escondido.',
  min: 15, lvl: 'Iniciante',
  cmds: ['Get-Location', 'Get-ChildItem', 'Get-Content', 'Get-Help', 'Set-Location', 'Select-String', 'Sort-Object', 'Select-Object', 'Get-ChildItem -Force', 'submit'],
  cfg: {
    user: 'ana', host: 'SRV-ARQ01', admin: false, ip: '10.0.50.30',
    users: [
      { name: 'ana', rid: 1001, full: 'Ana Souza', desc: 'Analista de segurança', lastLogon: '2026-12-03 09:02', pwdSet: '2026-11-28 10:15' },
      { name: 'bruno', rid: 1002, full: 'Bruno Lima', desc: 'Líder de segurança', lastLogon: '2026-12-02 17:11', pwdSet: '2026-10-05 09:00' },
      { name: 'suporte', rid: 1003, full: 'Suporte TI', desc: 'Conta do suporte de TI', lastLogon: '2026-12-01 14:20', pwdSet: '2025-03-10 08:30' }
    ],
    groups: { Administrators: ['Administrator', 'bruno', 'suporte'], 'Remote Desktop Users': ['ana', 'suporte'], Users: ['ana', 'bruno', 'suporte'] },
    files: {
      'C:\\Users\\ana\\Desktop\\LEIA-ME.txt': { mt: '2026-12-02 18:05', c: `
Bem-vinda ao time Windows da Aurora Tech, Ana!

Este é o SRV-ARQ01, o servidor de arquivos da empresa.
No PowerShell, cada comando (cmdlet) tem nome no formato Verbo-Substantivo:
  - Get-Location mostra onde você está;
  - Get-ChildItem lista o que tem na pasta;
  - Get-Content mostra o conteúdo de um arquivo.

Esqueceu como um cmdlet funciona? Peça ajuda: Get-Help Get-ChildItem.
Ela mostra os parâmetros, e um deles revela arquivos ocultos.

Deixei um recado para você em Documents, mas ele está bem guardado.

Bruno (líder de segurança)
` },
      'C:\\Users\\ana\\Documents\\checklist.txt': { mt: '2026-12-02 18:07', c: `
Checklist do primeiro dia no Windows
[x] receber o acesso ao SRV-ARQ01
[ ] aprender Get-Location, Get-ChildItem, Set-Location e Get-Content
[ ] procurar falhas de login no log da VPN (Select-String)
[ ] achar o recado do Bruno
[ ] amanhã: investigar contas e logons no log de eventos do Windows
` },
      'C:\\Users\\ana\\Documents\\vpn-gateway.log': { mt: '2026-12-03 06:00', c: `
2026-12-03 02:58:41 INFO  login ok   user=bruno   src=10.0.50.20     mfa=ok
2026-12-03 03:05:12 INFO  logout     user=bruno   src=10.0.50.20
2026-12-03 03:10:03 WARN  login FAIL user=admin   src=203.0.113.45   reason=unknown_user
2026-12-03 03:10:09 WARN  login FAIL user=admin   src=203.0.113.45   reason=unknown_user
2026-12-03 03:10:17 WARN  login FAIL user=suporte src=203.0.113.45   reason=bad_password
2026-12-03 03:10:26 WARN  login FAIL user=suporte src=203.0.113.45   reason=bad_password
2026-12-03 03:10:34 WARN  login FAIL user=suporte src=203.0.113.45   reason=bad_password
2026-12-03 03:10:41 WARN  login FAIL user=suporte src=203.0.113.45   reason=bad_password
2026-12-03 03:11:02 INFO  rate-limit src=203.0.113.45 bloqueado por 30 min
2026-12-03 04:30:15 INFO  healthcheck ok
2026-12-03 05:45:00 INFO  login ok   user=carla   src=10.0.60.8      mfa=ok
2026-12-03 05:59:58 INFO  healthcheck ok
` },
      'C:\\Users\\ana\\Documents\\desktop.ini': { hidden: true, system: true, mt: '2026-11-02 08:00', c: '\n[.ShellClassInfo]\nLocalizedResourceName=@%SystemRoot%\\system32\\shell32.dll,-21770\n' },
      'C:\\Users\\ana\\Documents\\recado-bruno.txt': { hidden: true, mt: '2026-12-02 18:10', c: `
Achou! No Windows, "oculto" é só um atributo do arquivo (o h na coluna Mode).
Get-ChildItem esconde esses arquivos, Get-ChildItem -Force mostra.
Malware adora pasta e arquivo oculto, então -Force é reflexo de quem investiga.

Lembre: o PowerShell passa OBJETOS pelo pipeline, não texto.
É por isso que dá para ordenar por CPU ou filtrar por Status sem recortar colunas.

Sua flag: CV{tudo-e-objeto}

Viu as falhas de login no log da VPN? O mesmo IP tentou o RDP deste servidor.
No próximo lab você investiga isso no log de eventos do Windows.
` }
    },
    procs: [
      { id: 3020, name: 'winlogon', user: 'SYSTEM', path: 'C:\\Windows\\system32\\winlogon.exe', si: 2, cpu: 0.4, ws: 9.2, start: '09:01:50' },
      { id: 3164, name: 'rdpclip', user: 'ana', path: 'C:\\Windows\\System32\\rdpclip.exe', si: 2, cpu: 0.1, ws: 7.8, start: '09:01:58' }
    ],
    conns: [{ lp: 3389, ra: '10.0.50.12', rp: 51544, pid: 1288 }]
  },
  tasks: [
    { t: 'Onde estou?', sol: 'Get-Location',
      d: 'O PowerShell é o terminal do Windows. Os comandos dele se chamam <b>cmdlets</b> e têm nome no formato <b>Verbo-Substantivo</b>: <code>Get-Location</code> mostra a pasta atual (repare que o prompt <code>PS C:\\Users\\ana&gt;</code> também mostra). Maiúsculas e minúsculas tanto faz: <code>get-location</code> funciona igual. E quem vem do Linux pode usar <code>pwd</code>, que aqui é um apelido (<i>alias</i>).',
      hint: 'Get-Location',
      ok: c => c.ok && /^(get-location|gl|pwd)$/i.test(c.line) },
    { t: 'O que tem aqui', sol: 'Get-ChildItem',
      d: '<code>Get-ChildItem</code> lista arquivos e pastas. Os apelidos <code>ls</code>, <code>dir</code> e <code>gci</code> chamam o mesmo cmdlet. Na coluna <b>Mode</b>, <code>d</code> é pasta e <code>a</code> é arquivo (<i>archive</i>). Dica: digite <code>Get-Ch</code> e aperte <b>Tab</b> para completar.',
      hint: 'Get-ChildItem (ou ls)',
      ok: c => c.ok && /^(get-childitem|gci|ls|dir)\b/i.test(c.line) && /Documents/.test(c.out) },
    { t: 'Ler um arquivo', sol: 'Get-Content .\\Desktop\\LEIA-ME.txt',
      d: '<code>Get-Content</code> mostra o conteúdo de um arquivo (apelidos: <code>cat</code>, <code>type</code>, <code>gc</code>). Dá para ler sem entrar na pasta, passando o caminho: <code>Get-Content .\\Desktop\\LEIA-ME.txt</code>. No Windows o separador é a barra invertida <code>\\</code> e <code>.\\</code> quer dizer "a partir daqui". Use Tab para completar os nomes.',
      hint: 'Get-Content .\\Desktop\\LEIA-ME.txt',
      ok: c => c.ok && /^(get-content|gc|cat|type)\b/i.test(c.line) && /Bruno/.test(c.out) },
    { t: 'Pedir ajuda', sol: 'Get-Help Get-ChildItem',
      d: 'Todo cmdlet tem ajuda embutida: <code>Get-Help Get-ChildItem</code> (ou <code>help gci</code>) mostra para que serve, os <b>parâmetros</b> (as opções que começam com <code>-</code>) e os apelidos. Procure na lista o parâmetro que mostra arquivos ocultos: você vai precisar dele daqui a pouco.',
      hint: 'Get-Help Get-ChildItem',
      ok: c => c.ok && /^(get-help|help|man)\s+(get-childitem|gci|ls|dir)\b/i.test(c.line) },
    { t: 'Entrar em Documents', sol: 'Set-Location Documents',
      d: '<code>Set-Location</code> entra numa pasta (apelido: <code>cd</code>). <code>Set-Location ..</code> volta uma pasta e <code>Set-Location ~</code> volta para a sua pasta pessoal. Entre em <b>Documents</b> e veja o prompt mudar.',
      hint: 'Set-Location Documents (ou cd Documents)',
      ok: c => /^c:\\users\\ana\\documents$/i.test(c.sh.full(c.sh.cwd)) },
    { t: 'Procurar no log', sol: "Select-String -Path .\\vpn-gateway.log -Pattern 'FAIL'",
      d: 'Logs são grandes; ninguém lê linha por linha. <code>Select-String</code> é o "grep" do PowerShell: mostra só as linhas que contêm um padrão, com o nome do arquivo e o número da linha. Procure as falhas de login no log da VPN: <code>Select-String -Path .\\vpn-gateway.log -Pattern \'FAIL\'</code>. Ele não diferencia maiúsculas por padrão. De qual IP vêm as falhas?',
      hint: "Select-String -Path .\\vpn-gateway.log -Pattern 'FAIL'",
      ok: c => c.ok && /^(select-string|sls)\b/i.test(c.line) && /203\.0\.113\.45/.test(c.out) },
    { t: 'Objetos no pipeline', sol: 'Get-Process | Sort-Object CPU -Descending | Select-Object -First 5',
      d: 'A grande diferença do PowerShell: o <code>|</code> (pipeline) passa <b>objetos</b> com propriedades, não texto. Por isso dá para ordenar processos pela propriedade <b>CPU</b> e ficar só com os 5 primeiros: <code>Get-Process | Sort-Object CPU -Descending | Select-Object -First 5</code>. Para filtrar, use <code>Where-Object</code>, por exemplo <code>Get-Process | Where-Object CPU -gt 100</code>. No Linux você precisaria recortar colunas de texto; aqui você pede a propriedade pelo nome.',
      hint: 'Get-Process | Sort-Object CPU -Descending | Select-Object -First 5',
      ok: c => c.ok && /^(get-process|gps|ps)\b/i.test(c.line) && /\|\s*(select-object|select|where-object|where|\?)\b/i.test(c.line) && c.out.trim().length > 0 },
    { t: 'Arquivos ocultos', sol: 'Get-ChildItem -Force',
      d: 'O Bruno disse que o recado está em Documents, mas <code>Get-ChildItem</code> não mostra nada de diferente. No Windows, arquivo oculto tem o atributo <b>Hidden</b> (o <code>h</code> na coluna Mode) e só aparece com <code>-Force</code>, o parâmetro que a ajuda mostrou: <code>Get-ChildItem -Force</code>. O <code>desktop.ini</code> é normal do Windows (<code>s</code> de sistema); o outro, não.',
      hint: 'Get-ChildItem -Force (dentro de Documents)',
      ok: c => c.ok && /^(get-childitem|gci|ls|dir)\b/i.test(c.line) && /-fo/i.test(c.line) && /recado-bruno\.txt/.test(c.out) },
    { t: 'Ler o recado', sol: 'Get-Content .\\recado-bruno.txt',
      d: 'Arquivo oculto se lê normalmente: o atributo só o esconde da listagem. Leia o recado com <code>Get-Content</code>.',
      hint: 'Get-Content .\\recado-bruno.txt',
      ok: c => c.ok && /^(get-content|gc|cat|type)\b/i.test(c.line) && /CV\{/.test(c.out) },
    { t: 'Enviar a flag', sol: 'submit CV{tudo-e-objeto}', flag: true,
      d: 'Envie a flag que estava no recado: <code>submit CV{...}</code>.',
      hint: 'Ela está na última linha que você leu.',
      ok: c => c.flag === 'CV{tudo-e-objeto}' }
  ],
  end: 'Você já anda pelo Windows como analista: <code>Get-Location</code>, <code>Get-ChildItem</code> (com <code>-Force</code> para os ocultos), <code>Set-Location</code>, <code>Get-Content</code>, <code>Get-Help</code> e <code>Select-String</code>, que achou as falhas de login vindas de <b>203.0.113.45</b>. A ideia que mais vale guardar: o pipeline do PowerShell carrega <b>objetos</b>, então <code>Where-Object</code>, <code>Sort-Object</code> e <code>Select-Object</code> trabalham com propriedades pelo nome. Para o Security+ e o CySA+, o PowerShell aparece dos dois lados: é a ferramenta do defensor e também uma das favoritas do atacante (MITRE ATT&CK T1059.001, Command and Scripting Interpreter: PowerShell).'
});
