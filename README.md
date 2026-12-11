# Cyber Visual

Curso visual e interativo de cibersegurança em português, do zero às certificações (CompTIA Security+, ISC2 CC, Microsoft SC-900 e CompTIA CySA+).

Cada lição conta um ataque numa empresa fictícia em diagramas isométricos animados, passo a passo, com console simulado e o que cai na prova. O simulado tem 290 questões de múltipla escolha e 25 questões práticas (ordenar, classificar, montar regras de firewall e analisar logs), com correção comentada. As questões erradas vão para um caderno de erros com revisão espaçada (1, 3 e 7 dias), e cada questão tem um link para reportar problema, que abre uma issue já preenchida. Cada termo-chave tem um flashcard (587 no total), e o certificado pode ser adicionado ao LinkedIn. Depois da primeira visita, o site funciona sem internet e pode ser instalado como app.

A aba **Labs** tem 12 laboratórios num terminal Linux simulado no navegador, com missões, dicas e flags, em três trilhas: **Linux** (navegação, caça no auth.log, permissões e SUID, processos e persistência), **Blue team** (webshell, caça à persistência, linha do tempo e IOCs, contenção e endurecimento) e **Red team**, um pentest ético sem exploração (escopo e regras de engajamento, reconhecimento, más configurações e relatório com CVSS). Lições, simulados, labs, flashcards e revisões dão **XP**, com níveis, sequência de dias e 19 conquistas, tudo salvo no navegador. Quem conclui a trilha de uma certificação e passa de 80% no simulado dela gera um certificado de conclusão (PNG). O progresso pode ser exportado e importado em .json.

Criado por [Otávio Rodrigues](https://www.linkedin.com/in/otaviohcardoso).

## Rodar localmente
Site estático, sem dependências. Sirva a pasta com qualquer servidor HTTP:

```bash
python3 -m http.server 8765
```

e abra http://localhost:8765.

## Validar e montar
```bash
npm test        # confere lições, passos, console, questões, flashcards e resolve cada missão dos labs
npm run build   # valida e gera dist/: pacote principal + lições, questões, busca e flashcards sob demanda, service worker, _headers
npm run e2e     # testes no navegador (Playwright) contra a dist/ (antes: npx playwright install chromium)
```

## Estrutura
| Caminho | O que é |
|---|---|
| `data/course.js` | trilha (módulos e lições), certificações e autor |
| `data/lessons/<id>.js` | uma lição: cenário, passos, console e “Na prova” |
| `data/quiz/<id>.js` | as questões do simulado da lição |
| `data/quiz/pbq.js` | as questões práticas (ordenar, classificar, regras de firewall e logs) |
| `data/cards/<id>.js` | os flashcards dos termos-chave da lição |
| `data/labs/<id>.js` | um laboratório: máquina simulada, missões, solução de cada missão e flag |
| `js/iso.js` | desenho isométrico e animações |
| `js/term.js` | console simulado |
| `js/app.js` | interface, rotas, home e certificações |
| `js/search.js`, `js/quiz.js`, `js/tour.js` | busca, simulado e tour guiado |
| `js/cert.js` | certificado de conclusão, LinkedIn e exportação do progresso |
| `js/cards.js`, `js/dialog.js` | flashcards e janelas de aviso |
| `js/shell.js`, `js/labs.js` | terminal Linux simulado e a aba Labs |
| `js/netcap.js`, `js/pktview.js` | tcpdump/tshark simulados e o visualizador de pacotes no estilo do Wireshark (#pacotes) |
| `js/game.js` | XP, níveis, sequência de dias e conquistas |
| `js/load.js` | carregamento sob demanda (lições, questões, busca, flashcards) |
| `scripts/sw.js` | service worker: site offline depois da primeira visita |
| `scripts/icon.html` | molde dos ícones do app |
| `tests/` | testes no navegador (Playwright) |
| `scripts/og-card.html` | molde da imagem de compartilhamento (og.png) |
| `scripts/` | validação e build usados no pipeline |

## Publicação
O GitHub Actions (`.github/workflows/deploy.yml`) valida, monta e testa o site no navegador a cada push e pull request. Na `main`, publica no Cloudflare Pages; em pull requests, publica uma prévia e comenta o endereço no PR.

Para funcionar, o repositório precisa dos segredos `CLOUDFLARE_API_TOKEN` (permissão *Cloudflare Pages: Edit*) e `CLOUDFLARE_ACCOUNT_ID`.

## Aviso
Conteúdo educativo e independente, sem vínculo com CompTIA, ISC2 ou Microsoft. Empresas, pessoas, endereços e incidentes dos cenários são fictícios.
