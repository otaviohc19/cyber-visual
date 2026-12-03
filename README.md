# Cyber Visual

Curso visual e interativo de cibersegurança em português, do zero às certificações (CompTIA Security+, ISC2 CC, Microsoft SC-900 e CompTIA CySA+).

Cada lição conta um ataque numa empresa fictícia em diagramas isométricos animados, passo a passo, com console simulado e o que cai na prova. O simulado tem 290 questões de múltipla escolha e 21 questões práticas (ordenar, classificar e montar regras de firewall), com correção comentada. As questões erradas vão para um caderno de erros com revisão espaçada (1, 3 e 7 dias), e cada questão tem um link para reportar problema, que abre uma issue já preenchida. Quem conclui a trilha de uma certificação e passa de 80% no simulado dela gera um certificado de conclusão (PNG). O progresso pode ser exportado e importado em .json.

Criado por [Otávio Rodrigues](https://www.linkedin.com/in/otaviohcardoso).

## Rodar localmente
Site estático, sem dependências. Sirva a pasta com qualquer servidor HTTP:

```bash
python3 -m http.server 8765
```

e abra http://localhost:8765.

## Validar e montar
```bash
npm test        # confere lições, passos, console e questões
npm run build   # valida e gera dist/: um só JS e um CSS com hash no nome, _headers de segurança e cache
```

## Estrutura
| Caminho | O que é |
|---|---|
| `data/course.js` | trilha (módulos e lições), certificações e autor |
| `data/lessons/<id>.js` | uma lição: cenário, passos, console e “Na prova” |
| `data/quiz/<id>.js` | as questões do simulado da lição |
| `data/quiz/pbq.js` | as questões práticas (ordenar, classificar e regras de firewall) |
| `js/iso.js` | desenho isométrico e animações |
| `js/term.js` | console simulado |
| `js/app.js` | interface, rotas, home e certificações |
| `js/search.js`, `js/quiz.js`, `js/tour.js` | busca, simulado e tour guiado |
| `js/cert.js` | certificado de conclusão e exportação do progresso |
| `scripts/og-card.html` | molde da imagem de compartilhamento (og.png) |
| `scripts/` | validação e build usados no pipeline |

## Publicação
O GitHub Actions (`.github/workflows/deploy.yml`) valida e monta o site a cada push e pull request. Na `main`, publica no Cloudflare Pages; em pull requests, publica uma prévia e comenta o endereço no PR.

Para funcionar, o repositório precisa dos segredos `CLOUDFLARE_API_TOKEN` (permissão *Cloudflare Pages: Edit*) e `CLOUDFLARE_ACCOUNT_ID`.

## Aviso
Conteúdo educativo e independente, sem vínculo com CompTIA, ISC2 ou Microsoft. Empresas, pessoas, endereços e incidentes dos cenários são fictícios.
