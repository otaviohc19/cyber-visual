/* Cyber Visual — js/load.js
   Carregamento sob demanda. Em desenvolvimento (index.html com todos os <script>) tudo já está
   carregado e as funções só devolvem promessas resolvidas. No site publicado, scripts/build.mjs
   define window.CV_CHUNKS: o pacote principal traz só um resumo de cada lição (título, passos,
   termos), e a lição completa, o banco de questões, o texto da busca e os flashcards vêm em
   arquivos separados, baixados quando a pessoa precisa deles. */
(function () {
  'use strict';
  const CH = window.CV_CHUNKS || null;
  const P = {};
  const js = src => P[src] || (P[src] = new Promise((res, rej) => {
    const s = document.createElement('script');
    s.src = src; s.async = true;
    s.onload = () => res();
    s.onerror = () => { delete P[src]; s.remove(); rej(new Error('Falha ao carregar ' + src)); };
    document.head.appendChild(s);
  }));
  const stub = id => { const L = (window.LESSONS || {})[id]; return !!(L && L.__stub); };
  window.CVLoad = {
    lazy: !!CH,
    isStub: stub,
    lesson: id => CH && stub(id) && CH.les[id] ? js(CH.les[id]) : Promise.resolve(),
    quiz: () => CH && !window.QUIZ ? js(CH.quiz) : Promise.resolve(),
    search: () => CH && !window.CV_STEXT ? js(CH.search) : Promise.resolve(),
    cards: () => CH && !window.CARDS ? js(CH.cards) : Promise.resolve(),
    labs: () => CH && CH.labs && (window.LABS || []).some(l => l.__stub) ? js(CH.labs) : Promise.resolve(),
    /* baixa em segundo plano, quando o navegador estiver livre */
    idle(fn) { (window.requestIdleCallback || (f => setTimeout(f, 1200)))(() => { fn().catch(() => {}); }); }
  };
})();
