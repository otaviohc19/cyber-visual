/* Cyber Visual — data/cards/continuidade.js: flashcards dos termos-chave da lição (verso de cada termo). */
window.CARDS = window.CARDS || {};
window.CARDS.continuidade = {
  'BCP': 'Business Continuity Plan: plano para manter o negócio funcionando durante uma interrupção, com comitê de crise, processos alternativos (manuais), comunicação e prioridades. É mais amplo que o DRP.',
  'DRP': 'Disaster Recovery Plan: a parte técnica da continuidade, que diz como trazer de volta sistemas, dados e infraestrutura, a partir de quais cópias, onde e em que ordem.',
  'COOP': 'Continuity of Operations Plan: termo usado sobretudo no governo dos EUA para o plano que mantém as funções essenciais de uma organização durante uma emergência, inclusive mudando de local.',
  'WRT': 'Work Recovery Time: tempo, depois que o sistema volta, para conferir os dados, lançar o que foi feito manualmente e pôr o serviço em dia. RTO mais WRT precisa caber no MTD.',
  'Backup completo': 'Cópia de todos os dados selecionados. É o mais lento e o que mais ocupa espaço, mas restaura sozinho. Limpa o bit de arquivo.',
  'Backup incremental': 'Copia só o que mudou desde o último backup de qualquer tipo. É o mais rápido e menor, mas a restauração precisa do último completo e de todos os incrementais depois dele, na ordem. Limpa o bit de arquivo.',
  'Backup diferencial': 'Copia tudo o que mudou desde o último completo, então cresce a cada dia. A restauração precisa só do último completo e do último diferencial. Não limpa o bit de arquivo.',
  'Bit de arquivo': 'Marca do sistema de arquivos (no Windows) que indica que o arquivo mudou desde o último backup. O completo e o incremental limpam a marca; o diferencial não.',
  'Snapshot': 'Foto instantânea de um volume, VM ou banco num momento. Restaura muito rápido, mas costuma ficar no mesmo equipamento e ao alcance do atacante, então não substitui um backup separado.',
  'Replicação síncrona': 'Cada gravação só é confirmada depois de chegar às duas cópias. Perda de dados quase zero (RPO perto de zero), mas exige link rápido e distância curta. Copia também a corrupção.',
  'Replicação assíncrona': 'A gravação é confirmada na origem e enviada à cópia logo depois, com algum atraso. Permite longas distâncias, com perda possível dos segundos ou minutos ainda não enviados.',
  'Regra 3-2-1-1-0': 'Versão moderna da regra 3-2-1: três cópias, em dois tipos de mídia, uma fora do site, uma imutável ou offline, e zero erros nos testes de restauração.',
  'Bloqueio de objeto (WORM)': 'Write Once, Read Many: armazenamento em que o dado gravado não pode ser alterado nem apagado até o fim da retenção. No modo de conformidade, nem o administrador encurta o prazo. Protege backups contra ransomware.',
  'Backup offline': 'Cópia sem conexão com a rede, como fitas num cofre ou discos desligados (air gap). O ransomware não alcança o que não está ligado. A desvantagem é a restauração mais lenta.',
  'Teste de restauração': 'Restaurar de verdade um sistema ou arquivo a partir do backup e conferir se funciona e em quanto tempo. É a única prova de que o backup serve e de que o RTO é realista.',
  'Ponto de restauração limpo': 'Cópia de antes do comprometimento, verificada contra os indicadores do incidente. Restaurar uma cópia de depois da invasão pode trazer o invasor e a persistência de volta.',
  'Ordem de restauração': 'Sequência de volta dos sistemas, de acordo com as dependências e a BIA: primeiro rede e identidade (AD, DNS), depois bancos e aplicações críticas, por fim o resto.',
  'Cluster ativo-passivo': 'Dois ou mais nós em que um atende e o outro fica pronto, recebendo os dados. Se o ativo falha, o passivo assume sozinho (failover). Dá alta disponibilidade, não backup.',
  'Ativo-ativo': 'Todos os nós atendem ao mesmo tempo, com a carga dividida por um balanceador. Se um cai, os outros absorvem o tráfego, desde que tenham capacidade sobrando.',
  'Ponto único de falha': 'Componente cuja falha sozinha derruba o serviço, como um único servidor, link, fonte ou disco. A alta disponibilidade existe para eliminá-los com redundância.',
  'RAID': 'Combinação de vários discos para ganhar desempenho e/ou tolerância a falhas: RAID 1 espelha, RAID 5 e 6 usam paridade e aguentam a perda de um ou dois discos, RAID 10 espelha e distribui. RAID 0 não tem redundância. RAID não é backup.',
  'Failback': 'A volta da operação do sistema ou site de contingência para o principal, depois que ele foi consertado. É planejado, porque também pode causar parada e perda de dados se feito às pressas.',
  'Revisão do plano': 'Teste mais simples: cada responsável lê a sua parte do plano (checklist) e confere contatos, passos e dependências. Não exercita nada, mas acha informação desatualizada.',
  'Simulação': 'Teste em que a equipe executa os passos do plano num ambiente de teste ou num cenário encenado, sem afetar a produção. Mede tempos reais, como quanto demora restaurar.',
  'Interrupção completa': 'Teste em que o site principal é desligado de verdade e tudo passa a rodar no site de recuperação. É o mais realista e o mais arriscado, por isso é raro e precisa de aprovação.'
};
