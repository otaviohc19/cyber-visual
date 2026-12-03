/* Cyber Visual — data/cards/cripto.js: flashcards dos termos-chave da lição (verso de cada termo). */
window.CARDS = window.CARDS || {};
window.CARDS.cripto = {
  'Texto claro': 'Conteúdo original, legível, antes de ser cifrado (plaintext). Quem copia texto claro no caminho lê tudo.',
  'Texto cifrado': 'Resultado da criptografia (ciphertext): bytes embaralhados que só voltam a ser legíveis com a chave certa.',
  'AES': 'Advanced Encryption Standard: padrão de criptografia simétrica, com chaves de 128, 192 ou 256 bits. A mesma chave cifra e decifra; é rápido mesmo para grandes volumes.',
  'RSA': 'Algoritmo de criptografia assimétrica, com par de chaves pública e privada, usado para troca de chaves e assinatura digital. Bem mais lento que o AES.',
  'ECC': 'Elliptic Curve Cryptography (criptografia de curva elíptica): assimétrica como o RSA, mas com chaves bem menores para a mesma segurança. Boa para celulares e IoT.',
  'Diffie-Hellman': 'Protocolo de troca de chaves: os dois lados combinam um segredo compartilhado pela rede sem que ele trafegue. Não cifra dados nem assina; só combina a chave.',
  'ECDHE': 'Elliptic Curve Diffie-Hellman Ephemeral: Diffie-Hellman com curvas elípticas e chaves descartáveis a cada sessão. É a troca de chaves do TLS 1.3 e garante forward secrecy.',
  'Chave de sessão': 'Chave simétrica temporária, válida só para uma conexão, combinada por troca de chaves e usada para cifrar os dados com AES.',
  'Forward secrecy': 'Propriedade em que o vazamento futuro da chave privada do servidor não permite decifrar conversas antigas, porque cada sessão usou uma chave descartável (ECDHE).',
  'Hash': 'Função de mão única que gera um resumo de tamanho fixo. Não tem chave nem volta, então não é cifragem (encryption); serve para conferir integridade e guardar senhas.',
  'Sal': 'Valor aleatório, diferente para cada usuário, misturado à senha antes do hash (salt). Senhas iguais viram hashes diferentes e tabelas prontas param de servir.',
  'Key stretching': 'Alongamento de chave: usar um algoritmo lento de propósito (bcrypt, PBKDF2, Argon2) para que cada tentativa de adivinhar a senha custe caro.',
  'Rainbow table': 'Tabela pré-calculada que liga hashes às senhas que os geraram, usada para descobrir senhas a partir de hashes roubados. O sal a torna inútil.',
  'FDE': 'Full Disk Encryption (criptografia de disco inteiro), como BitLocker ou LUKS. Protege dados em repouso: disco roubado não revela nada sem a chave.',
  'TPM': 'Trusted Platform Module: chip no próprio computador que guarda chaves com segurança, como a do BitLocker, e só as libera se o sistema estiver íntegro e, se configurado, com PIN.',
  'HSM': 'Hardware Security Module: equipamento dedicado e à prova de violação que gera, guarda e usa chaves criptográficas, como a chave privada que assina software. Difere do TPM por ser dedicado e atender vários sistemas.',
  'Pós-quântica': 'Criptografia resistente a computador quântico, que quebraria RSA e curvas elípticas. O NIST padronizou os primeiros algoritmos em 2024; para a simétrica basta chave maior (AES-256).',
  'ML-KEM': 'Module-Lattice-Based Key-Encapsulation Mechanism: padrão pós-quântico do NIST (FIPS 203) para troca de chaves. No TLS já aparece em modo híbrido, junto com curva elíptica.',
  'ML-DSA': 'Module-Lattice-Based Digital Signature Algorithm: padrão pós-quântico do NIST (FIPS 204) para assinatura digital, substituto de RSA e ECDSA nas assinaturas.',
  'Colete agora, decifre depois': 'Ataque (harvest now, decrypt later) em que se grava hoje tráfego cifrado para decifrá-lo quando houver computador quântico. Por isso a migração pós-quântica já é urgente.'
};
