/* Cyber Visual — data/labs/proj-arquitetura.js
   Projeto final da formação Arquitetura e Governança: a revisão de segurança de um ambiente inteiro.
   Junta regras de firewall e segmentação, certificados (openssl x509 e verify, um vencido), TLS 1.2 x 1.3
   numa captura (js/netcap.js), classificação de dados e LGPD, risco e controle compensatório.
   Os certificados são reais (ECDSA P-256), gerados uma vez com openssl para a CA fictícia da Aurora Tech;
   cfg.x509 guarda a saída de "openssl x509 -noout -text" de cada um (o simulador lê dali).
   Formato dos labs: ver data/labs/terminal.js. Tarefas com ans: true são perguntas respondidas com submit CV{...}. */
(function () {
  const norm = s => String(s || '').normalize('NFD').replace(/[̀-ͯ]/g, '').toLowerCase().replace(/^cv\{|\}$/g, '').trim().replace(/[\s_]+/g, '-');
  const C = '/home/ana/revisao/certs/';
  const H = {
    ana: ['10.30.10.15', '0a:16:3e:a0:0a:15', 'nb-ana.aurora-tech.com'],
    gw: ['10.30.10.1', '0a:16:3e:a0:0a:01', 'gw.aurora-tech.com'],
    loja: ['10.30.1.10', '0a:16:3e:a0:0a:01', 'loja.aurora-tech.com', 63],
    legado: ['10.30.2.40', '0a:16:3e:a0:0a:01', 'legado.aurora-tech.com', 63]
  };
  const A = 'ana:53120', L = 'loja:443', B = 'ana:53188', G = 'legado:443';
  window.LABS = window.LABS || [];
  window.LABS.push({
    id: 'proj-arquitetura', mod: 'proj', n: 3, ic: 'lock',
    title: 'Projeto final: revisão de arquitetura',
    lede: 'A diretoria da Aurora Tech quer uma revisão de segurança antes da auditoria de janeiro. Leia as regras do firewall e julgue a segmentação, confira os certificados e as versões de TLS, classifique os dados pela LGPD e entregue a lista de riscos com a prioridade e os controles compensatórios.',
    min: 40, lvl: 'Intermediário',
    cmds: ['cat', "grep -v '^#'", 'awk', 'openssl x509 -in', '-noout -subject -issuer -dates', 'openssl verify', 'tshark -r', "-Y 'tls.handshake.type == 2'", "sort -t';' -k5 -rn", 'submit'],
    cfg: {
      user: 'ana', host: 'nb-ana', sudo: false, now: 1796301000,
      users: { ana: { uid: 1000, groups: ['ana'], home: '/home/ana' } },
      dirs: { '/home/ana/revisao': { owner: 'ana' }, '/home/ana/revisao/firewall': { owner: 'ana' }, '/home/ana/revisao/certs': { owner: 'ana' }, '/home/ana/revisao/capturas': { owner: 'ana' }, '/home/ana/revisao/dados': { owner: 'ana' }, '/home/ana/revisao/riscos': { owner: 'ana' } },
      files: {
        '/home/ana/revisao/LEIA-ME.txt': `
Revisão de arquitetura da Aurora Tech, dezembro de 2026
Pedido da diretoria: revisar o ambiente antes da auditoria de janeiro.

Zonas da rede (cada zona é uma sub-rede, separada das outras pelo firewall central)
  Internet       qualquer endereço de fora da empresa
  DMZ            10.30.1.0/24   loja.aurora-tech.com (10.30.1.10), publicada em 203.0.113.10
  Aplicação      10.30.2.0/24   API interna (10.30.2.20) e sistema legado de RH (10.30.2.40)
  Dados          10.30.3.0/24   banco de dados de clientes (10.30.3.30)
  Usuários       10.30.10.0/24  computadores dos funcionários
  Administração  10.30.99.0/24  bastion, o único ponto de entrada para administrar servidores (10.30.99.5)

Regra da arquitetura: cada zona só fala com a zona vizinha, e só nas portas necessárias.
A zona de Dados nunca recebe conexões da Internet nem dos computadores dos usuários.

Pastas: firewall/, certs/, capturas/, dados/ e riscos/
`,
        '/home/ana/revisao/firewall/regras.conf': `
# Firewall central: as regras são avaliadas de cima para baixo e vale a primeira que casar.
# id   ação   origem          destino        porta      comentário
10     allow  any             10.30.1.10     443/tcp    site da loja (HTTPS)
20     allow  any             10.30.1.10     80/tcp     só redireciona para HTTPS
30     allow  10.30.1.10      10.30.2.20     8443/tcp   a loja chama a API
35     allow  10.30.10.0/24   10.30.2.40     443/tcp    funcionários usam o sistema de RH
40     allow  10.30.2.20      10.30.3.30     5432/tcp   a API usa o banco
50     allow  any             10.30.3.30     5432/tcp   temporária: teste do fornecedor (março de 2024)
60     allow  10.30.10.0/24   10.30.3.30     22/tcp     suporte acessa o banco direto
70     allow  10.30.99.5      10.30.0.0/16   22/tcp     o bastion administra os servidores
999    deny   any             any            any        negação padrão
`,
        '/home/ana/revisao/dados/inventario.csv': `
conjunto;conteúdo;onde fica;classificação atual
catalogo-produtos;nome, preço e foto dos produtos;10.30.1.10;publico
cadastro-clientes;nome, CPF, e-mail, endereço e telefone dos clientes;10.30.3.30;interno
pedidos;itens, valor e endereço de entrega de cada compra;10.30.3.30;confidencial
atestados-medicos;atestados e laudos médicos dos funcionários;10.30.2.40;interno
manual-da-marca;logotipo e cores da empresa;10.30.10.0/24;publico
`,
        '/home/ana/revisao/dados/politica-classificacao.txt': `
Política de classificação da informação da Aurora Tech
PÚBLICO       pode ser divulgado sem causar dano
INTERNO       uso dentro da empresa; um vazamento causa dano pequeno
CONFIDENCIAL  dados pessoais e dados de negócio; acesso só para quem precisa
RESTRITO      dados pessoais sensíveis (LGPD, art. 5º, II: saúde, biometria, religião,
              origem racial, entre outros) e segredos críticos; criptografia obrigatória,
              acesso nominal e registro de todo acesso
`,
        '/home/ana/revisao/riscos/riscos.csv': `
R1;Certificado vencido na API interna quebra conexões e ensina usuários a ignorar alertas;5;3;15
R2;Banco de dados de clientes aceitando conexões da Internet (regra 50);4;5;20
R3;Sistema legado de RH só com TLS 1.2 e sem atualização do fornecedor antes de 2027;2;3;6
R4;Atestados médicos classificados como internos e guardados sem criptografia;3;5;15
R5;Computadores dos usuários com SSH direto no banco (regra 60);3;4;12
`,
        '/home/ana/revisao/riscos/excecao-legado.txt': `
PEDIDO DE EXCEÇÃO: sistema legado de RH (10.30.2.40)
O fornecedor só entrega a versão com TLS 1.3 em março de 2027. Até lá o sistema
continua com TLS 1.2. Para aceitar o risco por esse período, a área de TI propõe:
- deixar o sistema acessível só a partir da zona de Usuários, pela porta 443;
- aceitar apenas suítes TLS 1.2 com ECDHE e AES-GCM (sem CBC, sem RSA estático);
- monitorar os acessos no SIEM e revisar a exceção a cada 3 meses.
Responsável pelo risco: diretora de RH. Validade da exceção: 31/03/2027.
`,
        [C + 'aurora-raiz.pem']: `
-----BEGIN CERTIFICATE-----
MIIBtTCCAVqgAwIBAgICIAEwCgYIKoZIzj0EAwIwQTELMAkGA1UEBhMCQlIxFDAS
BgNVBAoMC0F1cm9yYSBUZWNoMRwwGgYDVQQDDBNBdXJvcmEgVGVjaCBSb290IENB
MB4XDTIwMDEwMTAwMDAwMFoXDTQwMTIzMTIzNTk1OVowQTELMAkGA1UEBhMCQlIx
FDASBgNVBAoMC0F1cm9yYSBUZWNoMRwwGgYDVQQDDBNBdXJvcmEgVGVjaCBSb290
IENBMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEJEyT0hqJzuUg9FWFgT+B7tkI
CEWCWWovOWHRTs27QcO4UcvhuCL+/3CZ1pH3BVEZ3M6LmvnbL4lBu/ISSCEZ36NC
MEAwDwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8BAf8EBAMCAQYwHQYDVR0OBBYEFNed
CszPdXdrQNmVI1QzfrAPqOB+MAoGCCqGSM49BAMCA0kAMEYCIQCrMvS5yRJSWOpe
qX2bTJ+alrEQA9zvfcDUsY2qf6/bcAIhAIzo7qiNuX9YP9M7VVSQZbOtfv9229oI
+gv1kMfzbcCd
-----END CERTIFICATE-----
`,
        [C + 'aurora-intermediaria.pem']: `
-----BEGIN CERTIFICATE-----
MIIB3zCCAYagAwIBAgICIAIwCgYIKoZIzj0EAwIwQTELMAkGA1UEBhMCQlIxFDAS
BgNVBAoMC0F1cm9yYSBUZWNoMRwwGgYDVQQDDBNBdXJvcmEgVGVjaCBSb290IENB
MB4XDTI0MDEwMTAwMDAwMFoXDTMwMTIzMTIzNTk1OVowSTELMAkGA1UEBhMCQlIx
FDASBgNVBAoMC0F1cm9yYSBUZWNoMSQwIgYDVQQDDBtBdXJvcmEgVGVjaCBJbnRl
cm1lZGlhdGUgQ0EwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAARPPrZReYi427Lu
ctIukz2H1RdwK8RZ/2RjEGz8aWibheqgf650UtbYs+Ul4Fk9zyA9hA4DDoihC6KC
hhWRCF5Bo2YwZDASBgNVHRMBAf8ECDAGAQH/AgEAMA4GA1UdDwEB/wQEAwIBBjAd
BgNVHQ4EFgQUr0MOWwL1Bghg3vvS2fUbJHdVxVkwHwYDVR0jBBgwFoAU150KzM91
d2tA2ZUjVDN+sA+o4H4wCgYIKoZIzj0EAwIDRwAwRAIgEAIP3SADaC1vs4ZI4M9l
lS6Nbc3oGXSKzA/JE+Bh3G0CIHGINEMHxPSD4cv1o+ug3exwJ23L0EYyKMiEkxni
sOjF
-----END CERTIFICATE-----
`,
        [C + 'loja.pem']: `
-----BEGIN CERTIFICATE-----
MIICEzCCAbmgAwIBAgICIAMwCgYIKoZIzj0EAwIwSTELMAkGA1UEBhMCQlIxFDAS
BgNVBAoMC0F1cm9yYSBUZWNoMSQwIgYDVQQDDBtBdXJvcmEgVGVjaCBJbnRlcm1l
ZGlhdGUgQ0EwHhcNMjYwOTAxMDAwMDAwWhcNMjcwMzAxMjM1OTU5WjBCMQswCQYD
VQQGEwJCUjEUMBIGA1UECgwLQXVyb3JhIFRlY2gxHTAbBgNVBAMMFGxvamEuYXVy
b3JhLXRlY2guY29tMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEb29LDXhIVRAJ
Lvevt8hpWQ+RHvnGSd2TXhkskBojbKoGZsRIiKlFI66l1gjqAj9eLYxzOH6HxV4t
SR7LGNsRG6OBlzCBlDAMBgNVHRMBAf8EAjAAMA4GA1UdDwEB/wQEAwIHgDATBgNV
HSUEDDAKBggrBgEFBQcDATAdBgNVHQ4EFgQUKljF5+ymam4NWmXnl92vNUP15fIw
HwYDVR0jBBgwFoAUr0MOWwL1Bghg3vvS2fUbJHdVxVkwHwYDVR0RBBgwFoIUbG9q
YS5hdXJvcmEtdGVjaC5jb20wCgYIKoZIzj0EAwIDSAAwRQIhALTsy5vHOy6NBtz9
LGi79BsPrmLlxboNd0nHWdj0rOudAiBHPdE4x/ey47ZMOm12oBeMslEyHIWcVc+h
lKkx5t80jg==
-----END CERTIFICATE-----
`,
        [C + 'legado.pem']: `
-----BEGIN CERTIFICATE-----
MIICFjCCAb2gAwIBAgICIAQwCgYIKoZIzj0EAwIwSTELMAkGA1UEBhMCQlIxFDAS
BgNVBAoMC0F1cm9yYSBUZWNoMSQwIgYDVQQDDBtBdXJvcmEgVGVjaCBJbnRlcm1l
ZGlhdGUgQ0EwHhcNMjYwMTE1MDAwMDAwWhcNMjcwMTEwMjM1OTU5WjBEMQswCQYD
VQQGEwJCUjEUMBIGA1UECgwLQXVyb3JhIFRlY2gxHzAdBgNVBAMMFmxlZ2Fkby5h
dXJvcmEtdGVjaC5jb20wWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAASGxiZzYN9B
KE2JFK4zfRbfMJKOZ+qr3OYVvfJej3Bp4yggfH2/EJUMzgYnJfWpVEPDHsnZyaOh
HL2fCZFyBOJgo4GZMIGWMAwGA1UdEwEB/wQCMAAwDgYDVR0PAQH/BAQDAgeAMBMG
A1UdJQQMMAoGCCsGAQUFBwMBMB0GA1UdDgQWBBTriH388/P4gmismKDevkb3ofbs
cDAfBgNVHSMEGDAWgBSvQw5bAvUGCGDe+9LZ9Rskd1XFWTAhBgNVHREEGjAYghZs
ZWdhZG8uYXVyb3JhLXRlY2guY29tMAoGCCqGSM49BAMCA0cAMEQCIGetyFJvFFgO
/Wm/JecQWCc6AeT1BLHiAF3oQsqLV/Y3AiBzuWx2WasRnGod6VF1RZaBKpdKB4KA
yquCR3jL7CG4vQ==
-----END CERTIFICATE-----
`,
        [C + 'api-interna.pem']: `
-----BEGIN CERTIFICATE-----
MIICIDCCAcegAwIBAgICIAUwCgYIKoZIzj0EAwIwSTELMAkGA1UEBhMCQlIxFDAS
BgNVBAoMC0F1cm9yYSBUZWNoMSQwIgYDVQQDDBtBdXJvcmEgVGVjaCBJbnRlcm1l
ZGlhdGUgQ0EwHhcNMjUxMTIwMDAwMDAwWhcNMjYxMTIwMjM1OTU5WjBJMQswCQYD
VQQGEwJCUjEUMBIGA1UECgwLQXVyb3JhIFRlY2gxJDAiBgNVBAMMG2FwaS1pbnRl
cm5hLmF1cm9yYS10ZWNoLmNvbTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABCX9
fde1qOYHIlPN5AABXxZb5q5wpak1n1CqKZG1otzVz9xeKnhOM+vUSyIp85fE7TrU
pmHA59Pib5O9Q+gkibujgZ4wgZswDAYDVR0TAQH/BAIwADAOBgNVHQ8BAf8EBAMC
B4AwEwYDVR0lBAwwCgYIKwYBBQUHAwEwHQYDVR0OBBYEFCZvufQnNzZ0WZ7tT5w3
pMMa9fF6MB8GA1UdIwQYMBaAFK9DDlsC9QYIYN770tn1GyR3VcVZMCYGA1UdEQQf
MB2CG2FwaS1pbnRlcm5hLmF1cm9yYS10ZWNoLmNvbTAKBggqhkjOPQQDAgNHADBE
AiAqK//x7A70IX4h89w+sUrsZSze+ibe7mTDoWUYq2obwwIgevnaJbjl+Z7NuCML
oBvh8W7c/brOaXvm6rK+YwrtHU4=
-----END CERTIFICATE-----
`
      },
      x509: {
        [C + 'aurora-raiz.pem']: `
Certificate:
    Data:
        Version: 3 (0x2)
        Serial Number: 8193 (0x2001)
        Signature Algorithm: ecdsa-with-SHA256
        Issuer: C = BR, O = Aurora Tech, CN = Aurora Tech Root CA
        Validity
            Not Before: Jan  1 00:00:00 2020 GMT
            Not After : Dec 31 23:59:59 2040 GMT
        Subject: C = BR, O = Aurora Tech, CN = Aurora Tech Root CA
        Subject Public Key Info:
            Public Key Algorithm: id-ecPublicKey
                Public-Key: (256 bit)
                pub:
                    04:24:4c:93:d2:1a:89:ce:e5:20:f4:55:85:81:3f:
                    81:ee:d9:08:08:45:82:59:6a:2f:39:61:d1:4e:cd:
                    bb:41:c3:b8:51:cb:e1:b8:22:fe:ff:70:99:d6:91:
                    f7:05:51:19:dc:ce:8b:9a:f9:db:2f:89:41:bb:f2:
                    12:48:21:19:df
                ASN1 OID: prime256v1
                NIST CURVE: P-256
        X509v3 extensions:
            X509v3 Basic Constraints: critical
                CA:TRUE
            X509v3 Key Usage: critical
                Certificate Sign, CRL Sign
            X509v3 Subject Key Identifier: 
                D7:9D:0A:CC:CF:75:77:6B:40:D9:95:23:54:33:7E:B0:0F:A8:E0:7E
    Signature Algorithm: ecdsa-with-SHA256
    Signature Value:
        30:46:02:21:00:ab:32:f4:b9:c9:12:52:58:ea:5e:a9:7d:9b:
        4c:9f:9a:96:b1:10:03:dc:ef:7d:c0:d4:b1:8d:aa:7f:af:db:
        70:02:21:00:8c:e8:ee:a8:8d:b9:7f:58:3f:d3:3b:55:54:90:
        65:b3:ad:7e:ff:76:db:da:08:fa:0b:f5:90:c7:f3:6d:c0:9d
`,
        [C + 'aurora-intermediaria.pem']: `
Certificate:
    Data:
        Version: 3 (0x2)
        Serial Number: 8194 (0x2002)
        Signature Algorithm: ecdsa-with-SHA256
        Issuer: C = BR, O = Aurora Tech, CN = Aurora Tech Root CA
        Validity
            Not Before: Jan  1 00:00:00 2024 GMT
            Not After : Dec 31 23:59:59 2030 GMT
        Subject: C = BR, O = Aurora Tech, CN = Aurora Tech Intermediate CA
        Subject Public Key Info:
            Public Key Algorithm: id-ecPublicKey
                Public-Key: (256 bit)
                pub:
                    04:4f:3e:b6:51:79:88:b8:db:b2:ee:72:d2:2e:93:
                    3d:87:d5:17:70:2b:c4:59:ff:64:63:10:6c:fc:69:
                    68:9b:85:ea:a0:7f:ae:74:52:d6:d8:b3:e5:25:e0:
                    59:3d:cf:20:3d:84:0e:03:0e:88:a1:0b:a2:82:86:
                    15:91:08:5e:41
                ASN1 OID: prime256v1
                NIST CURVE: P-256
        X509v3 extensions:
            X509v3 Basic Constraints: critical
                CA:TRUE, pathlen:0
            X509v3 Key Usage: critical
                Certificate Sign, CRL Sign
            X509v3 Subject Key Identifier: 
                AF:43:0E:5B:02:F5:06:08:60:DE:FB:D2:D9:F5:1B:24:77:55:C5:59
            X509v3 Authority Key Identifier: 
                D7:9D:0A:CC:CF:75:77:6B:40:D9:95:23:54:33:7E:B0:0F:A8:E0:7E
    Signature Algorithm: ecdsa-with-SHA256
    Signature Value:
        30:44:02:20:10:02:0f:dd:20:03:68:2d:6f:b3:86:48:e0:cf:
        65:95:2e:8d:6d:cd:e8:19:74:8a:cc:0f:c9:13:e0:61:dc:6d:
        02:20:71:88:34:43:07:c4:f4:83:e1:cb:f5:a3:eb:a0:dd:ec:
        70:27:6d:cb:d0:46:32:28:c8:84:93:19:e2:b0:e8:c5
`,
        [C + 'loja.pem']: `
Certificate:
    Data:
        Version: 3 (0x2)
        Serial Number: 8195 (0x2003)
        Signature Algorithm: ecdsa-with-SHA256
        Issuer: C = BR, O = Aurora Tech, CN = Aurora Tech Intermediate CA
        Validity
            Not Before: Sep  1 00:00:00 2026 GMT
            Not After : Mar  1 23:59:59 2027 GMT
        Subject: C = BR, O = Aurora Tech, CN = loja.aurora-tech.com
        Subject Public Key Info:
            Public Key Algorithm: id-ecPublicKey
                Public-Key: (256 bit)
                pub:
                    04:6f:6f:4b:0d:78:48:55:10:09:2e:f7:af:b7:c8:
                    69:59:0f:91:1e:f9:c6:49:dd:93:5e:19:2c:90:1a:
                    23:6c:aa:06:66:c4:48:88:a9:45:23:ae:a5:d6:08:
                    ea:02:3f:5e:2d:8c:73:38:7e:87:c5:5e:2d:49:1e:
                    cb:18:db:11:1b
                ASN1 OID: prime256v1
                NIST CURVE: P-256
        X509v3 extensions:
            X509v3 Basic Constraints: critical
                CA:FALSE
            X509v3 Key Usage: critical
                Digital Signature
            X509v3 Extended Key Usage: 
                TLS Web Server Authentication
            X509v3 Subject Key Identifier: 
                2A:58:C5:E7:EC:A6:6A:6E:0D:5A:65:E7:97:DD:AF:35:43:F5:E5:F2
            X509v3 Authority Key Identifier: 
                AF:43:0E:5B:02:F5:06:08:60:DE:FB:D2:D9:F5:1B:24:77:55:C5:59
            X509v3 Subject Alternative Name: 
                DNS:loja.aurora-tech.com
    Signature Algorithm: ecdsa-with-SHA256
    Signature Value:
        30:45:02:21:00:b4:ec:cb:9b:c7:3b:2e:8d:06:dc:fd:2c:68:
        bb:f4:1b:0f:ae:62:e5:c5:ba:0d:77:49:c7:59:d8:f4:ac:eb:
        9d:02:20:47:3d:d1:38:c7:f7:b2:e3:b6:4c:3a:6d:76:a0:17:
        8c:b2:51:32:1c:85:9c:55:cf:a1:94:a9:31:e6:df:34:8e
`,
        [C + 'legado.pem']: `
Certificate:
    Data:
        Version: 3 (0x2)
        Serial Number: 8196 (0x2004)
        Signature Algorithm: ecdsa-with-SHA256
        Issuer: C = BR, O = Aurora Tech, CN = Aurora Tech Intermediate CA
        Validity
            Not Before: Jan 15 00:00:00 2026 GMT
            Not After : Jan 10 23:59:59 2027 GMT
        Subject: C = BR, O = Aurora Tech, CN = legado.aurora-tech.com
        Subject Public Key Info:
            Public Key Algorithm: id-ecPublicKey
                Public-Key: (256 bit)
                pub:
                    04:86:c6:26:73:60:df:41:28:4d:89:14:ae:33:7d:
                    16:df:30:92:8e:67:ea:ab:dc:e6:15:bd:f2:5e:8f:
                    70:69:e3:28:20:7c:7d:bf:10:95:0c:ce:06:27:25:
                    f5:a9:54:43:c3:1e:c9:d9:c9:a3:a1:1c:bd:9f:09:
                    91:72:04:e2:60
                ASN1 OID: prime256v1
                NIST CURVE: P-256
        X509v3 extensions:
            X509v3 Basic Constraints: critical
                CA:FALSE
            X509v3 Key Usage: critical
                Digital Signature
            X509v3 Extended Key Usage: 
                TLS Web Server Authentication
            X509v3 Subject Key Identifier: 
                EB:88:7D:FC:F3:F3:F8:82:68:AC:98:A0:DE:BE:46:F7:A1:F6:EC:70
            X509v3 Authority Key Identifier: 
                AF:43:0E:5B:02:F5:06:08:60:DE:FB:D2:D9:F5:1B:24:77:55:C5:59
            X509v3 Subject Alternative Name: 
                DNS:legado.aurora-tech.com
    Signature Algorithm: ecdsa-with-SHA256
    Signature Value:
        30:44:02:20:67:ad:c8:52:6f:14:58:0e:fd:69:bf:25:e7:10:
        58:27:3a:01:e4:f5:04:b1:e2:00:5d:e8:42:ca:8b:57:f6:37:
        02:20:73:b9:6c:76:59:ab:11:9c:6a:1d:e9:51:75:45:96:81:
        2a:97:4a:07:82:80:ca:ab:82:47:78:cb:ec:21:b8:bd
`,
        [C + 'api-interna.pem']: `
Certificate:
    Data:
        Version: 3 (0x2)
        Serial Number: 8197 (0x2005)
        Signature Algorithm: ecdsa-with-SHA256
        Issuer: C = BR, O = Aurora Tech, CN = Aurora Tech Intermediate CA
        Validity
            Not Before: Nov 20 00:00:00 2025 GMT
            Not After : Nov 20 23:59:59 2026 GMT
        Subject: C = BR, O = Aurora Tech, CN = api-interna.aurora-tech.com
        Subject Public Key Info:
            Public Key Algorithm: id-ecPublicKey
                Public-Key: (256 bit)
                pub:
                    04:25:fd:7d:d7:b5:a8:e6:07:22:53:cd:e4:00:01:
                    5f:16:5b:e6:ae:70:a5:a9:35:9f:50:aa:29:91:b5:
                    a2:dc:d5:cf:dc:5e:2a:78:4e:33:eb:d4:4b:22:29:
                    f3:97:c4:ed:3a:d4:a6:61:c0:e7:d3:e2:6f:93:bd:
                    43:e8:24:89:bb
                ASN1 OID: prime256v1
                NIST CURVE: P-256
        X509v3 extensions:
            X509v3 Basic Constraints: critical
                CA:FALSE
            X509v3 Key Usage: critical
                Digital Signature
            X509v3 Extended Key Usage: 
                TLS Web Server Authentication
            X509v3 Subject Key Identifier: 
                26:6F:B9:F4:27:37:36:74:59:9E:ED:4F:9C:37:A4:C3:1A:F5:F1:7A
            X509v3 Authority Key Identifier: 
                AF:43:0E:5B:02:F5:06:08:60:DE:FB:D2:D9:F5:1B:24:77:55:C5:59
            X509v3 Subject Alternative Name: 
                DNS:api-interna.aurora-tech.com
    Signature Algorithm: ecdsa-with-SHA256
    Signature Value:
        30:44:02:20:2a:2b:ff:f1:ec:0e:f4:21:7e:21:f3:dc:3e:b1:
        4a:ec:65:2c:de:fa:26:de:ee:64:c3:a1:65:18:ab:6a:1b:c3:
        02:20:7a:f9:da:25:b8:e5:f9:9e:cd:b8:23:0b:a0:1b:e1:f1:
        6e:dc:fd:ba:ce:69:7b:e6:ea:b2:be:63:0a:ed:1d:4e
`
      },
      caps: {
        '/home/ana/revisao/capturas/tls-servicos.pcap': {
          t0: 1796299210, seed: 'revisao-tls', h: H,
          p: [
            { t: 0, s: A, d: L, f: 'S' },
            { t: 0.000610, s: L, d: A, f: 'SA' },
            { t: 0.000652, s: A, d: L, f: 'A' },
            { t: 0.001104, s: A, d: L, f: 'PA', tls: [{ ch: 'loja.aurora-tech.com' }] },
            { t: 0.002871, s: L, d: A, f: 'PA', tls: [{ sh: 13 }, { ccs: 1 }, { app: 1180 }] },
            { t: 0.003020, s: A, d: L, f: 'PA', tls: [{ ccs: 1 }, { app: 53 }] },
            { t: 0.003214, s: A, d: L, f: 'PA', tls: [{ app: 402 }] },
            { t: 0.009377, s: L, d: A, f: 'PA', tls: [{ app: 1310 }] },
            { t: 0.009420, s: A, d: L, f: 'A' },
            { t: 2.410055, s: B, d: G, f: 'S' },
            { t: 2.410702, s: G, d: B, f: 'SA' },
            { t: 2.410749, s: B, d: G, f: 'A' },
            { t: 2.411230, s: B, d: G, f: 'PA', tls: [{ ch: 'legado.aurora-tech.com' }] },
            { t: 2.411866, s: G, d: B, f: 'A' },
            { t: 2.414502, s: G, d: B, f: 'PA', tls: [{ sh: 12 }, { cert: [C + 'legado.pem', C + 'aurora-intermediaria.pem'] }, { ske: 1 }, { shd: 1 }] },
            { t: 2.414550, s: B, d: G, f: 'A' },
            { t: 2.416118, s: B, d: G, f: 'PA', tls: [{ cke: 1 }, { ccs: 1 }, { enc: 1 }] },
            { t: 2.417340, s: G, d: B, f: 'PA', tls: [{ ccs: 1 }, { enc: 1 }] },
            { t: 2.417702, s: B, d: G, f: 'PA', tls: [{ app: 377 }] },
            { t: 2.425183, s: G, d: B, f: 'PA', tls: [{ app: 1066 }] },
            { t: 2.425229, s: B, d: G, f: 'A' }
          ]
        }
      }
    },
    tasks: [
      { t: 'O ambiente', sol: 'cat ~/revisao/LEIA-ME.txt',
        d: 'Uma revisão de arquitetura começa pelo desenho: quais zonas existem, o que mora em cada uma e qual é a regra combinada entre elas. Leia: <code>cat ~/revisao/LEIA-ME.txt</code>. Guarde a regra principal: a zona de Dados nunca recebe conexões da Internet nem dos computadores dos usuários. Separar a rede em zonas é a <b>segmentação</b>: se uma zona cair, o invasor não chega direto ao resto.',
        hint: 'cat ~/revisao/LEIA-ME.txt',
        ok: c => c.ok && /^(cat|less)\b.*LEIA-ME\.txt$/.test(c.line) },
      { t: 'As regras do firewall', sol: "grep -v '^#' ~/revisao/firewall/regras.conf",
        d: 'Arquivos de configuração costumam ter muitos comentários. Mostre só as regras, escondendo as linhas que começam com <code>#</code>: <code>grep -v \'^#\' ~/revisao/firewall/regras.conf</code>. O <code>-v</code> inverte o grep (mostra o que <b>não</b> casa) e o <code>^</code> quer dizer “começo da linha”. A última regra, que nega todo o resto, é a <b>negação padrão</b>: tudo o que não foi liberado de propósito fica bloqueado.',
        hint: "grep -v '^#' ~/revisao/firewall/regras.conf",
        ok: c => c.ok && /^grep\b.*-\w*v/.test(c.line) && /regras\.conf/.test(c.line) && /999/.test(c.out) && !/^#/m.test(c.out) },
      { t: 'O que a Internet alcança', sol: `awk '$3 == "any"' ~/revisao/firewall/regras.conf`,
        d: 'Na 3ª coluna está a origem. Liste as regras que aceitam <b>qualquer</b> origem, ou seja, a Internet inteira: <code>awk \'$3 == "any"\' ~/revisao/firewall/regras.conf</code>. Para cada uma, pergunte: o destino está numa zona que deveria ser pública? Compare os destinos com o mapa de zonas do LEIA-ME.',
        hint: `awk '$3 == "any"' ~/revisao/firewall/regras.conf`,
        ok: c => c.ok && /^(awk|grep)\b/.test(c.line) && /any/.test(c.line) && /^50\s/m.test(c.out) && !/^30\s/m.test(c.out) },
      { t: 'A regra que quebra a segmentação', sol: 'submit CV{50}', flag: true, ans: true,
        d: 'Qual regra deixa a Internet falar direto com a zona de Dados? Responda com o id: <code>submit CV{id}</code>. Repare no comentário: uma regra “temporária” de 2024 que ninguém removeu. Regras esquecidas são um achado clássico; por isso toda regra deve ter dono, motivo e data de validade, e o conjunto todo deve passar por <b>revisão periódica</b>.',
        hint: 'É a regra cujo destino é 10.30.3.30 e a origem é any.',
        ok: c => norm(c.flag) === '50' },
      { t: 'O princípio que a regra 60 fere', sol: 'submit CV{menor-privilegio}', flag: true, ans: true,
        d: 'A regra 60 libera o SSH de <b>todos</b> os computadores dos funcionários direto no banco, quando só alguns administradores precisam disso, e deveriam passar pelo bastion. Que princípio diz que cada pessoa ou sistema deve ter só o acesso de que precisa para o seu trabalho? Responda <code>submit CV{nome-do-principio}</code>, com hífen no lugar do espaço.',
        hint: 'Menor ... (em inglês, least privilege).',
        ok: c => /^(principio-do-)?(menor-privilegio|privilegio-minimo|least-privilege)$/.test(norm(c.flag)) },
      { t: 'Ler um certificado', sol: 'openssl x509 -in ~/revisao/certs/loja.pem -noout -subject -issuer -dates',
        d: 'Agora os certificados dos serviços. Leia os campos principais do certificado da loja: <code>openssl x509 -in ~/revisao/certs/loja.pem -noout -subject -issuer -dates</code>. O <code>subject</code> diz para quem o certificado foi emitido, o <code>issuer</code> diz quem o assinou e <code>notBefore</code> e <code>notAfter</code> marcam a validade, em GMT. O <code>-noout</code> só evita repetir o certificado inteiro na tela. Repare no emissor: a CA interna da Aurora Tech. Ela serve para quem acessa a loja de dentro da empresa, como você, porque a raiz dela está instalada nos computadores da empresa; o endereço público 203.0.113.10, que os clientes usam, precisa apresentar um certificado de uma CA pública, em que os navegadores de qualquer pessoa confiam.',
        hint: 'openssl x509 -in ~/revisao/certs/loja.pem -noout -subject -issuer -dates',
        ok: c => c.ok && /^openssl x509\b/.test(c.line) && /loja\.pem/.test(c.line) && /notAfter=/.test(c.out) },
      { t: 'Conferir a cadeia de todos', sol: 'openssl verify -CAfile ~/revisao/certs/aurora-raiz.pem -untrusted ~/revisao/certs/aurora-intermediaria.pem ~/revisao/certs/loja.pem ~/revisao/certs/legado.pem ~/revisao/certs/api-interna.pem',
        d: 'O <code>openssl verify</code> monta a cadeia de cada certificado até uma raiz confiável e confere assinaturas e datas. Verifique os três certificados de servidor de uma vez: <code>openssl verify -CAfile ~/revisao/certs/aurora-raiz.pem -untrusted ~/revisao/certs/aurora-intermediaria.pem ~/revisao/certs/loja.pem ~/revisao/certs/legado.pem ~/revisao/certs/api-interna.pem</code>. O <code>-CAfile</code> é a raiz em que você confia e o <code>-untrusted</code> é a intermediária, que liga a raiz aos servidores. Os que estão certos aparecem com <code>OK</code>.',
        hint: 'openssl verify -CAfile ~/revisao/certs/aurora-raiz.pem -untrusted ~/revisao/certs/aurora-intermediaria.pem ~/revisao/certs/*.pem também serve',
        ok: c => /^openssl verify\b/.test(c.line) && /api-interna\.pem: verification failed/.test(c.err) && /expired/.test(c.err) },
      { t: 'O certificado vencido', sol: 'submit CV{api-interna.aurora-tech.com}', flag: true, ans: true,
        d: 'Qual servidor está com o certificado vencido? Responda com o nome que aparece no CN: <code>submit CV{nome}</code>. Certificado vencido quebra integrações e, pior, acostuma as pessoas a clicar em “continuar mesmo assim” nos alertas. A correção é <b>inventário e monitoramento</b> de validade. O legado também merece atenção: <code>openssl x509 -in ~/revisao/certs/legado.pem -noout -checkend 5184000</code> avisa que ele vence nos próximos 60 dias.',
        hint: 'É o certificado que deu “certificate has expired”; o nome está na linha acima do erro.',
        ok: c => norm(c.flag) === 'api-interna.aurora-tech.com' },
      { t: 'TLS 1.2 ou TLS 1.3?', sol: "tshark -r ~/revisao/capturas/tls-servicos.pcap -Y 'tls.handshake.type == 2'",
        d: 'Numa captura feita no seu computador, você acessou a loja e o sistema legado de RH. A versão do TLS é escolhida pelo servidor no <b>Server Hello</b> (tipo 2 do handshake). Mostre só esses pacotes: <code>tshark -r ~/revisao/capturas/tls-servicos.pcap -Y \'tls.handshake.type == 2\'</code>. A coluna do protocolo diz a versão (é a do Server Hello que vale: o Client Hello sempre aparece como <code>TLSv1</code>, a versão de compatibilidade da camada de registro). Repare também no que vem junto: no TLS 1.2 o <b>Certificate</b> passa às claras; no 1.3, depois do Server Hello, todo o resto já vai cifrado.',
        hint: "tshark -r ~/revisao/capturas/tls-servicos.pcap -Y 'tls.handshake.type == 2'",
        ok: c => c.ok && /^tshark\b/.test(c.line) && /tls-servicos\.pcap/.test(c.line) && /TLSv1\.2/.test(c.out) && /TLSv1\.3/.test(c.out) },
      { t: 'Quem ainda usa TLS 1.2', sol: 'submit CV{10.30.2.40}', flag: true, ans: true,
        d: 'Qual servidor respondeu com TLS 1.2? Responda com o IP: <code>submit CV{IP}</code>. TLS 1.2 ainda é aceitável quando usa troca de chaves ECDHE e cifras AEAD, como AES-GCM; dá para conferir a suíte escolhida com <code>-T fields -e ip.src -e tls.handshake.ciphersuite</code>: o legado escolheu <code>0xc02b</code>, que é TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, uma suíte forte. Já TLS 1.0 e 1.1 estão proibidos. O TLS 1.3 é o alvo porque retira de vez as opções fracas e cifra o certificado.',
        hint: 'É a linha marcada TLSv1.2.',
        ok: c => norm(c.flag) === '10.30.2.40' },
      { t: 'O inventário de dados', sol: 'cat ~/revisao/dados/inventario.csv',
        d: 'Proteger bem exige saber o que se guarda. Leia o inventário: <code>cat ~/revisao/dados/inventario.csv</code>, e depois a política: <code>cat ~/revisao/dados/politica-classificacao.txt</code>. A <b>classificação</b> diz quanto cada dado vale e, por consequência, quais controles ele exige. A <b>LGPD</b> separa o <b>dado pessoal</b> (identifica uma pessoa, como nome e CPF) do <b>dado pessoal sensível</b> (como saúde e biometria), que pede ainda mais cuidado.',
        hint: 'cat ~/revisao/dados/inventario.csv',
        ok: c => c.ok && /^(cat|less)\b.*inventario\.csv$/.test(c.line) },
      { t: 'O dado pessoal sensível', sol: 'submit CV{atestados-medicos}', flag: true, ans: true,
        d: 'Qual conjunto do inventário tem <b>dado pessoal sensível</b>, segundo a LGPD? Responda com o nome do conjunto, como está na primeira coluna: <code>submit CV{conjunto}</code>. Ele está classificado como interno, mas pela política deveria ser <b>restrito</b>: criptografia, acesso nominal e registro de todo acesso.',
        hint: 'Dados de saúde são sensíveis pela LGPD.',
        ok: c => norm(c.flag) === 'atestados-medicos' },
      { t: 'Reclassificar o cadastro', sol: 'submit CV{confidencial}', flag: true, ans: true,
        d: 'O <code>cadastro-clientes</code> tem nome, CPF, e-mail, endereço e telefone, todos dados pessoais, mas está como interno. Qual é a classificação correta pela política? Responda <code>submit CV{nivel}</code>, sem acento.',
        hint: 'A política diz em que nível ficam os dados pessoais (não sensíveis).',
        ok: c => norm(c.flag) === 'confidencial' },
      { t: 'Priorizar os riscos', sol: "sort -t';' -k5 -rn ~/revisao/riscos/riscos.csv",
        d: 'Os achados viraram uma lista de riscos, com probabilidade e impacto de 1 a 5 e a pontuação, que é probabilidade vezes impacto. Ordene do maior para o menor: <code>sort -t\';\' -k5 -rn ~/revisao/riscos/riscos.csv</code>. O <code>-t\';\'</code> diz que o separador é o ponto e vírgula, <code>-k5</code> usa a 5ª coluna, <code>-n</code> compara como número e <code>-r</code> põe o maior primeiro.',
        hint: "sort -t';' -k5 -rn ~/revisao/riscos/riscos.csv",
        ok: c => c.ok && /^sort\b/.test(c.line) && /-k\s*5/.test(c.line) && /riscos\.csv/.test(c.line) && /^R2;/.test(c.out) },
      { t: 'Quando o controle ideal não dá', sol: 'submit CV{compensatorio}', flag: true, ans: true,
        d: 'O risco R3 tem um pedido de exceção: <code>cat ~/revisao/riscos/excecao-legado.txt</code>. O controle ideal (TLS 1.3) só fica pronto em março de 2027. Até lá, a TI propõe restringir quem alcança o sistema, aceitar só suítes fortes e monitorar no SIEM. Um controle que entra no lugar do ideal e reduz o risco a um nível aceitável, por um prazo e com um responsável, é um controle de que tipo? Responda <code>submit CV{tipo}</code>, sem acento.',
        hint: 'Ele compensa a falta do controle principal.',
        ok: c => /^compensa(torio|tory)$/.test(norm(c.flag)) },
      { t: 'Enviar a flag', sol: 'submit CV{R2}', flag: true,
        d: 'Para fechar o relatório da revisão, qual risco deve ser tratado primeiro? Envie o id: <code>submit CV{id}</code>. A correção dele é simples e rápida: apagar a regra 50 do firewall.',
        hint: 'É o primeiro da lista ordenada.',
        ok: c => /^CV\{r2\}$/i.test(c.flag) }
    ],
    end: 'Você revisou um ambiente inteiro e entregou uma lista de riscos priorizada. Competências demonstradas:' +
      '<br>• <b>Segmentação e firewall:</b> leu regras em ordem, achou a regra esquecida que abria o banco para a Internet e entendeu a negação padrão.' +
      '<br>• <b>Menor privilégio:</b> apontou o acesso amplo demais dos computadores dos usuários ao banco e o caminho certo pelo bastion.' +
      '<br>• <b>Certificados e PKI:</b> leu campos com <code>openssl x509</code>, conferiu a cadeia com <code>openssl verify</code> e achou o certificado vencido.' +
      '<br>• <b>TLS:</b> diferenciou TLS 1.2 e 1.3 na captura e explicou quando o 1.2 ainda é aceitável.' +
      '<br>• <b>Classificação de dados e LGPD:</b> separou dado pessoal de dado pessoal sensível e corrigiu a classificação de dois conjuntos.' +
      '<br>• <b>Gestão de riscos:</b> priorizou por probabilidade e impacto e reconheceu um controle compensatório com prazo e responsável.' +
      '<br><br>O relatório da revisão recomenda, em ordem: remover a regra 50; trocar a regra 60 pelo acesso via bastion; renovar o certificado da API e automatizar a renovação de todos; reclassificar e criptografar os atestados médicos e o cadastro de clientes; e aprovar a exceção do legado com os controles compensatórios até março de 2027.'
  });
})();
