/* Cyber Visual — data/labs/net-handshakes.js
   Redes e captura de tráfego, lab 2: handshake TCP (SYN, SYN-ACK, ACK), handshake TLS 1.2 x TLS 1.3 e
   a cadeia de certificados (folha → intermediária → raiz), na captura e com openssl.
   Os certificados são reais (ECDSA P-256), gerados uma vez com openssl para uma CA fictícia da Aurora Tech;
   cfg.x509 guarda a saída de "openssl x509 -noout -text" de cada um (o simulador lê dali).
   Formato dos labs: ver data/labs/terminal.js. */
(function () {
  const norm = s => String(s || '').normalize('NFD').replace(/[̀-ͯ]/g, '').toLowerCase().replace(/^cv\{|\}$/g, '').trim();
  const H = {
    ana: ['10.20.0.15', '0a:16:3e:a0:00:15', 'nb-ana.aurora-tech.com'],
    gw: ['10.20.0.1', '0a:16:3e:a0:00:01', 'gw.aurora-tech.com'],
    erp: ['198.51.100.20', '0a:16:3e:a0:00:01', 'erp.aurora-tech.com', 55],
    portal: ['203.0.113.10', '0a:16:3e:a0:00:01', 'portal.aurora-tech.com', 54]
  };
  const D = '/home/ana/certs/';
  const C = 'ana:52914', S = 'erp:443', T = 'ana:52950', W = 'portal:443';
  window.LABS = window.LABS || [];
  window.LABS.push({
    id: 'net-handshakes', mod: 'net', n: 2, ic: 'hands',
    title: 'Handshakes TCP e TLS e a cadeia de certificados',
    lede: 'O ERP da Aurora Tech ainda usa TLS 1.2; o portal já usa TLS 1.3. Compare os dois apertos de mão na captura, ache o certificado do servidor no meio dos pacotes e confira a cadeia de confiança com openssl.',
    min: 25, lvl: 'Intermediário',
    cmds: ['tcpdump -nn -r', '-c 3', 'tshark -r', "-Y 'tls.handshake'", "-Y 'tls.handshake.type == 11' -V", 'openssl x509 -in', '-noout -subject -issuer -dates', 'openssl verify', 'submit'],
    cfg: {
      user: 'ana', host: 'nb-ana', sudo: false, now: 1796301000,
      users: { ana: { uid: 1000, groups: ['ana'], home: '/home/ana' } },
      dirs: { '/home/ana/capturas': { owner: 'ana' }, '/home/ana/certs': { owner: 'ana' } },
      files: {
        '/home/ana/certs/LEIA-ME.txt': `
Certificados salvos para estudo (todos públicos: um certificado não tem nada secreto;
a chave privada, essa sim, fica só no servidor).

  erp-folha.pem              certificado do servidor erp.aurora-tech.com (a "folha")
  aurora-intermediaria.pem   CA intermediária da Aurora Tech, que assina os servidores
  aurora-raiz.pem            CA raiz da Aurora Tech, instalada nos computadores da empresa
  wiki-antigo.pem            certificado do wiki antigo (alguém reclamou de aviso no navegador)
`,
        [D + 'erp-folha.pem']: `
-----BEGIN CERTIFICATE-----
MIICMzCCAdmgAwIBAgICEAIwCgYIKoZIzj0EAwIwSTELMAkGA1UEBhMCQlIxFDAS
BgNVBAoMC0F1cm9yYSBUZWNoMSQwIgYDVQQDDBtBdXJvcmEgVGVjaCBJbnRlcm1l
ZGlhdGUgQ0EwHhcNMjYwOTAxMDAwMDAwWhcNMjcwMzAxMjM1OTU5WjBjMQswCQYD
VQQGEwJCUjEUMBIGA1UECgwLQXVyb3JhIFRlY2gxIDAeBgNVBAsMF0NWe2NhZGVp
YS1kZS1jb25maWFuY2F9MRwwGgYDVQQDDBNlcnAuYXVyb3JhLXRlY2guY29tMFkw
EwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEPiJQIUJ6X5FWTPvNwyyS6SpY08/eJ7MY
NdTNm8oAQUL1IWEhUSLBNEy4/WliQKE+eKh50ZPlbJ5ilgGMQbZpYqOBljCBkzAM
BgNVHRMBAf8EAjAAMA4GA1UdDwEB/wQEAwIHgDATBgNVHSUEDDAKBggrBgEFBQcD
ATAdBgNVHQ4EFgQUCxa1um1+2A1TtvN+/1CRh/HDx5QwHwYDVR0jBBgwFoAUfDYS
lQVgRZa8Scit3S3nDf9NZgIwHgYDVR0RBBcwFYITZXJwLmF1cm9yYS10ZWNoLmNv
bTAKBggqhkjOPQQDAgNIADBFAiAzDk6vOOux6nkChd7tbmJrQvIr5aVtgoZJMB8J
tYgiHwIhAM22b6fJskPWRlNIH84pp2JSOIK3A2MElCXjNpjTMbnW
-----END CERTIFICATE-----
`,
        [D + 'aurora-intermediaria.pem']: `
-----BEGIN CERTIFICATE-----
MIIB4DCCAYagAwIBAgICEAEwCgYIKoZIzj0EAwIwQTELMAkGA1UEBhMCQlIxFDAS
BgNVBAoMC0F1cm9yYSBUZWNoMRwwGgYDVQQDDBNBdXJvcmEgVGVjaCBSb290IENB
MB4XDTI0MDEwMTAwMDAwMFoXDTMwMTIzMTIzNTk1OVowSTELMAkGA1UEBhMCQlIx
FDASBgNVBAoMC0F1cm9yYSBUZWNoMSQwIgYDVQQDDBtBdXJvcmEgVGVjaCBJbnRl
cm1lZGlhdGUgQ0EwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAASAvBOFM/8DWdZH
VPHxKRTlPHqjscSkOZgor1O+FwsNY/ivWMpgrwehlGFpR7liNff0h4OxikCvnZvf
NwFPCb2wo2YwZDASBgNVHRMBAf8ECDAGAQH/AgEAMA4GA1UdDwEB/wQEAwIBBjAd
BgNVHQ4EFgQUfDYSlQVgRZa8Scit3S3nDf9NZgIwHwYDVR0jBBgwFoAU/e5MaaTl
VhmhvGfxl0MWAjdF/BcwCgYIKoZIzj0EAwIDSAAwRQIgSHLXBor2cCFRjVw2VDX6
Ku5mSdIsoOCe2fuPNT2F3wsCIQC48S3+UQn+elR1BdOIo04GdvAaFvpEuWbtKavK
qpf9MA==
-----END CERTIFICATE-----
`,
        [D + 'aurora-raiz.pem']: `
-----BEGIN CERTIFICATE-----
MIIBszCCAVqgAwIBAgICEAAwCgYIKoZIzj0EAwIwQTELMAkGA1UEBhMCQlIxFDAS
BgNVBAoMC0F1cm9yYSBUZWNoMRwwGgYDVQQDDBNBdXJvcmEgVGVjaCBSb290IENB
MB4XDTIwMDEwMTAwMDAwMFoXDTQwMTIzMTIzNTk1OVowQTELMAkGA1UEBhMCQlIx
FDASBgNVBAoMC0F1cm9yYSBUZWNoMRwwGgYDVQQDDBNBdXJvcmEgVGVjaCBSb290
IENBMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE9S/sq06lIeZYQ8k/5Q9Tz0PW
tov0YmwKz2UQ7Q5ZBFRuE7Zo4FHqDBG5RTd5GVi0F04kfcRcyrqQ0TFNz6EV56NC
MEAwDwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8BAf8EBAMCAQYwHQYDVR0OBBYEFP3u
TGmk5VYZobxn8ZdDFgI3RfwXMAoGCCqGSM49BAMCA0cAMEQCIEDNc/HzDAVNaCeP
wyORcs78go4Ybaoxuw3k/DnbWn9jAiAVaY5ePzkmPSul8K4Y0kTPGMv1GcpmkZ/v
6ISS9ByjuA==
-----END CERTIFICATE-----
`,
        [D + 'wiki-antigo.pem']: `
-----BEGIN CERTIFICATE-----
MIICEjCCAbmgAwIBAgICEAMwCgYIKoZIzj0EAwIwSTELMAkGA1UEBhMCQlIxFDAS
BgNVBAoMC0F1cm9yYSBUZWNoMSQwIgYDVQQDDBtBdXJvcmEgVGVjaCBJbnRlcm1l
ZGlhdGUgQ0EwHhcNMjUxMTAxMDAwMDAwWhcNMjYxMTMwMjM1OTU5WjBCMQswCQYD
VQQGEwJCUjEUMBIGA1UECgwLQXVyb3JhIFRlY2gxHTAbBgNVBAMMFHdpa2kuYXVy
b3JhLXRlY2guY29tMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEn7mXnHlcAbZH
XHGenthHbgPLToNfA2ZcC/0abq5RwEXbJsnj+R0iSaVkTZTfYjENv44ZD394xkHD
J6OTackJ1KOBlzCBlDAMBgNVHRMBAf8EAjAAMA4GA1UdDwEB/wQEAwIHgDATBgNV
HSUEDDAKBggrBgEFBQcDATAdBgNVHQ4EFgQUXeXWvcR3mJe+CateVY82lUgpIWow
HwYDVR0jBBgwFoAUfDYSlQVgRZa8Scit3S3nDf9NZgIwHwYDVR0RBBgwFoIUd2lr
aS5hdXJvcmEtdGVjaC5jb20wCgYIKoZIzj0EAwIDRwAwRAIgavZRBqHpi3lgQ8kJ
3O3PNdwf+YCEljcqTSeQrTACtGICIEajsUv4wKrxhJ8ZXVMFdeWJv5ii/VwGk41g
ZR2WO5cv
-----END CERTIFICATE-----
`
      },
      x509: {
        [D + 'erp-folha.pem']: `
Certificate:
    Data:
        Version: 3 (0x2)
        Serial Number: 4098 (0x1002)
        Signature Algorithm: ecdsa-with-SHA256
        Issuer: C = BR, O = Aurora Tech, CN = Aurora Tech Intermediate CA
        Validity
            Not Before: Sep  1 00:00:00 2026 GMT
            Not After : Mar  1 23:59:59 2027 GMT
        Subject: C = BR, O = Aurora Tech, OU = CV{cadeia-de-confianca}, CN = erp.aurora-tech.com
        Subject Public Key Info:
            Public Key Algorithm: id-ecPublicKey
                Public-Key: (256 bit)
                pub:
                    04:3e:22:50:21:42:7a:5f:91:56:4c:fb:cd:c3:2c:
                    92:e9:2a:58:d3:cf:de:27:b3:18:35:d4:cd:9b:ca:
                    00:41:42:f5:21:61:21:51:22:c1:34:4c:b8:fd:69:
                    62:40:a1:3e:78:a8:79:d1:93:e5:6c:9e:62:96:01:
                    8c:41:b6:69:62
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
                0B:16:B5:BA:6D:7E:D8:0D:53:B6:F3:7E:FF:50:91:87:F1:C3:C7:94
            X509v3 Authority Key Identifier: 
                7C:36:12:95:05:60:45:96:BC:49:C8:AD:DD:2D:E7:0D:FF:4D:66:02
            X509v3 Subject Alternative Name: 
                DNS:erp.aurora-tech.com
    Signature Algorithm: ecdsa-with-SHA256
    Signature Value:
        30:45:02:20:33:0e:4e:af:38:eb:b1:ea:79:02:85:de:ed:6e:
        62:6b:42:f2:2b:e5:a5:6d:82:86:49:30:1f:09:b5:88:22:1f:
        02:21:00:cd:b6:6f:a7:c9:b2:43:d6:46:53:48:1f:ce:29:a7:
        62:52:38:82:b7:03:63:04:94:25:e3:36:98:d3:31:b9:d6
`,
        [D + 'aurora-intermediaria.pem']: `
Certificate:
    Data:
        Version: 3 (0x2)
        Serial Number: 4097 (0x1001)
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
                    04:80:bc:13:85:33:ff:03:59:d6:47:54:f1:f1:29:
                    14:e5:3c:7a:a3:b1:c4:a4:39:98:28:af:53:be:17:
                    0b:0d:63:f8:af:58:ca:60:af:07:a1:94:61:69:47:
                    b9:62:35:f7:f4:87:83:b1:8a:40:af:9d:9b:df:37:
                    01:4f:09:bd:b0
                ASN1 OID: prime256v1
                NIST CURVE: P-256
        X509v3 extensions:
            X509v3 Basic Constraints: critical
                CA:TRUE, pathlen:0
            X509v3 Key Usage: critical
                Certificate Sign, CRL Sign
            X509v3 Subject Key Identifier: 
                7C:36:12:95:05:60:45:96:BC:49:C8:AD:DD:2D:E7:0D:FF:4D:66:02
            X509v3 Authority Key Identifier: 
                FD:EE:4C:69:A4:E5:56:19:A1:BC:67:F1:97:43:16:02:37:45:FC:17
    Signature Algorithm: ecdsa-with-SHA256
    Signature Value:
        30:45:02:20:48:72:d7:06:8a:f6:70:21:51:8d:5c:36:54:35:
        fa:2a:ee:66:49:d2:2c:a0:e0:9e:d9:fb:8f:35:3d:85:df:0b:
        02:21:00:b8:f1:2d:fe:51:09:fe:7a:54:75:05:d3:88:a3:4e:
        06:76:f0:1a:16:fa:44:b9:66:ed:29:ab:ca:aa:97:fd:30
`,
        [D + 'aurora-raiz.pem']: `
Certificate:
    Data:
        Version: 3 (0x2)
        Serial Number: 4096 (0x1000)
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
                    04:f5:2f:ec:ab:4e:a5:21:e6:58:43:c9:3f:e5:0f:
                    53:cf:43:d6:b6:8b:f4:62:6c:0a:cf:65:10:ed:0e:
                    59:04:54:6e:13:b6:68:e0:51:ea:0c:11:b9:45:37:
                    79:19:58:b4:17:4e:24:7d:c4:5c:ca:ba:90:d1:31:
                    4d:cf:a1:15:e7
                ASN1 OID: prime256v1
                NIST CURVE: P-256
        X509v3 extensions:
            X509v3 Basic Constraints: critical
                CA:TRUE
            X509v3 Key Usage: critical
                Certificate Sign, CRL Sign
            X509v3 Subject Key Identifier: 
                FD:EE:4C:69:A4:E5:56:19:A1:BC:67:F1:97:43:16:02:37:45:FC:17
    Signature Algorithm: ecdsa-with-SHA256
    Signature Value:
        30:44:02:20:40:cd:73:f1:f3:0c:05:4d:68:27:8f:c3:23:91:
        72:ce:fc:82:8e:18:6d:aa:31:bb:0d:e4:fc:39:db:5a:7f:63:
        02:20:15:69:8e:5e:3f:39:26:3d:2b:a5:f0:ae:18:d2:44:cf:
        18:cb:f5:19:ca:66:91:9f:ef:e8:84:92:f4:1c:a3:b8
`,
        [D + 'wiki-antigo.pem']: `
Certificate:
    Data:
        Version: 3 (0x2)
        Serial Number: 4099 (0x1003)
        Signature Algorithm: ecdsa-with-SHA256
        Issuer: C = BR, O = Aurora Tech, CN = Aurora Tech Intermediate CA
        Validity
            Not Before: Nov  1 00:00:00 2025 GMT
            Not After : Nov 30 23:59:59 2026 GMT
        Subject: C = BR, O = Aurora Tech, CN = wiki.aurora-tech.com
        Subject Public Key Info:
            Public Key Algorithm: id-ecPublicKey
                Public-Key: (256 bit)
                pub:
                    04:9f:b9:97:9c:79:5c:01:b6:47:5c:71:9e:9e:d8:
                    47:6e:03:cb:4e:83:5f:03:66:5c:0b:fd:1a:6e:ae:
                    51:c0:45:db:26:c9:e3:f9:1d:22:49:a5:64:4d:94:
                    df:62:31:0d:bf:8e:19:0f:7f:78:c6:41:c3:27:a3:
                    93:69:c9:09:d4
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
                5D:E5:D6:BD:C4:77:98:97:BE:09:AB:5E:55:8F:36:95:48:29:21:6A
            X509v3 Authority Key Identifier: 
                7C:36:12:95:05:60:45:96:BC:49:C8:AD:DD:2D:E7:0D:FF:4D:66:02
            X509v3 Subject Alternative Name: 
                DNS:wiki.aurora-tech.com
    Signature Algorithm: ecdsa-with-SHA256
    Signature Value:
        30:44:02:20:6a:f6:51:06:a1:e9:8b:79:60:43:c9:09:dc:ed:
        cf:35:dc:1f:f9:80:84:96:37:2a:4d:27:90:ad:30:02:b4:62:
        02:20:46:a3:b1:4b:f8:c0:aa:f1:84:9f:19:5d:53:05:75:e5:
        89:bf:98:a2:fd:5c:06:93:8d:60:65:1d:96:3b:97:2f
`
      },
      caps: {
        '/home/ana/capturas/erp-tls12.pcap': {
          dl: 'erp-tls12', t0: 1796301612, seed: 'erp', h: H,
          p: [
            { t: 0, s: C, d: S, f: 'S' },
            { t: 0.017420, s: S, d: C, f: 'SA' },
            { t: 0.017466, s: C, d: S, f: 'A' },
            { t: 0.018230, s: C, d: S, f: 'PA', tls: [{ ch: 'erp.aurora-tech.com' }] },
            { t: 0.035811, s: S, d: C, f: 'A' },
            { t: 0.038904, s: S, d: C, f: 'PA', tls: [{ sh: 12 }, { cert: [D + 'erp-folha.pem', D + 'aurora-intermediaria.pem'] }, { ske: 1 }, { shd: 1 }] },
            { t: 0.038950, s: C, d: S, f: 'A' },
            { t: 0.041127, s: C, d: S, f: 'PA', tls: [{ cke: 1 }, { ccs: 1 }, { enc: 1 }] },
            { t: 0.059016, s: S, d: C, f: 'PA', tls: [{ ccs: 1 }, { enc: 1 }] },
            { t: 0.059580, s: C, d: S, f: 'PA', tls: [{ app: 388 }] },
            { t: 0.081245, s: S, d: C, f: 'PA', tls: [{ app: 917 }] },
            { t: 0.081290, s: C, d: S, f: 'A' },
            { t: 3.200118, s: C, d: S, f: 'FA' },
            { t: 3.217760, s: S, d: C, f: 'FA' },
            { t: 3.217801, s: C, d: S, f: 'A' }
          ]
        },
        '/home/ana/capturas/portal-tls13.pcap': {
          dl: 'portal-tls13', t0: 1796301640, seed: 'portal13', h: H,
          p: [
            { t: 0, s: T, d: W, f: 'S' },
            { t: 0.018730, s: W, d: T, f: 'SA' },
            { t: 0.018781, s: T, d: W, f: 'A' },
            { t: 0.019406, s: T, d: W, f: 'PA', tls: [{ ch: 'portal.aurora-tech.com' }] },
            { t: 0.037120, s: W, d: T, f: 'A' },
            { t: 0.039966, s: W, d: T, f: 'PA', tls: [{ sh: 13 }, { ccs: 1 }, { app: 1180 }] },
            { t: 0.040012, s: T, d: W, f: 'A' },
            { t: 0.041483, s: T, d: W, f: 'PA', tls: [{ ccs: 1 }, { app: 53 }] },
            { t: 0.041770, s: T, d: W, f: 'PA', tls: [{ app: 410 }] },
            { t: 0.066302, s: W, d: T, f: 'PA', tls: [{ app: 1296 }] },
            { t: 0.066350, s: T, d: W, f: 'A' }
          ]
        }
      }
    },
    tasks: [
      { t: 'O aperto de mão do TCP', sol: 'tcpdump -nn -r ~/capturas/erp-tls12.pcap -c 3',
        d: 'Antes de qualquer dado, o TCP abre a conexão em três passos (<b>three-way handshake</b>): o cliente manda <b>SYN</b> (“quero conversar, começo do número X”), o servidor responde <b>SYN-ACK</b> (“ok, o próximo que espero de você é o X + 1; eu começo do Y”) e o cliente confirma com <b>ACK</b>. No tcpdump as flags aparecem como <code>[S]</code>, <code>[S.]</code> e <code>[.]</code> (o ponto é o ACK). Veja os 3 primeiros pacotes da conexão com o ERP: <code>tcpdump -nn -r ~/capturas/erp-tls12.pcap -c 3</code>.',
        hint: 'tcpdump -nn -r ~/capturas/erp-tls12.pcap -c 3',
        ok: c => c.ok && /^tcpdump\b/.test(c.line) && /erp-tls12\.pcap/.test(c.line) && /Flags \[S\.\]/.test(c.out) },
      { t: 'O número que o SYN-ACK confirma', sol: 'submit CV{3250109125}', flag: true, ans: true,
        d: 'No <code>[S.]</code>, o servidor manda <code>ack</code> com um número: é o <code>seq</code> do SYN do cliente <b>mais 1</b> (o SYN “gasta” um número). Qual é o valor do <code>ack</code> no SYN-ACK? Responda <code>submit CV{número}</code>. Depois do aperto de mão, o tcpdump passa a mostrar números <b>relativos</b> (<code>seq 1</code>, <code>ack 1</code>), mais fáceis de ler; a opção <code>-S</code> mostra os absolutos.',
        hint: 'É o número depois de "ack" na linha com Flags [S.].',
        ok: c => norm(c.flag) === '3250109125' },
      { t: 'O handshake do TLS 1.2', sol: 'tshark -r ~/capturas/erp-tls12.pcap -Y tls.handshake',
        d: 'Com a conexão TCP aberta, começa o aperto de mão do <b>TLS</b>, que combina chaves e prova a identidade do servidor. O tcpdump não interpreta TLS, mas o <code>tshark</code> sim. Mostre só os pacotes de handshake: <code>tshark -r ~/capturas/erp-tls12.pcap -Y tls.handshake</code>. Em TLS 1.2: <b>Client Hello</b> (com o SNI) → <b>Server Hello, Certificate, Server Key Exchange, Server Hello Done</b> → o cliente manda a sua parte da troca de chaves e, a partir do <b>Change Cipher Spec</b>, tudo vai cifrado. Repare na coluna do protocolo: o Client Hello aparece como <code>TLSv1</code>. Não é TLS 1.0 de verdade: por compatibilidade com equipamentos antigos, ele viaja numa camada de registro marcada como 1.0 (<code>0x0301</code>), e as versões que o cliente aceita vão na extensão <code>supported_versions</code>. A versão combinada só aparece a partir do Server Hello.',
        hint: 'tshark -r ~/capturas/erp-tls12.pcap -Y tls.handshake',
        ok: c => c.ok && /^tshark\b/.test(c.line) && /erp-tls12\.pcap/.test(c.line) && /Certificate/.test(c.out) && !/\s-V\b/.test(c.line) },
      { t: 'O handshake do TLS 1.3', sol: 'tshark -r ~/capturas/portal-tls13.pcap -Y tls.handshake',
        d: 'Agora o portal, que usa TLS 1.3: <code>tshark -r ~/capturas/portal-tls13.pcap -Y tls.handshake</code>. O 1.3 é mais curto (uma ida e volta a menos) e cifra mais cedo: logo depois do <b>Server Hello</b> vem <b>Application Data</b>. O <b>Change Cipher Spec</b> que aparece entre os dois não faz nada no 1.3: ele só existe para não confundir equipamentos de rede antigos. Ali dentro, cifrados, estão o resto do handshake, inclusive o certificado.',
        hint: 'tshark -r ~/capturas/portal-tls13.pcap -Y tls.handshake',
        ok: c => c.ok && /^tshark\b/.test(c.line) && /portal-tls13\.pcap/.test(c.line) && /Server Hello/.test(c.out) },
      { t: 'Dá para ver o certificado no TLS 1.3?', sol: 'submit CV{nao}', flag: true, ans: true,
        d: 'Na captura do portal (TLS 1.3), alguém que observa a rede consegue ler o certificado do servidor? Responda <code>submit CV{sim}</code> ou <code>submit CV{nao}</code>. No TLS 1.2, o certificado viaja <b>às claras</b>: ferramentas de rede (IDS, proxies, firewalls) o leem para identificar o site. No 1.3 ele vai cifrado, e sobram o SNI e os IPs.',
        hint: 'Compare as duas saídas: em qual aparece "Certificate"?',
        ok: c => norm(c.flag) === 'nao' },
      { t: 'O certificado dentro da captura', sol: "tshark -r ~/capturas/erp-tls12.pcap -Y 'tls.handshake.type == 11' -V",
        d: 'O filtro <code>tls.handshake.type == 11</code> pega a mensagem <b>Certificate</b> (o 1 é o Client Hello, o 2 o Server Hello). Abra esse pacote camada por camada: <code>tshark -r ~/capturas/erp-tls12.pcap -Y \'tls.handshake.type == 11\' -V</code>. No fim aparecem <b>dois</b> certificados: o do servidor e o da CA intermediária que o assinou, com emissor (<code>issuer</code>), titular (<code>subject</code>) e validade (<code>notBefore</code>, <code>notAfter</code>).',
        hint: "tshark -r ~/capturas/erp-tls12.pcap -Y 'tls.handshake.type == 11' -V",
        ok: c => c.ok && /^tshark\b/.test(c.line) && /\s-V\b/.test(c.line) && /signedCertificate/.test(c.out) },
      { t: 'Ler um certificado com openssl', sol: 'openssl x509 -in ~/certs/erp-folha.pem -noout -subject -issuer -dates',
        d: 'O mesmo certificado está salvo em <code>~/certs</code> no formato PEM (texto em Base64). Leia os campos principais: <code>openssl x509 -in ~/certs/erp-folha.pem -noout -subject -issuer -dates</code>. <code>subject</code> é para quem o certificado foi emitido; <code>issuer</code>, quem o assinou; <code>notBefore</code>/<code>notAfter</code>, a validade (em GMT). <code>-noout</code> só evita repetir o PEM na tela.',
        hint: 'openssl x509 -in ~/certs/erp-folha.pem -noout -subject -issuer -dates',
        ok: c => c.ok && /^openssl x509\b/.test(c.line) && /erp-folha\.pem/.test(c.line) && /issuer=/.test(c.out) },
      { t: 'Quem assinou?', sol: 'submit CV{Aurora Tech Intermediate CA}', flag: true, ans: true,
        d: 'Qual é o <b>CN</b> (nome comum) do emissor (<code>issuer</code>) do certificado do ERP? Responda <code>submit CV{nome}</code>. A cadeia é: <b>folha</b> (erp.aurora-tech.com) assinada pela <b>intermediária</b>, que é assinada pela <b>raiz</b>. A raiz se assina sozinha (subject = issuer) e só vale porque está instalada como confiável no sistema. Confira com <code>openssl x509 -in ~/certs/aurora-raiz.pem -noout -subject -issuer</code>.',
        hint: 'Depois de CN = na linha issuer=.',
        ok: c => norm(c.flag).replace(/[\s-]+/g, ' ') === 'aurora tech intermediate ca' },
      { t: 'Um certificado com problema', sol: 'openssl verify -CAfile ~/certs/aurora-raiz.pem -untrusted ~/certs/aurora-intermediaria.pem ~/certs/wiki-antigo.pem',
        d: 'O <code>openssl verify</code> monta e confere a cadeia: <code>-CAfile</code> é a raiz em que você confia; <code>-untrusted</code>, a intermediária (que o servidor deveria mandar junto). Confira o certificado do wiki antigo: <code>openssl verify -CAfile ~/certs/aurora-raiz.pem -untrusted ~/certs/aurora-intermediaria.pem ~/certs/wiki-antigo.pem</code>. O erro diz o que há de errado (e, num servidor certo como o ERP, a resposta seria só <code>OK</code>).',
        hint: 'openssl verify -CAfile ~/certs/aurora-raiz.pem -untrusted ~/certs/aurora-intermediaria.pem ~/certs/wiki-antigo.pem',
        ok: c => /^openssl verify\b/.test(c.line) && /wiki-antigo\.pem: verification failed/.test(c.err) && /expired/.test(c.err) },
      { t: 'Enviar a flag', sol: 'submit CV{cadeia-de-confianca}', flag: true,
        d: 'O certificado do ERP tem uma flag num campo do <code>subject</code> (o <b>OU</b>, unidade organizacional). Ela também apareceu no pacote Certificate da captura, porque no TLS 1.2 o certificado passa às claras. Envie: <code>submit CV{...}</code>.',
        hint: 'openssl x509 -in ~/certs/erp-folha.pem -noout -subject',
        ok: c => c.flag === 'CV{cadeia-de-confianca}' }
    ],
    end: 'Você viu os dois apertos de mão: o do <b>TCP</b> (<code>[S]</code>, <code>[S.]</code>, <code>[.]</code>: SYN, SYN-ACK, ACK, com o ack = seq + 1) e o do <b>TLS</b> (Client Hello com SNI, Server Hello e, no 1.2, Certificate, Server Key Exchange e Server Hello Done). No <b>TLS 1.3</b> o certificado vai cifrado; no 1.2 ele aparece na captura. E conferiu a <b>cadeia de confiança</b>: folha → intermediária → raiz, cada uma com validade, e o <code>openssl verify</code> apontando um certificado vencido, o mesmo motivo do aviso do navegador.' +
      '<br><br><b>Pratique no Wireshark de verdade:</b> baixe <a href="pcap/erp-tls12.pcap" download>erp-tls12.pcap</a> e <a href="pcap/portal-tls13.pcap" download>portal-tls13.pcap</a> e abra no Wireshark. Tente: o filtro <code>tls.handshake</code>; no ERP, abra o pacote <b>Certificate</b> e expanda <b>signedCertificate</b> (dá para exportar com botão direito &gt; <b>Export Packet Bytes</b>); o filtro <code>tcp.flags.syn == 1</code> para ver só os SYN e SYN-ACK; <b>Statistics &gt; Flow Graph</b> para ver o handshake desenhado; e <b>Follow &gt; TLS Stream</b> para confirmar que, sem a chave, não há o que ler.'
  });
})();
