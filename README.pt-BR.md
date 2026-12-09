# hay

**Seu tráfego está sendo gravado hoje. Em quais dos apps que você usa ele poderia ser aberto amanhã?**

**Que criptografia os apps que bilhões de pessoas usam rodam de verdade?** Mensageria, bancos, pagamentos, login, redes sociais e streaming, mapeados primitiva por primitiva (RSA, ECDSA P-256, Ed25519, X25519, AES, ML-KEM, ML-DSA) a partir de **fontes primárias e medições reproduzíveis**.

🇺🇸 [Read in English](README.md)

> Status: repo de estudo, primeiro snapshot em **2026-12-09**. Todo claim tem data e fonte; o que não tem fica marcado **open**.

## Por quê

No fim de 2026 viralizou o boato de que "uma AI lab quebrou o RSA-2048". Nunca foi comprovado. O que aconteceu de fato: o RSA-896 foi fatorado (2026-09), a declaração NSA/CISA de 2026-12-02 apertou a migração pós-quântica (PQ) e várias empresas anteciparam os prazos. Este repo mapeia a cripto que está em produção e registra o que já é PQ e o que ainda não é.

## Achados principais (2026-12-09)

| # | achado | evidência |
|---|---|---|
| 1 | **47 de 53** hosts públicos de apps famosos escolhem o KEX híbrido PQ `X25519MLKEM768` quando o cliente oferece. Os 15 hosts de banco testados escolhem. | [findings/2026-12-09-tls-snapshot.md](findings/2026-12-09-tls-snapshot.md) |
| 2 | Os 6 que não escolhem: Slack, API da Stripe, GitHub, Netflix (só X25519) e login da Microsoft (ECDHE clássico em curva NIST). | idem |
| 3 | **Certificados 100% clássicos**: 36 RSA-2048, 16 ECDSA P-256, 1 Ed25519. Nenhum é certificado PQ. | idem |
| 4 | **Todos os provedores de login verificados assinam ID tokens com RSA** (RS256; RSA-2048 em Google, Microsoft, Apple e Facebook; 4096 em LinkedIn e Salesforce). | [findings/2026-12-09-oidc-token-signing.md](findings/2026-12-09-oidc-token-signing.md) |
| 5 | Signal (PQXDH + SPQR) e iMessage (PQ3) são PQ ponta a ponta. **O WhatsApp não é**: o whitepaper de 2026-10-30 descreve um handshake só com Curve25519. O MTProto do Telegram usa RSA/DH de 2048 bits. | [apps/messaging.md](apps/messaging.md) |

| 6 | **Itaú, PayPal, Telegram, X e Discord** ainda assinam o app Android só com chave **RSA-1024**. WhatsApp e Santander mantêm **DSA-1024** no Android ≤ 12. WhatsApp, Instagram, Netflix e Signal migraram para RSA-4096 no Android 13+. | [findings/2026-12-09-android-apks.md](findings/2026-12-09-android-apks.md) |
| 7 | Os nomes "ML-KEM/ML-DSA" nos apps de banco vêm do BouncyCastle embutido. Não achamos PQ na camada de aplicação de nenhum banco. | idem |
| 8 | **O app do WhatsApp contém handshake Noise pós-quântico (ML-KEM-768 / ML-KEM-512+X25519) atrás de uma flag remota.** Se está ativo ou não é open. | idem, §3 |
| 9 | Hosts de API nomeados dentro de 6 apps financeiros: **130 de 148** alcançáveis escolhem `X25519MLKEM768`. **13 hosts mobile antigos do Itaú só falam TLS 1.2 com ECDHE P-256** (clássico, alvo de harvest-now). Quais hosts o app usa de fato é open. | [findings/2026-12-09-bank-api-tls.md](findings/2026-12-09-bank-api-tls.md) |
| 10 | Ciclo da chave em um aparelho + 15 APKs: a maioria deixa o **Android Keystore (TEE/StrongBox)** criar chaves que o app nunca vê (o Itaú não pede StrongBox nem attestation); o **Signal** gera as próprias chaves X25519 **e ML-KEM** no libsignal. Uma captura real mostra o `key_share` híbrido de **1216 B** contra **38 B** clássico, e por que o handshake gravado não entrega a chave de sessão. Neste **Android 13**, o Conscrypt oferece o híbrido por padrão. | [findings/2026-12-09-key-lifecycle.md](findings/2026-12-09-key-lifecycle.md) |

O que isso quer dizer: na web, a parte do tráfego que importa para *harvest now, decrypt later* (a troca de chaves) já é majoritariamente híbrida PQ. A *autenticação* (certificados, assinatura de tokens, chaves de identidade E2E) continua em RSA e curvas elípticas, e um computador quântico grande quebraria as duas.

## Estrutura

```
apps/        uma página por família de app: o que cada app usa, camada por camada, com fontes
findings/    relatórios de medição datados
primitives/  o que é cada primitiva, onde vive, status quântico
data/        CSVs brutos das ferramentas (datados)
tools/       scripts reproduzíveis (só handshakes e documentos públicos)
sources/     índice das fontes primárias, com data de acesso e hash
```

## Reproduzir

Precisa de Python 3.10+ e OpenSSL ≥ 3.5 (o Git for Windows já traz um).

```bash
git clone https://github.com/trick0xc/hay && cd hay
python tools/tls_audit.py data/hosts.csv data/tls-$(date +%F).csv
python tools/jwks_audit.py data/jwks-$(date +%F).csv
```

Para Android: `tools/apk_signers.py`, `tools/apk_audit.py`, `tools/string_xref.py` e `tools/apk_hosts.py` (hosts que o app nomeia → CSV para o `tls_audit.py`). Precisam de androguard, Java e apksigner; são estáticos, só leitura, nunca instalam nem executam o app.

As ferramentas de rede fazem só o que o navegador faz ao abrir uma página (um handshake TLS) e baixam documentos OIDC públicos. Não usam credenciais, não fazem varredura e não enviam dados de aplicação.

## Regras de evidência

Veja [METHODOLOGY.md](METHODOLOGY.md). Resumo: só entra o que tem fonte primária ou medição datada; o resto fica **open**. Boato continua rotulado como boato.

## Licença

Código: MIT ([LICENSE](LICENSE)). Texto e dados: CC BY 4.0 ([LICENSE-docs](LICENSE-docs)).
