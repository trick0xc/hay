# TLS snapshot of 53 famous-app hosts, 2026-12-09

> **Resumo (pt-BR):** 47 de 53 hosts negociam o híbrido PQ `X25519MLKEM768`; todos os 15 bancos testados (BR, EUA, Europa) negociam. Os certificados são todos clássicos (36 RSA-2048, 16 ECDSA P-256, 1 Ed25519). Quem fica fora do híbrido: Slack, Stripe API, GitHub, Netflix e login da Microsoft.

- Tool: [`tools/tls_audit.py`](../tools/tls_audit.py). Raw data: [`data/tls-2026-12-09.csv`](../data/tls-2026-12-09.csv)
- Client: OpenSSL 3.5.9 (Git for Windows), Windows, one vantage point (Brazil).
- Offer: `X25519MLKEM768:X25519:secp256r1:secp384r1`. Second probe offers PQ hybrids only.
- All 53 hosts negotiated **TLS 1.3**.

## By family

| family | hosts | hybrid PQ chosen |
|---|---|---|
| banking | 15 | **15** |
| social | 8 | 8 |
| messaging (web) | 10 | 9 |
| payments | 6 | 5 |
| streaming | 5 | 4 |
| login | 9 | 6 |
| **total** | **53** | **47 (89%)** |

## Not hybrid (yet)

| host | group chosen | accepts PQ-only? |
|---|---|---|
| slack.com | X25519 | no |
| api.stripe.com | X25519 | no |
| github.com | X25519 | no |
| www.netflix.com | X25519 | no |
| login.microsoftonline.com | secp384r1 (P-256 seen in another run) | no |
| login.live.com | secp384r1 | no |

## Certificates

| key | count |
|---|---|
| RSA 2048 | 36 |
| ECDSA P-256 | 16 |
| Ed25519 | 1 (chat.signal.org, private Signal CA) |

Top issuers: DigiCert (29), Google Trust Services (6), Amazon (4), Let's Encrypt (3), Sectigo (3).

## Full table

| family | app | host | group | PQ-only probe | cert | issuer |
|---|---|---|---|---|---|---|
| messaging | WhatsApp | web.whatsapp.com | X25519MLKEM768 | ok | ECDSA P-256 | DigiCert |
| messaging | WhatsApp | www.whatsapp.com | X25519MLKEM768 | ok | ECDSA P-256 | DigiCert |
| messaging | Signal | signal.org | X25519MLKEM768 | ok | ECDSA P-256 | Google Trust Services |
| messaging | Signal | chat.signal.org | X25519MLKEM768 | ok | Ed25519 | Signal Messenger |
| messaging | Telegram | telegram.org | X25519MLKEM768 | ok | RSA 2048 | GoDaddy |
| messaging | Telegram | web.telegram.org | X25519MLKEM768 | ok | RSA 2048 | GoDaddy |
| messaging | Discord | discord.com | X25519MLKEM768 | ok | ECDSA P-256 | Google Trust Services |
| messaging | Slack | slack.com | X25519 | refused | RSA 2048 | Let's Encrypt |
| messaging | Zoom | zoom.us | X25519MLKEM768 | ok | RSA 2048 | DigiCert |
| messaging | Messenger | www.messenger.com | X25519MLKEM768 | ok | ECDSA P-256 | DigiCert |
| banking | Nubank | nubank.com.br | X25519MLKEM768 | ok | RSA 2048 | Amazon |
| banking | Itaú | www.itau.com.br | X25519MLKEM768 | ok | ECDSA P-256 | DigiCert |
| banking | Banco do Brasil | www.bb.com.br | X25519MLKEM768 | ok | RSA 2048 | DigiCert |
| banking | Bradesco | banco.bradesco | X25519MLKEM768 | ok | RSA 2048 | DigiCert |
| banking | Santander BR | www.santander.com.br | X25519MLKEM768 | ok | ECDSA P-256 | DigiCert |
| banking | Caixa | www.caixa.gov.br | X25519MLKEM768 | ok | RSA 2048 | Sectigo |
| banking | Banco Central BR | www.bcb.gov.br | X25519MLKEM768 | ok | RSA 2048 | DigiCert |
| banking | Mercado Pago | www.mercadopago.com.br | X25519MLKEM768 | ok | RSA 2048 | Amazon |
| banking | PicPay | picpay.com | X25519MLKEM768 | ok | RSA 2048 | Amazon |
| banking | Chase | www.chase.com | X25519MLKEM768 | ok | RSA 2048 | DigiCert |
| banking | Bank of America | www.bankofamerica.com | X25519MLKEM768 | ok | RSA 2048 | DigiCert |
| banking | Wells Fargo | www.wellsfargo.com | X25519MLKEM768 | ok | RSA 2048 | DigiCert |
| banking | HSBC | www.hsbc.com | X25519MLKEM768 | ok | RSA 2048 | DigiCert |
| banking | Revolut | www.revolut.com | X25519MLKEM768 | ok | RSA 2048 | DigiCert |
| banking | Wise | wise.com | X25519MLKEM768 | ok | RSA 2048 | DigiCert |
| payments | PayPal | www.paypal.com | X25519MLKEM768 | ok | RSA 2048 | DigiCert |
| payments | PayPal | api-m.paypal.com | X25519MLKEM768 | ok | RSA 2048 | DigiCert |
| payments | Stripe | api.stripe.com | X25519 | refused | RSA 2048 | DigiCert |
| payments | Visa | www.visa.com | X25519MLKEM768 | ok | ECDSA P-256 | SSL Corporation |
| payments | Mastercard | www.mastercard.com | X25519MLKEM768 | ok | RSA 2048 | DigiCert |
| payments | Cash App | cash.app | X25519MLKEM768 | ok | ECDSA P-256 | Google Trust Services |
| login | Google | accounts.google.com | X25519MLKEM768 | ok | ECDSA P-256 | Google Trust Services |
| login | Google | www.google.com | X25519MLKEM768 | ok | ECDSA P-256 | Google Trust Services |
| login | Apple | appleid.apple.com | X25519MLKEM768 | ok | RSA 2048 | Apple |
| login | Apple | www.icloud.com | X25519MLKEM768 | ok | RSA 2048 | Apple |
| login | Microsoft | login.microsoftonline.com | secp384r1 | refused | RSA 2048 | DigiCert |
| login | Microsoft | login.live.com | secp384r1 | refused | RSA 2048 | DigiCert |
| login | Amazon | www.amazon.com | X25519MLKEM768 | ok | RSA 2048 | Amazon |
| login | GitHub | github.com | X25519 | refused | ECDSA P-256 | Sectigo |
| login | Okta | www.okta.com | X25519MLKEM768 | ok | RSA 2048 | DigiCert |
| social | Instagram | www.instagram.com | X25519MLKEM768 | ok | RSA 2048 | DigiCert |
| social | Facebook | www.facebook.com | X25519MLKEM768 | ok | ECDSA P-256 | DigiCert |
| social | TikTok | www.tiktok.com | X25519MLKEM768 | ok | ECDSA P-256 | DigiCert |
| social | X | x.com | X25519MLKEM768 | ok | RSA 2048 | Let's Encrypt |
| social | X | api.x.com | X25519MLKEM768 | ok | RSA 2048 | Let's Encrypt |
| social | LinkedIn | www.linkedin.com | X25519MLKEM768 | ok | RSA 2048 | DigiCert |
| social | Reddit | www.reddit.com | X25519MLKEM768 | ok | RSA 2048 | DigiCert |
| social | Snapchat | www.snapchat.com | X25519MLKEM768 | ok | RSA 2048 | DigiCert |
| streaming | YouTube | www.youtube.com | X25519MLKEM768 | ok | ECDSA P-256 | Google Trust Services |
| streaming | Netflix | www.netflix.com | X25519 | refused | ECDSA P-256 | DigiCert |
| streaming | Spotify | open.spotify.com | X25519MLKEM768 | ok | RSA 2048 | Certainly |
| streaming | Twitch | www.twitch.tv | X25519MLKEM768 | ok | RSA 2048 | GlobalSign |
| streaming | Disney+ | www.disneyplus.com | X25519MLKEM768 | ok | RSA 2048 | Sectigo |

## What this shows / what it does not

- **Shows:** what an up-to-date browser gets on these front doors today. For most of them, traffic recorded now is protected against a future quantum attacker at the key-exchange layer.
- **Does not show:** what the *mobile apps* negotiate (they can use other hosts and other TLS stacks), or any app-layer or E2E cryptography. Many banks sit behind CDNs, so the hybrid group may come from the CDN edge and not from the bank's own servers. One vantage point, one day.
- **Certificates:** all classical. A quantum attacker would need to break them *during* a connection (active MITM), not afterwards. That is why the migration order is KEX first, certificates later.
