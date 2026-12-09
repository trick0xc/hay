# Banking apps' own API hosts: TLS key exchange, 2026-12-09

> **Resumo (pt-BR):** tiramos dos próprios APKs os hosts que 6 apps financeiros (Itaú, Nubank, Mercado Pago, PayPal, Revolut, Santander) nomeiam e fizemos um handshake TLS comum em cada um. **130 de 148 hosts alcançáveis escolhem o KEX híbrido `X25519MLKEM768`.** A exceção que importa é o **Itaú**: 13 hosts de API mobile mais antigos (`mobilepessoafisica*`, `mobilecartoes*`, `mobileempresas*`, `internet`) só falam **TLS 1.2 com ECDHE P-256**, clássico, alvo de *harvest now, decrypt later*. Os hosts que o Itaú pina no network-security-config (`*.cloud.itau.com.br`, `superapp`, `mobilepf-*`) são híbridos. Qual host o app usa de fato em cada fluxo é **open** (precisa de execução). Todos os certificados continuam clássicos (127 RSA-2048, 21 ECDSA P-256).

## Question

The web front doors of 15 banks all pick hybrid PQ ([tls snapshot](2026-12-09-tls-snapshot.md)). Do the hosts the **apps** talk to do the same? (ROADMAP open question "mobile vs web"; study register Q3.)

## Method

1. **Host list from the artifacts.** `tools/apk_hosts.py` reads the 6 financial APKs of [android-apks](2026-12-09-android-apks.md) (same files, same versions: Itaú 7.156.2, Nubank 10.12.66, Mercado Pago 2.465.2, PayPal 10.21.2, Revolut 10.159, Santander 27.1.10.0; APKPure, signatures and Play source stamp verified there). It collects hostnames from the network security config (`<domain>`), from `https://`/`wss://` literals in the DEX, and bare first-party names in DEX, native libraries and assets (Nubank's are only in Flutter's `libapp.so`). It keeps the app's own domains and drops names marked non-production (`dev`, `hom`, `qa`, `stage`, `sandbox`, `pre`, `corp`, `hi`…; the Santander `hi` suffix is dropped on naming alone). Result: 227 hosts, `data/api-hosts-2026-12-09.csv` (column `source` says where each came from); everything found, dropped ones included, is in `data/apk-hosts-2026-12-09.json`.
2. **Handshake.** `tools/tls_audit.py` (OpenSSL 3.5.9, Git for Windows) does one ordinary TLS handshake per host offering `X25519MLKEM768:X25519:secp256r1:secp384r1`, then one offering only PQ hybrids, and reads the leaf certificate. No application data, no credentials. Raw: `data/tls-api-2026-12-09.csv`.
3. **Stability.** The 8 hosts that did not pick the hybrid were re-tested 4× each: same result every time.

## Results

| app | hosts listed | reachable | hybrid `X25519MLKEM768` | classical | certs |
|---|---|---|---|---|---|
| Itaú | 97 | 43 | 28 | **15** (13 TLS 1.2 P-256, 2 TLS 1.3 X25519) | 39 RSA-2048, 4 ECDSA P-256 |
| Mercado Pago | 33 | 27 | 26 | 1 (`api.mercadopago.com`, X25519) | 27 RSA-2048 |
| Nubank | 12 | 11 | 10 | 1 (`prod-global-stormguild`, X25519) | 8 RSA-2048, 3 ECDSA P-256 |
| PayPal | 17 | 11 | 10 | 1 (`b.stats.paypal.com`, X25519) | 11 RSA-2048 |
| Revolut | 36 | 33 | 33 | 0 | 31 RSA-2048, 2 ECDSA P-256 |
| Santander BR | 32 | 23 | 23 | 0 | 11 RSA-2048, 12 ECDSA P-256 |
| **total** | **227** | **148** | **130** | **18** | 127 RSA-2048, 21 ECDSA P-256 |

Every host that picked the hybrid also accepted a PQ-only offer. Not reachable: 65 "no connection" (63 do not resolve in public DNS, e.g. internal `.itau` names; 2 resolve but refused: `cloud.itau.com.br`, `itiapi4.itau.com.br`), 14 timeouts (Itaú; the names resolve, e.g. `mobile.itau.com.br` → 200.196.154.9, but port 443 did not answer from our network; status **open**, not probed further).

### Itaú: two generations of API hosts

| group | examples | source in APK | result |
|---|---|---|---|
| pinned in network-security-config | `superapp.cloud.itau.com.br`, `mobilepf-{blue,green,piloto}.cloud…`, `itaupay.cloud…`, `id.opf.itau.com.br`, `www.itau.com.br` | NSC + DEX | 15 of 16 reachable: **TLS 1.3 `X25519MLKEM768`** (Amazon or GlobalSign RSA-2048 certs) |
| pinned, one exception | `canaisassistidos-iumessenger-pro.api.cloud.itau.com.br` | NSC + DEX | TLS 1.3 **X25519 only** |
| legacy mobile hosts, not in NSC | `mobilepessoafisica3`, `mobilecartoes{,3–6}`, `mobileempresas{,3–6}`, `mobileempsatlas`, `internet.itau.com.br` | DEX only | **TLS 1.2, ECDHE secp256r1**, RSA-2048 GlobalSign |
| same family, mixed | `mobilepessoafisica` → TLS 1.3 X25519; `mobilepessoafisica1,4,5,6` → hybrid | DEX | as stated (stable over 4 runs) |

## Reading it

- **confirmed (measured):** the server side of almost every first-party API host of these 6 apps already supports hybrid PQ key exchange. Most of it sits behind a CDN or cloud load balancer (issuers: DigiCert 58, Amazon 52, GlobalSign 22, Sectigo 9), which is where the hybrid comes from.
- **confirmed (measured):** 13 Itaú hosts negotiate TLS 1.2 with ECDHE P-256 and refuse every PQ group. A session recorded today on those hosts can be decrypted by whoever later runs Shor on P-256. Certificates do not matter for this: harvest-now targets the key exchange.
- **open-runtime:** which hosts each app actually calls in which flow. A hostname in the DEX means the code names it, not that it connects there. The legacy Itaú names may be dead code or fallbacks.
- **open-runtime:** the hybrid only happens if the **client** offers it. Itaú and Nubank ship BoringSSL/Cronet with `X25519MLKEM768`; PayPal, Mercado Pago, Revolut and Santander depend on the Android OS stack (Conscrypt), so their key exchange is decided by the phone's Android version (study register Q2). A hybrid-capable server is necessary, not sufficient.
- **certificates:** 100% classical, as on the web. No ML-DSA chain anywhere.

## Changes to the map

- `apps/banking.md`: "mobile API hosts not measured" → measured; mobile ≈ web except Itaú's legacy hosts.
- ROADMAP: "probe the banks' mobile API hosts" done; "mobile vs web" answered for these 6 apps.

## Next

- capture what the app really negotiates: own device, own account, packet capture of the ClientHello (`key_share` groups). Closes the client half of the question for both stacks.
- Conscrypt PQ per Android release (Q2).
- missing APKs (BB, Bradesco, PicPay, Inter, C6) → same pipeline.
