# Banking & payments / Bancos e pagamentos

> **Resumo (pt-BR):** na web, todos os 15 bancos testados já negociam TLS híbrido PQ, mas os certificados são clássicos (maioria RSA-2048). Nos apps Android, Itaú e PayPal ainda assinam com RSA-1024 e o Santander com DSA-1024 nas versões antigas do Android. Nenhum app de banco mostra uso de PQ na camada de aplicação: os nomes ML-KEM/ML-DSA vêm do BouncyCastle embutido. Pix, EMV e 3-D Secure ainda estão **open** (falta ler a fonte primária).

Snapshot 2026-12-09.

## Layer by layer

| layer | what we see | PQ status | evidence |
|---|---|---|---|
| Web/API TLS key exchange | 15/15 bank hosts choose `X25519MLKEM768` | **hybrid PQ** (front door; may be the CDN) | [tls snapshot](../findings/2026-12-09-tls-snapshot.md) |
| Web TLS certificate | mostly RSA-2048 (Itaú and Santander: ECDSA P-256) | classical | same |
| Android app signing | Itaú RSA-1024, PayPal RSA-1024, Santander DSA-1024 → RSA-2048 (Android 13+), Nubank RSA-2048, Mercado Pago RSA-2048, Revolut RSA-4096 | classical; 1024-bit keys are below today's minimum | [apk findings](../findings/2026-12-09-android-apks.md) |
| App TLS stack | Itaú and Nubank ship BoringSSL/Cronet with `X25519MLKEM768`. Others rely on the Android OS stack | hybrid where the stack supports it | same |
| App-layer crypto | AES-GCM/CBC, RSA-OAEP, ECDSA P-256, Android Keystore (StrongBox, biometric-bound keys). PQ names come only from bundled BouncyCastle | classical | same |
| Login tokens (PayPal OIDC) | RS256 / PS256 RSA-2048, plus EC P-256 keys published | classical | [oidc](../findings/2026-12-09-oidc-token-signing.md) |
| Pix (BR instant payments) | — | **open**: needs the BCB security manual (ICP-Brasil certificates, mTLS between participants) | — |
| EMV chip cards | — | **open**: needs EMV Book 2 (RSA for offline data authentication) | — |
| 3-D Secure 2 | — | **open**: EMVCo 3DS spec (JWE/JWS algorithms) | — |

## Not measured

The banks' mobile API hosts (taken from the APKs) have not been probed yet. The web result may not hold for the app's backend.
