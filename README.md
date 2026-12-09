# hay

**Your traffic is being recorded today. Which of the apps you use could it be opened from tomorrow?**

**What cryptography do the apps billions of people use actually run?** Messaging, banks, payments, login and social/streaming apps, mapped primitive by primitive (RSA, ECDSA P-256, Ed25519, X25519, AES, ML-KEM, ML-DSA) from **primary sources and reproducible measurements**.

🇧🇷 [Leia em português](README.pt-BR.md)

> Status: early study repo, first snapshot **2026-12-09**. Every claim carries a date and a source, or is marked **open**.

## Why

In late 2026 a rumour that "an AI lab broke RSA-2048" went viral. It was not substantiated. What did happen: RSA-896 was factored (2026-09), the NSA/CISA statement of 2026-12-02 pushed the post-quantum (PQ) migration forward, and vendors moved their deadlines up. This repo maps the cryptography that is actually deployed, and records which parts are already post-quantum and which are not.

## Headline findings (2026-12-09)

| # | finding | evidence |
|---|---|---|
| 1 | **47 of 53** public hosts of famous apps pick the hybrid PQ key exchange `X25519MLKEM768` when a modern client offers it. All 15 bank hosts we tested do. | [findings/2026-12-09-tls-snapshot.md](findings/2026-12-09-tls-snapshot.md) |
| 2 | The 6 that do not: Slack, Stripe API, GitHub, Netflix (X25519 only), Microsoft login (classical ECDHE on a NIST curve). | same |
| 3 | **Certificates are 100% classical**: 36 RSA-2048, 16 ECDSA P-256, 1 Ed25519. None of them is a PQ certificate. | same |
| 4 | **Every login provider we checked signs ID tokens with RSA** (RS256; RSA-2048 for Google, Microsoft, Apple, Facebook; 4096 for LinkedIn and Salesforce). | [findings/2026-12-09-oidc-token-signing.md](findings/2026-12-09-oidc-token-signing.md) |
| 5 | Signal (PQXDH + SPQR) and iMessage (PQ3) are post-quantum end to end. **WhatsApp is not**: its 2026-10-30 whitepaper describes Curve25519-only session setup. Telegram's MTProto uses 2048-bit RSA/DH. | [apps/messaging.md](apps/messaging.md) |

| 6 | **Itaú, PayPal, Telegram, X and Discord** still sign their Android apps only with **RSA-1024** keys. WhatsApp and Santander keep **DSA-1024** for Android ≤ 12. WhatsApp, Instagram, Netflix and Signal rotated to RSA-4096 for Android 13+. | [findings/2026-12-09-android-apks.md](findings/2026-12-09-android-apks.md) |
| 7 | The "ML-KEM/ML-DSA" strings in banking apps come from bundled BouncyCastle. We found no app-layer PQ in any bank app. | same |
| 8 | **WhatsApp's app contains a post-quantum Noise handshake (ML-KEM-768 / ML-KEM-512+X25519) behind a remote flag.** Whether it is live is open. | same, §3 |
| 9 | API hosts named inside 6 financial apps: **130 of 148** reachable pick `X25519MLKEM768`. **Itaú's 13 legacy mobile API hosts speak only TLS 1.2 with ECDHE P-256** (classical, harvest-now target). Which hosts the app actually calls is open. | [findings/2026-12-09-bank-api-tls.md](findings/2026-12-09-bank-api-tls.md) |
| 10 | Key lifecycle on one phone + 15 APKs: most apps let the **Android Keystore (TEE/StrongBox)** make keys the app never sees (Itaú requests neither StrongBox nor attestation); **Signal** generates its own X25519 **and ML-KEM** keys in libsignal. A real capture shows the hybrid `key_share` is **1216 B** vs **38 B** classical, and why a recorded handshake does not yield the session key. On this **Android 13**, Conscrypt offers the hybrid by default. | [findings/2026-12-09-key-lifecycle.md](findings/2026-12-09-key-lifecycle.md) |

What these numbers mean: the part of today's traffic that matters for *harvest now, decrypt later* (the key exchange) is largely PQ-hybrid on the web. The *authentication* layer (certificates, token signatures, E2E identity keys) is still RSA and elliptic curves, and a large quantum computer would break both.

## Layout

```
apps/        one page per app family: what each app uses, layer by layer, with sources
findings/    dated measurement write-ups
primitives/  what each primitive is, where it lives, its quantum status
data/        raw CSVs from the tools (dated)
tools/       reproducible scripts (public handshakes and public documents only)
sources/     index of primary sources with access dates and hashes
```

## Reproduce

Needs Python 3.10+ and OpenSSL ≥ 3.5 (Git for Windows ships one).

```bash
git clone https://github.com/trick0xc/hay && cd hay
python tools/tls_audit.py data/hosts.csv data/tls-$(date +%F).csv
python tools/jwks_audit.py data/jwks-$(date +%F).csv
# Android: needs androguard, Java and apksigner (Android build-tools)
python tools/apk_signers.py <apps_dir> data/apk-signers-$(date +%F).json
python tools/apk_audit.py   <apps_dir> data/apk-$(date +%F).json
python tools/string_xref.py <app> MLKEM768
python tools/apk_hosts.py   <apps_dir> data/apk-hosts-$(date +%F).json data/api-hosts-$(date +%F).csv
python tools/tls_audit.py   data/api-hosts-$(date +%F).csv data/tls-api-$(date +%F).csv
```

The network tools only do what a browser does when it opens a page (one TLS handshake) and download public OIDC discovery documents. No credentials, no scanning, no application data. The APK tools are static and read-only: they never install or run an app and never extract secrets.

## Rules of evidence

See [METHODOLOGY.md](METHODOLOGY.md). Short version: primary source or dated measurement, or it is labelled **open**. A rumour stays labelled a rumour.

## License

Code: MIT ([LICENSE](LICENSE)). Text and data: CC BY 4.0 ([LICENSE-docs](LICENSE-docs)).
