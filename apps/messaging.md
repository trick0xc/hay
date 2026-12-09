# Messaging / Mensageria

> **Resumo (pt-BR):** Signal e iMessage já usam troca de chaves pós-quântica híbrida no E2E (handshake e ratchet). WhatsApp ainda é só Curve25519 no E2E (whitepaper v10, 2026-10-30); a Meta disse à EFF que está "in the process of" implantar PQ, sem data. Telegram (MTProto 2.0) usa RSA/DH de 2048 bits. Payload simétrico (AES-256) não é o problema em nenhum deles.

Snapshot: 2026-12-09. Web front door (TLS) numbers are in [findings/2026-12-09-tls-snapshot.md](../findings/2026-12-09-tls-snapshot.md).

## Summary

| app | E2E key agreement | ratchet | message cipher | identity/auth | PQ status (E2E) |
|---|---|---|---|---|---|
| Signal | PQXDH: X25519 + Kyber-1024 (hybrid) | Triple Ratchet: Double Ratchet + SPQR (ML-KEM-768 based) | AEAD; spec §4.7 points to AES-256 | XEdDSA on Curve25519 | **confirmed hybrid** (handshake 2023-09, ratchet 2025-10) |
| iMessage | PQ3: P-256 ECDH + Kyber-1024 (hybrid) | ECDH P-256 every message + Kyber-768 rekey ≈ every 50 msgs / ≤ 7 days | AES-CTR 256-bit | ECDSA P-256 (Secure Enclave) | **confirmed hybrid** (iOS 17.4, 2024) |
| WhatsApp | X3DH-style, 3–4 × Curve25519 ECDH | Double Ratchet, Curve25519 | AES-256-CBC + HMAC-SHA256 | Curve25519 signatures | **classical**; rollout announced, no spec (open) |
| Telegram cloud chats | MTProto 2.0 auth key (RSA + 2048-bit DH) | n/a (server-client) | AES-256 | server RSA key | **classical**, not E2E |

## Signal

- **Handshake: PQXDH**: *"PQXDH provides post-quantum forward secrecy and a form of cryptographic deniability but still relies on the hardness of the discrete log problem for mutual authentication"*. Spec, Revision 3, 2023-05-24, updated 2024-01-23. Session key `SK = KDF(DH1 ‖ DH2 ‖ DH3 [‖ DH4] ‖ SS)`, where `SS` is the KEM shared secret. Parameter example: *"curve25519, hash as SHA-512 … pqkem as CRYSTALS-KYBER-1024"*.
- **Limit, stated in the spec:** *"Authentication in PQXDH is not quantum-secure."* (§4.1), and *"PQXDH is not designed to provide protection against active quantum attackers."* (§4.8).
- **Ratchet: SPQR / Triple Ratchet** (Signal blog, 2025-10-02). A KEM-based ratchet whose output is mixed with the Double Ratchet through a KDF. Signal is rolling it out gradually.
- Sources: <https://signal.org/docs/specifications/pqxdh/> · <https://signal.org/blog/spqr/>

## iMessage (PQ3)

- Apple Security Research, 2024-02-21. Each device registers *"A post-quantum Kyber-1024 key encapsulation public key"* and *"A classical P-256 Elliptic Curve key agreement public key"*.
- Rekeying: ECDH P-256 on every message; Kyber-768 ratchet *"approximately every 50 messages … at least once every 7 days"*.
- Encryption: *"AES-CTR using a 256-bit encryption key"*. Authentication: *"Each message is individually signed with ECDSA using the elliptic curve P-256 device authentication key"*, which is classical by design. Apple argues this is acceptable because authentication cannot be attacked retroactively.
- Source: <https://security.apple.com/blog/imessage-pq3/>

## WhatsApp

- *WhatsApp Encryption Overview*, version 10, **2026-10-30** (SHA-256 of the copy we read is listed in [sources/](../sources/README.md)).
- Keys: *"Identity Key Pair – A long-term Curve25519 key pair"*, and the signed prekey and one-time prekeys are Curve25519 as well (p.4).
- Session setup: `master_secret = ECDH(I_init,S_rec) ‖ ECDH(E_init,I_rec) ‖ ECDH(E_init,S_rec) ‖ ECDH(E_init,O_rec)` (p.14). The paper describes no KEM.
- Messages: *"AES256 in CBC mode for encryption and HMAC-SHA256 for authentication"* (p.15). Media uses the same pattern (p.17). Calls use SRTP, with keys delivered over the Signal session (p.21).
- Transport to server: *"Noise Pipes with Curve25519, AES-GCM, and SHA256"* (p.35).
- **Inside the app (2026-12-09, v2.26.49.6):** the client contains config-gated code for KEM-based Noise handshakes (`XXKEM_EPH_ONLY`, `IKKEM_FS`, `XXKEM_EPH_IKKEM2`) with `MLKEM768`, `X25519MLKEM512_FB` and `MLKEM512X25519`. Most likely this is the client↔server transport. Whether it is switched on for any user is **open**. See [findings/2026-12-09-android-apks.md §3](../findings/2026-12-09-android-apks.md).
- App signing: RSA-4096 on Android 13+, but still the original **DSA-1024** key (2010) on Android ≤ 12.
- Roadmap, **open**: EFF, 2026-12-03: *"Meta confirmed they're in the process of rolling out post-quantum protections for WhatsApp."* No design or date has been published.
- Common error: *"WhatsApp uses PQXDH like Signal"* is **false** as of v10. WhatsApp uses the Signal Protocol, but the classical X3DH version.

## Telegram

- MTProto 2.0, cloud chats (server-client, not E2E): *"very large numbers (2048-bit or `pq`, `p`, `q` params) used in RSA and DH"*, and *"a 256-bit key which is what encrypts the message using AES-256"*. Source: <https://core.telegram.org/mtproto> (accessed 2026-12-09).
- Secret chats (opt-in E2E) use DH; their exact parameters are **open** here until we read <https://core.telegram.org/api/end-to-end> in full.
- The documentation makes no PQ claim.

## Falsifiers: what would change this page

- WhatsApp whitepaper v11+ mentioning a KEM, or a Meta engineering post naming the protocol, would move WhatsApp to "hybrid".
- A Signal or Apple spec revision adding PQ authentication (ML-DSA or similar).
- Telegram documenting a PQ mode.
