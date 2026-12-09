# Primitives map / Mapa de primitivas

> **Resumo (pt-BR):** o que cada primitiva faz, onde aparece nos apps deste repo e o status quântico. Shor quebra RSA e todas as curvas elípticas; Grover só reduz pela metade a segurança do simétrico, então AES-256 fica. Ordem de migração: troca de chaves primeiro, assinatura depois, simétrico nunca.

| primitive | job | seen in this repo (2026-12-09) | quantum status | standard |
|---|---|---|---|---|
| RSA-2048 | signatures, legacy key transport | 36/53 TLS certs; ID tokens from Google, Microsoft, Apple, Facebook; Telegram MTProto | broken by Shor (no such machine exists) | RFC 8017, FIPS 186-5 |
| RSA-4096 | signatures | LinkedIn, Salesforce, GitLab ID tokens | same | same |
| ECDSA P-256 | signatures | 16/53 TLS certs; iMessage message auth | broken by Shor | FIPS 186-5 |
| Ed25519 / XEdDSA | signatures | chat.signal.org cert; Signal and WhatsApp identity signatures | broken by Shor | RFC 8032 |
| X25519 | key agreement | TLS (classical half of the hybrid); Signal, WhatsApp, Noise | broken by Shor | RFC 7748 |
| ECDH P-256/P-384 | key agreement | iMessage ratchet; Microsoft login TLS | broken by Shor | SP 800-56A |
| ML-KEM-768/1024 (Kyber) | KEM | 47/53 TLS hosts (X25519MLKEM768); Signal; iMessage | PQ standard | FIPS 203 |
| ML-DSA | signatures | **none observed** | PQ standard | FIPS 204 |
| AES-256 (GCM/CBC/CTR) | bulk encryption | TLS, WhatsApp, iMessage, Telegram | Grover gives √ speedup; 256-bit is fine | FIPS 197 |
| HMAC-SHA256 / HKDF | integrity, key derivation | everywhere | fine | FIPS 198-1, RFC 5869 |

Not seen anywhere in this snapshot: a PQ signature in production on a public front door.
