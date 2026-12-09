# Who signs your login tokens with what: OIDC, 2026-12-09

> **Resumo (pt-BR):** Os 10 provedores de login verificados (Google, Microsoft, Apple, Facebook, PayPal, LinkedIn, Slack, Twitch, GitLab, Salesforce) assinam ID tokens com RSA, `RS256`. Só o PayPal publica também chaves EC P-256 e X25519 no JWKS, mas o discovery dele declara apenas `HS256,RS256` para ID tokens. Nenhuma chave PQ (ML-DSA).

- Tool: [`tools/jwks_audit.py`](../tools/jwks_audit.py). Raw data: [`data/jwks-2026-12-09.csv`](../data/jwks-2026-12-09.csv)
- Method: GET the public `/.well-known/openid-configuration`, then the `jwks_uri`. RSA size is computed from the modulus `n`.

| provider | `id_token_signing_alg_values_supported` | keys published | RSA size |
|---|---|---|---|
| Google | RS256 | 2 × RSA | 2048 |
| Microsoft (common v2.0) | RS256 | 7 × RSA | 2048 |
| Apple | RS256 | 3 × RSA | 2048 |
| Facebook | RS256 | 2 × RSA | 2048 |
| PayPal | HS256, RS256 | RSA (RS256/PS256/RSA-OAEP-256), EC P-256, OKP X25519 | 2048 |
| LinkedIn | RS256 | 1 × RSA | 4096 |
| Slack | RS256 | 1 × RSA | 2048 |
| Twitch | RS256 | 1 × RSA | 2048 |
| GitLab | RS256 | 3 × RSA | 4096, 2048, 2048 |
| Salesforce | RS256 | 3 × RSA | 4096 |

## Reading it

- "Sign in with Google/Apple/Microsoft/Facebook" rests on **RSA-2048 signatures**. That is the primitive the November 2026 rumour was about. The rumour was unsubstantiated: no public evidence shows RSA-2048 is broken.
- Quantum exposure of a signature: an attacker must forge it *while* the token is valid. Recorded tokens cannot be decrypted later because they are signed, not encrypted. These keys rotate (2–7 published at a time), so the migration lever is the provider changing `alg`. Relying apps do not need to change anything until then.
- Watch for: `ES256`, `EdDSA`, and eventually ML-DSA (`ML-DSA-44/65/87` per the IETF JOSE drafts, **open**) appearing in `id_token_signing_alg_values_supported`.
