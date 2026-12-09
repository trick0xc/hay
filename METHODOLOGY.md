# Methodology / Metodologia

## Evidence tiers (highest wins)

1. **Specs and standards**: FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 186-5, RFC 8446 (TLS 1.3), RFC 7748 (X25519), RFC 8032 (Ed25519), RFC 7518 (JOSE algs), vendor protocol specs (Signal PQXDH, Apple PQ3, WhatsApp whitepaper).
2. **Primary documents from the vendor or agency**, dated.
3. **Dated measurements**: ours (`data/`) or named third parties.
4. **Press**: timeline only, never technical authority.

A lower tier never overwrites a higher one without a dated artifact.

## Labels

| label | meaning |
|---|---|
| **confirmed** | primary source or our own reproducible measurement |
| **open** | plausible, reported, or third-party only; not yet verified |
| **rumor** | circulated without evidence; kept labelled, never promoted silently |

## What the tools measure, and what they do not

- `tls_audit.py` records the group a server **chooses** when offered `X25519MLKEM768:X25519:secp256r1:secp384r1` (browser-like), plus whether it accepts a PQ hybrid group when that is the only one offered, plus the leaf certificate key. It covers the **web/API front door** only. Mobile apps may pin other hosts, use other stacks, or add app-layer crypto. Large services run many backends, and results can differ between runs (Microsoft login returned P-256 in one handshake and P-384 in another on 2026-12-09).
- `jwks_audit.py` lists the keys a provider publishes for **ID token** signatures. It does not show access-token formats or internal service keys.
- Nothing here measures end-to-end protocols. Those come from vendor specifications (tier 1–2).

## Ethics

Public endpoints only, one handshake per probe, no credentials, no fuzzing, no load. This is what a browser does when it opens the page.

---

**pt-BR:** níveis de evidência iguais aos de cima. As ferramentas medem só a porta de entrada web/API; app mobile pode usar outros hosts e outra pilha. Protocolo E2E vem de especificação do fornecedor, não de medição. Rótulos: *confirmed* (fonte primária ou medição nossa), *open* (não verificado), *rumor* (sem evidência).
