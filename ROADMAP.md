# Roadmap / Próximos passos

Project **hay**, <https://github.com/trick0xc/hay>. Each item closes with a dated artifact (a page, a CSV, a finding).

## Families / Famílias
- [x] Messaging: Signal, iMessage, WhatsApp, Telegram (`apps/messaging.md`)
- [ ] Messaging: Messenger E2EE, Google Messages RCS (MLS?), Discord DAVE, Threema, Wire
- [ ] **Banking / pagamentos**: app-layer crypto (most banks do not publish it → measure mobile API hosts and app signing certs); **Pix** (BCB security manual, ICP-Brasil, mTLS); **EMV** chip (RSA offline data authentication, EMV Book 2); 3-D Secure; Apple Pay / Google Pay tokenization
- [ ] **Login**: passkeys/WebAuthn (COSE algs from the spec, plus what Google/Apple/Microsoft actually register); SAML signing certs
- [ ] **Social/streaming**: DRM (Widevine/FairPlay/PlayReady), Instagram/Messenger E2EE status
- [x] APK signing schemes + signers of 15 apps via `apksigner` (`findings/2026-12-09-android-apks.md`)
- [x] Banking page v0 (`apps/banking.md`)
- [x] Probe the banks' **mobile API hosts** (from the APKs) with `apk_hosts.py` + `tls_audit.py` (`findings/2026-12-09-bank-api-tls.md`)
- [ ] Capture our own client's ClientHello per bank app (which hosts it calls, which groups it offers)
- [ ] Missing APKs: Banco do Brasil, Bradesco, PicPay, Inter, C6 (not on the mirror): pull from a device with Play installs
- [ ] WhatsApp KEM-Noise: identify the transport and whether the flag is on (network capture of our own client)
- [~] Android Conscrypt: PQ group support per Android release — Android 13 (build 374235000) offers `X25519MLKEM768` by default (BoringSSL default list, Conscrypt doesn't override); full matrix (API 24–34) still open (`findings/2026-12-09-key-lifecycle.md` §5)
- [ ] iOS: IPA-side equivalents (where feasible)

## Tools
- [x] `tls_audit.py`: multiple runs per host (bank-api finding); `key_share` sizes captured (`key_lifecycle.py` §3: 1216 B hybrid vs 38 B classical)
- [ ] `key_lifecycle.py`: Frida pass on the device to keylog + decrypt a chosen app's own session
- [ ] `apk_audit.py`: signing scheme and cert key of public APKs
- [ ] SSH and DNSSEC algorithm snapshots
- [ ] Scheduled monthly re-run → time series

## Open questions
- [x] Mobile vs web: do the banking apps' API hosts match the web results? Mostly yes (130/148 hybrid); Itaú's legacy mobile hosts do not (`findings/2026-12-09-bank-api-tls.md`)
- [ ] When will a public front door serve an ML-DSA (or Merkle Tree Certificate) chain?
- [ ] WhatsApp PQ: watch whitepaper v11+
