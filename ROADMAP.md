# Roadmap / Próximos passos

Each item closes with a dated artifact (a page, a CSV, a finding).

## Families / Famílias
- [x] Messaging: Signal, iMessage, WhatsApp, Telegram (`apps/messaging.md`)
- [ ] Messaging: Messenger E2EE, Google Messages RCS (MLS?), Discord DAVE, Threema, Wire
- [ ] **Banking / pagamentos**: app-layer crypto (most banks do not publish it → measure mobile API hosts and app signing certs); **Pix** (BCB security manual, ICP-Brasil, mTLS); **EMV** chip (RSA offline data authentication, EMV Book 2); 3-D Secure; Apple Pay / Google Pay tokenization
- [ ] **Login**: passkeys/WebAuthn (COSE algs from the spec, plus what Google/Apple/Microsoft actually register); SAML signing certs
- [ ] **Social/streaming**: DRM (Widevine/FairPlay/PlayReady), Instagram/Messenger E2EE status
- [x] APK signing schemes + signers of 15 apps via `apksigner` (`findings/2026-12-09-android-apks.md`)
- [x] Banking page v0 (`apps/banking.md`)
- [ ] Probe the banks' **mobile API hosts** (from the APKs) with `tls_audit.py`
- [ ] Missing APKs: Banco do Brasil, Bradesco, PicPay, Inter, C6 (not on the mirror): pull from a device with Play installs
- [ ] WhatsApp KEM-Noise: identify the transport and whether the flag is on (network capture of our own client)
- [ ] Android Conscrypt: PQ group support per Android release
- [ ] iOS: IPA-side equivalents (where feasible)

## Tools
- [ ] `tls_audit.py`: multiple runs per host to catch backend variance; capture `key_share` sizes (Wireshark)
- [ ] `apk_audit.py`: signing scheme and cert key of public APKs
- [ ] SSH and DNSSEC algorithm snapshots
- [ ] Scheduled monthly re-run → time series

## Open questions
- [ ] Mobile vs web: do the banking apps' API hosts match the web results?
- [ ] When will a public front door serve an ML-DSA (or Merkle Tree Certificate) chain?
- [ ] WhatsApp PQ: watch whitepaper v11+
