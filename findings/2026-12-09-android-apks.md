# Inside the APKs: 15 famous Android apps, static analysis, 2026-12-09

> **Resumo (pt-BR):** abrimos os APKs de 15 apps (bancos, mensageiros, redes sociais), só em leitura, sem instalar nem executar. Achados: **5 apps ainda são assinados só com RSA-1024** (Itaú, PayPal, Telegram, X, Discord). WhatsApp, Instagram, Netflix e Signal rodaram a chave de assinatura para RSA-4096, mas só vale em Android 13+; nas versões antigas continua a chave de 2010 (DSA-1024 ou RSA-1024). Os nomes "ML-KEM/ML-DSA" que aparecem nos apps de banco vêm do BouncyCastle embutido; não há indício de uso pelo app. **O WhatsApp tem código para handshake Noise pós-quântico (XXKEM/IKKEM com ML-KEM), ligado por flag remota.** Não sabemos se está ativo (**open**).

## Method

- **Sources**: 8 apps pulled with `adb` from our own phone (Samsung SM-M526B, installed from Google Play). 7 apps downloaded from the APKPure mirror for **static analysis only, never installed**. APKPure has distributed tampered apps in the past ([EFF apkeep warning](https://github.com/EFForg/apkeep/blob/master/USAGE-apkpure.md)), so every APKPure file was checked with Google's `apksigner`: all signatures verify, all carry Google Play's source stamp, and Signal's fingerprints match the ones Signal publishes at <https://signal.org/android/apk/>. The other APKPure signer fingerprints are listed below for independent checking.
- **Tools** (all in `tools/`): `apk_signers.py` runs Google's `apksigner` (build-tools 37.0) and records every signer, including v3/v3.1 key rotation. `apk_audit.py` reads the manifest, the network security config, the native libraries and the DEX string tables. `string_xref.py` finds which classes reference a given string. One class was decompiled with `jadx` 1.5.1.
- **Caveats**: a string in the DEX means the code *references* it, not that the path runs. Obfuscation and string encryption hide things, so absence proves nothing. Nothing here was executed. Not attempted: bypassing protections, extracting secrets, talking to any server.
- Raw data: `data/apk-signers-*.json`, `data/apk-*-2026-12-09.json`.

## 1. App signing keys: who still signs with 1024-bit keys

Android trusts an app update only if it is signed with the same key, or with a key the old one endorsed through a v3 rotation proof. Whoever can forge this key can push an "update" that the phone accepts.

| app | version | source | signer on Android 13+ (v3.1) | signer on older Android (v3.0/v2) |
|---|---|---|---|---|
| Signal | 8.38.2 | APKPure ✓ fp matches signal.org | RSA-4096 `4be4f6cd5be8…` | RSA-1024 `29f34e5f27f2…` |
| WhatsApp | 2.26.49.6 | device | RSA-4096 `fb920d381bee…` | **DSA-1024** `3987d043d10a…` |
| Instagram | 459.0.0.0.50 | device | RSA-4096 `3a10c50c18ba…` | RSA-1024 `5f3e50f43558…` |
| Netflix | 9.95.0 | device | RSA-4096 `86e17577ebe9…` | RSA-1024 `363863596ea9…` |
| Gmail | 2026.11.16 | device | RSA-4096 `7ce83c1b71f3…` | RSA-2048 `f0fd6c5b410f…` |
| Santander BR | 27.1.10.0 | APKPure | RSA-2048 `6580a349fa30…` | **DSA-1024** `7df7c8366fbe…` |
| Revolut | 10.159 | APKPure | (no rotation) | RSA-4096 `9c9be07135e9…` |
| Nubank | 10.12.66 | APKPure | (no rotation) | RSA-2048 `8265616bcce3…` |
| Mercado Pago | 2.465.2 | APKPure | (no rotation) | RSA-2048 `0e42f7621523…` |
| TikTok | 48.1.4 | device | (no rotation) | RSA-2048 `9041803e91bc…` |
| **Itaú** | 7.156.2 | APKPure | (no rotation) | **RSA-1024** `9781efebe132…` |
| **PayPal** | 10.21.2 | APKPure | (no rotation) | **RSA-1024** `c7c62ea0f6e2…` |
| **Telegram** | 13.4.6 | device | (no rotation) | **RSA-1024** `49c1522548eb…` |
| **X (Twitter)** | 12.50.0 | device | (no rotation) | **RSA-1024** `0fd9a0cfb07b…` |
| **Discord** | 357.13 | device | (no rotation) | **RSA-1024** `3c39d23cf936…` |

Full SHA-256 fingerprints are in `data/apk-signers-*.json`.

Reading it:
- These keys were created in 2009–2015 (Itaú 2009-12, PayPal 2009-07, WhatsApp 2010-06). That was before Android had any way to change a signing key.
- **RSA-1024 and DSA-1024 are below today's classical minimum.** NIST SP 800-131A disallows both for generating new signatures. We know of no public factorization of a 1024-bit RSA key. This is a classical-strength gap; it does not depend on quantum computers.
- **Key rotation (v3.1) works.** WhatsApp, Instagram, Netflix, Signal and Gmail already sign with RSA-4096 for Android 13+. The old key still governs devices on Android ≤ 12, because the v3.0 block keeps the legacy signer for `minSdk 24–32`.
- **Quantum angle:** every signer here is RSA or DSA, so all of them fall to Shor. No signing scheme in Android accepts a PQ key today.

## 2. "ML-KEM" inside banking apps is (mostly) a library side effect

Nubank, PayPal, Revolut, Mercado Pago, Santander and Itaú contain strings such as `ML-KEM`, `ML-DSA`, `Kyber` and `Dilithium`. `string_xref.py` traces them:

- Nubank, PayPal, Revolut: every `ML-KEM` and `ML-DSA` reference sits in `org.bouncycastle.*` (provider registration and key-pair generator classes), plus Tink's `PemKeyType` for PayPal. **This is BouncyCastle 1.79+ shipping PQ algorithms.** It is not evidence that the bank uses them.
- Nubank: a third-party payment SDK (`com.mypinpad.tsdk`, obfuscated) also references `Kyber`. Its purpose is **open**.

Conclusion: **no evidence that any of these banking apps uses PQ cryptography at the application layer.** The PQ these apps get comes from TLS (see §4).

## 3. WhatsApp ships a post-quantum Noise handshake behind a flag

WhatsApp's client↔server transport is Noise Pipes with Curve25519 (whitepaper v10, p.35). In `classes.dex`, obfuscated class `X.1FT` (decompiled with jadx, method `A07`) selects a KEM by name from a **remote config value**, after checking a boolean flag:

```java
if (A01(C1FU.A0C, this)) {                       // feature flag
    String A0v = A00(this).A0v(C021009u.A02, C1FU.A0m);   // config string
    ... A0v.equals("MLKEM768")          -> 0
    ... A0v.equals("X25519MLKEM512_FB") -> 1
    ... A0v.equals("MLKEM512X25519")    -> 2
}
return null;                                      // flag off: no KEM
```

Method `A06` in the same class picks a handshake pattern: `"XXKEM_EPH_ONLY"`, `"IKKEM_FS"`, `"XXKEM_EPH_IKKEM2"`. `XX` and `IK` are Noise handshake patterns. The `KEM` suffix matches the PQNoise / KEM-Noise line of work.

- **confirmed:** WhatsApp 2.26.49.6 contains client code for KEM-based (hybrid) Noise handshakes with ML-KEM-768 and ML-KEM-512 + X25519, gated by server-side configuration.
- **open:** whether the flag is on for any user, and whether this covers only the client↔server channel. The pattern names point that way. The E2E Signal-protocol layer showed no KEM in this pass.
- This fits Meta's statement to the EFF (2026-12-03) that it is "in the process of" rolling out PQ for WhatsApp.

## 4. Which TLS stacks the apps ship

The string `X25519MLKEM768` appears in a bundled native TLS library (BoringSSL/Cronet) in **Discord, Gmail, Instagram, Netflix, X, TikTok, Telegram, Itaú, Nubank and Signal**. Those apps can negotiate the hybrid PQ key exchange even on old Android versions. The others (WhatsApp, PayPal, Mercado Pago, Revolut, Santander) do not ship a native lib with that string. They rely on the OS TLS stack (Conscrypt), or on an embedded stack without it (Revolut bundles OpenSSL 3.x and mbedTLS). For those apps, PQ on the wire depends on the Android version (**open**: Conscrypt's PQ status per Android release).

## 5. Pinning and key storage (presence only)

| app | network-config pinning | code pinning lib | StrongBox API referenced | biometric-bound keys referenced |
|---|---|---|---|---|
| Itaú | **69 pins / 12 pin-sets / 26 domains**, cleartext off | — | no | CryptoObject |
| WhatsApp | 22 pins | — | yes | yes |
| Instagram | 18 pins | — | yes | yes |
| PayPal | — (cleartext off) | OkHttp CertificatePinner, TrustKit | yes | yes |
| Mercado Pago | — | OkHttp CertificatePinner | yes | yes |
| Santander BR | — | OkHttp CertificatePinner | yes | yes |
| Nubank | — | — (none visible) | yes | yes |
| Revolut | — (cleartext off) | — | yes | yes |
| Signal | — | OkHttp CertificatePinner | no | no |

Libraries bundled across the set: BouncyCastle (11/15; WhatsApp ships the SpongyCastle fork), Tink (9/15), SQLCipher (6/15), libsignal (WhatsApp, Signal). Raw lists are in `data/`.
