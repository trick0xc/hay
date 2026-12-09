# The life of a key: generation → storage → exchange, on one phone and 15 APKs (lab 10, 2026-12-09)

> **Resumo (pt-BR):** seguimos uma chave do nascimento à troca. **Geração:** nos 15 apps, quem cria chave pede ao Android Keystore (TEE/StrongBox) um par que o app nunca vê — Nubank, WhatsApp, Mercado Pago e Instagram são os que mais usam; Itaú usa Keystore mas **nunca pede StrongBox**; Signal gera as próprias chaves X25519 **e uma chave KEM (ML-KEM)** no código do libsignal, fora do Keystore. Passkeys (chave ES256 nascida no autenticador) em Itaú, Mercado Pago, PayPal e Santander. **Material no APK:** quase todo "private key" que aparece é certificado público (3-D Secure, CAs de pinning) ou chave de teste de biblioteca; a exceção foi **um app que embute dois arquivos que são chaves privadas RSA-2048 sem cifra** — segurado fora deste repo até decidir divulgação (reportado em separado). **Troca TLS:** capturamos um handshake real do nosso host — o ClientHello carrega um `key_share` de 1216 bytes (X25519+ML-KEM-768); contra um host clássico do Itaú o share tem 38 bytes. O handshake gravado **não** entrega a chave de sessão: ela é derivada do segredo compartilhado que nenhum dos lados transmite. **Da pública chega na privada?** Classicamente não (RSA-2048 ≈ 3,5×10¹⁰ vezes o esforço do RSA-896 já fatorado; P-256 ≈ 2¹²⁸ operações, sem atalho sub-exponencial). Com Shor, sim — e é por isso que a troca de chaves é o que o *harvest now* colhe. **Conscrypt (Android 13 deste aparelho) oferece o híbrido por padrão.**

Method note: static passes with `tools/key_lifecycle.py` over the 15 APKs of [android-apks](2026-12-09-android-apks.md) (same files/versions). The capture is of **our own traffic on our own machine** (OpenSSL 3.5.9 + Windows `pktmon`); no third-party host was sent anything but an ordinary TLS handshake, no application data, no credentials. A call site means the code *can* do it, not that the path runs (**confirmed-static** vs **open-runtime** marked throughout). The DEX passes miss Flutter/Dart (Nubank) and obfuscated/string-encrypted code; absence proves nothing.

---

## 1. Generation: where each key is born

`key_lifecycle.py calls` parses every DEX method's bytecode and counts, per key-lifecycle API, which classes **invoke** it, bucketed into the app's own package vs. a bundled library. Raw: `data/key-calls-2026-12-09.json`.

**Three places a key is born:**

1. **Inside the Android Keystore (TEE, or StrongBox = a separate secure element).** `KeyGenParameterSpec$Builder` → `KeyPairGenerator`/`KeyGenerator` with provider `AndroidKeyStore`. The private key never enters the app's address space; the app gets a handle. Attestation can prove to a server that the key lives in hardware.

| app | `KeyGenParameterSpec` sites | StrongBox requested | user-auth bound | attestation | reading |
|---|---|---|---|---|---|
| Nubank | 37 | 6 | 19 | 5 | heaviest Keystore user; StrongBox via `com.mypinpad` (payment SDK, Q5) and the Flutter secure-storage plugin |
| WhatsApp | 28 | 2 | 19 | 5 | keys bound to biometric unlock |
| Mercado Pago | 33 | 3 | 5 | 17 | most attestation calls (proves hardware key to server) |
| Instagram | 22 | 6 | 4 | 4 | |
| PayPal | 22 | 3 | 7 | 3 | plus Tink keysets (androidx + `com.zettle`) |
| Santander | 15 | 1 | 3 | 0 | passkeys via `com.ownid` SDK |
| Revolut | 10 | 3 | 7 | 0 | StrongBox via `com.fourthline` KYC SDK |
| **Itaú** | 18 | **0** | 0 | 0 | uses the Keystore but **never calls `setIsStrongBoxBacked`** and requests no attestation; also ships private keys in assets (§2) |
| Telegram | 5 | 0 | 7 | 0 | |
| Signal | 2 | 0 | 0 | 0 | barely uses the Keystore — identity keys live elsewhere (below) |

2. **In the app's own process, by a crypto library.** `KeyFactory.generatePrivate` (key from bytes the app holds), `SecretKeySpec` (raw symmetric key), `SecretKeyFactory` (PBKDF2). These keys are in RAM and only as safe as the process.
   - **Signal** is the clearest: `org.signal.libsignal.protocol.ecc.Curve.generateKeyPair` (X25519 identity/prekeys) is called **7×** in `securesms` + 2× in `org.signal`, and **`KEMKeyPair.generate` (ML-KEM) once** — the PQXDH/SPQR post-quantum prekey. Signal's E2E identity keys are generated in-process and stored in its SQLCipher DB, **not** the Android Keystore. (confirmed-static; libsignal is unobfuscated.)

3. **In a separate authenticator, for passkeys.** `androidx.credentials.CreatePublicKeyCredentialRequest` / `Fido2ApiClient` → the platform authenticator (Keystore/StrongBox) or a security key makes an **ES256 (ECDSA P-256)** credential; the app only ever sees the public key and assertions.
   - Found in **Itaú** (`br.com.itau…`), **Mercado Pago** (androidx 10×), **PayPal** (androidx 12×), **Santander** (androidx 11× + `com.ownid` 3×). (confirmed-static that the code requests passkey creation; whether a given user has a passkey is open-runtime.)

**What the APK actually sees:** for buckets (1) and (3), never the private key — only handles, public keys, attestations, assertions. For (2), the raw key is in process memory. This is the single most important storage fact, and it is why app-signing keys and the Keystore matter more than any string in the DEX.

---

## 2. Private-key material shipped inside the APK

`key_lifecycle.py material` scanned every file in all 15 apps (176k files) for key stores (JKS/JCEKS/PKCS#12/BKS), PEM private keys, service-account JSON and private JWKs. Raw: `data/key-material-2026-12-09.json`.

**What it found, and what is a false positive:**

- **Public certificates, not keys (expected, benign):** PayPal and X/Twitter ship `ds-*.pem` — **3-D Secure directory-server CA certificates** (Amex, Visa, Mastercard, Discover, JCB, Cartes Bancaires) used to validate the EMV 3DS flow; all public. Santander ships pinning CAs in `res/raw/*.pem`. Signal ships `signal_mobilecoin_authority.der`. All public certs.
- **Known library test artifacts (benign):** `com/google/api/client/googleapis/google.p12` (Gmail, TikTok) is the long-standing placeholder P12 from `google-api-client`. PayPal's `test-ca-rsa-cert.pem` / `test-ca-ec-cert.pem` are test **certs** (public).
- **"JWK with private part" in PayPal and Santander = false positive.** The match is a JOSE **serialization template** (`{"e":"%s","kty":"RSA","n":"%s"}`, `{"crv":"%s","kty":"EC","x":"%s","y":"%s"}`); the `"d"` my regex caught is an adjacent `%s` placeholder, not a value. No embedded private JWK.
- **"PEM header only" hits in DEX/`.so` = false positive.** The constant `-----BEGIN … PRIVATE KEY-----` is a **PEM parser format string** (Nubank's `libapp.so`, several apps' DEX), not a key.
- **Real private keys: one app.** Two files parse as **unencrypted RSA-2048 PKCS#8 private keys**. Because this is a bank app and the purpose is not established, the exact paths and fingerprints are **held out of this public finding** and recorded privately, pending a disclosure decision (reported separately to the operator). Treated as a secret: the keys were never used, tested, or sent anywhere. Not claimed to be an exploitable credential — the shared-by-every-install nature means it provides no confidentiality in the first place; purpose undetermined (the filenames are not referenced by any DEX string).

Takeaway: a scan for shipped private keys mostly turns up public certs and test fixtures. The signal-to-noise is low; every hit must be parsed, not counted.

---

## 3. The TLS exchange: a real capture, and why a recording does not yield the session key

Captured on our own machine: `openssl s_client -trace -keylogfile` to `www.itau.com.br` (a host that negotiates the hybrid), with Windows `pktmon` recording the packets independently. Artifacts: `cap/itau.pcapng`, `cap/keys.log`, offered groups `X25519MLKEM768:X25519:secp256r1`.

**On the wire (from the trace, re-confirmed by byte-signature in the pcapng):**

| message | key_share group | size | what the bytes are |
|---|---|---|---|
| ClientHello | X25519MLKEM768 (0x11EC) | **1216 B** (`len 0x04C0`) | client's X25519 public key (32 B) **+** ML-KEM-768 encapsulation key (1184 B) |
| ServerHello | X25519MLKEM768 | **1120 B** (`len 0x0460`) | server's X25519 public key (32 B) **+** ML-KEM-768 ciphertext (1088 B) |
| Certificate, CertVerify, Finished | — | — | **encrypted** under the handshake traffic key (TLS 1.3) |

Contrast, same capture method, a **classical** Itaú legacy host (`mobilecartoes.itau.com.br`): TLS **1.2**, ClientHello key_share = **38 B** (X25519, 32-byte key), server `ServerKeyExchange` names `secp256r1`, and the certificate travels **in the clear**.

**Where each key exists, and for how long:**

- **Long-lived:** the server's **certificate** private key (RSA-2048 or P-256), on the server/HSM, never on the wire. It only *signs* the handshake; it is not the key that encrypts data.
- **Ephemeral, per-connection:** each side's **X25519 private scalar** and **ML-KEM decapsulation key**. Born at ClientHello/ServerHello, live in each endpoint's RAM for the handshake, discarded after. Only the **public** halves are transmitted.
- **Derived, never transmitted:** the ECDHE **and** ML-KEM shared secrets are combined, run through HKDF, and become the handshake and application traffic secrets. Our `keys.log` holds exactly these five, written **by our own client because it is an endpoint**: `CLIENT/SERVER_HANDSHAKE_TRAFFIC_SECRET`, `CLIENT/SERVER_TRAFFIC_SECRET_0`, `EXPORTER_SECRET`.

**Why a recorded handshake does not give an eavesdropper the session key:** the packets carry only public key shares. The session secret is computed from the *private* scalar/decapsulation key, which never leaves the endpoints. To get it from the recording you must solve the key exchange — the discrete log behind X25519/P-256 **and** the ML-KEM problem. Classically infeasible (§4). This is the whole game: the key exchange, not the certificate, is what *harvest-now-decrypt-later* needs, and the hybrid share is there so that a future quantum computer that breaks X25519 still faces ML-KEM.

---

## 4. "From the public key, can you reach the private key?" — the real bound

The eavesdropper in §3 has the public key shares. Reaching the secret means breaking the underlying hard problem.

**Factoring (RSA), GNFS cost.** The general number field sieve runs in `L_N[1/3, c] = exp((c+o(1))·(ln N)^(1/3)·(ln ln N)^(2/3))`, `c=(64/9)^(1/3)≈1.923`. Computing the exponent (`key_lifecycle`-adjacent script, reproducible):

- RSA-896: exponent ≈ **56.74**
- RSA-2048: exponent ≈ **81.02**
- ratio = `exp(81.02 − 56.74) = exp(24.28) ≈ 3.5×10¹⁰`

So RSA-2048 is about **3.5×10¹⁰ — thirty-five billion times** — the effort of **RSA-896, which was actually factored in 2026-09** (~30 GPU-years, ~2048 GPUs). This reproduces the map's "~35 billion×" **from the cost model, not from the article** (study register Q9, closed). Same model: RSA-2048 vs RSA-1024 ≈ 1.2×10⁹×; RSA-3072 vs RSA-2048 ≈ 3.8×10⁶× (why 3072 is the NSA stopgap).

**Elliptic-curve discrete log (P-256, X25519).** No sub-exponential algorithm is known. The best is Pollard's rho at `√n ≈ 2^128` group operations for a 256-bit curve — `3.4×10³⁸` operations. That is why 256-bit ECC ≈ 128-bit security (≈ RSA-3072) in far fewer bits, and why nobody has come close.

**What Shor changes.** On a cryptographically relevant quantum computer, both problems become polynomial. Resource estimates (Roetteler et al. 2017; Gidney–Ekerå 2019) put 256-bit ECDLP at ≈ **2330 logical qubits** and RSA-2048 at ≈ **4098 logical qubits** (millions of physical qubits with error correction). **No such machine exists** (today: hundreds to low-thousands of noisy physical qubits). Two consequences: (a) P-256/X25519 need *fewer* qubits than RSA-2048, so the curves fall **first**; (b) a 2026 handshake recorded today is openable the day a CRQC runs — the key exchange is the asset, which is why the hybrid (ML-KEM, not reducible to DLP/factoring) is deployed on the KEX before anything else.

---

## 5. Decrypting our own traffic, and what each Android version permits

**The mechanism (demonstrated).** A TLS endpoint can log its own session secrets. OpenSSL/BoringSSL expose `SSL_CTX_set_keylog_callback`; the convention is the `SSLKEYLOGFILE` env var. We produced `cap/keys.log` from our own client; fed to Wireshark's *(Pre)-Master-Secret log file*, it decrypts the very capture from §3. This is possible **because we are an endpoint**, not because the handshake leaks — it is the §3/§4 point restated.

**On this device (Samsung SM-M526B, Android 13, rooted/Magisk):**

- The OS TLS library is **Conscrypt** (APEX module `com.google.android.conscrypt`, build **374235000**, security patch 2025-05), pulled and examined (`libssl.so`, `libcrypto.so`, `conscrypt.jar`). `libssl.so` exports `SSL_CTX_set_keylog_callback` and the `CLIENT_RANDOM`/`CLIENT_TRAFFIC_SECRET` labels — the keylog machinery is compiled in.
- A **third-party production app** does not call the keylog callback, so there is no file to read. Getting its secrets needs either a **debuggable** build (you control the process) or, on a rooted device, **hooking** the app's `SSL_CTX_new`/keylog callback (e.g., Frida) — *your device, your app*. Frida is **not installed here; this step was not run** (needs Frida on the device).
- Capturing the packets needs a sniffer on the device (`tcpdump`/PCAPdroid) — **neither is present**; not run. The §3 capture was done on the host instead.

**What each Android version permits (the Conscrypt angle, Q2 — partly closed):** see §6-adjacent — on **this Android 13 build**, Conscrypt leaves the TLS group list unset and delegates to BoringSSL's compiled default, which (byte array at `libssl.so` offset `0x13278`: `ec 11 1d 00 17 00 18 00` = `{X25519MLKEM768, X25519, secp256r1, secp384r1}`) puts the **hybrid first**. So every app on this phone that uses the OS stack and does not override the groups **offers `X25519MLKEM768` by default** — which closes the client half for the four bank apps that rely on Conscrypt ([bank-api-tls](2026-12-09-bank-api-tls.md)): on Android 13 they get the hybrid. Older Android releases whose mainline Conscrypt predates ML-KEM (≈ pre-2025 builds) do not; the full version matrix stays **open**.

---

## 6. The key, end to end

| key | born where | lives where | who sees the private half | how it leaks | defence |
|---|---|---|---|---|---|
| **App signing key** (RSA/DSA) | developer, once | developer HSM/keystore; public cert in every APK | only the developer | key theft → forged "update"; RSA-1024/DSA-1024 are below the classical bar ([android-apks](2026-12-09-android-apks.md)) | 4096-bit key, v3.1 rotation, hardware custody |
| **TLS cert key** (RSA-2048 / P-256) | server/CA | server/HSM | server operator | HSM compromise; Shor (future) | ML-DSA cert (not yet deployed anywhere we saw) |
| **TLS ephemeral** (X25519 + ML-KEM) | each endpoint, per connection | endpoint RAM, handshake only | nobody (discarded) | solve the KEX: DLP+ML-KEM. Classical: infeasible; Shor: X25519 only | **hybrid X25519MLKEM768** (default on this phone, §5) |
| **Keystore key** (P-256/AES) | TEE/StrongBox, on device | secure hardware; app holds a handle | nobody (not even the app) | device + user-auth bypass; side channel | StrongBox, `setUserAuthenticationRequired`, attestation (§1) — Itaú requests none |
| **Passkey** (ES256 / P-256) | platform authenticator | Keystore/StrongBox or security key | nobody | phishing-resistant by design; Shor breaks P-256 later | migrate credential algs after KEX (fase posterior) |
| **E2E identity** (X25519 + ML-KEM, Signal) | app process (libsignal) | SQLCipher DB on device | the app process | device compromise; Shor on X25519 (ML-KEM covers it) | PQXDH/SPQR already shipped (§1) |
| **Key in assets** (symmetric or RSA) | developer | plaintext/obfuscated in the APK | **anyone who unpacks the APK** | unzip the file | never ship a private key in the client; §2 |

---

## Changes to the map / register

- **Q2 (Conscrypt PQ per Android release):** closed for **this device's Android 13** — hybrid is the compiled BoringSSL default and Conscrypt doesn't override it; apps on the OS stack offer it. Full version matrix still open.
- **Q5 (`com.mypinpad` / Kyber):** advanced — in Nubank, `com.mypinpad` is one of the StrongBox-backed key generators (§1); Kyber role still open.
- **Q9 (rederive 35-billion×):** closed — `exp(ΔL-exponent)=3.5×10¹⁰` from the GNFS model (§4).
- New tool `tools/key_lifecycle.py` (calls + material passes). New data: `data/key-calls-2026-12-09.json`, `data/key-material-2026-12-09.json`.
- One app ships unencrypted RSA-2048 private keys; held private pending disclosure (§2).

## Next

- Frida on the device → hook a chosen app's keylog callback, decrypt that app's own session in Wireshark (deliverable 5, end-to-end on the device).
- Determine the embedded private keys' purpose (decompile the asset loader) before any disclosure decision.
- Conscrypt group default across Android 10–14 (finish Q2).
