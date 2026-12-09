#!/usr/bin/env python3
"""
key_lifecycle.py - static map of where an Android app makes, stores and loads keys.

Two passes, both read-only, over the APKs we already have (never installs or runs
anything, never prints key material):

  calls     For each API that creates, stores, imports or loads a key (Android
            Keystore, KeyPairGenerator, KeyGenerator, KeyAgreement, KeyFactory,
            SecretKeySpec, Tink, Jetpack Security, BiometricPrompt, passkeys,
            libsignal), list the classes whose bytecode INVOKES it, bucketed by
            package (the app's own code vs. a bundled SDK). Uses a small DEX
            parser: method_ids table + a walk of every code_item's instructions.

  material  Look for private-key material shipped inside the APK: key stores
            (JKS/JCEKS/PKCS#12/BKS), PEM private keys, JSON service-account keys,
            JWKs with a private part, in every file (assets, res, DEX, .so).
            For each hit it records path, kind, size, SHA-256 of the file and,
            when the key parses, its type and size. It never writes the key.

A call site means the code CAN do it; it does not prove the path runs.

Usage:
  python tools/key_lifecycle.py calls    <apps_root> [<apps_root> ...] <out.json>
  python tools/key_lifecycle.py material <apps_root> [<apps_root> ...] <out.json>
"""
import hashlib
import io
import json
import re
import struct
import sys
import zipfile
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from apk_audit import apk_blobs  # noqa: E402

# ---------------------------------------------------------------- targets
KS = "Landroid/security/keystore/"
TARGETS = {
    # key born inside Android Keystore (TEE / StrongBox); app gets a handle only
    "keystore.spec":            [(KS + "KeyGenParameterSpec$Builder;", "<init>")],
    "keystore.strongbox":       [(KS + "KeyGenParameterSpec$Builder;", "setIsStrongBoxBacked")],
    "keystore.user_auth":       [(KS + "KeyGenParameterSpec$Builder;", "setUserAuthenticationRequired"),
                                 (KS + "KeyGenParameterSpec$Builder;", "setUserAuthenticationParameters"),
                                 (KS + "KeyGenParameterSpec$Builder;", "setUserAuthenticationValidityDurationSeconds")],
    "keystore.attestation":     [(KS + "KeyGenParameterSpec$Builder;", "setAttestationChallenge")],
    "keystore.unlocked_only":   [(KS + "KeyGenParameterSpec$Builder;", "setUnlockedDeviceRequired")],
    "keystore.import":          [(KS + "KeyProtection$Builder;", "<init>")],
    "keystore.keyinfo":         [(KS + "KeyInfo;", "isInsideSecureHardware"), (KS + "KeyInfo;", "getSecurityLevel")],
    "keystore.load":            [("Ljava/security/KeyStore;", "getInstance"), ("Ljava/security/KeyStore;", "load")],
    "keystore.get_key":         [("Ljava/security/KeyStore;", "getKey"), ("Ljava/security/KeyStore;", "getEntry")],
    "keystore.set_entry":       [("Ljava/security/KeyStore;", "setEntry"), ("Ljava/security/KeyStore;", "setKeyEntry")],
    # generic JCA generation (provider decides: AndroidKeyStore, Conscrypt, BC)
    "jca.keypair_gen":          [("Ljava/security/KeyPairGenerator;", "generateKeyPair"),
                                 ("Ljava/security/KeyPairGenerator;", "genKeyPair")],
    "jca.secret_gen":           [("Ljavax/crypto/KeyGenerator;", "generateKey")],
    "jca.key_agreement":        [("Ljavax/crypto/KeyAgreement;", "generateSecret")],
    # key comes from bytes the app already holds (server, file, derived, hardcoded)
    "bytes.private_from_bytes": [("Ljava/security/KeyFactory;", "generatePrivate")],
    "bytes.public_from_bytes":  [("Ljava/security/KeyFactory;", "generatePublic")],
    "bytes.secretkeyspec":      [("Ljavax/crypto/spec/SecretKeySpec;", "<init>")],
    "bytes.pbkdf":              [("Ljavax/crypto/SecretKeyFactory;", "generateSecret")],
    "rng.securerandom":         [("Ljava/security/SecureRandom;", "nextBytes")],
    # wrappers
    "tink.keyset_android":      [("Lcom/google/crypto/tink/integration/android/AndroidKeysetManager$Builder;", "build")],
    "tink.keyset_new":          [("Lcom/google/crypto/tink/KeysetHandle;", "generateNew")],
    "jetpack.masterkey":        [("Landroidx/security/crypto/MasterKey$Builder;", "build"),
                                 ("Landroidx/security/crypto/MasterKeys;", "getOrCreate")],
    "biometric.cryptoobject":   [("Landroid/hardware/biometrics/BiometricPrompt$CryptoObject;", "<init>"),
                                 ("Landroidx/biometric/BiometricPrompt$CryptoObject;", "<init>")],
    # passkeys: key born in the authenticator (platform or security key)
    "passkey.create":           [("Landroidx/credentials/CreatePublicKeyCredentialRequest;", "<init>"),
                                 ("Lcom/google/android/gms/fido/fido2/Fido2ApiClient;", "getRegisterPendingIntent"),
                                 ("Lcom/google/android/gms/fido/fido2/Fido2ApiClient;", "getRegisterIntent")],
    # E2E identity / session keys (libsignal, unobfuscated builds only)
    "libsignal.ec_keypair":     [("Lorg/signal/libsignal/protocol/ecc/Curve;", "generateKeyPair"),
                                 ("Lorg/signal/libsignal/protocol/ecc/ECKeyPair;", "generate"),
                                 ("Lorg/signal/libsignal/protocol/IdentityKeyPair;", "generate")],
    "libsignal.kem_keypair":    [("Lorg/signal/libsignal/protocol/kem/KEMKeyPair;", "generate")],
    # TLS client configuration
    "tls.sslcontext_init":      [("Ljavax/net/ssl/SSLContext;", "init")],
    "tls.conscrypt_groups":     [("Lorg/conscrypt/Conscrypt;", "setCurves"),
                                 ("Lorg/conscrypt/Conscrypt;", "setNamedGroups")],
}

LIB_PREFIXES = [
    "Lcom/google/android/gms/", "Lcom/google/firebase/", "Lcom/google/crypto/tink/",
    "Lcom/google/android/play/", "Lcom/google/android/libraries/", "Lcom/google/common/",
    "Landroidx/", "Lorg/bouncycastle/", "Lorg/spongycastle/", "Lokhttp3/", "Lokio/",
    "Lorg/conscrypt/", "Lorg/signal/", "Lorg/whispersystems/", "Lcom/facebook/",
    "Lnet/zetetic/", "Lnet/sqlcipher/", "Lcom/nimbusds/", "Lio/jsonwebtoken/",
    "Lcom/mypinpad/", "Lcom/datatheorem/", "Lio/sentry/", "Lcom/appsflyer/",
    "Lcom/adjust/", "Lcom/microsoft/", "Lcom/amazonaws/", "Lcom/auth0/", "Lnet/openid/",
    "Lcom/lexisnexisrisk/", "Lcom/incode/", "Lcom/facetec/", "Lcom/withpersona/",
    "Lcom/twilio/", "Lcom/stripe/", "Lcom/braintreepayments/", "Lcom/paypal/",
    "Lio/flutter/", "Lcom/reactnative", "Lcom/facebook/react/", "Lorg/chromium/",
    "Lj$/", "Ljava/", "Ljavax/", "Landroid/", "Lkotlin/", "Lkotlinx/",
]

# instruction widths (16-bit code units) by opcode
W = [1] * 256
for op, w in {0x02: 2, 0x03: 3, 0x05: 2, 0x06: 3, 0x08: 2, 0x09: 3, 0x13: 2, 0x14: 3,
              0x15: 2, 0x16: 2, 0x17: 3, 0x18: 5, 0x19: 2, 0x1a: 2, 0x1b: 3, 0x1c: 2,
              0x1f: 2, 0x20: 2, 0x22: 2, 0x23: 2, 0x24: 3, 0x25: 3, 0x26: 3, 0x29: 2,
              0x2a: 3, 0x2b: 3, 0x2c: 3, 0xfa: 4, 0xfb: 4, 0xfc: 3, 0xfd: 3, 0xfe: 2,
              0xff: 2}.items():
    W[op] = w
for a, b, w in [(0x2d, 0x3d, 2), (0x44, 0x6d, 2), (0x6e, 0x72, 3), (0x74, 0x78, 3),
                (0x90, 0xaf, 2), (0xd0, 0xe2, 2)]:
    for op in range(a, b + 1):
        W[op] = w
INVOKES = set(range(0x6e, 0x73)) | set(range(0x74, 0x79)) | {0xfa, 0xfb}


def uleb(b, p):
    r = s = 0
    while True:
        x = b[p]
        p += 1
        r |= (x & 0x7f) << s
        if x < 0x80:
            return r, p
        s += 7


class Dex:
    def __init__(self, b):
        self.b = b
        u = lambda o: struct.unpack_from("<I", b, o)[0]  # noqa: E731
        self.str_n, self.str_off = u(0x38), u(0x3c)
        self.type_n, self.type_off = u(0x40), u(0x44)
        self.meth_n, self.meth_off = u(0x58), u(0x5c)
        self.cls_n, self.cls_off = u(0x60), u(0x64)
        self._s = {}

    def string(self, i):
        if i not in self._s:
            off = struct.unpack_from("<I", self.b, self.str_off + 4 * i)[0]
            _, p = uleb(self.b, off)
            e = self.b.index(b"\x00", p)
            self._s[i] = self.b[p:e].decode("utf-8", "replace")
        return self._s[i]

    def type_name(self, t):
        return self.string(struct.unpack_from("<I", self.b, self.type_off + 4 * t)[0])

    def method(self, m):
        cls, _, name = struct.unpack_from("<HHI", self.b, self.meth_off + 8 * m)
        return self.type_name(cls), self.string(name)

    def find_methods(self, wanted):
        """{method_idx: label} for the (class, name) pairs referenced by this DEX."""
        types = set(c for c, _ in wanted)
        out = {}
        for m in range(self.meth_n):
            cls_i, _, name_i = struct.unpack_from("<HHI", self.b, self.meth_off + 8 * m)
            c = self.type_name(cls_i)
            if c in types:
                n = self.string(name_i)
                if (c, n) in wanted:
                    out[m] = wanted[(c, n)]
        return out

    def callers(self, targets):
        """yield (caller_class, target_label) for every invoke of a target method."""
        if not targets:
            return
        needles = [struct.pack("<H", m) for m in targets]
        b = self.b
        for ci in range(self.cls_n):
            base = self.cls_off + 32 * ci
            cls_idx = struct.unpack_from("<I", b, base)[0]
            data_off = struct.unpack_from("<I", b, base + 24)[0]
            if not data_off:
                continue
            p = data_off
            sf, p = uleb(b, p)
            inf, p = uleb(b, p)
            dm, p = uleb(b, p)
            vm, p = uleb(b, p)
            for _ in range(2 * (sf + inf)):
                _, p = uleb(b, p)
            cls_name = None
            for count in (dm, vm):
                midx = 0
                for _ in range(count):
                    d, p = uleb(b, p)
                    midx += d
                    _, p = uleb(b, p)
                    code, p = uleb(b, p)
                    if not code:
                        continue
                    n_units = struct.unpack_from("<I", b, code + 12)[0]
                    start = code + 16
                    insns = b[start:start + 2 * n_units]
                    if not any(nd in insns for nd in needles):
                        continue
                    i = 0
                    while i < n_units:
                        unit = struct.unpack_from("<H", insns, 2 * i)[0]
                        op = unit & 0xff
                        if op == 0 and unit in (0x100, 0x200, 0x300):
                            if unit == 0x100:
                                size = struct.unpack_from("<H", insns, 2 * i + 2)[0]
                                i += 4 + 2 * size
                            elif unit == 0x200:
                                size = struct.unpack_from("<H", insns, 2 * i + 2)[0]
                                i += 2 + 4 * size
                            else:
                                width = struct.unpack_from("<H", insns, 2 * i + 2)[0]
                                size = struct.unpack_from("<I", insns, 2 * i + 4)[0]
                                i += 4 + (size * width + 1) // 2
                            continue
                        if op in INVOKES and 2 * i + 4 <= len(insns):
                            ref = struct.unpack_from("<H", insns, 2 * i + 2)[0]
                            if ref in targets:
                                if cls_name is None:
                                    cls_name = self.type_name(cls_idx)
                                yield cls_name, targets[ref]
                        i += W[op]


def bucket(cls, pkg):
    own = "L" + pkg.replace(".", "/") + "/"
    if cls.startswith(own):
        return "app:" + pkg
    for pre in LIB_PREFIXES:
        if cls.startswith(pre):
            return pre[1:-1].replace("/", ".")
    parts = cls[1:-1].split("/")
    if len(parts) <= 2 or all(len(x) <= 3 for x in parts[:-1]):
        return "obfuscated (app or shrunk SDK)"
    return ".".join(parts[:2])


def targets_index():
    w = {}
    for label, pairs in TARGETS.items():
        for c, n in pairs:
            w[(c, n)] = label
    return w


def apps(roots):
    for root in roots:
        for t in sorted(Path(root).iterdir()):
            if t.is_dir() or t.suffix in (".apk", ".xapk"):
                yield (t.stem if t.is_file() else t.name).split("@")[0], t


def cmd_calls(roots, out):
    wanted = targets_index()
    result = []
    for pkg, t in apps(roots):
        sites = defaultdict(Counter)          # label -> bucket -> n call sites
        classes = defaultdict(set)            # label -> sample caller classes
        for _, blob in apk_blobs(t):
            with zipfile.ZipFile(io.BytesIO(blob)) as z:
                for n in z.namelist():
                    if not re.fullmatch(r"classes\d*\.dex", n):
                        continue
                    d = Dex(z.read(n))
                    tg = d.find_methods(wanted)
                    for cls, label in d.callers(tg):
                        sites[label][bucket(cls, pkg)] += 1
                        if len(classes[label]) < 12:
                            classes[label].add(cls)
        entry = {"package": pkg,
                 "calls": {k: dict(v.most_common()) for k, v in sorted(sites.items())},
                 "sample_callers": {k: sorted(v) for k, v in sorted(classes.items())}}
        result.append(entry)
        print(f"{pkg:<32} " + " ".join(f"{k.split('.')[-1]}={sum(v.values())}"
                                         for k, v in sorted(sites.items()) if k.startswith("keystore")))
    Path(out).write_text(json.dumps(result, indent=1), encoding="utf-8")


# ---------------------------------------------------------------- material
PEM_PRIV = re.compile(rb"-----BEGIN ((?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY)-----"
                      rb"[A-Za-z0-9+/=\s\\n]{64,}?-----END \1-----")
PEM_PRIV_HDR = re.compile(rb"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----")
SA_JSON = re.compile(rb'"private_key"\s*:\s*"-----BEGIN')
JWK_PRIV = re.compile(rb'"kty"\s*:\s*"(?:RSA|EC|OKP)"[^{}]{0,2000}?"d"\s*:\s*"[A-Za-z0-9_-]{20,}"')
KEYSTORE_EXT = (".jks", ".bks", ".keystore", ".p12", ".pfx", ".jceks", ".uber", ".pem", ".key")


def keystore_magic(data):
    if data[:4] == b"\xfe\xed\xfe\xed":
        return "JKS"
    if data[:4] == b"\xce\xce\xce\xce":
        return "JCEKS"
    if data[:1] == b"\x30" and b"\x02\x01\x03\x30" in data[:12]:
        return "PKCS#12 (DER, version 3)"
    if data[:4] in (b"\x00\x00\x00\x01", b"\x00\x00\x00\x02") and len(data) > 32:
        return "BKS? (version header only, unconfirmed)"
    return None


def describe_pem(blob):
    """Return key type/size of a PEM private key without exposing it."""
    try:
        from cryptography.hazmat.primitives.serialization import load_pem_private_key
        k = load_pem_private_key(blob, password=None)
        size = getattr(k, "key_size", None)
        if size is None and hasattr(k, "curve"):
            size = k.curve.name
        return f"{type(k).__name__.replace('_', '')} {size or ''}".strip()
    except TypeError:
        return "encrypted (password-protected)"
    except Exception as e:  # noqa: BLE001
        return f"unparsed ({type(e).__name__})"


def cmd_material(roots, out):
    result = []
    for pkg, t in apps(roots):
        hits, stats = [], Counter()
        for apk_name, blob in apk_blobs(t):
            with zipfile.ZipFile(io.BytesIO(blob)) as z:
                for n in z.namelist():
                    data = z.read(n)
                    stats["files"] += 1
                    h = hashlib.sha256(data).hexdigest()
                    low = n.lower()
                    if low.endswith(KEYSTORE_EXT) or low.endswith(".der"):
                        kind = keystore_magic(data) or ("PEM file" if b"-----BEGIN" in data[:64] else "by extension")
                        hits.append({"apk": apk_name, "path": n, "kind": "keystore/key file: " + kind,
                                     "bytes": len(data), "sha256": h,
                                     "has_pem_private": bool(PEM_PRIV_HDR.search(data))})
                    elif not n.startswith(("META-INF/",)):
                        km = keystore_magic(data)
                        if km in ("JKS", "JCEKS", "PKCS#12 (DER, version 3)") and not low.endswith((".dex", ".so", ".arsc")):
                            hits.append({"apk": apk_name, "path": n, "kind": "keystore by magic: " + km,
                                         "bytes": len(data), "sha256": h})
                    for m in PEM_PRIV.finditer(data):
                        blob_ = m.group(0).replace(b"\\n", b"\n")
                        hits.append({"apk": apk_name, "path": n, "kind": "PEM " + m.group(1).decode(),
                                     "key": describe_pem(blob_), "offset": m.start(),
                                     "sha256_of_pem": hashlib.sha256(blob_).hexdigest()})
                    if not PEM_PRIV.search(data):
                        for m in PEM_PRIV_HDR.finditer(data):
                            hits.append({"apk": apk_name, "path": n,
                                         "kind": "PEM header only (no body: parser/format string)",
                                         "offset": m.start()})
                            break
                    if SA_JSON.search(data):
                        hits.append({"apk": apk_name, "path": n, "kind": "JSON private_key field"})
                    if JWK_PRIV.search(data):
                        hits.append({"apk": apk_name, "path": n, "kind": "JWK with private part"})
        result.append({"package": pkg, "files_scanned": stats["files"], "hits": hits})
        print(f"{pkg:<32} files={stats['files']:<6} hits={len(hits)}")
        for x in hits:
            print("   ", x["path"][:80], "|", x["kind"], "|", x.get("key", ""), x.get("bytes", ""))
    Path(out).write_text(json.dumps(result, indent=1), encoding="utf-8")


if __name__ == "__main__":
    mode, *roots, out = sys.argv[1:]
    {"calls": cmd_calls, "material": cmd_material}[mode](roots, out)
