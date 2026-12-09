#!/usr/bin/env python3
"""
apk_audit.py - static, read-only look at the cryptography an Android app ships.

For each app (a folder holding its base.apk + split APKs, or one .apk/.xapk) it records:
  - the ORIGINAL (v1/v2) signer certificate: key algorithm, size, subject, SHA-256
    (for the current, possibly rotated v3/v3.1 signers use tools/apk_signers.py)
  - network security config: certificate pinning present, number of pins,
    cleartext policy
  - native libraries shipped (arm64-v8a), and crypto-library markers inside them
  - crypto markers in the DEX string tables: cipher transformations, curves,
    signature algorithms, PQ names, key-store usage, crypto/pinning/RASP libraries

It never installs or runs the app and never extracts secrets: it only counts
fixed, public algorithm and library names. A marker that is absent proves
nothing (string encryption and obfuscation hide constants). A marker that is
present means the code references it. It does not prove the code path runs.

Usage:
  python tools/apk_audit.py <apps_root> <out.json>
  apps_root contains one folder (or .apk/.xapk) per package name.
Needs: androguard (pip install androguard)
"""
import hashlib
import io
import json
import re
import sys
import zipfile
from pathlib import Path

import logging
logging.disable(logging.CRITICAL)
from loguru import logger  # androguard logs through loguru
logger.remove()
from androguard.core.apk import APK
from androguard.core.axml import AXMLPrinter

# exact DEX string constants (cipher transformations, algorithm names)
EXACT = [
    "AES/GCM/NoPadding", "AES/CBC/PKCS5Padding", "AES/CBC/PKCS7Padding", "AES/CBC/NoPadding",
    "AES/ECB/PKCS5Padding", "AES/ECB/NoPadding", "AES/CTR/NoPadding", "AES",
    "RSA/ECB/PKCS1Padding", "RSA/ECB/OAEPWithSHA-256AndMGF1Padding",
    "RSA/ECB/OAEPWithSHA-1AndMGF1Padding", "RSA/NONE/OAEPPadding", "RSA",
    "ChaCha20-Poly1305", "ChaCha20/Poly1305/NoPadding", "DESede", "DESede/CBC/PKCS5Padding",
    "SHA256withECDSA", "SHA256withRSA", "SHA256withRSA/PSS", "SHA512withECDSA", "Ed25519",
    "EdDSA", "X25519", "XDH", "ECDH", "EC", "secp256r1", "prime256v1", "secp384r1",
    "secp256k1", "HmacSHA256", "HmacSHA512", "HmacSHA1", "PBKDF2WithHmacSHA256",
    "PBKDF2WithHmacSHA1", "PBKDF2WithHmacSHA512", "SHA-256", "SHA-1", "MD5",
    "AndroidKeyStore", "ML-KEM", "ML-KEM-768", "ML-KEM-1024", "MLKEM768", "Kyber",
    "KYBER", "ML-DSA", "Dilithium", "X25519MLKEM768",
]
# method/field names that appear in the string table
NAMES = [
    "setIsStrongBoxBacked", "setUserAuthenticationRequired", "setInvalidatedByBiometricEnrollment",
    "setUnlockedDeviceRequired", "setAttestationChallenge", "BiometricPrompt",
    "CryptoObject", "getKeyAttestation", "setUserAuthenticationParameters",
]
# type-descriptor prefixes = libraries bundled in the DEX
LIBS = {
    "BouncyCastle": b"Lorg/bouncycastle/",
    "SpongyCastle": b"Lorg/spongycastle/",
    "Tink": b"Lcom/google/crypto/tink/",
    "Conscrypt": b"Lorg/conscrypt/",
    "libsignal (new)": b"Lorg/signal/libsignal/",
    "libsignal (legacy)": b"Lorg/whispersystems/libsignal/",
    "SQLCipher": b"Lnet/zetetic/database/sqlcipher/",
    "SQLCipher (old)": b"Lnet/sqlcipher/",
    "OkHttp CertificatePinner": b"Lokhttp3/CertificatePinner",
    "TrustKit": b"Lcom/datatheorem/android/trustkit/",
    "Jetpack Security": b"Landroidx/security/crypto/",
    "Play Integrity": b"Lcom/google/android/play/core/integrity/",
    "SafetyNet": b"Lcom/google/android/gms/safetynet/",
    "Promon SHIELD": b"Lno/promon/",
    "Appdome": b"Lcom/appdome/",
    "Zimperium": b"Lcom/zimperium/",
    "Guardsquare": b"Lcom/guardsquare/",
    "Lexis/ThreatMetrix": b"Lcom/lexisnexisrisk/threatmetrix/",
    "Nimbus JOSE": b"Lcom/nimbusds/",
    "jjwt": b"Lio/jsonwebtoken/",
    "libsodium/lazysodium": b"Lcom/goterl/lazysodium/",
    "Google FIDO2": b"Lcom/google/android/gms/fido/",
    "Credential Manager": b"Landroidx/credentials/",
}
# substrings searched (case-insensitive) in native libraries
NATIVE = {
    "BoringSSL": b"boringssl", "OpenSSL 1.x": b"openssl 1.", "OpenSSL 3.x": b"openssl 3.",
    "X25519MLKEM768": b"x25519mlkem768", "ML-KEM": b"mlkem", "Kyber": b"kyber",
    "libsignal": b"libsignal", "libsodium": b"libsodium", "SQLCipher": b"sqlcipher",
    "mbedTLS": b"mbedtls", "wolfSSL": b"wolfssl", "Cronet": b"cronet",
    "WebRTC SRTP": b"srtp", "Widevine": b"widevine",
}


def apk_blobs(target: Path):
    """Yield (name, bytes) of every APK belonging to one app."""
    if target.is_dir():
        for p in sorted(target.glob("*.apk")):
            yield p.name, p.read_bytes()
        for p in sorted(target.glob("*.xapk")):
            yield from apk_blobs(p)
    elif target.suffix == ".xapk":
        with zipfile.ZipFile(target) as z:
            for n in z.namelist():
                if n.endswith(".apk"):
                    yield n, z.read(n)
    elif target.suffix == ".apk":
        yield target.name, target.read_bytes()


def exact_hits(data: bytes, strings):
    hits = set()
    for s in strings:
        b = s.encode()
        if len(b) < 128 and (bytes([len(b)]) + b + b"\x00") in data:
            hits.add(s)
    return hits


def signer(apk: APK):
    out = {"v1": apk.is_signed_v1(), "v2": apk.is_signed_v2(), "v3": apk.is_signed_v3(),
           "certs": []}
    certs = []
    try:
        certs = apk.get_certificates()
    except Exception:
        pass
    for c in certs:
        pk = c.public_key
        algo = pk.algorithm.upper()
        size = pk.bit_size
        curve = ""
        if algo == "EC":
            try:
                curve = pk.curve[1]
            except Exception:
                curve = ""
        subj = c.subject.native
        out["certs"].append({
            "key": algo, "bits": size, "curve": curve,
            "sig_alg": c["signature_algorithm"].signature_algo + "/" +
                       (c["signature_algorithm"].hash_algo or ""),
            "subject_O": subj.get("organization_name", ""),
            "subject_CN": subj.get("common_name", ""),
            "sha256": hashlib.sha256(c.dump()).hexdigest(),
            "not_before": str(c.not_valid_before.date()),
            "not_after": str(c.not_valid_after.date()),
        })
    return out


def network_config(apk: APK):
    """Find res xml whose root is <network-security-config>; summarise it."""
    res = {"found": False, "pin_sets": 0, "pins": 0, "domains": 0,
           "cleartext_permitted": None, "user_cas_trusted": False}
    for name in apk.get_files():
        if not (name.startswith("res/") and name.endswith(".xml")):
            continue
        raw = apk.get_file(name)
        if b"pin" not in raw and b"network" not in raw and b"trust-anchors" not in raw:
            continue
        try:
            xml = AXMLPrinter(raw).get_xml_obj()
        except Exception:
            continue
        if xml is None or xml.tag != "network-security-config":
            continue
        res["found"] = True
        for el in xml.iter():
            tag = el.tag
            if tag == "pin-set":
                res["pin_sets"] += 1
            elif tag == "pin":
                res["pins"] += 1
            elif tag == "domain":
                res["domains"] += 1
            elif tag == "certificates":
                src = [v for k, v in el.attrib.items() if k.endswith("src")]
                if "user" in src:
                    res["user_cas_trusted"] = True
            for k, v in el.attrib.items():
                if k.endswith("cleartextTrafficPermitted") and tag == "base-config":
                    res["cleartext_permitted"] = v
        break
    return res


def audit_app(pkg: str, target: Path):
    dex_hits, name_hits, libs, native_libs, native_hits = set(), set(), set(), set(), set()
    base = None
    apks = []
    for name, blob in apk_blobs(target):
        apks.append(name)
        with zipfile.ZipFile(io.BytesIO(blob)) as z:
            for n in z.namelist():
                if re.fullmatch(r"classes\d*\.dex", n):
                    d = z.read(n)
                    dex_hits |= exact_hits(d, EXACT)
                    name_hits |= exact_hits(d, NAMES)
                    for lib, pref in LIBS.items():
                        if pref in d:
                            libs.add(lib)
                    if base is None:
                        base = blob
                elif n.startswith("lib/") and n.endswith(".so"):
                    native_libs.add(n.split("/")[-1])
                    low = z.read(n).lower()
                    for k, v in NATIVE.items():
                        if v in low:
                            native_hits.add(k)
    info = {"package": pkg, "apks": apks}
    if base is not None:
        a = APK(base, raw=True)
        info.update(version=a.get_androidversion_name(), target_sdk=a.get_target_sdk_version(),
                    # androguard only sees the original (v1/v2) signer; rotated v3/v3.1
                    # signers come from tools/apk_signers.py (Google apksigner)
                    min_sdk=a.get_min_sdk_version(), legacy_signer=signer(a),
                    network_security_config=network_config(a))
    info.update(dex_crypto_constants=sorted(dex_hits), keystore_api=sorted(name_hits),
                bundled_libs=sorted(libs), native_lib_count=len(native_libs),
                native_libs=sorted(native_libs), native_markers=sorted(native_hits))
    return info


def main():
    root, dst = Path(sys.argv[1]), Path(sys.argv[2])
    results = []
    for t in sorted(root.iterdir()):
        pkg = (t.stem if t.is_file() else t.name).split("@")[0]
        try:
            results.append(audit_app(pkg, t))
            r = results[-1]
            s = r.get("legacy_signer", {})
            c = (s.get("certs") or [{}])[0]
            print(f"{pkg:<34} v{r.get('version','?')}  sign v1/v2/v3={int(s.get('v1',0))}"
                  f"{int(s.get('v2',0))}{int(s.get('v3',0))} {c.get('key','?')}-{c.get('bits','?')} "
                  f"pins={r.get('network_security_config',{}).get('pins','?')} "
                  f"libs={','.join(r['bundled_libs'])}")
        except Exception as e:
            print(f"{pkg}: ERROR {type(e).__name__}: {e}")
            results.append({"package": pkg, "error": f"{type(e).__name__}: {e}"})
    dst.write_text(json.dumps(results, indent=1, ensure_ascii=False), encoding="utf-8")


if __name__ == "__main__":
    main()
