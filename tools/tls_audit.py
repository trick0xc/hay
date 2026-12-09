#!/usr/bin/env python3
"""
tls_audit.py - read the public TLS handshake of app hosts.

For each host it records:
  - the key-exchange group the server picks when offered what a modern
    browser offers (X25519MLKEM768 first, then X25519, then P-256),
  - whether it accepts a hybrid post-quantum group when that is the only one offered,
  - the leaf certificate's public-key algorithm and size, and its issuer.

It only performs ordinary TLS handshakes (the same thing a browser does when
opening the page). It sends no application data and no credentials.

Requires OpenSSL >= 3.5 (X25519MLKEM768). Git for Windows ships one at
  C:\\Program Files\\Git\\usr\\bin\\openssl.exe
Override with the OPENSSL environment variable.

Usage:
  python tools/tls_audit.py data/hosts.csv data/tls-YYYY-MM-DD.csv
hosts.csv columns: family,app,host
"""
import csv
import datetime as dt
import os
import re
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

OPENSSL = os.environ.get("OPENSSL") or shutil.which("openssl") or \
    r"C:\Program Files\Git\usr\bin\openssl.exe"

BROWSER_GROUPS = "X25519MLKEM768:X25519:secp256r1:secp384r1"
PQ_ONLY_GROUPS = "X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024"
TIMEOUT = 15


def handshake(host, groups):
    """Return (stdout_text, error) of one s_client handshake."""
    cmd = [OPENSSL, "s_client", "-connect", f"{host}:443", "-servername", host,
           "-groups", groups, "-showcerts"]
    try:
        p = subprocess.run(cmd, input=b"", capture_output=True, timeout=TIMEOUT)
    except subprocess.TimeoutExpired:
        return "", "timeout"
    out = p.stdout.decode("utf-8", "replace") + p.stderr.decode("utf-8", "replace")
    return out, None


def parse_group(out):
    m = re.search(r"Negotiated TLS1\.3 group:\s*(\S+)", out)
    if m:
        return m.group(1)
    # older output: "Peer Temp Key: ECDH, prime256v1, 256 bits" / "X25519, 253 bits"
    m = re.search(r"(?:Server|Peer) Temp Key:\s*([^\n]+)", out)
    if not m:
        return ""
    parts = [p.strip() for p in m.group(1).split(",")]
    if parts[0] == "ECDH" and len(parts) > 1:
        return {"prime256v1": "secp256r1"}.get(parts[1], parts[1])
    return parts[0]


def parse_protocol(out):
    m = re.search(r"Protocol\s*:\s*(\S+)", out) or re.search(r"New, (TLSv[\d.]+)", out)
    return m.group(1) if m else ""


def leaf_cert(out):
    m = re.search(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", out, re.S)
    if not m:
        return "", "", ""
    p = subprocess.run([OPENSSL, "x509", "-noout", "-text"], input=m.group(0).encode(),
                       capture_output=True, timeout=TIMEOUT)
    text = p.stdout.decode("utf-8", "replace")
    alg = re.search(r"Public Key Algorithm:\s*(\S+)", text)
    bits = re.search(r"Public-Key:\s*\((\d+) bit\)", text)
    curve = re.search(r"NIST CURVE:\s*(\S+)", text)
    issuer = re.search(r"Issuer:.*?O\s*=\s*([^,\n]+)", text)
    a = alg.group(1) if alg else ""
    kind = {"rsaEncryption": "RSA", "id-ecPublicKey": "ECDSA",
            "ED25519": "Ed25519"}.get(a, a)
    size = bits.group(1) if bits else ""
    if kind == "ECDSA" and curve:
        size = f"{size} ({curve.group(1)})"
    return kind, size, issuer.group(1).strip() if issuer else ""


def audit(row):
    host = row["host"]
    out, err = handshake(host, BROWSER_GROUPS)
    res = dict(row, date=dt.date.today().isoformat(), protocol="", browser_group="",
               pq_only="", cert_alg="", cert_bits="", issuer="", error=err or "")
    if err or "CONNECTED" not in out:
        res["error"] = err or "no connection"
        return res
    res["protocol"] = parse_protocol(out)
    res["browser_group"] = parse_group(out)
    res["cert_alg"], res["cert_bits"], res["issuer"] = leaf_cert(out)
    pq_out, pq_err = handshake(host, PQ_ONLY_GROUPS)
    pq_group = parse_group(pq_out) if not pq_err else ""
    res["pq_only"] = pq_group if "MLKEM" in pq_group.upper() else "refused"
    return res


def main():
    src, dst = sys.argv[1], sys.argv[2]
    with open(src, newline="", encoding="utf-8") as f:
        rows = [r for r in csv.DictReader(f) if r["host"].strip()]
    with ThreadPoolExecutor(max_workers=8) as ex:
        results = list(ex.map(audit, rows))
    fields = ["date", "family", "app", "host", "protocol", "browser_group", "pq_only",
              "cert_alg", "cert_bits", "issuer", "error"]
    with open(dst, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        w.writerows(results)
    ok = [r for r in results if not r["error"]]
    hyb = [r for r in ok if "MLKEM" in r["browser_group"].upper()]
    print(f"openssl: {OPENSSL}")
    print(f"hosts: {len(results)}  reachable: {len(ok)}  hybrid PQ by default: {len(hyb)}")
    for r in results:
        print(f"{r['family']:<10} {r['app']:<14} {r['host']:<34} {r['browser_group']:<16} "
              f"pq_only={r['pq_only']:<16} {r['cert_alg']} {r['cert_bits']} {r['error']}")


if __name__ == "__main__":
    main()
