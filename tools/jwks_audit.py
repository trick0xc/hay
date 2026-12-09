#!/usr/bin/env python3
"""
jwks_audit.py - which signature algorithms big login providers use for their tokens.

Reads each provider's public OpenID Connect discovery document
(/.well-known/openid-configuration) and its public JWKS (the keys that sign ID tokens),
and records key type, size/curve and declared algorithms. Public documents only,
plain GET, no login.

Usage:
  python tools/jwks_audit.py data/jwks-YYYY-MM-DD.csv
"""
import base64
import csv
import datetime as dt
import json
import sys
import urllib.request

PROVIDERS = [
    ("Google", "https://accounts.google.com/.well-known/openid-configuration"),
    ("Microsoft", "https://login.microsoftonline.com/common/v2.0/.well-known/openid-configuration"),
    ("Apple", "https://appleid.apple.com/.well-known/openid-configuration"),
    ("Facebook", "https://www.facebook.com/.well-known/openid-configuration"),
    ("PayPal", "https://www.paypal.com/.well-known/openid-configuration"),
    ("LinkedIn", "https://www.linkedin.com/oauth/.well-known/openid-configuration"),
    ("Slack", "https://slack.com/.well-known/openid-configuration"),
    ("Twitch", "https://id.twitch.tv/oauth2/.well-known/openid-configuration"),
    ("GitLab", "https://gitlab.com/.well-known/openid-configuration"),
    ("Salesforce", "https://login.salesforce.com/.well-known/openid-configuration"),
]


def get_json(url):
    req = urllib.request.Request(url, headers={"User-Agent": "crypto-in-the-wild/0.1"})
    with urllib.request.urlopen(req, timeout=20) as r:
        return json.load(r)


def rsa_bits(n_b64):
    raw = base64.urlsafe_b64decode(n_b64 + "=" * (-len(n_b64) % 4))
    return int.from_bytes(raw, "big").bit_length()


def main():
    dst = sys.argv[1]
    rows = []
    for name, url in PROVIDERS:
        base = dict(date=dt.date.today().isoformat(), provider=name, discovery=url)
        try:
            disc = get_json(url)
            declared = ",".join(disc.get("id_token_signing_alg_values_supported", []))
            jwks = get_json(disc["jwks_uri"])
        except Exception as e:  # report, do not guess
            rows.append(dict(base, error=type(e).__name__ + ": " + str(e)[:80]))
            continue
        for k in jwks.get("keys", []):
            kty = k.get("kty", "")
            size = rsa_bits(k["n"]) if kty == "RSA" and "n" in k else k.get("crv", "")
            rows.append(dict(base, declared_algs=declared, kid=k.get("kid", "")[:24],
                             kty=kty, alg=k.get("alg", ""), size=size, use=k.get("use", ""),
                             error=""))
    fields = ["date", "provider", "declared_algs", "kid", "kty", "alg", "size", "use",
              "discovery", "error"]
    with open(dst, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)
    for r in rows:
        print(f"{r['provider']:<11} {r.get('kty',''):<4} {r.get('alg',''):<6} "
              f"{str(r.get('size','')):<6} declared={r.get('declared_algs','')} {r['error']}")


if __name__ == "__main__":
    main()
