#!/usr/bin/env python3
"""
apk_signers.py - the APK signing schemes and EVERY signer (including v3/v3.1 key
rotation), as reported by Google's own apksigner.

Why: old tools only show the original v1/v2 signer. Apps that rotated their
signing key (APK Signature Scheme v3/v3.1, "proof of rotation") look like
RSA-1024 there while the current signer is stronger. Signal publishes both
fingerprints for exactly this reason.

Usage:
  python tools/apk_signers.py <apps_root> <out.json>
Env: APKSIGNER_JAR (default D:/cyber/tools/android-build-tools/latest/android-37.0/lib/apksigner.jar),
     JAVA (default: java on PATH)
"""
import json
import os
import re
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

JAR = os.environ.get("APKSIGNER_JAR",
                     r"D:\cyber\tools\android-build-tools\latest\android-37.0\lib\apksigner.jar")
JAVA = os.environ.get("JAVA", "java")


def base_apk(target: Path, tmp: Path, pkg: str) -> Path:
    if target.is_dir():
        return target / "base.apk"
    if target.suffix == ".xapk":
        with zipfile.ZipFile(target) as z:
            names = [n for n in z.namelist() if n.endswith(".apk")]
            pick = next((n for n in names if n == f"{pkg}.apk"), None) or \
                next((n for n in names if "config." not in n), names[0])
            out = tmp / f"{pkg}.apk"
            out.write_bytes(z.read(pick))
            return out
    return target


def verify(apk: Path):
    p = subprocess.run([JAVA, "-jar", JAR, "verify", "-v", "--print-certs", str(apk)],
                       capture_output=True, text=True, encoding="utf-8", errors="replace")
    out = p.stdout + p.stderr
    schemes = {m.group(1): m.group(2) == "true"
               for m in re.finditer(r"Verified using (v[\d.]+) scheme.*?: (true|false)", out)}
    # lines look like "V3.1 Signer: (minSdkVersion=33, ...) key size (bits): 4096"
    # or "Signer #1 key algorithm: RSA" (v1/v2 signer)
    fields = {"certificate DN": "dn", "certificate SHA-256 digest": "sha256",
              "key algorithm": "key_alg", "key size (bits)": "key_bits"}
    by_signer = {}
    for line in out.splitlines():
        for label, key in fields.items():
            m = re.match(rf"^(.*?) {re.escape(label)}: (.+)$", line.strip())
            if m:
                by_signer.setdefault(m.group(1).rstrip(":"), {})[key] = m.group(2).strip()
    signers = [dict(signer=k, **v) for k, v in by_signer.items()]
    lineage = len(re.findall(r"lineage", out, re.I))
    return {"verified": "Verifies" in out, "schemes": schemes, "signers": signers,
            "mentions_lineage": lineage > 0, "raw_tail": out[-600:] if not signers else ""}


def main():
    root, dst = Path(sys.argv[1]), Path(sys.argv[2])
    res = []
    with tempfile.TemporaryDirectory(dir=str(root)) as td:
        for t in sorted(root.iterdir()):
            if t.name.startswith("tmp"):
                continue
            pkg = (t.stem if t.is_file() else t.name).split("@")[0]
            r = verify(base_apk(t, Path(td), pkg))
            r["package"] = pkg
            res.append(r)
            on = ",".join(k for k, v in r["schemes"].items() if v)
            sig = "; ".join(f"{s['signer'].split(' (')[0]}{' ' + s['signer'].split('(')[1].split(',')[0] if '(' in s['signer'] else ''}: "
                            f"{s.get('key_alg')}-{s.get('key_bits')} {s.get('sha256', '')[:12]}"
                            for s in r["signers"])
            print(f"{pkg:<32} schemes={on:<22} {sig}")
    Path(dst).write_text(json.dumps(res, indent=1), encoding="utf-8")


if __name__ == "__main__":
    main()
