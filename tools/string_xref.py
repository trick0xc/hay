#!/usr/bin/env python3
"""
string_xref.py - which classes reference a given string constant (e.g. "MLKEM768").

Answers "is this PQ string the app's own code, or just a bundled library
(BouncyCastle, Tink...)?" Read-only static analysis with androguard; it never
runs the app.

Usage:
  python tools/string_xref.py <app folder | .apk | .xapk> STRING [STRING ...]
"""
import io
import re
import sys
import zipfile
from collections import defaultdict
from pathlib import Path

from loguru import logger
logger.remove()
from androguard.core.dex import DEX

sys.path.insert(0, str(Path(__file__).parent))
from apk_audit import apk_blobs  # noqa: E402


def main():
    target, wanted = Path(sys.argv[1]), sys.argv[2:]
    keys = [w.encode() for w in wanted]
    hits = defaultdict(set)
    for name, blob in apk_blobs(target):
        with zipfile.ZipFile(io.BytesIO(blob)) as z:
            for n in z.namelist():
                if not re.fullmatch(r"classes\d*\.dex", n):
                    continue
                raw = z.read(n)
                if not any(k in raw for k in keys):
                    continue
                d = DEX(raw)
                for m in d.get_encoded_methods():
                    code = m.get_code()
                    if code is None:
                        continue
                    for ins in code.get_bc().get_instructions():
                        if ins.get_name().startswith("const-string"):
                            s = ins.get_output().split(", ", 1)[-1].strip("'\"")
                            if s in wanted:
                                hits[s].add(f"{n}: {m.get_class_name()}->{m.get_name()}")
    for w in wanted:
        refs = sorted(hits.get(w, []))
        print(f"== {w}: {len(refs)} reference(s)")
        for r in refs[:40]:
            print("  ", r)


if __name__ == "__main__":
    main()
