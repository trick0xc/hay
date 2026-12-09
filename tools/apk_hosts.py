#!/usr/bin/env python3
"""
apk_hosts.py - list the hostnames an Android app names in its own files.

Static and read-only. For each app it collects hostnames from:
  - the network security config (<domain> elements: the hosts the app pins
    or gives a special TLS policy),
  - the DEX string tables (literal "https://host..." and "wss://host..." URLs),
  - bare hostnames under the app's own domains in DEX, native libraries (.so,
    e.g. Flutter's libapp.so) and assets.

Then it keeps the hosts under the app's own (first-party) domains, drops
non-production names (dev, qa, staging, sandbox, homolog...), and writes a
hosts.csv that tools/tls_audit.py can read.

A hostname in the DEX means the code names it; it does not prove the app
connects there. Hosts built at runtime or kept in encrypted strings are missed.

Usage:
  python tools/apk_hosts.py <apps_root> <all.json> <first_party.csv>
"""
import csv
import io
import json
import re
import sys
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from apk_audit import apk_blobs, APK, AXMLPrinter  # noqa: E402

# package -> (family, app label, first-party registrable domains)
FIRST_PARTY = {
    "com.itau": ("banking", "Itau", ["itau.com.br", "itau.com", "itau"]),
    "com.nu.production": ("banking", "Nubank", ["nubank.com.br", "nu.com.br", "nubank.com", "nu.com.mx", "nu.com.co"]),
    "com.mercadopago.wallet": ("banking", "Mercado Pago", ["mercadopago.com", "mercadopago.com.br", "mercadolibre.com", "mercadolivre.com.br"]),
    "com.paypal.android.p2pmobile": ("payments", "PayPal", ["paypal.com", "paypalobjects.com", "venmo.com"]),
    "com.revolut.revolut": ("banking", "Revolut", ["revolut.com", "revolut.codes"]),
    "com.santander.app": ("banking", "Santander BR", ["santander.com.br", "santandernet.com.br", "santander.com"]),
}
# labels that mark a non-production host ("hom"/"hml" = homologacao). "hi" (Santander:
# esbapihi, mbpf-hi, taahi) is ASSUMED non-prod from naming only; excluded to stay
# conservative. Dropped hosts are still listed in the JSON.
NON_PROD = re.compile(r"(^|[.-])(dev|develop|qa|uat|stg|stage|staging|sandbox|sbx|test|testing|hml|hom|"
                      r"homolog|homologacao|dockerhom|pre|preprod|pre-prod|beta|demo|local|mock|"
                      r"internal|corp|intranet|hi)\d*([.-]|$)|^(esbapihi|taahi)\.")
URL = re.compile(rb"(?:https|wss)://([a-z0-9][a-z0-9.-]{1,250}\.[a-z]{2,24})(?=[/:?\"'\x00]|$)", re.I)
HOST_OK = re.compile(r"^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$")


def nsc_domains(apk):
    out = set()
    for name in apk.get_files():
        if not (name.startswith("res/") and name.endswith(".xml")):
            continue
        raw = apk.get_file(name)
        if b"domain" not in raw:
            continue
        try:
            xml = AXMLPrinter(raw).get_xml_obj()
        except Exception:
            continue
        if xml is None or xml.tag != "network-security-config":
            continue
        for el in xml.iter("domain"):
            if el.text and HOST_OK.match(el.text.strip().lower()):
                out.add(el.text.strip().lower())
    return out


def is_first_party(host, suffixes):
    return any(host == s or host.endswith("." + s) for s in suffixes)


def bare_host_regex(suffixes):
    alt = b"|".join(re.escape(s.encode()) for s in sorted(suffixes, key=len, reverse=True))
    return re.compile(rb"(?<![a-z0-9.-])((?:[a-z0-9][a-z0-9-]{0,62}\.)+(?:" + alt + rb"))(?![a-z0-9-])")


def scan(target, suffixes):
    """Return version, nsc domains, {host: set(sources)}.
    Sources: dex-url (https://host in DEX), dex/so/asset (bare first-party name)."""
    found, nsc, base = {}, set(), None
    # a bare TLD such as ".itau" matches Java package names (br.com.itau): only
    # dotted suffixes are searched bare; the rest still count from URLs and the NSC
    bare = bare_host_regex([s for s in suffixes if "." in s])

    def add(h, src):
        h = h.lower().rstrip(".")
        if HOST_OK.match(h):
            found.setdefault(h, set()).add(src)

    for _, blob in apk_blobs(target):
        with zipfile.ZipFile(io.BytesIO(blob)) as z:
            for n in z.namelist():
                if re.fullmatch(r"classes\d*\.dex", n):
                    d = z.read(n)
                    for m in URL.finditer(d):
                        add(m.group(1).decode(), "dex-url")
                    for m in bare.finditer(d):
                        add(m.group(1).decode(), "dex")
                    if base is None:
                        base = blob
                elif n.endswith(".so") or n.startswith("assets/"):
                    kind = "so" if n.endswith(".so") else "asset"
                    for m in bare.finditer(z.read(n)):
                        add(m.group(1).decode(), kind)
    version = ""
    if base is not None:
        a = APK(base, raw=True)
        nsc = nsc_domains(a)
        version = a.get_androidversion_name()
    for h in nsc:
        found.setdefault(h, set()).add("nsc")
    return version, nsc, clean(found)


def clean(found):
    """Drop scanning artefacts: a DEX length byte or a URL-encoded '%2f' glued in
    front of a real name ("6canais...", "2fwww..."), and file names glued to a
    domain ("index.html.itau.com.br")."""
    out = {}
    for h, src in found.items():
        if any(h[k:] in found for k in (1, 2)) and not src & {"nsc", "dex-url"}:
            continue
        if re.search(r"(^|\.)(html?|js|json|png|jpg|svg)\.", h):
            continue
        out[h] = src
    return out


def main():
    root, all_json, fp_csv = Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3])
    report, rows = [], []
    for t in sorted(root.iterdir()):
        pkg = (t.stem if t.is_file() else t.name).split("@")[0]
        if pkg not in FIRST_PARTY:
            continue
        family, label, suffixes = FIRST_PARTY[pkg]
        version, nsc, found = scan(t, suffixes)
        hosts = sorted(found)
        fp = [h for h in hosts if is_first_party(h, suffixes)]
        prod = [h for h in fp if not NON_PROD.search(h)]
        # the published JSON keeps production names only: non-production hosts
        # (dev/hom/qa/stage/pre/corp...) are counted, not listed
        dropped = [h for h in hosts if NON_PROD.search(h)]
        report.append({"package": pkg, "version": version,
                       "nsc_domains": [h for h in sorted(nsc) if not NON_PROD.search(h)],
                       "hosts": {h: sorted(found[h]) for h in hosts if not NON_PROD.search(h)},
                       "first_party_prod": prod,
                       "non_production_dropped": len(dropped)})
        rows += [{"family": family, "app": label, "host": h,
                  "source": "+".join(sorted(found[h]))} for h in prod]
        print(f"{pkg:<30} v{version:<20} nsc={len(nsc):<3} hosts={len(hosts):<4} "
              f"first-party={len(fp):<3} prod={len(prod)}")
    all_json.write_text(json.dumps(report, indent=1), encoding="utf-8")
    with open(fp_csv, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["family", "app", "host", "source"])
        w.writeheader()
        w.writerows(rows)


if __name__ == "__main__":
    main()
