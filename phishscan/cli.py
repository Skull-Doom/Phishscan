"""Command-line version.  Usage: python3 -m phishscan.cli samples/sample1.eml [--json]"""
import argparse
import json

from .scoring import analyze_file


def main():
    ap = argparse.ArgumentParser(description="PhishScan - phishing email analyzer")
    ap.add_argument("eml", help="path to a .eml file")
    ap.add_argument("--json", action="store_true", help="output raw JSON")
    args = ap.parse_args()

    r = analyze_file(args.eml)
    if args.json:
        r["parsed"].pop("body_html", None)
        print(json.dumps(r, indent=2, default=str))
        return

    p, h = r["parsed"], r["headers"]
    print(f"\nSubject : {p['subject']}")
    print(f"From    : {p['from_name']} <{p['from_addr']}>")
    print(f"SPF/DKIM/DMARC : {h['spf']} / {h['dkim']} / {h['dmarc']}")
    print(f"Origin IP      : {h['origin_ip'] or 'not found'}")

    print(f"\nAttachments ({len(p['attachments'])}):")
    for a in p["attachments"]:
        s = a["scan"]
        print(f"  - {a['filename']}  ({a['size']} B)")
        print(f"      real type : {s['real_type']}{'   <-- MISMATCH' if s['mismatch'] else ''}")
        print(f"      sha256    : {a['sha256']}")
        print(f"      VirusTotal: {s['vt']['summary']}")
        print(f"      ClamAV    : {s['clamav']['summary'] if s['clamav'] else '-'}")
        if s["macros"]:
            print(f"      macros    : {s['macros']['summary']}")
        if s["pdf"]:
            print(f"      pdf       : {s['pdf']['summary']}")
        if s["archive"]:
            print(f"      archive   : {s['archive']['summary']}")
        if s["strings"] and (s["strings"]["urls"] or s["strings"]["commands"] or s["strings"]["ips"]):
            st = s["strings"]
            print(f"      strings   : urls={st['urls']} ips={st['ips']} commands={st['commands']}")
        if s["metadata"]:
            print(f"      metadata  : {s['metadata']}")

    print("\nFindings:")
    for c in r["categories"]:
        for f in c["findings"]:
            print(f"  [+{f['points']:>2}] ({c['name']}) {f['signal']}: {f['evidence']}")
    print("\nScore by category: " + ", ".join(f"{c['name']} {c['points']}/{c['max']}" for c in r["categories"]))
    if r["floor_applied"]:
        print("(Raised to the minimum for a critical warning sign.)")
    print(f"\nRISK SCORE: {r['score']}/100  ->  {r['label']}\n")


if __name__ == "__main__":
    main()
