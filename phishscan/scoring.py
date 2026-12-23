"""Combine every check into one risk score from 0 to 100."""
from . import extras
from .analyzers import _f, _host
from .analyzers import analyze_attachments, analyze_content, analyze_urls
from .attachments import scan_attachment
from .headers import analyze_headers
from .parser import parse_bytes

# The most points each category can add. They add up to 100.
CAPS = {"Sender & headers": 35, "Links": 35, "Message content": 15, "Attachments": 15}
CRITICAL_FLOOR = 60  # optional rule: delete these 3 lines + the floor code in analyze_file() to remove it


def verdict(score):
    if score < 25:
        return "Looks Safe", "safe"
    if score < 50:
        return "Suspicious", "warn"
    if score < 75:
        return "Dangerous", "bad"
    return "Very Dangerous", "critical"


def advice(level):
    return {
        "safe": ["No strong warning signs found. Still be careful with unexpected requests."],
        "warn": ["Do not click links or open attachments until you confirm with the sender another way.",
                 "Report it to your security team if unsure."],
        "bad": ["Do NOT click any link or open any attachment.",
                "Do not reply. Report the email to the security team and delete it."],
        "critical": ["Do NOT click, reply, or open anything.",
                     "Report it to the security team now and block the sender domain.",
                     "If anyone already clicked or entered a password, change it immediately."],
    }[level]


def analyze_file(path, fast=False):
    with open(path, "rb") as fh:
        return analyze_bytes(fh.read(), fast=fast)


def analyze_bytes(data, fast=False):
    """Full analysis of one raw email (bytes). fast=True skips VirusTotal and ClamAV."""
    parsed = parse_bytes(data)
    hdr = analyze_headers(parsed)

    # Scan every attachment (read-only), collect findings and links found inside them
    att_findings, att_urls, qr = analyze_attachments(parsed), [], []
    for a in parsed["attachments"]:
        res = scan_attachment(a, fast=fast)
        a["scan"] = res["scan"]
        qr += extras.qr_urls(a)
        att_findings += res["findings"]
        att_urls += [{"href": u, "text": ""} for u in res["urls"]]
        a.pop("_data", None)  # free the memory

    table = extras.rules()
    # trusted domains skip link checks; sender, content and attachment checks still run
    def untrusted(links):
        return [u for u in links if not extras.match(_host(u["href"]), table, "allow")]
    link_findings = analyze_urls({"urls": untrusted(parsed["urls"])})
    if att_urls:
        for f in analyze_urls({"urls": untrusted(att_urls)}):
            f = dict(f)
            f["evidence"] = "(found inside an attachment) " + f["evidence"]
            link_findings.append(f)

    qr_links = untrusted([{"href": u, "text": ""} for u in qr])
    att_urls += [{"href": u, "text": ""} for u in qr]
    link_findings += analyze_urls({"urls": qr_links})
    link_findings += [_f("Link hidden in a QR code", 8, u["href"], "high") for u in qr_links]
    all_urls = list(dict.fromkeys(u["href"] for u in parsed["urls"] + att_urls))
    notes = ["Online link checks skipped (fast mode)."] if fast else []
    if not fast:
        hits, notes = extras.intel([u for u in all_urls if not extras.match(_host(u), table, "allow")])
        link_findings += hits
    for host in {parsed["from_domain"], *map(_host, all_urls)}:
        if host and extras.match(host, table, "block"):
            link_findings.append(_f("On your block list", 35, host, "critical"))

    groups = {
        "Sender & headers": hdr["findings"],
        "Links": link_findings,
        "Message content": analyze_content(parsed),
        "Attachments": att_findings,
    }
    categories, total = [], 0
    for name, findings in groups.items():
        pts = min(sum(f["points"] for f in findings), CAPS[name])
        total += pts
        categories.append({"name": name, "points": pts, "max": CAPS[name], "findings": findings})

    has_critical = any(f["severity"] == "critical" for g in groups.values() for f in g)
    floor_applied = has_critical and total < CRITICAL_FLOOR
    if floor_applied:
        total = CRITICAL_FLOOR
    label, level = verdict(total)
    return {"all_urls": all_urls, "notes": notes, "parsed": parsed, "headers": hdr, "categories": categories, "score": total,
            "label": label, "level": level, "advice": advice(level), "floor_applied": floor_applied}
