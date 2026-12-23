"""Simple offline checks for links, words and attachments.
Every check returns a finding: what we noticed, why it matters, and how many risk points it adds."""
import ipaddress
import re
from urllib.parse import urlparse

BRANDS = ["paypal", "microsoft", "apple", "amazon", "google", "netflix",
          "hdfc", "sbi", "icici", "dhl", "fedex", "facebook", "instagram"]
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "rb.gy", "cutt.ly"}
RISKY_TLDS = {"xyz", "top", "click", "icu", "tk", "ml", "ga", "cf", "gq", "zip", "work", "support"}

URGENT_WORDS = ["urgent", "immediately", "within 24 hours", "act now", "final notice",
                "suspended", "will be closed", "last warning", "expires today"]
CREDENTIAL_WORDS = ["password", "verify your account", "confirm your identity", "login",
                    "otp", "pin", "card number", "cvv", "update your payment", "social security"]
GENERIC_GREETINGS = ["dear customer", "dear user", "dear client", "dear account holder"]

DANGEROUS_EXT = {"exe", "scr", "bat", "cmd", "js", "vbs", "ps1", "jar", "msi", "lnk", "iso", "hta"}
MACRO_EXT = {"docm", "xlsm", "pptm"}
DOC_EXT = {"pdf", "doc", "docx", "xls", "xlsx", "jpg", "png", "txt"}


def _f(signal, points, why, severity="medium"):
    return {"signal": signal, "points": points, "evidence": why, "severity": severity}


def _host(url):
    try:
        return (urlparse(url).hostname or "").lower()
    except ValueError:
        return ""


def _is_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _lookalike(host):
    """Detect names like paypa1 / micros0ft: a brand name with digits swapped for letters."""
    cleaned = host.replace("0", "o").replace("1", "l").replace("3", "e").replace("5", "s")
    for brand in BRANDS:
        if brand in cleaned and brand not in host:
            return brand
    return None


def analyze_urls(parsed):
    findings, seen = [], set()
    for link in parsed["urls"]:
        url, text = link["href"], link["text"]
        host = _host(url)
        if not host or url in seen:
            continue
        seen.add(url)

        if _is_ip(host):
            findings.append(_f("Link goes to a raw IP address", 12,
                               f"{url} - real companies use names, not numbers", "high"))
        if text:
            shown = _host(text if text.startswith("http") else "http://" + text)
            if shown and "." in shown and shown != host and not host.endswith("." + shown):
                findings.append(_f("Link text hides the real destination", 15,
                                   f"Shows '{text}' but really goes to {host}", "high"))
        brand = _lookalike(host)
        if brand:
            findings.append(_f("Fake lookalike domain", 15,
                               f"{host} imitates '{brand}'", "high"))
        elif any(b in host for b in BRANDS) and not _is_ip(host):
            parts = host.split(".")
            if len(parts) > 2 and any(b in ".".join(parts[:-2]) for b in BRANDS):
                findings.append(_f("Brand name used as a subdomain", 10,
                                   f"{host} - the real domain is {'.'.join(parts[-2:])}", "high"))
        if host in SHORTENERS:
            findings.append(_f("Shortened link", 6, f"{host} hides the final destination", "medium"))
        if host.rsplit(".", 1)[-1] in RISKY_TLDS:
            findings.append(_f("Risky domain ending", 6,
                               f".{host.rsplit('.', 1)[-1]} is often used in scams", "medium"))
        if "xn--" in host:
            findings.append(_f("Look-alike characters in domain (punycode)", 10, host, "high"))
        if host.count(".") >= 4:
            findings.append(_f("Too many subdomains", 4, host, "low"))
        if url.lower().startswith("http://"):
            findings.append(_f("Link is not encrypted (http)", 3, url, "low"))
        if "@" in urlparse(url).netloc:
            findings.append(_f("'@' trick inside link", 10, url, "high"))
    return findings


def analyze_content(parsed):
    body = (parsed["subject"] + " " + parsed["body_text"] + " " +
            re.sub(r"<[^>]+>", " ", parsed["body_html"])).lower()
    findings = []
    urgent = [w for w in URGENT_WORDS if w in body]
    cred = [w for w in CREDENTIAL_WORDS if w in body]
    greet = [w for w in GENERIC_GREETINGS if w in body]
    if urgent:
        findings.append(_f("Pressure / urgency words", min(4 * len(urgent), 8),
                           "Found: " + ", ".join(urgent), "medium"))
    if cred:
        findings.append(_f("Asks for password or private details", min(5 * len(cred), 10),
                           "Found: " + ", ".join(cred), "high"))
    if greet:
        findings.append(_f("Generic greeting", 3, "Found: " + ", ".join(greet), "low"))
    return findings


def analyze_attachments(parsed):
    findings = []
    for a in parsed["attachments"]:
        name = a["filename"].lower()
        parts = name.split(".")
        ext = parts[-1] if len(parts) > 1 else ""
        if len(parts) > 2 and parts[-2] in DOC_EXT and ext in DANGEROUS_EXT:
            findings.append(_f("Double file extension", 15,
                               f"{a['filename']} pretends to be a document but is a program", "critical"))
        elif ext in DANGEROUS_EXT:
            findings.append(_f("Dangerous attachment type", 12,
                               f"{a['filename']} can run code on your computer", "high"))
        elif ext in MACRO_EXT:
            findings.append(_f("Office file with macros", 8, a["filename"], "medium"))
    return findings
