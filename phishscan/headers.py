"""Step 3: Email header analysis (authentication, sender consistency, origin IP)."""
import ipaddress
import re

IP_RE = re.compile(r"\[?(\d{1,3}(?:\.\d{1,3}){3})\]?")
BRANDS = ["paypal", "microsoft", "apple", "amazon", "google", "netflix",
          "bank", "hdfc", "sbi", "icici", "dhl", "fedex"]


def _finding(signal, points, evidence, severity="medium"):
    return {"signal": signal, "points": points, "evidence": evidence, "severity": severity}


def _auth_result(parsed: dict, mechanism: str) -> str:
    """Return pass/fail/softfail/none/... for spf, dkim or dmarc."""
    blob = " ".join(parsed["auth_results"]).lower()
    m = re.search(rf"{mechanism}=(\w+)", blob)
    if m:
        return m.group(1)
    if mechanism == "spf" and parsed["received_spf"]:
        return parsed["received_spf"].split()[0].lower()
    return "none"


def extract_hops(parsed: dict) -> list:
    """Return Received headers oldest-first, each with any IPs found."""
    hops = []
    for raw in reversed(parsed["received"]):
        ips = [i for i in IP_RE.findall(raw) if _valid_ip(i)]
        hops.append({"raw": " ".join(raw.split()), "ips": ips})
    return hops


def _valid_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def originating_ip(hops: list):
    """First public IP in the chain (oldest hop first)."""
    for hop in hops:
        for ip in hop["ips"]:
            if ipaddress.ip_address(ip).is_global:
                return ip
    return None


def analyze_headers(parsed: dict) -> dict:
    findings = []

    # 1. SPF / DKIM / DMARC
    for mech, pts in (("spf", 10), ("dkim", 8), ("dmarc", 10)):
        result = _auth_result(parsed, mech)
        if result in ("fail", "softfail", "permerror", "temperror"):
            findings.append(_finding(f"{mech.upper()} {result}", pts,
                                     f"{mech}={result}", "high"))
        elif result == "none":
            findings.append(_finding(f"No {mech.upper()} result", pts // 2,
                                     f"No {mech} result in headers", "low"))

    # 2. Sender consistency
    fd = parsed["from_domain"]
    if parsed["reply_to_domain"] and parsed["reply_to_domain"] != fd:
        findings.append(_finding("Reply-To differs from From", 8,
                        f"From @{fd} but replies go to @{parsed['reply_to_domain']}", "high"))
    if parsed["return_path_domain"] and parsed["return_path_domain"] != fd:
        findings.append(_finding("Return-Path differs from From", 5,
                        f"From @{fd} but Return-Path @{parsed['return_path_domain']}", "medium"))

    # 3. Display-name spoofing
    name = parsed["from_name"].lower()
    if "@" in name and fd and fd not in name:
        findings.append(_finding("Email address inside display name", 8,
                        f"Display name '{parsed['from_name']}' shows a different address", "high"))
    for brand in BRANDS:
        if brand in name and brand not in fd:
            findings.append(_finding("Brand impersonation in display name", 10,
                            f"'{parsed['from_name']}' sent from @{fd}", "high"))
            break

    hops = extract_hops(parsed)
    return {
        "spf": _auth_result(parsed, "spf"),
        "dkim": _auth_result(parsed, "dkim"),
        "dmarc": _auth_result(parsed, "dmarc"),
        "hops": hops,
        "origin_ip": originating_ip(hops),
        "findings": findings,
    }
