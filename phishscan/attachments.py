"""Step 7: Static attachment analysis.

SAFETY RULE: attachments are only READ as bytes. They are never opened with a program,
never extracted to disk and never executed.
"""
import io
import ipaddress
import json
import os
import re
import shutil
import subprocess
import time
import time
import urllib.error
import urllib.request
import zipfile

from .analyzers import DANGEROUS_EXT

MAX_SCAN_BYTES = 10 * 1024 * 1024  # skip deep scanning of files bigger than 10 MB

# ---------- 1. Real file type (magic bytes) ----------
SIGNATURES = [
    (b"MZ", "exe", "Windows program (EXE/DLL)"),
    (b"\x7fELF", "elf", "Linux program (ELF)"),
    (b"%PDF-", "pdf", "PDF document"),
    (b"PK\x03\x04", "zip", "ZIP archive (or modern Office file)"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole", "Old Office file (doc/xls/ppt)"),
    (b"Rar!\x1a\x07", "rar", "RAR archive"),
    (b"7z\xbc\xaf\x27\x1c", "7z", "7-Zip archive"),
    (b"\x1f\x8b", "gz", "GZIP archive"),
    (b"\x89PNG\r\n\x1a\n", "png", "PNG image"),
    (b"\xff\xd8\xff", "jpg", "JPEG image"),
    (b"GIF8", "gif", "GIF image"),
    (b"{\\rtf", "rtf", "RTF document"),
    (b"L\x00\x00\x00\x01\x14\x02\x00", "lnk", "Windows shortcut (LNK)"),
    (b"#!", "script", "Script (shebang)"),
]
SCRIPT_HINTS = ["@echo off", "powershell", "wscript.", "createobject(", "#!/bin", "cscript", "vbscript"]
EXEC_KINDS = {"exe", "elf", "script", "lnk"}
EXEC_EXT = DANGEROUS_EXT | {"dll", "sh", "py"}
EXPECTED = {
    "pdf": {"pdf"}, "doc": {"ole", "rtf"}, "xls": {"ole"}, "ppt": {"ole"},
    "docx": {"zip"}, "xlsx": {"zip"}, "pptx": {"zip"},
    "docm": {"zip"}, "xlsm": {"zip"}, "pptm": {"zip"},
    "zip": {"zip"}, "rar": {"rar"}, "7z": {"7z"},
    "png": {"png"}, "jpg": {"jpg"}, "jpeg": {"jpg"}, "gif": {"gif"},
    "txt": {"text"}, "csv": {"text"}, "rtf": {"rtf"},
}
NO_STRINGS = {"zip", "gz", "png", "jpg", "gif", "rar", "7z"}  # compressed: strings are meaningless


def detect_kind(data: bytes):
    for sig, kind, label in SIGNATURES:
        if data.startswith(sig):
            return kind, label
    head = data[:4096]
    if not head:
        return "empty", "Empty file"
    text = head.decode("utf-8", errors="ignore")
    printable = sum(c.isprintable() or c in "\r\n\t" for c in text) / max(len(text), 1)
    if printable > 0.95:
        low = text.lower()
        if any(h in low for h in SCRIPT_HINTS):
            return "script", "Script file"
        if "<html" in low or "<script" in low or "<form" in low:
            return "html", "HTML page"
        return "text", "Plain text"
    return "unknown", "Unknown binary data"


# ---------- 2. VirusTotal (hash only) ----------
_vt_cache = {}
_vt_blocked_until = 0.0


def vt_lookup(sha256: str) -> dict:
    global _vt_blocked_until
    key = os.environ.get("VT_API_KEY")
    if not key:
        return {"status": "skipped", "summary": "Not checked (set the VT_API_KEY environment variable to enable)"}
    if sha256 in _vt_cache:
        return _vt_cache[sha256]
    if time.time() < _vt_blocked_until:
        return {"status": "skipped", "summary": "Skipped: VirusTotal free-tier rate limit reached, try again in a minute"}
    result = _vt_request(sha256, key)
    if result["status"] == "rate_limited":
        _vt_blocked_until = time.time() + 60
    elif result["status"] in ("found", "unknown"):
        _vt_cache[sha256] = result
    return result


def _vt_request(sha256: str, key: str) -> dict:
    req = urllib.request.Request(f"https://www.virustotal.com/api/v3/files/{sha256}",
                                 headers={"x-apikey": key})
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            stats = json.load(resp)["data"]["attributes"]["last_analysis_stats"]
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return {"status": "unknown", "malicious": 0,
                    "summary": "VirusTotal has never seen this file (could be new or harmless)"}
        if e.code == 429:
            return {"status": "rate_limited", "summary": "VirusTotal rate limit reached (free keys allow about 4 lookups a minute)"}
        if e.code == 429:
            _VT_BLOCKED_UNTIL = time.time() + 65
            return {"status": "skipped", "summary": "VirusTotal rate limit reached (free key: 4 lookups/minute)"}
        return {"status": "error", "summary": f"VirusTotal error {e.code}"}
    except Exception:
        return {"status": "error", "summary": "Could not reach VirusTotal"}
    mal, sus = stats.get("malicious", 0), stats.get("suspicious", 0)
    total = sum(stats.values())
    return {"status": "found", "malicious": mal, "suspicious": sus,
            "summary": f"{mal} of {total} antivirus engines flag this file as malicious ({sus} suspicious)"}


# ---------- 3. Office macros ----------
def scan_macros(data: bytes, name: str, kind: str, zip_names: list):
    is_ooxml = kind == "zip" and "[Content_Types].xml" in zip_names
    if kind not in ("ole", "rtf") and not is_ooxml:
        return None
    res = {"has_macros": False, "auto_exec": [], "suspicious": [], "tool": "oletools",
           "summary": "No macros found"}
    try:
        from oletools.olevba import VBA_Parser
        vp = VBA_Parser(name, data=data)
        if vp.detect_vba_macros():
            res["has_macros"] = True
            for kw_type, keyword, _desc in vp.analyze_macros():
                if kw_type == "AutoExec" and keyword not in res["auto_exec"]:
                    res["auto_exec"].append(keyword)
                elif kw_type == "Suspicious" and keyword not in res["suspicious"]:
                    res["suspicious"].append(keyword)
        vp.close()
    except Exception:
        res["tool"] = "basic"
    # Fallback: the macro container exists even if oletools could not read it
    if not res["has_macros"]:
        if (is_ooxml and any(n.lower().endswith("vbaproject.bin") for n in zip_names)) or \
           (kind == "ole" and (b"_VBA_PROJECT" in data or b"VBA/" in data)):
            res["has_macros"] = True
            res["tool"] = "basic"
    if res["has_macros"] and res["tool"] == "basic" and not (res["auto_exec"] or res["suspicious"]):
        # best-effort: look for plain-text keywords in the macro container
        blob = data
        if is_ooxml:
            try:
                with zipfile.ZipFile(io.BytesIO(data)) as z:
                    member = next(n for n in z.namelist() if n.lower().endswith("vbaproject.bin"))
                    blob = z.read(member)  # read into memory only
            except Exception:
                blob = b""
        low = blob.lower()
        res["auto_exec"] = [k for k in ("AutoOpen", "Auto_Open", "Document_Open", "Workbook_Open", "AutoExec")
                            if k.lower().encode() in low]
        res["suspicious"] = [k for k in ("Shell", "powershell", "CreateObject", "WScript", "URLDownloadToFile", "cmd.exe")
                             if k.lower().encode() in low]
    if res["has_macros"]:
        extra = ""
        if res["auto_exec"]:
            extra += " Runs automatically on open: " + ", ".join(res["auto_exec"]) + "."
        if res["suspicious"]:
            extra += " Suspicious commands: " + ", ".join(res["suspicious"][:8]) + "."
        res["summary"] = "Contains macros." + extra
    return res


# ---------- 4. PDF inspection (like pdfid) ----------
PDF_KEYS = ["/JavaScript", "/JS", "/OpenAction", "/AA", "/Launch",
            "/EmbeddedFile", "/URI", "/AcroForm", "/RichMedia", "/XFA"]


def scan_pdf(data: bytes) -> dict:
    raw = data.decode("latin-1")
    # Attackers hide names with #xx codes, e.g. /J#61vaScript. Decode them before counting.
    norm = re.sub(r"#([0-9A-Fa-f]{2})", lambda m: chr(int(m.group(1), 16)), raw)
    counts, obfuscated = {}, False
    for k in PDF_KEYS:
        pat = re.escape(k) + r"(?![A-Za-z])"
        n_norm, n_raw = len(re.findall(pat, norm)), len(re.findall(pat, raw))
        counts[k] = n_norm
        if n_norm > n_raw:
            obfuscated = True
    uris = re.findall(r"/URI\s*\(([^)]{1,300})\)", norm)
    counts["/URI"] = len(uris)
    found = {k: v for k, v in counts.items() if v}
    summary = ("Risky features: " + ", ".join(f"{k} x{v}" for k, v in found.items())) if found \
        else "No risky PDF features found"
    return {"counts": counts, "found": found, "uris": uris[:20], "obfuscated": obfuscated,
            "summary": summary}


# ---------- 5. ZIP inspection (list only, never extract) ----------
ARCHIVE_EXT = {"zip", "rar", "7z", "iso", "gz", "tar"}


def scan_zip(data: bytes):
    res = {"files": [], "encrypted": False, "exe_inside": [], "nested": [],
           "bomb": False, "summary": ""}
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            infos = z.infolist()
            res["names"] = [i.filename for i in infos]
            total = sum(i.file_size for i in infos)
            if total > 500 * 1024 * 1024 or (len(data) > 0 and total / len(data) > 200 and total > 50 * 1024 * 1024):
                res["bomb"] = True
            for i in infos[:200]:
                res["files"].append(i.filename)
                if i.flag_bits & 0x1:
                    res["encrypted"] = True
                parts = i.filename.lower().rsplit("/", 1)[-1].split(".")
                ext = parts[-1] if len(parts) > 1 else ""
                if ext in EXEC_EXT:
                    res["exe_inside"].append(i.filename)
                elif ext in ARCHIVE_EXT:
                    res["nested"].append(i.filename)
    except zipfile.BadZipFile:
        return {"files": [], "names": [], "encrypted": False, "exe_inside": [], "nested": [],
                "bomb": False, "summary": "Could not read this ZIP (damaged or unusual)"}
    bits = [f"{len(res['files'])} file(s) inside"]
    if res["encrypted"]:
        bits.append("PASSWORD-PROTECTED")
    if res["exe_inside"]:
        bits.append("contains programs: " + ", ".join(res["exe_inside"][:5]))
    res["summary"] = "; ".join(bits)
    return res


# ---------- 6. ClamAV ----------
_CLAM_CACHE = {}


def _run_clam(cmd, data):
    return subprocess.run(cmd, input=data, capture_output=True, timeout=120)


def clam_scan(data: bytes) -> dict:
    import hashlib
    digest = hashlib.sha256(data).hexdigest()
    if digest in _CLAM_CACHE:
        return _CLAM_CACHE[digest]
    daemon, single = shutil.which("clamdscan"), shutil.which("clamscan")
    if not daemon and not single:
        return {"status": "skipped", "summary": "ClamAV not installed (sudo apt install clamav clamav-daemon)"}
    try:
        p = None
        if daemon:  # fast: the daemon keeps the virus database in memory
            p = _run_clam([daemon, "--no-summary", "--stream", "-"], data)
            if p.returncode not in (0, 1):
                p = None  # daemon not running, fall back to clamscan
        if p is None:
            if not single:
                return {"status": "skipped", "summary": "ClamAV daemon is not running (sudo systemctl start clamav-daemon)"}
            p = _run_clam([single, "--no-summary", "-"], data)
    except subprocess.TimeoutExpired:
        return {"status": "error", "summary": "ClamAV timed out"}
    out = p.stdout.decode(errors="replace").strip()
    if p.returncode == 1 and "FOUND" in out:
        sig = out.split(":", 1)[-1].replace("FOUND", "").strip()
        res = {"status": "found", "signature": sig, "summary": f"ClamAV detected: {sig}"}
    elif p.returncode == 0:
        res = {"status": "clean", "summary": "ClamAV found nothing"}
    else:
        return {"status": "error", "summary": "ClamAV could not scan this file"}
    _CLAM_CACHE[digest] = res
    return res


# ---------- 7. Strings + metadata ----------
ASCII_RE = re.compile(rb"[\x20-\x7e]{6,}")
UTF16_RE = re.compile(rb"(?:[\x20-\x7e]\x00){6,}")
SUSPICIOUS_CMDS = ["powershell", "cmd.exe", "wscript", "cscript", "mshta", "regsvr32", "certutil",
                   "bitsadmin", "frombase64string", "invoke-expression", "downloadstring",
                   "createobject", "-encodedcommand", "rundll32"]


def extract_strings(data: bytes) -> dict:
    sample = data[:2 * 1024 * 1024]
    parts = [s.decode("ascii", "ignore") for s in ASCII_RE.findall(sample)]
    parts += [s.decode("utf-16le", "ignore") for s in UTF16_RE.findall(sample)]
    blob = "\n".join(parts)
    urls = sorted(set(re.findall(r"https?://[^\s\"'<>)\\]+", blob)))[:20]
    ips = []
    for cand in set(re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", blob)):
        try:
            if ipaddress.ip_address(cand).is_global:
                ips.append(cand)
        except ValueError:
            pass
    emails = sorted(set(re.findall(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", blob)))[:10]
    low = blob.lower()
    cmds = [c for c in SUSPICIOUS_CMDS if c in low]
    return {"urls": urls, "ips": sorted(ips)[:20], "emails": emails, "commands": cmds}


def read_metadata(data: bytes) -> dict:
    exe = shutil.which("exiftool")
    if not exe:
        return {}
    try:
        p = subprocess.run([exe, "-json", "-"], input=data, capture_output=True, timeout=20)
        meta = json.loads(p.stdout)[0]
    except Exception:
        return {}
    keep = ["Author", "Creator", "Producer", "Company", "LastModifiedBy", "CreateDate",
            "ModifyDate", "Software", "Title"]
    return {k: str(meta[k]) for k in keep if k in meta}


# ---------- Put it all together ----------
def _f(signal, points, evidence, severity="medium"):
    return {"signal": signal, "points": points, "evidence": evidence, "severity": severity}


def scan_attachment(att: dict, fast: bool = False) -> dict:
    """Return {'scan': details-for-the-report, 'findings': [...], 'urls': [...]}.
    fast=True skips the slow/online checks (VirusTotal and ClamAV); everything else still runs."""
    data = att.get("_data", b"")
    name = att["filename"]
    findings, urls = [], []

    kind, label = detect_kind(data)
    ext = name.lower().rsplit(".", 1)[-1] if "." in name else ""
    scan = {"kind": kind, "real_type": label, "mismatch": False, "deep_scanned": True,
            "vt": None, "clamav": None, "macros": None, "pdf": None, "archive": None,
            "strings": None, "metadata": {}}

    # 1. real type vs file name
    if kind in EXEC_KINDS and ext not in EXEC_EXT:
        scan["mismatch"] = True
        findings.append(_f("Program disguised as another file", 20,
                           f"{name} is really a {label}, not a .{ext or 'unknown'} file", "critical"))
    elif ext in EXPECTED and kind not in EXPECTED[ext]:
        scan["mismatch"] = True
        findings.append(_f("File type does not match its name", 8,
                           f"{name} claims to be .{ext} but is really: {label}", "high"))
    if kind == "html":
        findings.append(_f("HTML attachment", 8,
                           f"{name} is a web page (often used as a fake login form)", "medium"))

    if len(data) > MAX_SCAN_BYTES:
        scan["deep_scanned"] = False
        scan["vt"] = {"status": "skipped", "summary": "File too large for deep scan"}
        return {"scan": scan, "findings": findings, "urls": urls}

    # 2. VirusTotal (only the hash is sent)  and  6. ClamAV
    if fast:
        scan["vt"] = {"status": "skipped", "summary": "Skipped (fast mode)"}
        scan["clamav"] = {"status": "skipped", "summary": "Skipped (fast mode)"}
    else:
        if kind in ("png", "jpg", "gif"):
            scan["vt"] = {"status": "skipped", "summary": "Not checked (plain image)"}
        else:
            scan["vt"] = vt_lookup(att["sha256"])
        if scan["vt"]["status"] == "found":
            if scan["vt"]["malicious"] >= 5:
                findings.append(_f("VirusTotal: known malware", 20, f"{name}: {scan['vt']['summary']}", "critical"))
            elif scan["vt"]["malicious"] >= 1:
                findings.append(_f("VirusTotal: flagged by some engines", 10,
                                   f"{name}: {scan['vt']['summary']}", "high"))
        scan["clamav"] = clam_scan(data)
        if scan["clamav"]["status"] == "found":
            findings.append(_f("Antivirus detection (ClamAV)", 20, f"{name}: {scan['clamav']['summary']}", "critical"))

    # 5. zip listing
    zip_names = []
    if kind == "zip":
        arc = scan_zip(data)
        zip_names = arc.get("names", [])
        if "[Content_Types].xml" not in zip_names:  # a real archive, not an Office file
            scan["archive"] = arc
            if arc["encrypted"]:
                findings.append(_f("Password-protected archive", 10,
                                   f"{name}: antivirus cannot see inside it", "high"))
            if arc["exe_inside"]:
                findings.append(_f("Program hidden inside archive", 15,
                                   f"{name} contains: {', '.join(arc['exe_inside'][:5])}", "critical"))
            if arc["nested"]:
                findings.append(_f("Archive inside archive", 4, ", ".join(arc["nested"][:5]), "low"))
            if arc["bomb"]:
                findings.append(_f("Possible zip bomb", 8, "Unpacked size is extremely large", "medium"))
    elif kind in ("rar", "7z"):
        scan["archive"] = {"files": [], "summary": f"{label}: contents cannot be listed by this tool"}
        findings.append(_f("Archive we cannot inspect", 4, f"{name} ({label})", "low"))

    # 3. macros
    scan["macros"] = scan_macros(data, name, kind, zip_names)
    if scan["macros"] and scan["macros"]["has_macros"]:
        m = scan["macros"]
        findings.append(_f("Macros found inside the file", 20, name, "high"))
        if m["auto_exec"]:
            findings.append(_f("Macro runs automatically when opened", 12,
                               f"{name}: {', '.join(m['auto_exec'])}", "critical"))
        if m["suspicious"]:
            findings.append(_f("Suspicious macro commands", 8, ", ".join(m["suspicious"][:8]), "high"))

    # 4. PDF
    if kind == "pdf":
        pdf = scan_pdf(data)
        scan["pdf"] = pdf
        c = pdf["counts"]
        if c["/JavaScript"] or c["/JS"]:
            findings.append(_f("JavaScript inside PDF", 12, name, "high"))
        if c["/Launch"]:
            findings.append(_f("PDF can launch programs", 12, name, "high"))
        if c["/OpenAction"] or c["/AA"]:
            findings.append(_f("PDF runs an action when opened", 6, name, "medium"))
        if c["/EmbeddedFile"]:
            findings.append(_f("File embedded inside PDF", 6, name, "medium"))
        if pdf["obfuscated"]:
            findings.append(_f("PDF hides its keywords (obfuscation)", 8, name, "high"))
        urls += [u for u in pdf["uris"] if u.lower().startswith("http")]

    # 7. strings + metadata
    if kind not in NO_STRINGS:
        s = extract_strings(data)
        scan["strings"] = s
        if s["commands"]:
            findings.append(_f("Suspicious commands inside file", min(4 * len(s["commands"]), 12),
                               f"{name}: {', '.join(s['commands'])}", "high"))
        if s["ips"]:
            findings.append(_f("Hard-coded IP address inside file", 6,
                               f"{name}: {', '.join(s['ips'][:5])}", "medium"))
        urls += s["urls"]
    scan["metadata"] = read_metadata(data)

    return {"scan": scan, "findings": findings, "urls": list(dict.fromkeys(urls))}
