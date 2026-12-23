"""QR codes, threat intel, allow/block lists, history, IOC export, .msg and Microsoft 365."""
import csv, io, json, os, sqlite3, time, urllib.error, urllib.parse, urllib.request
from contextlib import contextmanager
from datetime import datetime, timezone
from email.message import EmailMessage
from email.parser import Parser

from .analyzers import _f, _host, _is_ip

DB = os.environ.get("PHISHSCAN_DB", os.path.join(os.path.dirname(os.path.dirname(__file__)), "history.db"))


@contextmanager
def db():
    c = sqlite3.connect(DB, timeout=10)
    try:
        with c:
            c.execute("CREATE TABLE IF NOT EXISTS scans(id INTEGER PRIMARY KEY, at TEXT, score INT, sender TEXT, iocs TEXT)")
            c.execute("CREATE TABLE IF NOT EXISTS rules(value TEXT PRIMARY KEY, kind TEXT)")
            yield c
    finally:
        c.close()


def rules():
    with db() as c:
        return dict(c.execute("SELECT value, kind FROM rules"))


def match(host, table, kind):
    return any(k == kind and (host == d or host.endswith("." + d)) for d, k in table.items())


def qr_urls(att):
    """Links held in QR codes, from an image or the first 5 pages of a PDF."""
    data = att["_data"]
    is_pdf = data[:5] == b"%PDF-"
    if not is_pdf and not att["content_type"].startswith("image/") \
            and not att["filename"].lower().endswith((".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp")):
        return []
    try:
        import cv2, numpy as np
        from PIL import Image
        if is_pdf:
            import pypdfium2
            pdf = pypdfium2.PdfDocument(data)
            images = [pdf[i].render(scale=2).to_pil() for i in range(min(len(pdf), 5))]
        else:
            images = [Image.open(io.BytesIO(data))]
        found = []
        for im in images:
            if im.width * im.height > 25_000_000:
                continue
            im = im.convert("RGBA")
            flat = Image.alpha_composite(Image.new("RGBA", im.size, "white"), im).convert("L")
            arr = cv2.copyMakeBorder(np.array(flat), 40, 40, 40, 40, cv2.BORDER_CONSTANT, value=255)
            ok, texts, _, _ = cv2.QRCodeDetector().detectAndDecodeMulti(arr)
            found += [t for t in (texts if ok else []) if t.lower().startswith(("http://", "https://"))]
        return list(dict.fromkeys(found))
    except Exception:  # missing library or damaged file: the other checks still run
        return []


def _json(url, body=None, headers=None, form=False):
    if body is not None:
        body = (urllib.parse.urlencode(body) if form else json.dumps(body)).encode()
    h = {"Content-Type": "application/x-www-form-urlencoded" if form else "application/json", **(headers or {})}
    with urllib.request.urlopen(urllib.request.Request(url, body, h), timeout=6) as r:
        return json.load(r)


def intel(urls):
    """Online lookups for up to 10 links. Returns (findings, notes about failed or skipped checks)."""
    found, notes = [], set()
    urls = list(dict.fromkeys(urls))
    if len(urls) > 10:
        notes.add("Only the first 10 links were checked online.")
    urls = urls[:10]
    uh, gsb = os.environ.get("URLHAUS_KEY"), os.environ.get("GSB_KEY")
    if not uh:
        notes.add("URLhaus not checked (set URLHAUS_KEY).")
    if not gsb:
        notes.add("Safe Browsing not checked (set GSB_KEY).")
    if uh:
        for u in urls:
            try:
                r = _json("https://urlhaus-api.abuse.ch/v1/url/", {"url": u}, {"Auth-Key": uh}, form=True)
                if r.get("query_status") == "ok":
                    found.append(_f("Listed on URLhaus", 35, u, "critical"))
            except Exception:
                notes.add("A URLhaus lookup failed.")
    if gsb and urls:
        try:
            r = _json("https://safebrowsing.googleapis.com/v4/threatMatches:find?key=" + urllib.parse.quote(gsb), {
                "client": {"clientId": "phishscan", "clientVersion": "1"},
                "threatInfo": {"threatTypes": ["MALWARE", "SOCIAL_ENGINEERING"], "platformTypes": ["ANY_PLATFORM"],
                               "threatEntryTypes": ["URL"], "threatEntries": [{"url": u} for u in urls]}})
            found += [_f("Flagged by Google Safe Browsing", 35, m["threat"]["url"], "critical")
                      for m in r.get("matches", [])]
        except Exception:
            notes.add("The Safe Browsing lookup failed.")
    domains = set()
    for u in urls:
        p = _host(u).split(".")
        if len(p) > 1 and not _is_ip(_host(u)):
            n = 3 if len(p[-1]) == 2 and p[-2] in ("co", "com", "net", "org", "gov", "ac") else 2
            domains.add(".".join(p[-n:]))
    for d in sorted(domains):
        try:
            events = _json("https://rdap.org/domain/" + urllib.parse.quote(d)).get("events", [])
            for e in events:
                if e.get("eventAction") == "registration":
                    when = datetime.fromisoformat(e["eventDate"].replace("Z", "+00:00"))
                    age = (datetime.now(timezone.utc) - when).days
                    if age < 30:
                        found.append(_f("Newly registered domain", 15, f"{d} is {age} days old", "high"))
        except Exception:
            notes.add(f"No registration date for {d}.")
    return found, sorted(notes)


def save(report):
    """Keep score and indicators only: no subject, body or password. URL query strings are dropped."""
    p, table = report["parsed"], rules()
    iocs = {("sender", p["from_addr"].lower()), ("domain", p["from_domain"]),
            ("ip", report["headers"]["origin_ip"])}
    for u in report["all_urls"]:
        host = _host(u)
        if host and not match(host, table, "allow"):
            iocs |= {("url", u.split("?")[0].split("#")[0]), ("ip" if _is_ip(host) else "domain", host)}
    iocs |= {("sha256", a["sha256"]) for a in p["attachments"]}
    iocs = sorted((t, v) for t, v in iocs if v and not (t == "domain" and match(v, table, "allow")))
    with db() as c:
        report["scan_id"] = c.execute("INSERT INTO scans(at,score,sender,iocs) VALUES(?,?,?,?)",
                                      (time.strftime("%Y-%m-%d %H:%M"), report["score"],
                                       p["from_addr"].lower(), json.dumps(iocs))).lastrowid


def ioc_csv(scan_id):
    with db() as c:
        row = c.execute("SELECT iocs FROM scans WHERE id=?", (scan_id,)).fetchone()
    if not row:
        return None
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["type", "value"])
    for t, v in json.loads(row[0]):
        w.writerow([t, "'" + v if v[:1] in "=+-@" else v])  # no spreadsheet formulas
    return out.getvalue()


def history():
    with db() as c:
        scans = c.execute("SELECT id,at,score,sender FROM scans ORDER BY id DESC LIMIT 100").fetchall()
        blobs = [json.loads(r[0]) for r in c.execute("SELECT iocs FROM scans")]
    counts = {}
    for blob in blobs:
        for t, v in blob:
            if t in ("sender", "domain"):
                counts[t, v] = counts.get((t, v), 0) + 1
    return scans, sorted(((n, t, v) for (t, v), n in counts.items() if n > 1), reverse=True)[:30]


def msg_to_eml(data):
    """Convert an Outlook .msg to .eml bytes, keeping the original transport headers."""
    import extract_msg
    m = extract_msg.openMsg(data)
    out = EmailMessage()
    original = Parser().parsestr(str(m.header or ""), headersonly=True)
    for k, v in original.items():
        if not k.lower().startswith(("content-", "mime-")):
            try:
                out[k] = " ".join(str(v).split())
            except Exception:
                pass
    for k, v in (("From", m.sender), ("Subject", m.subject)):
        if k not in out and v:
            out[k] = " ".join(str(v).split())
    out.set_content(m.body or "")
    if m.htmlBody:
        out.add_alternative(m.htmlBody.decode("utf-8", "replace"), subtype="html")
    for a in m.attachments:
        blob = a.data if isinstance(a.data, bytes) else b""
        out.add_attachment(blob, maintype="application", subtype="octet-stream",
                           filename=a.longFilename or a.shortFilename or "embedded-item")
    return out.as_bytes()


def _ms(path):
    return f"https://login.microsoftonline.com/{os.environ.get('M365_TENANT', 'organizations')}/oauth2/v2.0/{path}"


def m365_start():
    return _json(_ms("devicecode"), {"client_id": os.environ["M365_CLIENT_ID"], "scope": "Mail.Read"}, form=True)


def m365_fetch(device_code, count=20):
    """Finish device sign-in, then read the newest inbox mail. The token is never stored."""
    token = _json(_ms("token"), {"client_id": os.environ["M365_CLIENT_ID"], "device_code": device_code,
                                 "grant_type": "urn:ietf:params:oauth:grant-type:device_code"}, form=True)
    auth = {"Authorization": "Bearer " + token["access_token"]}
    base = "https://graph.microsoft.com/v1.0/me/"
    listing = _json(f"{base}mailFolders/inbox/messages?$top={count}&$select=id&$orderby=receivedDateTime%20desc",
                    headers=auth)
    for item in listing["value"]:
        req = urllib.request.Request(f"{base}messages/{item['id']}/$value", headers=auth)
        with urllib.request.urlopen(req, timeout=20) as r:
            yield r.read(10 * 1024 * 1024)
