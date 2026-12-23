"""Step 2: Parse a .eml file into a structured dict (headers, body, URLs, attachments)."""
import hashlib
import re
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from html.parser import HTMLParser

URL_RE = re.compile(r"https?://[^\s<>\"')\]]+", re.IGNORECASE)


class _LinkExtractor(HTMLParser):
    """Collects <a href> targets together with their visible text."""

    def __init__(self):
        super().__init__()
        self.links = []
        self._href = None
        self._text = []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self._href = dict(attrs).get("href")
            self._text = []

    def handle_data(self, data):
        if self._href is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self._href is not None:
            self.links.append({"href": self._href.strip(),
                               "text": " ".join("".join(self._text).split())})
            self._href = None


def _domain(addr: str) -> str:
    return addr.rsplit("@", 1)[-1].lower().strip(">") if "@" in addr else ""


def parse_eml(path: str) -> dict:
    with open(path, "rb") as fh:
        return parse_bytes(fh.read())


def parse_bytes(data: bytes) -> dict:
    msg = BytesParser(policy=policy.default).parsebytes(data)

    from_name, from_addr = parseaddr(str(msg.get("From", "")))
    _, reply_to = parseaddr(str(msg.get("Reply-To", "")))
    _, return_path = parseaddr(str(msg.get("Return-Path", "")))

    body_text, body_html, attachments = "", "", []
    for part in msg.walk():
        if part.is_multipart():
            continue
        disposition = part.get_content_disposition()
        ctype = part.get_content_type()
        if disposition == "attachment" or part.get_filename() or ctype.startswith("image/"):
            payload = part.get_payload(decode=True) or b""
            attachments.append({
                "filename": part.get_filename() or "(unnamed)",
                "content_type": ctype,
                "size": len(payload),
                "sha256": hashlib.sha256(payload).hexdigest(),
                "_data": payload,  # raw bytes, used only for scanning
            })
        elif ctype == "text/plain":
            body_text += part.get_content()
        elif ctype == "text/html":
            body_html += part.get_content()

    # URLs: anchors from HTML (href + visible text) and bare URLs from text
    extractor = _LinkExtractor()
    extractor.feed(body_html)
    urls = list(extractor.links)
    seen = {u["href"] for u in urls}
    for found in URL_RE.findall(body_text + " " + body_html):
        if found not in seen:
            urls.append({"href": found, "text": ""})
            seen.add(found)

    return {
        "subject": str(msg.get("Subject", "")),
        "date": str(msg.get("Date", "")),
        "from_name": from_name,
        "from_addr": from_addr,
        "from_domain": _domain(from_addr),
        "reply_to": reply_to,
        "reply_to_domain": _domain(reply_to),
        "return_path": return_path,
        "return_path_domain": _domain(return_path),
        "received": [str(r) for r in msg.get_all("Received", [])],
        "auth_results": [str(a) for a in msg.get_all("Authentication-Results", [])],
        "received_spf": str(msg.get("Received-SPF", "")),
        "body_text": body_text,
        "body_html": body_html,
        "urls": urls,
        "attachments": attachments,
    }
