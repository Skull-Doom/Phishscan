"""Read-only mailbox scanning over IMAP.

Safety design:
  * the folder is opened READ-ONLY and messages are fetched with BODY.PEEK,
    so nothing is marked as read, moved or deleted;
  * IMAP over SSL only;
  * the password is used for one scan and is never stored or logged;
  * emails are only parsed as data (HTML is never rendered, links never opened).
"""
import imaplib
import re
import ssl

from .scoring import analyze_bytes

FOLDERS = {"inbox": "INBOX", "spam": '"[Gmail]/Spam"', "all": '"[Gmail]/All Mail"'}
MAX_COUNT = 200
MAX_MESSAGE_BYTES = 10 * 1024 * 1024
HOST_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.-]{1,251})[A-Za-z0-9]$")
SIZE_RE = re.compile(rb"RFC822\.SIZE (\d+)")


class MailboxError(Exception):
    """A problem the user can fix (wrong password, wrong server, unknown folder...)."""


def fetch_messages(host, user, password, folder="inbox", unread_only=False, count=20, timeout=30,
                   attachments_only=False):
    """Return (items, total). Each item: {'id', 'raw': bytes|None, 'error': str|None}."""
    host = (host or "").strip()
    if not HOST_RE.match(host):
        raise MailboxError("That does not look like an IMAP server name (example: imap.gmail.com).")
    if not user or not password:
        raise MailboxError("Enter your email address and an app password.")
    try:
        count = max(1, min(int(count), MAX_COUNT))
    except (TypeError, ValueError):
        count = 20

    try:
        # verify the server's certificate explicitly (older Python versions did not by default)
        conn = imaplib.IMAP4_SSL(host, ssl_context=ssl.create_default_context(), timeout=timeout)
    except Exception:
        raise MailboxError("Could not connect to that server. Check the server name and your internet.")
    try:
        try:
            conn.login(user, password)
        except imaplib.IMAP4.error:
            raise MailboxError("Login failed. Use an app password (not your normal password) and check the address.")
        typ, _ = conn.select(FOLDERS.get(folder, "INBOX"), readonly=True)  # READ-ONLY
        if typ != "OK":
            raise MailboxError("Folder not found on this server (Spam and All Mail names exist only on Gmail).")
        criteria = ["UNSEEN"] if unread_only else []
        if attachments_only and host.lower() == "imap.gmail.com":
            criteria += ["X-GM-RAW", '"has:attachment"']  # Gmail search: only mail that has attachments
        _, data = conn.search(None, *(criteria or ["ALL"]))
        nums = data[0].split()
        items = []
        for num in nums[-count:][::-1]:  # newest first
            item = {"id": num.decode(), "raw": None, "error": None}
            try:
                _, meta = conn.fetch(num, "(RFC822.SIZE)")
                size = SIZE_RE.search(b" ".join(x if isinstance(x, bytes) else x[0] for x in meta))
                if size and int(size.group(1)) > MAX_MESSAGE_BYTES:
                    item["error"] = "Skipped: message is larger than 10 MB."
                else:
                    _, msg = conn.fetch(num, "(BODY.PEEK[])")  # PEEK = do not mark as read
                    item["raw"] = next(x[1] for x in msg if isinstance(x, tuple))
            except Exception as exc:
                item["error"] = f"Could not be fetched ({type(exc).__name__})."
            items.append(item)
        return items, len(nums)
    finally:
        try:
            conn.logout()
        except Exception:
            pass


def scan_mailbox(host, user, password, folder="inbox", unread_only=False, count=20, fast=True,
                 attachments_only=False):
    """Fetch the newest emails and run the full analysis on each. Returns (results, total).

    Every email in range is returned: one that cannot be read or analysed is listed with a note.
    Results are sorted with the most dangerous first."""
    items, total = fetch_messages(host, user, password, folder, unread_only, count,
                                  attachments_only=attachments_only)
    results = []
    for it in items:
        if it["raw"] is None:
            results.append({"id": it["id"], "subject": "(could not be read)", "from": "", "date": "",
                            "note": it["error"], "report": None})
            continue
        try:
            report = analyze_bytes(it["raw"], fast=fast)
        except Exception as exc:
            results.append({"id": it["id"], "subject": "(could not be analysed)", "from": "", "date": "",
                            "note": f"Analysis failed ({type(exc).__name__}).", "report": None})
            continue
        p = report["parsed"]
        if attachments_only and not p["attachments"]:
            continue  # other providers cannot filter on the server, so filter here
        results.append({"id": it["id"], "subject": p["subject"] or "(no subject)",
                        "from": f"{p['from_name']} <{p['from_addr']}>".strip(), "date": p["date"],
                        "note": "", "report": report})
    results.sort(key=lambda r: r["report"]["score"] if r["report"] else -1, reverse=True)
    return results, total
