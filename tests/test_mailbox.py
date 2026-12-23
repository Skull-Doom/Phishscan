"""Mailbox scan tests use a fake IMAP server, so no real account is needed.
Run:  python3 -m unittest discover -s tests -v"""
import imaplib
import os
import sys
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from phishscan import mailbox  # noqa: E402

SAMPLES = os.path.join(ROOT, "samples")


def blob(name):
    with open(os.path.join(SAMPLES, name), "rb") as fh:
        return fh.read()


class FakeIMAP:
    """Pretends to be an IMAP server holding 4 emails; message 4 cannot be fetched."""
    calls = []

    def __init__(self, host, ssl_context=None, timeout=None):
        FakeIMAP.ssl_context = ssl_context
        FakeIMAP.host = host
        self.msgs = {1: blob("sample2_safe.eml"), 2: blob("sample1.eml"), 3: blob("sample5_zip_with_exe.eml")}

    def login(self, user, password):
        if password != "good-app-password":
            raise imaplib.IMAP4.error("AUTHENTICATIONFAILED")

    def select(self, folder, readonly=False):
        FakeIMAP.calls.append(("select", folder, readonly))
        return "OK", [b"4"]

    def search(self, charset, *criteria):
        FakeIMAP.calls.append(("search", " ".join(criteria)))
        return "OK", [b"1 2 3 4"]

    def fetch(self, num, what):
        n = int(num)
        FakeIMAP.calls.append(("fetch", n, what))
        if n == 4:
            raise imaplib.IMAP4.abort("connection reset")
        if "RFC822.SIZE" in what:
            return "OK", [f"{n} (RFC822.SIZE {len(self.msgs[n])})".encode()]
        return "OK", [(f"{n} (BODY[] {{{len(self.msgs[n])}}}".encode(), self.msgs[n]), b")"]

    def logout(self):
        pass


@mock.patch("phishscan.mailbox.imaplib.IMAP4_SSL", FakeIMAP)
class TestMailbox(unittest.TestCase):
    def setUp(self):
        FakeIMAP.calls = []

    def scan(self, **kw):
        args = dict(host="imap.example.com", user="me@example.com", password="good-app-password")
        args.update(kw)
        return mailbox.scan_mailbox(**args)

    def test_every_email_is_listed_and_sorted(self):
        results, total = self.scan()
        self.assertEqual(total, 4)
        self.assertEqual(len(results), 4)            # nothing dropped
        scores = [r["report"]["score"] if r["report"] else -1 for r in results]
        self.assertEqual(scores, sorted(scores, reverse=True))
        self.assertGreaterEqual(results[0]["report"]["score"], 75)   # the PayPal phishing email
        self.assertIsNone(results[-1]["report"])                     # the unreadable one is last, with a note
        self.assertIn("fetched", results[-1]["note"])

    def test_read_only_and_peek(self):
        self.scan()
        self.assertTrue(all(c[2] for c in FakeIMAP.calls if c[0] == "select"))          # readonly=True
        bodies = [c[2] for c in FakeIMAP.calls if c[0] == "fetch" and "BODY" in c[2]]
        self.assertTrue(bodies and all("PEEK" in b for b in bodies))                    # never marks as read

    def test_unread_only_uses_unseen(self):
        self.scan(unread_only=True)
        self.assertIn(("search", "UNSEEN"), FakeIMAP.calls)

    def test_attachments_only_filters_emails_without_attachments(self):
        results, _ = self.scan(attachments_only=True)
        readable = [r for r in results if r["report"]]
        self.assertEqual(len(readable), 2)   # the plain lunch email is hidden
        self.assertTrue(all(r["report"]["parsed"]["attachments"] for r in readable))

    def test_gmail_filters_on_the_server(self):
        self.scan(host="imap.gmail.com", attachments_only=True, unread_only=True)
        self.assertIn(("search", 'UNSEEN X-GM-RAW "has:attachment"'), FakeIMAP.calls)

    def test_certificate_verification_is_enabled(self):
        import ssl
        self.scan()
        self.assertEqual(FakeIMAP.ssl_context.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(FakeIMAP.ssl_context.check_hostname)

    def test_wrong_password(self):
        with self.assertRaises(mailbox.MailboxError):
            self.scan(password="wrong")

    def test_bad_server_name_rejected_before_connecting(self):
        with self.assertRaises(mailbox.MailboxError):
            self.scan(host="evil host; rm -rf /")

    def test_count_is_limited(self):
        results, _ = self.scan(count=1)
        self.assertEqual(len(results), 1)


@mock.patch("phishscan.mailbox.imaplib.IMAP4_SSL", FakeIMAP)
class TestMailboxPages(unittest.TestCase):
    def setUp(self):
        from app import app
        self.c = app.test_client()

    def test_pages_and_no_password_echo(self):
        self.assertEqual(self.c.get("/mailbox").status_code, 200)
        r = self.c.post("/mailbox/scan", data={"host": "imap.example.com", "user": "me@example.com",
                        "password": "good-app-password", "folder": "inbox", "which": "all", "count": "20", "fast": "on", "only_att": "on"})
        html = r.get_data(as_text=True)
        self.assertEqual(r.status_code, 200)
        self.assertIn("Mailbox scan results", html)
        self.assertNotIn("good-app-password", html)
        self.assertIn("Very Dangerous", html)
        self.assertIn("invoice.pdf.exe", html)              # attachment names shown in the summary
        self.assertIn("attachment warning", html)

    def test_bad_login_shows_friendly_error(self):
        r = self.c.post("/mailbox/scan", data={"host": "imap.example.com", "user": "me@example.com",
                        "password": "wrong-secret-pw", "folder": "inbox", "which": "all", "count": "20"})
        self.assertEqual(r.status_code, 400)
        self.assertIn("Login failed", r.get_data(as_text=True))
        self.assertNotIn("wrong-secret-pw", r.get_data(as_text=True))

    def test_foreign_host_header_is_refused(self):
        r = self.c.get("/mailbox", headers={"Host": "evil.example.com"})
        self.assertEqual(r.status_code, 400)


if __name__ == "__main__":
    unittest.main()
