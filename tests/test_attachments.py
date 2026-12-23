"""Run:  python3 -m unittest discover -s tests -v"""
import io
import json
import os
import subprocess
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from phishscan import attachments as at
from phishscan.scoring import analyze_file

SAMPLES = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "samples")


def att(name, data):
    import hashlib
    return {"filename": name, "_data": data, "sha256": hashlib.sha256(data).hexdigest()}


class TestFileType(unittest.TestCase):
    def test_exe_detected_by_magic_bytes(self):
        self.assertEqual(at.detect_kind(b"MZ\x90\x00rest")[0], "exe")

    def test_pdf_and_zip(self):
        self.assertEqual(at.detect_kind(b"%PDF-1.7")[0], "pdf")
        self.assertEqual(at.detect_kind(b"PK\x03\x04....")[0], "zip")

    def test_renamed_exe_is_critical(self):
        res = at.scan_attachment(att("report.pdf", b"MZ" + b"\x00" * 50))
        self.assertTrue(res["scan"]["mismatch"])
        self.assertTrue(any(f["severity"] == "critical" for f in res["findings"]))

    def test_plain_text_is_fine(self):
        res = at.scan_attachment(att("notes.txt", b"hello world, see you at lunch"))
        self.assertEqual(res["findings"], [])


class TestPdf(unittest.TestCase):
    def test_javascript_and_obfuscation(self):
        r = at.scan_pdf(b"%PDF-1.4 /OpenAction 2 0 R /J#61vaScript /JS (x)")
        self.assertTrue(r["counts"]["/JavaScript"])
        self.assertTrue(r["obfuscated"])

    def test_clean_pdf(self):
        self.assertEqual(at.scan_pdf(b"%PDF-1.4 /Type /Catalog")["found"], {})


class TestZip(unittest.TestCase):
    def test_exe_inside_zip(self):
        import zipfile
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("setup.exe", b"MZ")
        r = at.scan_zip(buf.getvalue())
        self.assertEqual(r["exe_inside"], ["setup.exe"])

    def test_docx_is_not_flagged_as_archive(self):
        import zipfile
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("[Content_Types].xml", "<Types/>")
            z.writestr("word/document.xml", "<doc/>")
        res = at.scan_attachment(att("letter.docx", buf.getvalue()))
        self.assertIsNone(res["scan"]["archive"])


class TestExternalTools(unittest.TestCase):
    def test_virustotal_without_key_is_skipped(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertEqual(at.vt_lookup("a" * 64)["status"], "skipped")

    def test_virustotal_known_malware(self):
        body = json.dumps({"data": {"attributes": {"last_analysis_stats":
                {"malicious": 40, "suspicious": 0, "harmless": 0, "undetected": 20}}}}).encode()
        fake = mock.MagicMock()
        fake.__enter__.return_value = io.BytesIO(body)
        with mock.patch.dict(os.environ, {"VT_API_KEY": "x"}), \
             mock.patch("urllib.request.urlopen", return_value=fake):
            res = at.scan_attachment(att("a.bin", b"MZ" + b"\x00" * 10))
        self.assertTrue(any(f["signal"] == "VirusTotal: known malware" for f in res["findings"]))

    def test_clamav_detection(self):
        done = subprocess.CompletedProcess([], 1, stdout=b"stdin: Eicar-Test-Signature FOUND\n", stderr=b"")
        with mock.patch("shutil.which", return_value="/usr/bin/clamscan"), \
             mock.patch("subprocess.run", return_value=done):
            res = at.clam_scan(b"data")
        self.assertEqual(res["status"], "found")


class TestScoring(unittest.TestCase):
    def score(self, name):
        return analyze_file(os.path.join(SAMPLES, name))["score"]

    def test_safe_vs_phishing(self):
        self.assertEqual(self.score("sample2_safe.eml"), 0)
        self.assertGreaterEqual(self.score("sample1.eml"), 75)

    def test_attachment_only_threats_are_never_rated_safe(self):
        for s in ("sample3_fake_pdf.eml", "sample5_zip_with_exe.eml", "sample6_macro_doc.eml"):
            self.assertGreaterEqual(self.score(s), 60, s)


if __name__ == "__main__":
    unittest.main()
