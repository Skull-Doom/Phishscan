"""Creates harmless test emails with suspicious-looking attachments.
Nothing here is real malware: the files only imitate the *shape* of dangerous attachments.
Run:  python3 samples/make_attachment_samples.py
"""
import io
import zipfile
from email.message import EmailMessage
from pathlib import Path

HERE = Path(__file__).parent


def build(fname, subject, att_name, att_bytes):
    m = EmailMessage()
    m["From"] = "Accounts Team <accounts@company-mail.example>"
    m["To"] = "atharva@example.com"
    m["Subject"] = subject
    m["Date"] = "Sun, 6 Dec 2026 10:00:00 +0530"
    m["Authentication-Results"] = "mx.example.com; spf=pass; dkim=pass; dmarc=pass"
    m["Return-Path"] = "<accounts@company-mail.example>"
    m.set_content("Hello,\n\nPlease find the file attached.\n\nRegards")
    m.add_attachment(att_bytes, maintype="application", subtype="octet-stream", filename=att_name)
    (HERE / fname).write_bytes(bytes(m))
    print("created", fname)


def make_zip(files, encrypted=False):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in files.items():
            z.writestr(name, data)
    blob = bytearray(buf.getvalue())
    if encrypted:  # set the "encrypted" flag bit in local + central headers (test data only)
        for sig, off in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
            i = blob.find(sig)
            while i != -1:
                blob[i + off] |= 0x01
                i = blob.find(sig, i + 4)
    return bytes(blob)


# 3. A program renamed to .pdf (starts with "MZ" like a Windows program)
fake_exe = b"MZ\x90\x00" + b"\x00" * 60 + b"fake test payload. cmd.exe /c powershell -nop http://185.234.219.77/p.bin"
build("sample3_fake_pdf.eml", "Invoice for December", "Invoice_Dec.pdf", fake_exe)

# 4. A PDF with JavaScript and an auto-run action (one keyword hidden with #61 = 'a')
pdf = (b"%PDF-1.4\n1 0 obj<< /Type /Catalog /OpenAction 2 0 R >>endobj\n"
       b"2 0 obj<< /S /J#61vaScript /JS (app.alert('hi');) >>endobj\n"
       b"3 0 obj<< /S /URI /URI (http://secure-paypa1-verify.xyz/login) >>endobj\ntrailer<<>>\n%%EOF")
build("sample4_pdf_javascript.eml", "Your statement", "Statement.pdf", pdf)

# 5. A password-protected ZIP that contains a program
zipped = make_zip({"invoice.pdf.exe": b"MZ" + b"\x00" * 40, "readme.txt": b"password is 1234"}, encrypted=True)
build("sample5_zip_with_exe.eml", "Documents", "Documents.zip", zipped)

# 6. A Word file with macros (fake macro container; the real oletools path is used on real files)
docm = make_zip({"[Content_Types].xml": "<Types/>", "word/document.xml": "<w:document/>",
                 "word/vbaProject.bin": b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1AutoOpen Shell powershell"})
build("sample6_macro_doc.eml", "Salary update", "Salary_Update.docm", docm)
