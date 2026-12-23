# PhishScan: Phishing Email Detection & Analysis

A local Flask app that scores a suspicious email from 0 to 100 and explains why.

## Features
- **Upload** a `.eml` or `.msg` file, or **scan a mailbox** over IMAP (up to 200 emails, riskiest first)
- Command-line mode with JSON output
- Scan history, allow/block lists and IOC export to CSV
- Optional Microsoft 365 sign-in (device code flow)

| Area | Checks |
|---|---|
| Sender & headers | SPF / DKIM / DMARC, Reply-To and Return-Path mismatch, display-name spoofing, origin IP |
| Links | Raw IP links, mismatched link text, lookalike domains, shorteners, risky endings, punycode, QR codes |
| Content | Urgency words, password requests, generic greetings |
| Attachments | Real file type, VirusTotal hash lookup, Office macros, PDF JavaScript, ZIP contents, ClamAV, strings and metadata |

## Quick start
    pip install -r requirements.txt
    python3 app.py                                    # http://127.0.0.1:5000
    python3 -m phishscan.cli samples/sample1.eml      # command line
    python3 -m unittest discover -s tests -v          # tests

If port 5000 is busy, run `PORT=5001 python3 app.py`.

## Mailbox scan
Open **Scan mailbox** and enter your Gmail address, an **app password**
(Google Account > Security > 2-Step Verification > App passwords) and `imap.gmail.com`.

- The folder is opened read-only, so nothing is marked as read, moved or deleted.
- The password is used for one scan and is never stored or logged.
- Do not scan a work mailbox without IT approval.

## Optional integrations
| Tool | How to enable |
|---|---|
| VirusTotal | Set `VT_API_KEY`. Only the file hash is sent. |
| URLhaus | Set `URLHAUS_KEY` |
| Google Safe Browsing | Set `GSB_KEY` |
| Microsoft 365 | Set `M365_CLIENT_ID` and `M365_TENANT` (Entra app, public client flows, delegated `Mail.Read`) |
| ClamAV | `sudo apt install clamav && sudo freshclam` |
| exiftool | `sudo apt install libimage-exiftool-perl` |

## Privacy and safety
- Attachments are read as data and never executed. Links are shown defanged.
- Full (non-fast) checks send links to URLhaus and Safe Browsing if keys are set, and domains to rdap.org.
- History (scores, senders, indicators) is stored locally in `history.db`.
- There is no login, so keep the app on 127.0.0.1.
- Handle real malware samples only inside an isolated VM.

## Scoring
Maximums: headers 35, links 35, content 15, attachments 15. A critical indicator
(such as an auto-run macro or a program inside a ZIP) raises the score to at least 60.

![PhishScan report](phishscan_report.png)

## License
MIT
# Phishscan
# Phishscan
# Phishscan
# Phishscan
# Phishscan
# Phishscan
