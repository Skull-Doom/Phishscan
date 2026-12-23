"""Web page for PhishScan.  Run:  python3 app.py   then open http://127.0.0.1:5000"""
import os
import tempfile

from flask import Flask, Response, abort, render_template, request

from phishscan import extras
from phishscan.mailbox import MailboxError, scan_mailbox
from phishscan.scoring import analyze_bytes

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024  # 5 MB upload limit


ALLOWED_HOSTS = set(os.environ.get("PHISHSCAN_ALLOWED_HOSTS", "127.0.0.1,localhost").split(","))


@app.before_request
def local_only():
    """Refuse requests whose Host header is not local (protects against DNS-rebinding attacks)."""
    if request.host.rsplit(":", 1)[0] not in ALLOWED_HOSTS:
        abort(400)
    origin = request.headers.get("Origin")
    if request.method == "POST" and origin and origin.split("//")[-1] != request.host:
        abort(403)  # stops other websites posting to this app


@app.template_filter("defang")
def defang(url):
    """Make links unclickable (http -> hxxp) so nobody opens a dangerous link by accident."""
    return url.replace("http", "hxxp").replace(".", "[.]")


def home(tab, error=None, form=None):
    """One page holds the Scan mailbox, Upload file and Help tabs."""
    return render_template("home.html", tab=tab, error=error, form=form or {"host": "imap.gmail.com"})


@app.route("/upload")
def upload():
    return home("upload")


@app.route("/help")
def help_page():
    return home("help")


@app.route("/analyze", methods=["POST"])
def analyze():
    f = request.files.get("email")
    name = f.filename.lower() if f else ""
    if not name.endswith((".eml", ".msg")):
        return home("upload", "Please choose a .eml or .msg file."), 400
    try:
        data = f.read()
        result = analyze_bytes(extras.msg_to_eml(data) if name.endswith(".msg") else data)
    except ImportError:
        return home("upload", "To read .msg files, run: pip install extract-msg"), 400
    except Exception:
        return home("upload", "Could not read that email file."), 400
    extras.save(result)
    return render_template("report.html", r=result, filename=f.filename)


@app.route("/")
@app.route("/mailbox")
def mailbox():
    """Home page: connect to your own mailbox."""
    return home("mailbox")


@app.route("/mailbox/scan", methods=["POST"])
def mailbox_scan():
    form = {k: request.form.get(k, "").strip() for k in ("host", "user", "folder", "which", "count")}
    form["fast"] = request.form.get("fast") == "on"
    form["only_att"] = request.form.get("only_att") == "on"
    password = request.form.get("password", "")  # used once, never stored or logged
    try:
        results, total = scan_mailbox(form["host"], form["user"], password, folder=form["folder"] or "inbox",
                                      unread_only=form["which"] == "unread", count=form["count"] or 20,
                                      fast=form["fast"], attachments_only=form["only_att"])
    except MailboxError as e:
        return home("mailbox", str(e), form), 400
    finally:
        password = None
    return show_results(results, total, form["folder"], form["fast"], form["only_att"])


def show_results(results, total, folder, fast=True, only_att=False):
    counts = {"danger": 0, "warn": 0, "safe": 0, "failed": 0, "with_att": 0}
    for r in results:
        if r["report"] is not None:
            extras.save(r["report"])
        if r["report"] is not None and r["report"]["parsed"]["attachments"]:
            counts["with_att"] += 1
        if r["report"] is None:
            counts["failed"] += 1
        elif r["report"]["level"] in ("bad", "critical"):
            counts["danger"] += 1
        elif r["report"]["level"] == "warn":
            counts["warn"] += 1
        else:
            counts["safe"] += 1
    return render_template("mailbox_results.html", results=results, total=total, counts=counts,
                           folder=folder, fast=fast, only_att=only_att)


def extras_page(error=None, code=None):
    scans, repeats = extras.history()
    return render_template("extras.html", tab=None, error=error, code=code, scans=scans, repeats=repeats,
                           rules=extras.rules(), m365=bool(os.environ.get("M365_CLIENT_ID")))


@app.route("/history")
def history_page():
    return extras_page()


@app.route("/rules", methods=["POST"])
def set_rule():
    value = request.form.get("value", "").strip().lower().lstrip("@.")
    kind = request.form.get("kind")
    if "." not in value or "/" in value or " " in value or kind not in ("allow", "block", "remove"):
        return extras_page("Enter a domain such as example.com."), 400
    with extras.db() as c:
        c.execute("DELETE FROM rules WHERE value=?", (value,))
        if kind != "remove":
            c.execute("INSERT INTO rules VALUES(?,?)", (value, kind))
    return extras_page()


@app.route("/export/<int:scan_id>.csv")
def export(scan_id):
    text = extras.ioc_csv(scan_id)
    if text is None:
        abort(404)
    return Response(text, mimetype="text/csv",
                    headers={"Content-Disposition": f"attachment; filename=iocs-{scan_id}.csv"})


@app.route("/m365/start", methods=["POST"])
def m365_start():
    try:
        return extras_page(code=extras.m365_start())
    except Exception:
        return extras_page("Microsoft sign-in could not start. Check M365_CLIENT_ID and M365_TENANT."), 400


@app.route("/m365/scan", methods=["POST"])
def m365_scan():
    try:
        results = []
        for raw in extras.m365_fetch(request.form.get("device_code", "")):
            r = analyze_bytes(raw, fast=True)
            p = r["parsed"]
            results.append({"subject": p["subject"] or "(no subject)", "from": p["from_addr"],
                            "date": p["date"], "note": "", "report": r})
    except Exception:
        return extras_page("Sign-in was not finished or mail could not be read. Try signing in again."), 400
    results.sort(key=lambda m: m["report"]["score"], reverse=True)
    return show_results(results, len(results), "inbox")


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", 5000)), debug=False)
