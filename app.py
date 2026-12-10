
from flask import Flask, render_template, request, redirect, url_for, flash, send_file
from pathlib import Path
import json
from config import SECRET_KEY, DEFAULT_MODE, KEY_AGE_DAYS, INACTIVE_DAYS, REPORT_DIR
from auditor.demo_data import sample_inventory
from auditor.analyzer import analyze_inventory
from auditor.aws_collector import collect_aws_inventory
from auditor.reporting import save_json_report, save_csv_report

app = Flask(__name__)
app.secret_key = SECRET_KEY
LATEST_RESULT = None
LATEST_JSON = None
LATEST_CSV = None

def run_audit(mode="demo", profile=None):
    if mode == "aws":
        inventory = collect_aws_inventory(profile_name=profile)
    else:
        inventory = sample_inventory()
    return analyze_inventory(inventory, KEY_AGE_DAYS, INACTIVE_DAYS)

@app.route("/", methods=["GET"])
def index():
    return render_template("index.html", result=LATEST_RESULT, default_mode=DEFAULT_MODE)

@app.route("/scan", methods=["POST"])
def scan():
    global LATEST_RESULT, LATEST_JSON, LATEST_CSV
    mode = request.form.get("mode", "demo")
    profile = request.form.get("profile", "").strip() or None
    try:
        if mode not in {"demo", "aws"}:
            raise ValueError("Unsupported scan mode.")
        LATEST_RESULT = run_audit(mode, profile)
        LATEST_JSON = save_json_report(LATEST_RESULT, REPORT_DIR)
        LATEST_CSV = save_csv_report(LATEST_RESULT, REPORT_DIR)
        flash("Audit completed successfully.", "success")
    except Exception as exc:
        # Do not expose credential values or environment variables in the UI.
        flash(f"Audit failed: {type(exc).__name__}: {exc}", "error")
    return redirect(url_for("index"))

@app.route("/report/<kind>")
def download_report(kind):
    path = LATEST_JSON if kind == "json" else LATEST_CSV if kind == "csv" else None
    if not path or not Path(path).exists():
        flash("Run an audit before downloading a report.", "error")
        return redirect(url_for("index"))
    return send_file(path, as_attachment=True)

@app.route("/health")
def health():
    return {"status": "ok", "application": "Cloud IAM Auditor"}

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
