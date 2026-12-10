
import csv
import json
from pathlib import Path
from datetime import datetime, timezone

def save_json_report(result, directory):
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    name = "iam_audit_" + datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S") + ".json"
    path = directory / name
    path.write_text(json.dumps(result, indent=2, default=str), encoding="utf-8")
    return path

def save_csv_report(result, directory):
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    name = "iam_findings_" + datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S") + ".csv"
    path = directory / name
    fields = ["rule_id", "severity", "title", "identity_type", "identity", "details", "recommendation"]
    with path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(result.get("findings", []))
    return path
