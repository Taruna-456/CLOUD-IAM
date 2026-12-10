from pathlib import Path
import os

BASE_DIR = Path(__file__).resolve().parent
SECRET_KEY = os.environ.get("FLASK_SECRET_KEY", "change-this-local-development-key")
DEFAULT_MODE = os.environ.get("AUDIT_MODE", "demo")
KEY_AGE_DAYS = int(os.environ.get("KEY_AGE_DAYS", "90"))
INACTIVE_DAYS = int(os.environ.get("INACTIVE_DAYS", "90"))
REPORT_DIR = BASE_DIR / "reports"
