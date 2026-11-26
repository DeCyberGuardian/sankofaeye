"""
SankofaEye — scan authorisation attestation + CLI audit hook.

Flask-free pieces shared by the web app, the API, the scheduler and the CLI:
  ATTESTATION_TEXT / ATTESTATION_VERSION  what users attest to before a scan
  normalise_domain()                      one canonical form per domain
  log_cli_scan()                          audit row (source "cli") for CLI runs
"""

import os
import sys

from utils.validator import validate_domain

# Bump the version whenever the wording changes, so audit rows show exactly
# which statement a user agreed to.
ATTESTATION_VERSION = "2026-11-v1"
ATTESTATION_TEXT = ("I own this domain or have written authorisation to assess it. "
                    "I understand this is passive OSINT only.")

SOURCES = ("web", "api", "cli")

_BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def normalise_domain(raw) -> str:
    """Lower-case, strip scheme / 'www.' / trailing slash or dot (max 255 chars)."""
    _, cleaned = validate_domain(str(raw or ""))
    return cleaned.rstrip(".")[:255]


def log_cli_scan(domain: str) -> None:
    """Record a CLI scan (no user) in the web app's scan_audit table.

    Never blocks the CLI: if the web DB can't be reached the scan still runs
    and a warning goes to stderr.
    """
    try:
        web_dir = os.path.join(_BASE_DIR, "sankofaeye_web")
        if web_dir not in sys.path:
            sys.path.insert(0, web_dir)
        from app import app, db, ScanAudit
        with app.app_context():
            db.session.add(ScanAudit(
                user_id=None, user_email=None,
                domain=normalise_domain(domain),
                attestation_version=None, source="cli", outcome="allowed",
                ip=None, user_agent="sankofaeye-cli", scan_job_id=None,
            ))
            db.session.commit()
    except Exception as e:  # pragma: no cover - defensive
        print(f"[WARN] scan audit log failed: {type(e).__name__}: {e}", file=sys.stderr)
