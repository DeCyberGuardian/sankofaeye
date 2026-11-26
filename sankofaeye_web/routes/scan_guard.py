"""
Scan guard — attestation, blocked domains, per-domain cap and audit logging.

Shared by the web form (routes/scan.py), the REST API (routes/api.py) and the
scheduler. Every scan request, allowed or blocked, gets one scan_audit row.

Outcomes:
  allowed               scan job created (scan_job_id set)
  invalid_domain        missing / malformed domain
  blocked_attestation   authorisation attestation missing
  blocked_domain        domain is on the blocked list (non-admins)
  blocked_domain_cap    per-domain daily cap reached (non-admins)
  blocked_user_cap      the account's own scan cap reached (daily beta / monthly plan)
"""

from datetime import datetime, timedelta

from flask import current_app, request, has_request_context

from utils.scan_audit import ATTESTATION_VERSION, normalise_domain
from utils import billing_flag as _bf

BLOCKED_MESSAGE = "Scanning is not available for this domain."
DOMAIN_CAP_MESSAGE = ("This domain has reached its daily scan limit. "
                      "Try again after 00:00 UTC.")
ATTESTATION_MESSAGE = ("You must confirm you own this domain or have written "
                       "authorisation to assess it before scanning.")


def _models():
    cfg = current_app.config
    return cfg["DB"], cfg["SCAN_AUDIT_MODEL"], cfg["BLOCKED_DOMAIN_MODEL"], cfg["SCAN_JOB_MODEL"]


def _utc_midnight():
    return datetime.utcnow().replace(hour=0, minute=0, second=0, microsecond=0)


def record_scan_request(user, raw_domain, source, outcome, attested=False,
                        scan_job_id=None):
    """Write one audit row. `user` may be None (CLI)."""
    db, ScanAudit, _, _ = _models()
    ip = ua = None
    if has_request_context():
        ip = request.remote_addr
        ua = (request.headers.get("User-Agent") or "")[:512]
    row = ScanAudit(
        user_id=getattr(user, "id", None),
        user_email=(getattr(user, "email", None) or None),
        domain=normalise_domain(raw_domain),
        attestation_version=ATTESTATION_VERSION if attested else None,
        source=source,
        outcome=outcome,
        ip=ip,
        user_agent=ua,
        scan_job_id=scan_job_id,
    )
    db.session.add(row)
    db.session.commit()
    return row


def _parent_domains(domain):
    """'mail.bank.example' -> ['mail.bank.example', 'bank.example', 'example'].

    Suffixes on a dot boundary only, so 'notbank.example' never yields 'bank.example'.
    """
    parts = [p for p in normalise_domain(domain).split(".") if p]
    return [".".join(parts[i:]) for i in range(len(parts))]


def is_blocked(domain) -> bool:
    """True if `domain` or any parent domain is on the blocked list (subdomains included)."""
    _, _, BlockedDomain, _ = _models()
    candidates = _parent_domains(domain)
    if not candidates:
        return False
    return BlockedDomain.query.filter(BlockedDomain.domain.in_(candidates)).first() is not None


def domain_scans_today(domain) -> int:
    """Allowed, non-failed scans of `domain` since 00:00 UTC by non-admin users."""
    db, ScanAudit, _, ScanJob = _models()
    admins = list(current_app.config["ADMIN_EMAILS"])  # same set User.is_admin uses
    q = (db.session.query(ScanAudit)
         .outerjoin(ScanJob, ScanJob.id == ScanAudit.scan_job_id)
         .filter(ScanAudit.domain == normalise_domain(domain),
                 ScanAudit.outcome == "allowed",
                 ScanAudit.created_at >= _utc_midnight(),
                 ScanAudit.user_id.isnot(None),
                 db.or_(ScanJob.status.is_(None), ScanJob.status != "failed")))
    if admins:
        q = q.filter(db.func.lower(ScanAudit.user_email).notin_(admins))
    return q.count()


def check_domain_controls(user, raw_domain, attested):
    """Attestation, blocked list, per-domain cap — in that order.

    Returns (outcome, message) for a refusal, or None when the request may
    proceed to the account's own cap check. Admins skip the blocked list and
    the per-domain cap, but still attest.
    """
    if not attested:
        return "blocked_attestation", ATTESTATION_MESSAGE
    if getattr(user, "is_admin", False):
        return None
    if is_blocked(raw_domain):
        return "blocked_domain", BLOCKED_MESSAGE
    limit = _bf.domain_daily_scan_limit()
    if limit >= 0 and domain_scans_today(raw_domain) >= limit:
        return "blocked_domain_cap", DOMAIN_CAP_MESSAGE
    return None


def purge_scan_audit(older_than_days=None) -> int:
    """Delete scan_audit rows older than the retention window. Returns rows removed.

    Not scheduled anywhere yet; call it from a cron/maintenance task when ready.
    """
    db, ScanAudit, _, _ = _models()
    days = _bf.audit_retention_days() if older_than_days is None else int(older_than_days)
    cutoff = datetime.utcnow() - timedelta(days=days)
    n = ScanAudit.query.filter(ScanAudit.created_at < cutoff).delete(synchronize_session=False)
    db.session.commit()
    return n
