"""
SankofaEye — Scheduled Scan Scheduler
AfriWealth Cyber Intelligence

Runs weekly passive scans ONLY for domains the user has turned monitoring on for
(opt-in per domain on /monitoring, default off; the plan must include
"monitoring"). Nothing is scheduled automatically.

On each scheduled scan:
  1. Runs full SankofaEye pipeline (as a "scheduled" scan: per-source daily
     budgets leave manual scans first, see utils/source_budget.py)
  2. Saves the report to the user's account
  3. E-mails the owner "Your report for <domain> is ready" (summary line + login
     link, no attachment, no findings) unless they turned that off

Run this as a background process alongside the Flask app:
    python scheduler/scan_scheduler.py

Or add to crontab (run every hour, scheduler handles timing):
    0 * * * * /path/to/venv/bin/python /path/to/sankofaeye/scheduler/scan_scheduler.py
"""

import os
import sys
import json
import time
import logging
from datetime import datetime, timedelta

# ── Path setup ────────────────────────────────────────────────────────────────
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE_DIR)
sys.path.insert(0, os.path.join(BASE_DIR, "sankofaeye_web"))

from utils.paths import data_path as _data_path

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.StreamHandler(),
        logging.FileHandler(os.path.join(_data_path("logs"), "scheduler.log")),
    ]
)
log = logging.getLogger("scheduler")


# ── Schedule intervals ─────────────────────────────────────────────────────────
PLAN_INTERVALS = {
    "starter":      30,   # days between scans
    "professional":  7,   # days between scans
    "free":         None, # no scheduled scans (manual only)
}


# ── Delta report builder ───────────────────────────────────────────────────────

def build_delta(current_scoring: dict, previous_scoring: dict) -> dict:
    """
    Compare two scoring dicts and return a delta report.
    
    Returns:
        dict with:
            new_findings:      findings in current not in previous
            resolved_findings: findings in previous not in current
            score_change:      int (positive = worse, negative = better)
            has_changes:       bool
    """
    current_findings  = {f["finding"] for f in current_scoring.get("findings", [])}
    previous_findings = {f["finding"] for f in previous_scoring.get("findings", [])}

    new_findings = [
        f for f in current_scoring.get("findings", [])
        if f["finding"] not in previous_findings
    ]
    resolved_findings = [
        f for f in previous_scoring.get("findings", [])
        if f["finding"] not in current_findings
    ]

    score_change = current_scoring.get("score", 0) - previous_scoring.get("score", 0)

    return {
        "new_findings":      new_findings,
        "resolved_findings": resolved_findings,
        "score_change":      score_change,
        "current_score":     current_scoring.get("score", 0),
        "previous_score":    previous_scoring.get("score", 0),
        "current_rating":    current_scoring.get("rating", ""),
        "previous_rating":   previous_scoring.get("rating", ""),
        "has_changes":       bool(new_findings or resolved_findings),
        "new_critical_high": [f for f in new_findings
                               if f.get("severity") in ("critical", "high")],
    }


# ── Email delivery ─────────────────────────────────────────────────────────────
# Scheduled-report e-mails go through utils/notify.py: to the scan owner only
# (confirmed alert address, else account e-mail), "Your report for <domain> is
# ready" with a summary line and a login link. No PDF is attached and no
# findings are listed. Users can turn these e-mails off on the Alerts page.


# ── Core scheduler ─────────────────────────────────────────────────────────────

def run_scheduled_scan(user_email: str, user_id: int, domain: str,
                       plan: str, output_dir: str, config: dict) -> dict:
    """
    Run a scheduled scan for one user+domain combination.
    Returns dict with scan results summary.
    """
    log.info(f"[Scheduler] Starting scheduled scan: {domain} (user {user_id}, {plan} plan)")

    try:
        from sankofaeye import run_scan
        pdf_path = run_scan(domain, config, output_dir)

        # Find generated files
        exec_path = json_path = None
        for fname in sorted(os.listdir(output_dir), reverse=True):
            fpath = os.path.join(output_dir, fname)
            if fname.startswith(f"SankofaEye_{domain}_") and fname.endswith(".json") and not json_path:
                json_path = fpath
            if "executive_summary" in fname and fname.endswith(".pdf") and not exec_path:
                exec_path = fpath

        # Load current scoring
        current_scoring = {}
        if json_path and os.path.exists(json_path):
            with open(json_path, "r") as f:
                current_scoring = json.load(f).get("scoring", {})

        return {
            "success":      True,
            "pdf_path":     pdf_path,
            "exec_path":    exec_path,
            "json_path":    json_path,
            "scoring":      current_scoring,
        }

    except Exception as e:
        log.error(f"[Scheduler] Scan failed for {domain}: {e}")
        return {"success": False, "error": str(e)}


def get_previous_scoring(user_id: int, domain: str, db_session) -> dict:
    """Load scoring from the most recent previous completed scan for this user+domain."""
    try:
        from app import ScanJob
        prev = (ScanJob.query
                .filter_by(user_id=user_id, domain=domain, status="complete")
                .order_by(ScanJob.created_at.desc())
                .offset(1)  # skip the most recent (current)
                .first())

        if prev and prev.json_path and os.path.exists(prev.json_path):
            with open(prev.json_path, "r") as f:
                return json.load(f).get("scoring", {})
    except Exception:
        pass
    return {}


def run_all_scheduled(app_instance):
    """
    Check all users with scheduled plans and run overdue scans.
    Called by the main loop.
    """
    with app_instance.app_context():
        from app import db, User, ScanJob
        import yaml

        config_path = os.path.join(BASE_DIR, "config.yaml")
        if os.path.exists(config_path):
            with open(config_path, "r") as f:
                config = yaml.safe_load(f)
        else:
            log.warning("[Scheduler] config.yaml not found — using defaults")
            config = {"brand": {"tool": "SankofaEye", "version": "1.0.0",
                                "name": "AfriWealth Cyber Intelligence",
                                "analyst": "DeCyberGuardian",
                                "website": "https://afriwealthintel.com"},
                      "modules": {}, "timeouts": {},
                      "output": {"pdf_report": True, "json_dump": True,
                                 "log_directory": "logs", "log_level": "INFO"},
                      "risk_weights": {}}

        from utils.billing_flag import billing_enabled, scan_owner
        from utils import plans as _plans
        _billing = billing_enabled()

        if _billing:
            users = User.query.filter(User.plan.in_(["starter", "professional"])).all()
            scheduled = [(u, PLAN_INTERVALS.get(u.plan)) for u in users]
        else:
            # Billing off: users whose current plan includes "monitoring". A
            # downgraded/expired user drops out here; nothing of theirs is deleted,
            # and scheduling resumes when the plan is restored.
            scheduled = _plans.scheduled_users(User.query.all())
        log.info(f"[Scheduler] Checking {len(scheduled)} user(s) with monitoring")

        for user, interval_days in scheduled:
            if not interval_days:
                continue
            _features = None if _billing else _plans.features_for(user)
            from utils import notify as _notify
            _alert_to = _notify.recipient_for(user)

            # Opt-in only: the domains this user turned monitoring on for (default
            # off; existing scan history never enables anything by itself).
            MonitoredDomain = app_instance.config["MONITORED_DOMAIN_MODEL"]
            domains = [(r.domain,) for r in MonitoredDomain.query
                       .filter_by(user_id=user.id, enabled=True)
                       .order_by(MonitoredDomain.domain)]

            for (domain,) in domains:
                # Find last scheduled scan for this domain
                last_scan = (ScanJob.query
                             .filter_by(user_id=user.id, domain=domain,
                                        status="complete")
                             .order_by(ScanJob.created_at.desc())
                             .first())

                if last_scan:
                    next_due = last_scan.created_at + timedelta(days=interval_days)
                    if datetime.utcnow() < next_due:
                        log.info(f"[Scheduler] {domain} not due yet (next: {next_due.date()})")
                        continue

                # Audit trail (scheduled runs log as source "cli" with the owning
                # user); non-admins may not scan blocked domains.
                from routes.scan_guard import record_scan_request, is_blocked
                if not user.is_admin and is_blocked(domain):
                    record_scan_request(user, domain, "cli", "blocked_domain")
                    log.info(f"[Scheduler] {domain} is blocked — skipped")
                    continue
                audit_row = record_scan_request(user, domain, "cli", "allowed")

                log.info(f"[Scheduler] Running scheduled scan: {domain} ({user.plan})")

                output_dir = os.path.join(_data_path("output"),
                                          f"scheduled_{user.id}_{domain}")
                os.makedirs(output_dir, exist_ok=True)

                with scan_owner(user.email, _features, alert_to=_alert_to, kind="scheduled"):
                    result = run_scheduled_scan(
                        user.email, user.id, domain, user.plan, output_dir, config
                    )

                if result["success"]:
                    # Save to DB
                    import uuid
                    job = ScanJob(
                        id=str(uuid.uuid4()),
                        user_id=user.id,
                        domain=domain,
                        status="complete",
                        risk_score=result["scoring"].get("score"),
                        risk_rating=result["scoring"].get("rating"),
                        pdf_path=result["pdf_path"],
                        exec_path=result["exec_path"],
                        json_path=result["json_path"],
                        completed_at=datetime.utcnow(),
                    )
                    db.session.add(job)
                    audit_row.scan_job_id = job.id
                    db.session.commit()

                    # "Your report is ready" to the owner only: no PDF, no findings
                    try:
                        _notify.notify_report_ready(user, domain, result["json_path"])
                    except Exception as e:
                        log.error(f"[Scheduler] report-ready e-mail skipped: {type(e).__name__}")
                else:
                    log.error(f"[Scheduler] Failed: {domain} — {result.get('error')}")


# ── Maintenance jobs (daily) ───────────────────────────────────────────────────

DAY = 24 * 3600


def run_exec_purge(app_instance) -> dict:
    """Executive exposure retention: publish due group summaries, then purge expired
    data (exec_service.purge_expired). Writes a purge_run audit event (counts only)."""
    with app_instance.app_context():
        import exec_service
        out = exec_service.purge_expired()
    log.info("[Scheduler] exec purge: " + " ".join(f"{k}={v}" for k, v in out.items()))
    return out


def run_email_check_purge(app_instance) -> int:
    """Own-address e-mail check retention (unused links 24 h, results 30 days)."""
    with app_instance.app_context():
        import exec_service
        n = exec_service.purge_self_checks()
        exec_service.audit("email_check_purge_run", "system", None, None, "ok", f"deleted={n}")
        exec_service._db().session.commit()
    log.info(f"[Scheduler] email-check purge: deleted={n}")
    return n


def maintenance_jobs() -> list:
    """[(name, interval_seconds, fn)] — each purge only when its feature is on."""
    from utils.billing_flag import exec_exposure_enabled, email_check_enabled
    jobs = []
    if exec_exposure_enabled():
        jobs.append(("exec_purge", DAY, run_exec_purge))
    if email_check_enabled():
        jobs.append(("email_check_purge", DAY, run_email_check_purge))
    return jobs


def run_due_maintenance(app_instance, last_run: dict, now=None) -> list:
    """Run each maintenance job whose interval has passed. Returns the names run."""
    now = time.time() if now is None else now
    ran = []
    for name, interval, fn in maintenance_jobs():
        if now - last_run.get(name, 0) >= interval:
            try:
                fn(app_instance)
            except Exception as e:
                log.error(f"[Scheduler] {name} failed: {type(e).__name__}")
            last_run[name] = now
            ran.append(name)
    return ran


# ── Entry point ────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    log.info("[Scheduler] SankofaEye scan scheduler starting...")

    # Import Flask app for DB context
    sys.path.insert(0, os.path.join(BASE_DIR, "sankofaeye_web"))
    from background import acquire_lock

    # Same lock as the app's in-process jobs (sankofaeye_web/background.py): never both.
    _lock = acquire_lock()
    if _lock is None:
        log.error("[Scheduler] Background jobs are already running (the web app or another "
                  "scheduler holds the lock). Not starting a second copy.")
        sys.exit(1)

    os.environ["RUN_BACKGROUND_JOBS"] = "0"     # this process runs the loop itself
    from app import app

    # Run once immediately, then every hour; maintenance jobs (daily) when due
    _last_maintenance = {}
    while True:
        try:
            run_all_scheduled(app)
        except Exception as e:
            log.error(f"[Scheduler] Unexpected error: {e}")
        run_due_maintenance(app, _last_maintenance)

        log.info("[Scheduler] Sleeping 1 hour until next check...")
        time.sleep(3600)
