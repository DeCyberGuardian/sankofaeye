"""
Scan routes: dashboard, submit scan, poll status.
Background scans run in a thread — progress polled via /scan/status/<job_id>.
"""

import os
import sys
import json
import uuid
import threading
from datetime import datetime

from flask import Blueprint, render_template, request, redirect, \
                  url_for, flash, jsonify, current_app
from flask_login import login_required, current_user

from utils.completeness import from_json_file


def network_warning(scan_data: dict) -> str:
    """Preflight warning stored with the findings ("" when DNS TXT worked)."""
    pf = ((scan_data or {}).get("findings") or {}).get("network_preflight") or {}
    return "" if pf.get("ok", True) else (pf.get("warning") or "")


def network_warning_for_path(path) -> str:
    if not path or not os.path.exists(path):
        return ""
    try:
        with open(path, "r") as f:
            return network_warning(json.load(f))
    except (OSError, ValueError):
        return ""

scan_bp = Blueprint("scan", __name__)


# ── Background scan worker ─────────────────────────────────────────────────────

def _run_scan_worker(app, job_id: str, domain: str, user_id: int, output_dir: str, sector: str = None):
    """
    Runs in a background thread. Executes full SankofaEye scan pipeline,
    updates job status, saves results to DB.
    """
    with app.app_context():
        JOBS    = app.config["JOBS"]
        db      = app.config["DB"]
        ScanJob = app.config["SCAN_JOB_MODEL"]

        def _progress(pct: int, msg: str):
            JOBS[job_id]["progress"] = pct
            JOBS[job_id]["message"]  = msg

        try:
            JOBS[job_id]["notify"]   = "pending"
            JOBS[job_id]["status"]   = "running"
            JOBS[job_id]["progress"] = 0
            JOBS[job_id]["message"]  = "Initialising scan..."

            # ── Load config ───────────────────────────────────
            base_dir    = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            config_path = os.path.join(os.path.dirname(base_dir), "config.yaml")

            if not os.path.exists(config_path):
                # Fallback minimal config
                from utils.brand import load_brand
                config = {
                    "brand": load_brand(),
                    "modules": {
                        "subfinder": True, "theharvester": True, "censys": False,
                        "hibp": False, "virustotal": True, "urlscan": True,
                        "darkweb": True, "hudsonrock": True, "dns": True, "ssl": True,
                    },
                    "timeouts": {
                        "subfinder": 60, "theharvester": 90, "shodan": 30,
                        "hibp": 20, "virustotal": 30, "darkweb": 45,
                        "hudsonrock": 30, "dns": 30, "ssl": 45,
                    },
                    "output": {
                        "pdf_report": True, "json_dump": True,
                        "log_directory": "/tmp", "log_level": "INFO",
                    },
                    "risk_weights": {},
                }
            else:
                import yaml
                with open(config_path, "r") as f:
                    config = yaml.safe_load(f)

            # ── Import scan pipeline ──────────────────────────
            sys.path.insert(0, os.path.dirname(base_dir))
            from sankofaeye import run_scan

            _progress(5, "Running passive reconnaissance modules...")

            # Monkey-patch logger to feed progress back
            # The scan itself logs progress — we do rough % mapping
            # Tag this thread's scan with its owner so the alert engine can
            # suppress alerts for non-admin accounts while billing is off.
            # Plan features travel with it: checks the plan doesn't include are
            # skipped and reported as "Not checked: available on <Plan>".
            from utils.billing_flag import scan_owner
            from utils import plans as _plans
            _owner = db.session.get(app.config["USER_MODEL"], user_id)
            _owner_email = _owner.email if _owner else ""
            _owner_features = _plans.features_for(_owner) if _owner else set()
            from utils import notify as _notify
            _alert_to = _notify.recipient_for(_owner) if _owner else None

            def _scan_with_progress():
                _progress(10, "Enumerating subdomains...")
                with scan_owner(_owner_email, _owner_features, alert_to=_alert_to,
                                kind="manual"):
                    result = run_scan(domain, config, output_dir, sector=sector)
                return result

            pdf_path = _scan_with_progress()
            _progress(90, "Generating reports...")

            # Find the generated files
            exec_path = None
            json_path = None

            if os.path.exists(output_dir):
                for fname in sorted(os.listdir(output_dir), reverse=True):
                    fpath = os.path.join(output_dir, fname)
                    if fname.startswith(f"SankofaEye_{domain}_") and fname.endswith(".json") and json_path is None:
                        json_path = fpath
                    if fname.startswith(f"SankofaEye_{domain}_executive_") and fname.endswith(".pdf") and exec_path is None:
                        exec_path = fpath

            # Read score from JSON
            risk_score  = None
            risk_rating = None
            provisional = False
            net_warning = ""
            if json_path and os.path.exists(json_path):
                with open(json_path, "r") as jf:
                    scan_data   = json.load(jf)
                    scoring     = scan_data.get("scoring", {})
                    risk_score  = scoring.get("score")
                    risk_rating = scoring.get("rating")
                    provisional = bool(scoring.get("provisional"))
                    net_warning = network_warning(scan_data)

            # Update DB record
            job = ScanJob.query.get(job_id)
            if job:
                job.status       = "complete"
                job.risk_score   = risk_score
                job.risk_rating  = risk_rating
                job.pdf_path     = pdf_path
                job.exec_path    = exec_path
                job.json_path    = json_path
                job.completed_at = datetime.utcnow()
                db.session.commit()

            JOBS[job_id]["status"]    = "complete"
            JOBS[job_id]["progress"]  = 100
            JOBS[job_id]["message"]   = "Scan complete."
            JOBS[job_id]["pdf_path"]  = pdf_path
            JOBS[job_id]["exec_path"] = exec_path
            JOBS[job_id]["score"]     = risk_score
            JOBS[job_id]["rating"]    = risk_rating
            JOBS[job_id]["provisional"] = provisional
            JOBS[job_id]["warning"]   = net_warning

            # "Your report is ready" to the owner only (no PDF, no finding details).
            # The job is visible as complete straight away (an SMTP server can take
            # seconds); JOBS[job_id]["notify"] records when this step has finished.
            try:
                sent = _owner is not None and _notify.notify_report_ready(_owner, domain,
                                                                           json_path)
                JOBS[job_id]["notify"] = "sent" if sent else "not_sent"
            except Exception as e:
                JOBS[job_id]["notify"] = "error"
                print(f"[notify] report-ready e-mail skipped: {type(e).__name__}",
                      file=sys.stderr, flush=True)

        except Exception as e:
            JOBS[job_id]["status"]  = "failed"
            JOBS[job_id]["message"] = str(e)
            JOBS[job_id]["error"]   = str(e)

            job = ScanJob.query.get(job_id)
            if job:
                job.status    = "failed"
                job.error_msg = str(e)
                db.session.commit()
        finally:
            # Background work for this job is over (no e-mail can follow).
            if JOBS.get(job_id, {}).get("notify") in (None, "pending"):
                JOBS[job_id]["notify"] = "none"


# ── Routes ─────────────────────────────────────────────────────────────────────

@scan_bp.route("/dashboard")
@login_required
def dashboard():
    ScanJob = current_app.config["SCAN_JOB_MODEL"]
    recent  = (ScanJob.query
               .filter_by(user_id=current_user.id)
               .order_by(ScanJob.created_at.desc())
               .limit(10)
               .all())
    if current_app.config["BILLING_ENABLED"]:
        scans_used  = current_user.scans_this_month()
        scans_limit = current_user.scan_limit
    else:
        scans_used  = current_user.scans_today()
        scans_limit = current_user.daily_scan_limit

    # Load compliance + WA intel from the most recent completed scan
    compliance = {}
    wa_intel   = {}
    momo       = {}
    persona    = {}
    supplier   = {}
    sec_headers = {}
    last_scan  = (ScanJob.query
                  .filter_by(user_id=current_user.id, status="complete")
                  .order_by(ScanJob.created_at.desc())
                  .first())
    if last_scan and last_scan.json_path:
        try:
            import json, os
            if os.path.exists(last_scan.json_path):
                with open(last_scan.json_path, "r") as f:
                    data = json.load(f)
                findings   = data.get("findings", {})
                compliance = findings.get("compliance", {})
                wa_intel   = findings.get("wa_intel", {})
                momo       = findings.get("momo_exposure", {})
                persona    = findings.get("persona_monitoring", {})
                # Never show personas belonging to a different domain's scan
                if persona.get("target") != findings.get("target"):
                    persona = {}
                supplier   = findings.get("supplier_risk", {})
                sec_headers = findings.get("security_headers", {})
        except Exception:
            pass

    # Never show "compliant": label from score/gaps (handles older JSON too)
    compliance_notes = []
    if compliance:
        from utils.compliance_mapper import status_label, compliance_footnotes
        for fw in compliance.values():
            fw["label"] = status_label(fw)
        compliance_notes = compliance_footnotes(compliance)

    from utils.sector import sector_choices
    # ── Phase 5I: Ghana Threat Calendar — active context for today ──
    try:
        from utils.threat_calendar import get_active_threats
        threat_context = get_active_threats()
    except Exception:
        threat_context = {"active": False}

    email_panel = None
    if current_app.config.get("EMAIL_CHECK_ENABLED"):
        from routes.email_check import panel as _email_panel
        email_panel = _email_panel(current_user)
    tab = "email" if (email_panel and request.args.get("tab") == "email") else "domain"

    return render_template("dashboard.html",
                           email_panel=email_panel, tab=tab,
                           recent=recent,
                           scans_used=scans_used,
                           scans_limit=scans_limit,
                           compliance=compliance,
                           compliance_notes=compliance_notes,
                           wa_intel=wa_intel,
                           momo=momo,
                           persona=persona,
                           supplier=supplier,
                           sec_headers=sec_headers,
                           sector_choices=sector_choices(),
                           threat_context=threat_context)


@scan_bp.route("/pricing")
def pricing():
    """Public plans page. No payment: the button e-mails the operator's sales contact."""
    from utils import plans as _plans
    current = (_plans.plan_for(current_user)
               if current_user.is_authenticated and not current_user.is_admin else None)
    return render_template("pricing.html", plans=list(_plans.catalog().values()),
                           feature_labels=_plans.FEATURES, current=current)


# ── Weekly monitoring: opt-in per domain (default off) ──────────────────────

def _monitor_csrf():
    from flask import session
    import secrets
    tok = session.get("monitor_csrf")
    if not tok:
        tok = session["monitor_csrf"] = secrets.token_hex(16)
    return tok


def eligible_monitor_domains(user) -> list:
    """Domains this user has scanned (web/API) with the authorisation tick."""
    ScanAudit = current_app.config["SCAN_AUDIT_MODEL"]
    rows = (ScanAudit.query
            .filter(ScanAudit.user_id == user.id, ScanAudit.outcome == "allowed",
                    ScanAudit.attestation_version.isnot(None),
                    ScanAudit.source.in_(("web", "api")))
            .with_entities(ScanAudit.domain).distinct().all())
    return sorted({d for (d,) in rows if d})


@scan_bp.route("/monitoring", methods=["GET"])
@login_required
def monitoring():
    from utils import plans as _plans
    Monitored = current_app.config["MONITORED_DOMAIN_MODEL"]
    rows = {r.domain: r for r in Monitored.query.filter_by(user_id=current_user.id)}
    eligible = eligible_monitor_domains(current_user)
    days = _plans.catalog().get(_plans.plan_for(current_user), {}).get(
        "monitoring_interval_days", _plans.DEFAULT_MONITORING_DAYS)
    return render_template("monitoring.html", domains=eligible, rows=rows, days=days,
                           available=_plans.has_feature(current_user, "monitoring"),
                           csrf_token=_monitor_csrf())


@scan_bp.route("/monitoring/toggle", methods=["POST"])
@login_required
def monitoring_toggle():
    """Turn weekly monitoring on/off for one domain the user already scanned."""
    import hmac
    from flask import session, abort
    from utils import plans as _plans
    from utils.scan_audit import normalise_domain
    sent = request.form.get("csrf_token", "")
    if not sent or not hmac.compare_digest(sent, session.get("monitor_csrf", "")):
        abort(400)
    db = current_app.config["DB"]
    Monitored = current_app.config["MONITORED_DOMAIN_MODEL"]
    domain = normalise_domain(request.form.get("domain", ""))
    turn_on = request.form.get("enabled") == "1"
    if turn_on and not _plans.has_feature(current_user, "monitoring"):
        flash(f"Weekly monitoring: {_plans.note('monitoring')}.", "warning")
        return redirect(url_for("scan.monitoring"))
    if domain not in eligible_monitor_domains(current_user):
        flash("Monitoring is only available for domains you have scanned with the "
              "authorisation tick.", "error")
        return redirect(url_for("scan.monitoring"))
    row = Monitored.query.filter_by(user_id=current_user.id, domain=domain).first()
    if row is None:
        row = Monitored(user_id=current_user.id, domain=domain, enabled=False)
        db.session.add(row)
    row.enabled, row.updated_at = turn_on, datetime.utcnow()
    db.session.commit()
    flash(f"Weekly monitoring {'on' if turn_on else 'off'} for {domain}.", "success")
    return redirect(url_for("scan.monitoring"))


@scan_bp.route("/scan", methods=["POST"])
@login_required
def submit_scan():
    db      = current_app.config["DB"]
    ScanJob = current_app.config["SCAN_JOB_MODEL"]
    JOBS    = current_app.config["JOBS"]

    from routes.scan_guard import record_scan_request, check_domain_controls
    attested = (request.form.get("authorized", "") or "").strip().lower() in ("yes", "on", "true", "1")

    domain = request.form.get("domain", "").strip().lower()
    if not domain:
        record_scan_request(current_user, "", "web", "invalid_domain", attested)
        flash("Please enter a domain.", "error")
        return redirect(url_for("scan.dashboard"))

    # Basic validation
    import re
    if not re.match(r"^[a-zA-Z0-9][a-zA-Z0-9\-\.]{1,253}[a-zA-Z0-9]$", domain):
        record_scan_request(current_user, domain, "web", "invalid_domain", attested)
        flash("Invalid domain format.", "error")
        return redirect(url_for("scan.dashboard"))

    # Attestation (server-side — the checkbox can be bypassed), blocked
    # domains and the per-domain daily cap.
    refusal = check_domain_controls(current_user, domain, attested)
    if refusal:
        outcome, message = refusal
        record_scan_request(current_user, domain, "web", outcome, attested)
        flash(message, "warning")
        return redirect(url_for("scan.dashboard"))

    # Sector — explicit choice from form, else auto-detect ("auto" or blank).
    from utils.sector import SECTORS, detect_sector
    sector_choice = (request.form.get("sector", "") or "").strip().lower()
    if sector_choice in ("", "auto") or sector_choice not in SECTORS:
        sector = detect_sector(domain)
    else:
        sector = sector_choice

    if current_app.config["BILLING_ENABLED"]:
        # Enforce monthly scan limit (-1 = unlimited)
        used  = current_user.scans_this_month()
        limit = current_user.scan_limit
        if limit != -1 and used >= limit:
            record_scan_request(current_user, domain, "web", "blocked_user_cap", attested)
            flash(
                f"Monthly scan limit reached ({used}/{limit}). "
                "Upgrade your plan for more scans.",
                "warning"
            )
            return redirect(url_for("scan.dashboard"))
    else:
        # Per-account daily cap from the user's plan (-1 = admin, uncapped)
        from utils import plans as _plans
        if not _plans.has_feature(current_user, "domain_scan"):
            record_scan_request(current_user, domain, "web", "blocked_plan", attested)
            flash(f"Domain scans: {_plans.note('domain_scan')}.", "warning")
            return redirect(url_for("scan.dashboard"))
        used  = current_user.scans_today()
        limit = current_user.daily_scan_limit
        if limit != -1 and used >= limit:
            record_scan_request(current_user, domain, "web", "blocked_user_cap", attested)
            flash(
                f"Daily limit reached for the {_plans.plan_name(_plans.plan_for(current_user))} "
                f"plan ({used}/{limit}). Resets at 00:00 UTC.",
                "warning"
            )
            return redirect(url_for("scan.dashboard"))

    # Create job
    job_id     = str(uuid.uuid4())
    output_dir = os.path.join(current_app.config["SCAN_OUTPUT_DIR"], job_id)
    os.makedirs(output_dir, exist_ok=True)

    job = ScanJob(id=job_id, user_id=current_user.id, domain=domain, status="queued")
    db.session.add(job)
    db.session.commit()
    record_scan_request(current_user, domain, "web", "allowed", attested, scan_job_id=job_id)

    JOBS[job_id] = {
        "status":   "queued",
        "progress": 0,
        "message":  "Queued...",
        "domain":   domain,
        "pdf_path": None,
        "exec_path": None,
        "error":    None,
        "started_at": datetime.utcnow().isoformat(),
    }

    # Launch background thread
    t = threading.Thread(
        target=_run_scan_worker,
        args=(current_app._get_current_object(), job_id, domain,
              current_user.id, output_dir, sector),
        daemon=True,
    )
    t.start()

    return redirect(url_for("scan.scan_progress", job_id=job_id))


@scan_bp.route("/scan/<job_id>")
@login_required
def scan_progress(job_id):
    ScanJob = current_app.config["SCAN_JOB_MODEL"]
    job     = ScanJob.query.filter_by(id=job_id, user_id=current_user.id).first_or_404()
    return render_template("scan_progress.html", job=job)


@scan_bp.route("/scan/status/<job_id>")
@login_required
def scan_status(job_id):
    """JSON polling endpoint — called every 3s by the progress page."""
    ScanJob = current_app.config["SCAN_JOB_MODEL"]
    JOBS    = current_app.config["JOBS"]

    # Ownership first: another user's job id (live or not) is a 404.
    job = ScanJob.query.filter_by(id=job_id, user_id=current_user.id).first_or_404()

    # In-memory state for a live job
    if job_id in JOBS:
        j = JOBS[job_id]
        return jsonify({
            "status":   j.get("status"),
            "progress": j.get("progress", 0),
            "message":  j.get("message", ""),
            "score":    j.get("score"),
            "rating":   j.get("rating"),
            "provisional": bool(j.get("provisional")),
            "warning":  j.get("warning", ""),
            "error":    j.get("error"),
        })

    # Fall back to DB (completed job from a previous session)
    job = ScanJob.query.filter_by(id=job_id, user_id=current_user.id).first_or_404()
    return jsonify({
        "status":   job.status,
        "progress": 100 if job.status == "complete" else 0,
        "message":  "Complete." if job.status == "complete" else job.error_msg or "",
        "score":    job.risk_score,
        "rating":   job.risk_rating,
        "provisional": from_json_file(job.json_path)["provisional"],
        "warning":  network_warning_for_path(job.json_path),
        "error":    job.error_msg,
    })