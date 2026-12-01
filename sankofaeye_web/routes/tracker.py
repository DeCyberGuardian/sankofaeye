"""
SankofaEye Web — Remediation Tracker Routes
Handles finding status updates, tracker view, and alert settings.
"""

import os
import re
import sys
import json
import hmac
import secrets
from flask import Blueprint, render_template, request, redirect, \
                  url_for, flash, jsonify, current_app, session, abort
from flask_login import login_required, current_user

BASE_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, BASE_DIR)

tracker_bp = Blueprint("tracker", __name__, url_prefix="/tracker")


def _get_tracker(domain: str, job_id: str):
    """Load remediation tracker for a domain."""
    from utils.remediation_tracker import RemediationTracker
    output_dir   = current_app.config.get("SCAN_OUTPUT_DIR", os.path.join(BASE_DIR, "output"))
    storage_path = os.path.join(output_dir, job_id,
                                f"remediation_{domain.replace('.','_')}.json")
    return RemediationTracker(domain, current_user.id, storage_path)


@tracker_bp.route("/<job_id>")
@login_required
def view(job_id):
    """Remediation tracker view for a scan job."""
    ScanJob = current_app.config["SCAN_JOB_MODEL"]
    job     = ScanJob.query.filter_by(id=job_id, user_id=current_user.id).first_or_404()

    tracker  = _get_tracker(job.domain, job_id)
    summary  = tracker.get_summary()
    findings = tracker.get_all_findings()

    return render_template("tracker.html",
                           job=job,
                           summary=summary,
                           findings=findings)


@tracker_bp.route("/<job_id>/update", methods=["POST"])
@login_required
def update_status(job_id):
    """Update a finding's remediation status via AJAX."""
    ScanJob = current_app.config["SCAN_JOB_MODEL"]
    job     = ScanJob.query.filter_by(id=job_id, user_id=current_user.id).first_or_404()

    data        = request.get_json()
    fingerprint = data.get("fingerprint")
    status      = data.get("status")
    notes       = data.get("notes", "")
    due_date    = data.get("due_date")
    reason      = data.get("accepted_reason", "")

    if not fingerprint or not status:
        return jsonify({"error": "Missing fingerprint or status"}), 400

    tracker = _get_tracker(job.domain, job_id)
    success = tracker.update_status(
        fingerprint, status,
        assignee=current_user.email,
        due_date=due_date,
        notes=notes,
        accepted_reason=reason,
    )

    if success:
        return jsonify({"ok": True, "summary": tracker.get_summary()})
    return jsonify({"error": "Finding not found"}), 404


@tracker_bp.route("/alerts", methods=["GET", "POST"])
@login_required
def alert_settings():
    """Alert configuration page."""
    db   = current_app.config["DB"]
    User = current_app.config["USER_MODEL"]

    if request.method == "POST":
        if not current_app.config["BILLING_ENABLED"]:
            from utils import plans as _plans
            if not _plans.has_feature(current_user, "alerts"):
                # Gated: stored settings are left exactly as they are (inactive).
                flash(f"Alerts: {_plans.note('alerts')}. Your saved settings were not "
                      "changed.", "warning")
                return redirect(url_for("tracker.alert_settings"))
        user = User.query.get(current_user.id)
        new_alert = request.form.get("alert_email", "").strip().lower()
        if new_alert and not _ADDRESS_RE.match(new_alert):
            flash("Enter one valid e-mail address for alerts.", "error")
            return redirect(url_for("tracker.alert_settings"))
        address_changed = new_alert != (user.alert_email or "").strip().lower()
        user.alert_email    = new_alert
        if current_app.config["TWILIO_ENABLED"]:
            user.alert_phone    = request.form.get("alert_phone", "").strip()
            user.alert_channels = ",".join(request.form.getlist("channels"))
        else:
            # WhatsApp/SMS fields are hidden: keep whatever was stored before
            # (phone + whatsapp/sms channel choices) untouched.
            twilio_chs = ("whatsapp", "sms")
            kept = [c for c in (user.alert_channels or "").split(",") if c in twilio_chs]
            chosen = [c for c in request.form.getlist("channels") if c not in twilio_chs]
            user.alert_channels = ",".join(chosen + kept)
        user.alert_webhook  = request.form.get("webhook_url", "").strip()
        db.session.commit()
        flash("Alert settings saved.", "success")
        # A new alert address is used only after it is confirmed from its own
        # mailbox; until then alerts go to the account e-mail.
        from utils import notify
        if new_alert and address_changed and not notify.alert_address_confirmed(user):
            ok, msg = notify.request_confirmation(user)
            flash(msg + ("" if ok else " Until it is confirmed, alerts go to your "
                                       "account e-mail."), "success" if ok else "warning")
        return redirect(url_for("tracker.alert_settings"))

    from utils import notify
    return render_template("alert_settings.html",
                           alert_confirmed=notify.alert_address_confirmed(current_user),
                           alert_recipient=notify.recipient_for(current_user),
                           report_ready=notify.report_ready_enabled(current_user))


# ── Alert address confirmation + e-mail settings ────────────────────────────

_ADDRESS_RE = re.compile(r"^[^@\s,;<>]+@[^@\s,;<>]+\.[^@\s,;<>]+$")
_CONFIRM_ENDPOINTS = {"tracker.confirm_alert_address"}


@tracker_bp.after_request
def _confirm_page_headers(resp):
    if request.endpoint in _CONFIRM_ENDPOINTS:
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["X-Robots-Tag"] = "noindex, nofollow"
        resp.headers["Cache-Control"] = "no-store"
    return resp


def _notify_csrf():
    tok = session.get("notify_csrf")
    if not tok:
        tok = session["notify_csrf"] = secrets.token_hex(16)
    return tok


@tracker_bp.route("/alerts/resend-confirmation", methods=["POST"])
@login_required
def resend_alert_confirmation():
    from utils import notify
    if notify.alert_address_confirmed(current_user):
        flash("Your alert address is already confirmed.", "info")
    else:
        ok, msg = notify.request_confirmation(current_user)
        flash(msg, "success" if ok else "warning")
    return redirect(url_for("tracker.alert_settings"))


@tracker_bp.route("/notifications", methods=["POST"])
@login_required
def notification_settings():
    """"E-mail me when a report is ready" (default on). Available on every plan."""
    from utils import notify
    s = notify.settings_for(current_user, create=True)
    s.report_ready_email = request.form.get("report_ready") in ("1", "on", "yes", "true")
    current_app.config["DB"].session.commit()
    flash("E-mail settings saved.", "success")
    return redirect(url_for("tracker.alert_settings"))


@tracker_bp.route("/alerts/confirm/<token>", methods=["GET", "POST"])
def confirm_alert_address(token):
    """Single-use link from the confirmation e-mail. GET only shows the page (mail
    scanners pre-open links); the Confirm button (POST + CSRF) records it."""
    from utils import notify
    row = notify.token_row(token)
    if row is None:
        return render_template("notify_token.html", title="Link no longer valid",
                               message="This link is no longer valid. Request a new one "
                                       "from the Alerts page."), 404
    if request.method == "POST":
        sent = request.form.get("csrf_token", "")
        if not sent or not hmac.compare_digest(sent, session.get("notify_csrf", "")):
            abort(400)
        notify.confirm(row)
        return render_template("notify_token.html", title="Address confirmed",
                               message="Thank you. SankofaEye alerts for this account will "
                                       "now be sent to this address.")
    return render_template("notify_token.html", title="Confirm your alert address",
                           message=f"Send SankofaEye alerts for your account to {row.email}?",
                           csrf_token=_notify_csrf(), confirm=True)
