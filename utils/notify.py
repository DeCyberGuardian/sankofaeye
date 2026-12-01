"""
SankofaEye — e-mails to a scan's owner (alerts, "report ready", address confirmation).

Rules:
  * A user's scan e-mails go ONLY to that user: their saved alert address once
    confirmed (single-use link), otherwise their account e-mail. config.alerts is
    for admin / CLI scans only (utils/billing_flag.scan_alert_targets).
  * E-mails never attach a PDF and never list findings: a summary line (score +
    number of high/critical findings) and a link to log in.
  * Confirmation links follow the exec-flow token rules: 32 random bytes, stored
    only as a keyed hash (EXEC_HMAC_PEPPER), single use, 7-day expiry, built from
    PUBLIC_BASE_URL, and the GET page never changes anything.
"""

import json
import os
import sys
from datetime import datetime, timedelta

from utils import billing_flag
from utils import exec_exposure as core
from utils import exec_mailer

CONFIRM_DAYS = 7
REPORT_SUBJECT = "Your report for {domain} is ready"

ALERT_LABELS = {
    "NEW_FINDING": "New high-severity findings",
    "PHISHING_ALERT": "Possible phishing / lookalike activity",
    "CERT_EXPIRY": "Certificate expiring",
    "SUBDOMAIN_NEW": "New subdomain seen",
    "SCORE_CHANGE": "Risk score changed",
    "BREACH_NEW": "New breach exposure",
    "DARK_WEB_NEW": "Dark-web mention",
    "COMPLIANCE_FAIL": "Compliance gap",
    "PERSONA_ALERT": "Executive or brand mention",
}


def _console(msg):
    print(f"[notify] {msg}", file=sys.stderr, flush=True)


def blockers() -> list:
    """Why owner e-mails can't be sent (names only, never values)."""
    s = exec_mailer.smtp_settings()
    out = []
    if not s["host"]:
        out.append("SMTP_HOST is not set")
    if not s["from"]:
        out.append("SMTP_FROM is not set")
    if not billing_flag.public_base_url():
        out.append("PUBLIC_BASE_URL is not set")
    return out


def _send(to, subject, text, html, kind) -> bool:
    b = blockers()
    if b:
        _console(f"{kind} e-mail not sent: " + "; ".join(b))
        return False
    ok, err = exec_mailer.send(exec_mailer.build_message(to, subject, text, html))
    if not ok:
        _console(f"{kind} e-mail failed: {core.redact(err, limit=240)}")
    return ok


def _esc(s) -> str:
    from markupsafe import escape
    return str(escape(s))


def login_link() -> str:
    return billing_flag.public_base_url() + "/login"


# ── messages (no attachments, no finding details) ─────────────

def summary_line(score, high_count, provisional=False) -> str:
    sc = f"{score}/100" if score is not None else "not scored"
    if provisional and score is not None:
        sc += " (provisional)"
    return f"Risk score {sc}; {high_count} high or critical finding{'s' if high_count != 1 else ''}."


def send_report_ready(to, domain, score, high_count, provisional=False) -> bool:
    link = login_link()
    line = summary_line(score, high_count, provisional)
    text = (f"Your SankofaEye report for {domain} is ready.\n\n{line}\n\n"
            f"Log in to view it: {link}\n\n"
            "Reports are not attached to e-mails. You can turn these e-mails off "
            "on the Alerts page.\n")
    html = (f"<p>Your SankofaEye report for <strong>{_esc(domain)}</strong> is ready.</p>"
            f"<p>{_esc(line)}</p><p><a href=\"{_esc(link)}\">Log in to view it</a></p>"
            "<p style=\"color:#757575;font-size:12px;\">Reports are not attached to e-mails. "
            "You can turn these e-mails off on the Alerts page.</p>")
    return _send(to, REPORT_SUBJECT.format(domain=domain), text, html, "report-ready")


def send_owner_alert(to, alert_type, domain, score=None) -> bool:
    label = ALERT_LABELS.get(alert_type, "Security alert")
    link = login_link()
    sc = f" Current risk score: {score}/100." if score is not None else ""
    text = (f"SankofaEye alert for {domain}: {label}.{sc}\n\n"
            f"Log in to view the details: {link}\n")
    html = (f"<p>SankofaEye alert for <strong>{_esc(domain)}</strong>: {_esc(label)}."
            f"{_esc(sc)}</p><p><a href=\"{_esc(link)}\">Log in to view the details</a></p>")
    return _send(to, f"SankofaEye alert: {label} ({domain})", text, html, "alert")


def send_confirmation(to, token) -> bool:
    link = billing_flag.public_base_url() + f"/tracker/alerts/confirm/{token}"
    text = ("Please confirm that SankofaEye alerts for your account may be sent to this "
            f"address.\n\nOpen this link and press Confirm: {link}\n\n"
            f"The link works once and expires in {CONFIRM_DAYS} days. If you didn't ask "
            "for this, ignore this e-mail and nothing will be sent here.\n")
    html = ("<p>Please confirm that SankofaEye alerts for your account may be sent to "
            f"this address.</p><p><a href=\"{_esc(link)}\">Open the confirmation page</a> "
            "and press Confirm.</p><p style=\"color:#757575;font-size:12px;\">The link works "
            f"once and expires in {CONFIRM_DAYS} days. If you didn't ask for this, ignore "
            "this e-mail and nothing will be sent here.</p>")
    return _send(to, "Confirm your SankofaEye alert address", text, html, "confirmation")


# ── per-user state (needs the Flask app context) ──────────────

def _models():
    from flask import current_app
    c = current_app.config
    return c["DB"], c["NOTIFY_SETTING_MODEL"], c["ALERT_TOKEN_MODEL"]


def _norm(email) -> str:
    return str(email or "").strip().lower()


def settings_for(user, create=False):
    db, Setting, _ = _models()
    s = Setting.query.filter_by(user_id=user.id).first()
    if s is None and create:
        s = Setting(user_id=user.id, report_ready_email=True)
        db.session.add(s)
        db.session.flush()
    return s


def report_ready_enabled(user) -> bool:
    s = settings_for(user)
    return True if s is None else bool(s.report_ready_email)       # default on


def alert_address_confirmed(user) -> bool:
    s = settings_for(user)
    saved = _norm(getattr(user, "alert_email", ""))
    return bool(saved and s and _norm(s.confirmed_alert_email) == saved)


def recipient_for(user) -> str:
    """Saved alert address once confirmed, otherwise the account e-mail."""
    if alert_address_confirmed(user):
        return _norm(user.alert_email)
    return user.email


def request_confirmation(user) -> tuple:
    """Issue a single-use link for the user's saved alert address. (ok, message)."""
    address = _norm(user.alert_email)
    if not address:
        return False, "No alert address saved."
    b = blockers()
    if not core.pepper_configured():
        b.append("EXEC_HMAC_PEPPER is not set")
    if b:
        return False, "Confirmation e-mail not sent: " + "; ".join(b) + "."
    db, _, Token = _models()
    now = core.utcnow()
    for t in Token.query.filter_by(user_id=user.id, used_at=None):
        t.used_at = now                       # a new link replaces any older one
    token = core.new_token()
    db.session.add(Token(user_id=user.id, email=address,
                         token_hmac=core.token_hash(token, "alert_confirm"),
                         created_at=now, expires_at=now + timedelta(days=CONFIRM_DAYS)))
    db.session.commit()
    if not send_confirmation(address, token):
        return False, "The confirmation e-mail could not be sent. Try again later."
    return True, f"We've sent a confirmation link to {address}."


def token_row(token):
    """The live token row, or None (unknown, used, expired, or address changed)."""
    _, _, Token = _models()
    try:
        row = Token.query.filter_by(token_hmac=core.token_hash(token, "alert_confirm")).first()
    except core.PepperMissing:
        return None
    if not row or row.used_at or core.utcnow() >= row.expires_at:
        return None
    from flask import current_app
    user = current_app.config["DB"].session.get(current_app.config["USER_MODEL"], row.user_id)
    if not user or _norm(user.alert_email) != row.email:
        return None
    return row


def confirm(row) -> None:
    db, _, _ = _models()
    from flask import current_app
    user = db.session.get(current_app.config["USER_MODEL"], row.user_id)
    s = settings_for(user, create=True)
    s.confirmed_alert_email, s.confirmed_at = row.email, core.utcnow()
    row.used_at = core.utcnow()
    db.session.commit()


# ── "report ready" after a scan ───────────────────────────────

def report_summary(json_path) -> tuple:
    """(score, high/critical count, provisional) from a scan JSON; never details."""
    try:
        with open(json_path, "r") as f:
            sc = json.load(f).get("scoring") or {}
    except Exception:
        return None, 0, False
    highs = sum(1 for x in sc.get("findings") or []
                if str(x.get("severity", "")).lower() in ("high", "critical"))
    return sc.get("score"), highs, bool(sc.get("provisional"))


def notify_report_ready(user, domain, json_path) -> bool:
    """E-mail the owner that a report is ready (if they haven't turned it off)."""
    if user is None or not report_ready_enabled(user):
        return False
    score, highs, prov = report_summary(json_path) if json_path else (None, 0, False)
    return send_report_ready(recipient_for(user), domain, score, highs, prov)
