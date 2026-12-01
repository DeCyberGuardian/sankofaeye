"""
Executive exposure check — routes. Registered only when exec_exposure_enabled.

Operator (admin)
  /admin/engagements                       create (operator-managed "Create & send"
                                           by default, or a self-service code), list
  /admin/engagements/<id>/...              revoke, resend-contact, retry-contact, add,
                                           send-queued, retry-failed, resend-invites
  /admin/alerts/<id>/ack                   acknowledge a banner
Company, self-service alternative (login)
  /exec/redeem, /exec/engagement, /exec/engagement/verify, /exec/engagement/invites,
  /exec/engagement/resend
Token pages (no login; only a token in the URL)
  /exec/c/<token>   contact: confirm and authorise / this is wrong
  /exec/s/<token>   contact: progress (counts only)
  /exec/i/<token>   executive: consent page
  /exec/privacy     privacy notice
"""

import hmac
import secrets
from datetime import timedelta
from functools import wraps

from flask import (Blueprint, render_template, request, redirect, url_for, flash,
                   abort, session, current_app, Response)
from flask_login import login_required, current_user

import exec_service as svc
from exec_service import audit
from routes.admin import admin_required
from utils import billing_flag
from utils import exec_crypto
from utils import exec_exposure as core
from utils import exec_mailer
from utils import exec_sources

exec_bp = Blueprint("exec_exposure", __name__)

TOKEN_ENDPOINTS = {"exec_exposure.contact_page", "exec_exposure.status_page",
                   "exec_exposure.consent_page", "exec_exposure.privacy",
                   "exec_exposure.results_page", "exec_exposure.results_withdraw",
                   "exec_exposure.withdraw_page", "exec_exposure.consent_withdraw",
                   "exec_exposure.results_pdf", "exec_exposure.results_email_pdf",
                   "exec_exposure.summary_pdf", "exec_exposure.summary_csv"}


@exec_bp.after_request
def _token_page_headers(resp):
    if request.endpoint in TOKEN_ENDPOINTS:
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["X-Robots-Tag"] = "noindex, nofollow"
        resp.headers["Cache-Control"] = "no-store"
    return resp


# ── helpers ───────────────────────────────────────────────────

def _m():
    return current_app.config["EXEC_MODELS"]


def _db():
    return current_app.config["DB"]


def _csrf_token():
    tok = session.get("exec_csrf")
    if not tok:
        tok = session["exec_csrf"] = secrets.token_hex(16)
    return tok


def _check_csrf():
    sent = request.form.get("csrf_token", "")
    if not sent or not hmac.compare_digest(sent, session.get("exec_csrf", "")):
        abort(400)


def _client_ip():
    # remote_addr only: X-Forwarded-For is client-controlled (no ProxyFix configured),
    # and trusting it would let anyone dodge or frame the per-IP lockout.
    return request.remote_addr or ""


def _operator_ready() -> bool:
    op = billing_flag.operator_settings()
    return bool(op["name"] and op["privacy_contact"])


def company_flow(fn):
    """Login required, and the operator identity must be configured."""
    @wraps(fn)
    @login_required
    def wrapper(*args, **kwargs):
        if not _operator_ready():
            return render_template(
                "exec_unavailable.html",
                reason=("The executive exposure check is not available yet: the operator "
                        "of this service and its privacy contact have not been configured. "
                        "Please contact your SankofaEye account manager.")), 503
        from utils import plans as _plans
        if not _plans.has_feature(current_user, "exec_email_check"):
            # Plan note, not an error. The operator-managed flow is admin-run and
            # unaffected; any engagement data stays stored.
            return render_template(
                "exec_unavailable.html",
                reason=(f"Executive e-mail exposure check: {_plans.note('exec_email_check')}. "
                        "Contact your account manager to upgrade."))
        return fn(*args, **kwargs)
    return wrapper


def _membership():
    m = _m()
    return (m.Member.query.filter_by(user_id=current_user.id)
            .order_by(m.Member.joined_at.desc()).first())


def _current_engagement():
    mem = _membership()
    return _db().session.get(_m().Engagement, mem.engagement_id) if mem else None


def _latest_verification(eng):
    m = _m()
    return (m.DomainVerification.query.filter_by(engagement_id=eng.id)
            .order_by(m.DomainVerification.created_at.desc()).first())


def domain_currently_verified(eng) -> bool:
    """Re-check the DNS TXT record now (before each self-service invite batch)."""
    v = _latest_verification(eng)
    if not v or not v.verified_at:
        return False
    outcome, _reason = core.check_domain_token(v.domain, v.token)
    v.last_checked_at = core.utcnow()
    v.last_outcome = outcome
    audit("domain_recheck", "system", engagement_id=eng.id, outcome=outcome)
    _db().session.commit()
    return outcome == "verified"


def _global_failures_last_hour(now):
    m = _m()
    return m.RedeemAttempt.query.filter(
        m.RedeemAttempt.success.is_(False),
        m.RedeemAttempt.created_at >= now - timedelta(hours=1)).count()


def _global_pause_active(now=None) -> bool:
    now = now or core.utcnow()
    return core.global_code_entry_paused(_global_failures_last_hour(now),
                                         billing_flag.exec_settings()["global_code_fail_limit"])


def _validate_addresses(text, domain, existing_hmacs, room):
    """Shared rules for executive batches. Returns (entries, errors)."""
    entries, errors = core.parse_address_list(text)
    for email, _name in entries:
        errors += core.address_errors(email, domain, "Executive")
    fresh = [(e, n) for e, n in entries if core.email_hash(e) not in existing_hmacs]
    if not fresh and not errors:
        errors.append("Add at least one new executive work address.")
    if len(fresh) > room:
        errors.append(f"That is {len(fresh)} new address(es), but only {room} more fit "
                      "within this engagement's maximum.")
    return fresh, errors


def _existing_hmacs(eng_id):
    m = _m()
    return {i.email_hmac for i in m.Invite.query.filter_by(engagement_id=eng_id)
            if i.status != "cancelled"}


def _new_invites(eng, entries, status, request_id=None):
    m, db = _m(), _db()
    for email, name in entries:
        db.session.add(m.Invite(
            engagement_id=eng.id, contact_request_id=request_id,
            email_hmac=core.email_hash(email), email_enc=exec_crypto.encrypt(email),
            name_enc=exec_crypto.encrypt(name) if name else None, status=status,
            created_at=core.utcnow()))


# ── operator: /admin/engagements ──────────────────────────────

def _admin_rows():
    m = _m()
    now = core.utcnow()
    rows = []
    for e in m.Engagement.query.order_by(m.Engagement.created_at.desc()).all():
        flow = m.Flow.query.filter_by(engagement_id=e.id).first()
        reqs = m.ContactRequest.query.filter_by(engagement_id=e.id).order_by(
            m.ContactRequest.id).all()
        contact = m.Contact.query.filter_by(engagement_id=e.id).first()
        rows.append({
            "e": e, "status": core.engagement_status(e, now),
            "flow": flow.flow if flow else "self_service",
            "method": flow.verification_method if flow else None,
            "contact_confirmed": any(r.decision == "confirmed" for r in reqs),
            "awaiting_contact": any(r.decision is None for r in reqs),
            "contact_send_failed": any(r.decision is None and r.send_error and not r.sent_at
                                       for r in reqs),
            "contact_resent": bool(contact and contact.resent),
            "invites_resent": m.Invite.query.filter_by(engagement_id=e.id, resent=True).count() > 0,
            "counts": svc.counts(e.id),
            # D3: summary publish state (counts only); admin never sees individual results
            "summary": m.GroupSummary.query.filter_by(engagement_id=e.id).first(),
            "can_publish": svc.can_publish(e.id),
            "summary_candidates": len(svc.summary_candidates(e.id)),
        })
    return rows


def _render_admin(new_code=None, form=None, errors=None, status=200):
    m = _m()
    svc.release_stuck()
    events = m.Audit.query.order_by(m.Audit.created_at.desc(), m.Audit.id.desc()).limit(50).all()
    alerts = m.AdminAlert.query.filter_by(acknowledged_at=None).order_by(
        m.AdminAlert.created_at.desc()).all()
    return render_template(
        "admin_engagements.html", rows=_admin_rows(), events=events, alerts=alerts,
        new_code=new_code, form=form or {}, errors=errors or [], csrf_token=_csrf_token(),
        pepper_ok=core.pepper_configured(), operator_ok=_operator_ready(),
        blockers=exec_mailer.sending_blockers(), code_entry_paused=_global_pause_active(),
        checks_cfg=billing_flag.exec_check_settings(),
        defaults={"max_executives": core.DEFAULT_MAX_EXECUTIVES,
                  "term_days": core.DEFAULT_TERM_DAYS}), status


@exec_bp.route("/admin/engagements", methods=["GET", "POST"])
@admin_required
def admin_engagements():
    if request.method == "GET":
        return _render_admin()
    _check_csrf()
    m, db = _m(), _db()
    f = request.form
    form = {k: f.get(k, "") for k in ("company_name", "primary_domain", "max_executives",
                                      "term_days", "contact_name", "contact_email",
                                      "executives", "mode")}
    mode = "self_service" if form["mode"] == "self_service" else "managed"
    name = form["company_name"].strip()[:200]
    domain = core.normalise_domain(form["primary_domain"])
    errors = []
    try:
        max_exec = int(form["max_executives"] or core.DEFAULT_MAX_EXECUTIVES)
        term = int(form["term_days"] or core.DEFAULT_TERM_DAYS)
    except ValueError:
        max_exec, term = 0, 0
    from utils.validator import validate_domain
    valid_domain = bool(domain) and validate_domain(domain)[0]
    if not core.pepper_configured():
        errors.append("Cannot issue engagements: EXEC_HMAC_PEPPER is not set (at least 16 "
                      "characters). Set it in the environment and restart.")
    if not name:
        errors.append("Enter a company name.")
    if not valid_domain or not core.registrable_domain_ok(domain):
        errors.append("Enter a valid primary domain: a registrable domain such as "
                      "bog.gov.gh, not a public suffix such as gov.gh.")
    elif core.is_freemail(domain):
        errors.append(f"{domain} is a free-mail provider, not a company domain.")
    if not (1 <= max_exec <= core.MAX_EXECUTIVES_LIMIT):
        errors.append(f"Max executives must be 1–{core.MAX_EXECUTIVES_LIMIT}.")
    if not (1 <= term <= core.MAX_TERM_DAYS):
        errors.append(f"Term must be 1–{core.MAX_TERM_DAYS} days.")
    now = core.utcnow()
    if domain and any(core.engagement_status(e, now) in ("awaiting_redemption", "active")
                      for e in m.Engagement.query.filter_by(primary_domain=domain)):
        errors.append(f"{domain} already has an open engagement. Revoke it first.")

    contact, entries = None, []
    if mode == "managed":
        contact = core.parse_address(form["contact_email"])
        if not contact:
            errors.append("Enter the contact's work e-mail address.")
        elif valid_domain:
            errors += core.address_errors(contact[0], domain, "Contact")
        if valid_domain:
            entries, errs = _validate_addresses(form["executives"], domain, set(),
                                                max_exec if max_exec > 0 else 0)
            errors += errs
        errors += [f"Cannot send e-mail: {b}." for b in exec_mailer.sending_blockers()]

    if errors:
        return _render_admin(form=form, errors=errors, status=400)

    code = core.generate_code()
    while m.Engagement.query.filter_by(code_hmac=core.code_hash(code)).first():
        code = core.generate_code()
    ends = now + timedelta(days=term)
    eng = m.Engagement(
        company_name=name, primary_domain=domain, max_executives=max_exec, term_days=term,
        code_hmac=core.code_hash(code), code_last4=core.code_last4(code),
        created_by=current_user.email, created_at=now,
        code_expires_at=min(now + timedelta(days=core.CODE_UNUSED_DAYS), ends), ends_at=ends)
    db.session.add(eng)
    db.session.flush()

    if mode == "self_service":
        db.session.add(m.Flow(engagement_id=eng.id, flow="self_service"))
        audit("engagement_created", "operator", current_user.email, eng.id, "ok",
              f"flow=self_service max_executives={max_exec} term_days={term}")
        db.session.commit()
        return _render_admin(new_code=code)       # shown once, in this response only

    # operator-managed: the code is never shown and can never be redeemed
    db.session.add(m.Flow(engagement_id=eng.id, flow="operator_managed"))
    c_email, c_name = contact
    contact_row = m.Contact(
        engagement_id=eng.id, email_hmac=core.email_hash(c_email),
        email_enc=exec_crypto.encrypt(c_email),
        name_enc=exec_crypto.encrypt(form["contact_name"].strip()[:80] or c_name)
        if (form["contact_name"].strip() or c_name) else None)
    db.session.add(contact_row)
    req = m.ContactRequest(engagement_id=eng.id, created_at=now)
    db.session.add(req)
    db.session.flush()
    _new_invites(eng, entries, "pending_authorisation", req.id)
    audit("engagement_created", "operator", current_user.email, eng.id, "ok",
          f"flow=operator_managed max_executives={max_exec} term_days={term} "
          f"executives={len(entries)}")
    db.session.commit()
    ok, err = svc.send_contact_request(eng, contact_row, req)
    if ok:
        flash(f"Created. The authorisation e-mail was sent to the {name} contact.", "success")
    else:
        flash(f"Created, but the contact e-mail was not sent ({err}). Use "
              "\"Retry contact e-mail\".", "error")
    return redirect(url_for("exec_exposure.admin_engagements"))


def _admin_eng(eng_id):
    _check_csrf()
    eng = _db().session.get(_m().Engagement, eng_id)
    if not eng:
        abort(404)
    return eng


def _back():
    return redirect(url_for("exec_exposure.admin_engagements"))


@exec_bp.route("/admin/engagements/<int:eng_id>/revoke", methods=["POST"])
@admin_required
def admin_revoke(eng_id):
    eng = _admin_eng(eng_id)
    m, db = _m(), _db()
    if not eng.revoked_at:
        eng.revoked_at = core.utcnow()
        eng.revoked_by = current_user.email
        for inv in m.Invite.query.filter(m.Invite.engagement_id == eng.id,
                                         m.Invite.status.in_(("pending_authorisation", "queued"))):
            inv.status = "cancelled"
        audit("engagement_revoked", "operator", current_user.email, eng.id, "ok")
        db.session.commit()
        flash(f"Revoked the engagement for {eng.company_name} (code …{eng.code_last4}).", "success")
    return _back()


def _open_request(eng):
    m = _m()
    return (m.ContactRequest.query.filter_by(engagement_id=eng.id, decision=None)
            .order_by(m.ContactRequest.id.desc()).first())


@exec_bp.route("/admin/engagements/<int:eng_id>/resend-contact", methods=["POST"])
@admin_required
def admin_resend_contact(eng_id):
    eng = _admin_eng(eng_id)
    m, db = _m(), _db()
    contact = m.Contact.query.filter_by(engagement_id=eng.id).first()
    if not contact or core.engagement_status(eng) in ("revoked", "ended"):
        flash("Nothing to resend for this engagement.", "warning")
        return _back()
    if contact.resent:
        flash("The contact e-mail has already been resent once.", "warning")
        return _back()
    req = _open_request(eng)
    ok, err = (svc.send_contact_request(eng, contact, req) if req
               else svc.send_contact_status_link(eng, contact))
    if ok:
        contact.resent = True
        audit("contact_resent", "operator", current_user.email, eng.id, "ok")
        db.session.commit()
        flash("Contact e-mail resent. Any earlier link no longer works.", "success")
    else:
        flash(f"Contact e-mail not sent ({err}).", "error")
    return _back()


@exec_bp.route("/admin/engagements/<int:eng_id>/retry-contact", methods=["POST"])
@admin_required
def admin_retry_contact(eng_id):
    eng = _admin_eng(eng_id)
    contact = _m().Contact.query.filter_by(engagement_id=eng.id).first()
    req = _open_request(eng)
    if not contact or not req or req.sent_at or core.engagement_status(eng) in ("revoked", "ended"):
        flash("There is no failed contact e-mail to retry.", "warning")
        return _back()
    ok, err = svc.send_contact_request(eng, contact, req)
    flash("Contact e-mail sent." if ok else f"Contact e-mail not sent ({err}).",
          "success" if ok else "error")
    return _back()


@exec_bp.route("/admin/engagements/<int:eng_id>/add", methods=["POST"])
@admin_required
def admin_add_executives(eng_id):
    eng = _admin_eng(eng_id)
    m, db = _m(), _db()
    if not svc.is_managed(eng) or core.engagement_status(eng) in ("revoked", "ended", "code_expired"):
        flash("Executives can be added only to an open operator-managed engagement.", "error")
        return _back()
    contact = m.Contact.query.filter_by(engagement_id=eng.id).first()
    existing = _existing_hmacs(eng.id)
    entries, errors = _validate_addresses(request.form.get("executives", ""), eng.primary_domain,
                                          existing, eng.max_executives - len(existing))
    errors += [f"Cannot send e-mail: {b}." for b in exec_mailer.sending_blockers()]
    if errors:
        for e in errors:
            flash(e, "error")
        return _back()
    req = _open_request(eng)
    if req is None:
        # Contact already confirmed earlier batches: this batch needs a fresh confirmation
        req = m.ContactRequest(engagement_id=eng.id, created_at=core.utcnow())
        db.session.add(req)
        db.session.flush()
    _new_invites(eng, entries, "pending_authorisation", req.id)
    audit("executives_added", "operator", current_user.email, eng.id, "ok",
          f"executives={len(entries)}")
    db.session.commit()
    ok, err = svc.send_contact_request(eng, contact, req)
    flash(f"Added {len(entries)} executive(s). The contact must confirm before anything is "
          "sent to them." if ok else f"Added, but the contact e-mail was not sent ({err}).",
          "success" if ok else "error")
    return _back()


@exec_bp.route("/admin/engagements/<int:eng_id>/send-queued", methods=["POST"])
@admin_required
def admin_send_queued(eng_id):
    eng = _admin_eng(eng_id)
    svc.release_stuck(eng.id)
    blockers = exec_mailer.sending_blockers()
    if blockers:
        flash("Cannot send: " + "; ".join(blockers) + ".", "error")
        return _back()
    audit("send_queued", "operator", current_user.email, eng.id, "ok")
    _db().session.commit()
    svc.start_sender(current_app._get_current_object(), eng.id)
    flash("Sending queued invitations.", "success")
    return _back()


@exec_bp.route("/admin/engagements/<int:eng_id>/retry-failed", methods=["POST"])
@admin_required
def admin_retry_failed(eng_id):
    eng = _admin_eng(eng_id)
    m, db = _m(), _db()
    svc.release_stuck(eng.id)            # "sending" past the stuck limit → send_failed
    n = 0
    for inv in m.Invite.query.filter_by(engagement_id=eng.id, status="send_failed"):
        inv.status, n = "queued", n + 1  # a fresh token is issued when it is sent
    audit("retry_failed", "operator", current_user.email, eng.id, str(n))
    db.session.commit()
    if n:
        svc.start_sender(current_app._get_current_object(), eng.id)
    still = m.Invite.query.filter_by(engagement_id=eng.id, status="sending").count()
    note = (f" {still} still sending; they become retryable after "
            f"{billing_flag.exec_settings()['stuck_sending_minutes']} minutes if they "
            "don't clear." if still else "")
    flash(f"Retrying {n} failed invitation(s).{note}", "success")
    return _back()


def _resend_invites(eng, actor_type, actor_ref):
    """Resend once per engagement, in bulk, to everyone who hasn't responded."""
    m, db = _m(), _db()
    if m.Invite.query.filter_by(engagement_id=eng.id, resent=True).count():
        return 0, "Invitations have already been resent once."
    pending = m.Invite.query.filter_by(engagement_id=eng.id, status="sent").all()
    if not pending:
        return 0, "Everyone invited has already responded."
    for inv in pending:
        inv.status, inv.resent = "queued", True
    audit("invites_resent", actor_type, actor_ref, eng.id, str(len(pending)))
    db.session.commit()
    svc.start_sender(current_app._get_current_object(), eng.id)
    return len(pending), ""


@exec_bp.route("/admin/engagements/<int:eng_id>/resend-invites", methods=["POST"])
@admin_required
def admin_resend_invites(eng_id):
    eng = _admin_eng(eng_id)
    n, msg = _resend_invites(eng, "operator", current_user.email)
    flash(f"Resent to {n} executive(s) who had not responded." if n else msg,
          "success" if n else "warning")
    return _back()


@exec_bp.route("/admin/engagements/<int:eng_id>/retry-checks", methods=["POST"])
@admin_required
def admin_retry_checks(eng_id):
    """Re-queue failed checks (and re-send results e-mails that failed)."""
    eng = _admin_eng(eng_id)
    n = svc.retry_failed_checks(eng.id)
    audit("retry_checks", "operator", current_user.email, eng.id, str(n))
    _db().session.commit()
    if n:
        svc.start_checker(current_app._get_current_object())
    resent = svc.retry_results_emails(eng.id)
    flash(f"Retrying {n} failed check(s)." + (f" Re-sent {resent} results e-mail(s)."
                                              if resent else ""), "success")
    return _back()


@exec_bp.route("/admin/engagements/<int:eng_id>/publish-summary", methods=["POST"])
@admin_required
def admin_publish_summary(eng_id):
    """Publish the group summary early (once; then frozen). Only with enough results."""
    eng = _admin_eng(eng_id)
    if not svc.can_publish(eng.id):
        flash("The group summary can be published once at least "
              f"{billing_flag.exec_check_settings()['aggregate_min']} executives who are not "
              "sharing their level have finished (and only once).", "error")
        return _back()
    s = svc.publish_summary(eng.id, "admin", current_user.email)
    flash({"shown": "Group summary published.",
           "suppressed": "Published: everyone is at the same level, so the summary is hidden "
                         "to protect individuals."}.get(s.state, "Published."), "success")
    return _back()


@exec_bp.route("/admin/alerts/<int:alert_id>/ack", methods=["POST"])
@admin_required
def admin_ack_alert(alert_id):
    _check_csrf()
    a = _db().session.get(_m().AdminAlert, alert_id)
    if a and not a.acknowledged_at:
        a.acknowledged_at, a.acknowledged_by = core.utcnow(), current_user.email
        _db().session.commit()
    return _back()


# ── company (self-service alternative): redeem ────────────────

@exec_bp.route("/exec/redeem", methods=["GET", "POST"])
@company_flow
def redeem():
    m, db = _m(), _db()
    eng = _current_engagement()
    if eng and core.engagement_status(eng) == "active":
        return redirect(url_for("exec_exposure.engagement"))

    if request.method == "POST":
        _check_csrf()
        now = core.utcnow()
        if _global_pause_active(now):
            if not m.Audit.query.filter(m.Audit.event == "code_entry_paused",
                                        m.Audit.created_at >= now - timedelta(hours=1)).count():
                audit("code_entry_paused", "system", outcome="global_limit")
                db.session.commit()
            flash("Code entry is temporarily paused. Please try again in an hour.", "error")
            return render_template("exec_redeem.html", csrf_token=_csrf_token()), 429
        iph = core.ip_hash(_client_ip())
        since = now - core.LOCKOUT_WINDOW
        by_user = [(a.created_at, a.success) for a in m.RedeemAttempt.query.filter(
            m.RedeemAttempt.user_id == current_user.id, m.RedeemAttempt.created_at >= since)]
        by_ip = [(a.created_at, a.success) for a in m.RedeemAttempt.query.filter(
            m.RedeemAttempt.ip_hash == iph, m.RedeemAttempt.created_at >= since)] if iph else []
        state = core.lockout_state(by_user, by_ip, now)
        if state:
            audit("code_redeem_blocked", "company", current_user.id, outcome=state)
            db.session.commit()
            msg = ("Too many failed attempts. Code entry is locked for 24 hours."
                   if state == "locked" else
                   "Too many attempts. Please wait an hour and try again.")
            flash(msg, "error")
            return render_template("exec_redeem.html", csrf_token=_csrf_token()), 429

        code = core.normalise_code(request.form.get("code"))
        target = None
        if code and core.pepper_configured():
            target = m.Engagement.query.filter_by(code_hmac=core.code_hash(code)).first()
        ok = bool(target and core.code_redeemable(target, now)
                  and not svc.is_managed(target)          # managed codes are never redeemable
                  and not m.Member.query.filter_by(engagement_id=target.id).first())
        db.session.add(m.RedeemAttempt(user_id=current_user.id, ip_hash=iph or "-",
                                       success=ok, created_at=now))
        if not ok:
            # One generic message: never reveal whether a code exists, expired or was revoked
            audit("code_redeem_failed", "company", current_user.id,
                  target.id if target else None,
                  outcome=(core.engagement_status(target, now) if target else "no_match"))
            db.session.commit()
            flash("That code is not valid. Check it and try again, or ask your account "
                  "manager for a new one.", "error")
            return render_template("exec_redeem.html", csrf_token=_csrf_token()), 400

        target.redeemed_at = now
        db.session.add(m.Member(engagement_id=target.id, user_id=current_user.id, joined_at=now))
        svc.get_flow(target)
        audit("code_redeemed", "company", current_user.id, target.id, "ok")
        db.session.commit()
        flash(f"Your account is now linked to the {target.company_name} engagement.", "success")
        return redirect(url_for("exec_exposure.engagement"))

    return render_template("exec_redeem.html", csrf_token=_csrf_token())


# ── company (self-service): engagement, DNS verification, invites ──

def _active_engagement_or_redirect():
    eng = _current_engagement()
    if not eng:
        return None, redirect(url_for("exec_exposure.redeem"))
    status = core.engagement_status(eng)
    if status != "active":
        return None, (render_template(
            "exec_unavailable.html",
            reason=("This engagement has ended." if status == "ended" else
                    "This engagement is no longer active. Contact your account manager.")),
            410)
    return eng, None


@exec_bp.route("/exec/engagement")
@company_flow
def engagement():
    ended = _current_engagement()
    if ended and core.engagement_status(ended) == "ended":
        # Read-only: the frozen group summary (published automatically at the end).
        svc.publish_due_summaries()
        return render_template("exec_engagement_ended.html", eng=ended,
                               view=svc.company_view(ended.id))
    eng, resp = _active_engagement_or_redirect()
    if resp:
        return resp
    m, db = _m(), _db()
    v = _latest_verification(eng)
    now = core.utcnow()
    if not v or (not v.verified_at and now >= v.expires_at):
        v = m.DomainVerification(engagement_id=eng.id, domain=eng.primary_domain,
                                 token=core.new_verify_token(), created_at=now,
                                 expires_at=now + timedelta(days=core.VERIFY_TOKEN_DAYS))
        db.session.add(v)
        audit("domain_token_issued", "company", current_user.id, eng.id, "ok")
        db.session.commit()
    existing = _existing_hmacs(eng.id)
    return render_template(
        "exec_engagement.html", eng=eng, v=v, csrf_token=_csrf_token(),
        record_host=core.verify_hosts(v.domain)[0], record_value=core.verify_record_value(v.token),
        operator=billing_flag.operator_settings(), counts=svc.counts(eng.id),
        view=svc.company_view(eng.id),
        room=max(eng.max_executives - len(existing), 0),
        resend_used=m.Invite.query.filter_by(engagement_id=eng.id, resent=True).count() > 0)


@exec_bp.route("/exec/engagement/verify", methods=["POST"])
@company_flow
def verify_domain():
    _check_csrf()
    eng, resp = _active_engagement_or_redirect()
    if resp:
        return resp
    db = _db()
    v = _latest_verification(eng)
    if not v:
        return redirect(url_for("exec_exposure.engagement"))
    now = core.utcnow()
    if not v.verified_at and now >= v.expires_at:
        flash("The verification token expired. A new one has been issued.", "warning")
        return redirect(url_for("exec_exposure.engagement"))
    outcome, reason = core.check_domain_token(v.domain, v.token)
    v.last_checked_at = now
    v.last_outcome = outcome
    if outcome == "verified":
        v.verified_at = v.verified_at or now
        flow = svc.get_flow(eng)
        flow.verification_method = "dns_txt"
        flow.verified_at = flow.verified_at or now
        flash(f"{v.domain} is verified.", "success")
    elif outcome == "dns_error":
        flash(reason, "error")
    else:
        flash("The TXT record was not found yet. DNS changes can take a while; try again "
              "in a few minutes.", "warning")
    audit("domain_verify", "company", current_user.id, eng.id, outcome)
    db.session.commit()
    return redirect(url_for("exec_exposure.engagement"))


@exec_bp.route("/exec/engagement/invites", methods=["POST"])
@company_flow
def company_invites():
    _check_csrf()
    eng, resp = _active_engagement_or_redirect()
    if resp:
        return resp
    back = redirect(url_for("exec_exposure.engagement"))
    if not domain_currently_verified(eng):
        flash("Your domain verification TXT record could not be found just now, so no "
              "invitations were sent. Keep the record published and try again.", "error")
        return back
    existing = _existing_hmacs(eng.id)
    entries, errors = _validate_addresses(request.form.get("executives", ""),
                                          eng.primary_domain, existing,
                                          eng.max_executives - len(existing))
    errors += [f"Invitations cannot be sent yet ({b}). Contact your account manager."
               for b in exec_mailer.sending_blockers()]
    if errors:
        for e in errors:
            flash(e, "error")
        return back
    _new_invites(eng, entries, "queued")
    audit("executives_added", "company", current_user.id, eng.id, "ok",
          f"executives={len(entries)}")
    _db().session.commit()
    svc.start_sender(current_app._get_current_object(), eng.id)
    flash(f"Invitations are being sent to {len(entries)} executive(s).", "success")
    return back


@exec_bp.route("/exec/engagement/resend", methods=["POST"])
@company_flow
def company_resend():
    _check_csrf()
    eng, resp = _active_engagement_or_redirect()
    if resp:
        return resp
    n, msg = _resend_invites(eng, "company", current_user.id)
    flash(f"Invitations resent to everyone who had not responded ({n})." if n else msg,
          "success" if n else "warning")
    return redirect(url_for("exec_exposure.engagement"))


# ── token pages (no login; only a token in the URL) ───────────

def _invalid_link():
    return render_template("exec_token_done.html", title="Link not valid",
                           message="This link is not valid. It may have expired or already "
                                   "been used."), 404


def _contact_request_for(token):
    m = _m()
    try:
        req = m.ContactRequest.query.filter_by(token_hmac=core.token_hash(token, "contact")).first()
    except core.PepperMissing:
        return None, None
    if not req or req.used_at or not req.expires_at or core.utcnow() >= req.expires_at:
        return None, None
    eng = _db().session.get(m.Engagement, req.engagement_id)
    if not eng or core.engagement_status(eng) in ("revoked", "ended", "code_expired"):
        return None, None
    return req, eng


@exec_bp.route("/exec/c/<token>", methods=["GET", "POST"])
def contact_page(token):
    req, eng = _contact_request_for(token)
    if not req:
        return _invalid_link()
    m, db = _m(), _db()
    invites = (m.Invite.query.filter_by(contact_request_id=req.id)
               .filter(m.Invite.status != "cancelled").order_by(m.Invite.id).all())
    op = billing_flag.operator_settings()
    if request.method == "GET":             # display only: mail scanners pre-open links
        return render_template(
            "exec_contact_confirm.html", eng=eng, op=op, csrf_token=_csrf_token(),
            addresses=[exec_crypto.decrypt(i.email_enc) for i in invites])
    _check_csrf()
    now = core.utcnow()
    action = request.form.get("action")
    if action not in ("confirm", "reject"):
        abort(400)
    req.used_at = now                       # single-use; also the decision time
    req.notice_version, req.ip_hash = core.NOTICE_VERSION, core.ip_hash(_client_ip()) or None
    contact = m.Contact.query.filter_by(engagement_id=eng.id).first()
    if action == "reject":
        req.decision = "rejected"
        eng.revoked_at, eng.revoked_by = now, "contact"
        for inv in m.Invite.query.filter(m.Invite.engagement_id == eng.id,
                                         m.Invite.status.in_(("pending_authorisation", "queued"))):
            inv.status = "cancelled"
        audit("contact_rejected", "company", "contact", eng.id, "cancelled")
        db.session.commit()
        svc.alert_admins(eng.id, "contact_rejected",
                         f"The contact for {eng.company_name} ({eng.primary_domain}) said "
                         "\"This is wrong\". The engagement was cancelled and no executive "
                         "e-mails were sent.")
        return render_template("exec_token_done.html", title="Cancelled",
                               message=f"Thank you. The request has been cancelled and "
                                       f"{op['name']} has been told. Nobody will be "
                                       "contacted.")
    req.decision = "confirmed"
    first = not eng.redeemed_at
    flow = svc.get_flow(eng)
    flow.verification_method = "contact_mailbox"
    flow.verified_at = flow.verified_at or now
    eng.redeemed_at = eng.redeemed_at or now
    for inv in invites:
        if inv.status == "pending_authorisation":
            inv.status = "queued"
    audit("contact_confirmed", "company", "contact", eng.id, "ok",
          f"executives={len(invites)} notice={core.NOTICE_VERSION}")
    db.session.commit()
    if first and contact and not contact.status_token_hmac:
        svc.send_contact_status_link(eng, contact)
    svc.start_sender(current_app._get_current_object(), eng.id)
    return render_template("exec_token_done.html", title="Authorised",
                           message="Thank you. Each executive will now receive an e-mail "
                                   "asking for their own consent. Nothing is checked unless "
                                   "they agree. We have e-mailed you a link to follow "
                                   "progress (group counts only).")


def _status_engagement(token):
    """The engagement behind a live contact progress link, else None. After the end the
    link keeps showing the frozen group summary for summary_view_days."""
    m = _m()
    try:
        contact = m.Contact.query.filter_by(
            status_token_hmac=core.token_hash(token, "status")).first()
    except core.PepperMissing:
        contact = None
    if not contact or not contact.status_token_expires_at:
        return None
    eng = _db().session.get(m.Engagement, contact.engagement_id)
    if not eng or core.engagement_status(eng) == "revoked":
        return None
    now = core.utcnow()
    view_until = contact.status_token_expires_at + timedelta(
        days=billing_flag.exec_check_settings()["summary_view_days"])
    if now >= view_until:
        return None
    if core.engagement_status(eng) == "ended":
        svc.publish_due_summaries(now)
    return eng


@exec_bp.route("/exec/s/<token>")
def status_page(token):
    eng = _status_engagement(token)
    if not eng:
        return _invalid_link()
    return render_template("exec_contact_status.html", eng=eng, view=svc.company_view(eng.id),
                           counts=svc.counts(eng.id), op=billing_flag.operator_settings(),
                           ended=core.engagement_status(eng) == "ended", token=token)


def _invite_for(token):
    m = _m()
    try:
        inv = m.Invite.query.filter_by(token_hmac=core.token_hash(token, "invite")).first()
    except core.PepperMissing:
        return None, None
    if (not inv or inv.status != "sent" or not inv.token_expires_at
            or core.utcnow() >= inv.token_expires_at):
        return None, None
    eng = _db().session.get(m.Engagement, inv.engagement_id)
    if not eng or core.engagement_status(eng) != "active":
        return None, None
    return inv, eng


@exec_bp.route("/exec/i/<token>", methods=["GET", "POST"])
def consent_page(token):
    inv, eng = _invite_for(token)
    if not inv:
        return _invalid_link()
    m, db = _m(), _db()
    op = billing_flag.operator_settings()
    if request.method == "GET":             # display only: ?choice= just pre-selects
        return render_template(
            "exec_consent.html", eng=eng, op=op, csrf_token=_csrf_token(), token=token,
            email=exec_crypto.decrypt(inv.email_enc),
            name=exec_crypto.decrypt(inv.name_enc) or "there",
            choice=request.args.get("choice", ""))
    _check_csrf()
    action = request.form.get("decision")
    if action not in ("yes", "no"):
        abort(400)
    consented = action == "yes"
    now = core.utcnow()
    db.session.add(m.Consent(
        invite_id=inv.id, decision="consented" if consented else "declined",
        share_tier=bool(consented and request.form.get("share") == "1"),
        notice_version=core.NOTICE_VERSION, ip_hash=core.ip_hash(_client_ip()) or None,
        decided_at=now))
    inv.status = "consented" if consented else "declined"
    audit("consent_recorded", "executive", None, eng.id, "ok")   # decision not logged
    db.session.commit()
    if consented:
        svc.on_consent(inv)
        msg = ("Thank you. We will check only this work address and e-mail your results to "
               "it. You can withdraw at any time using the link in that e-mail.")
    else:
        msg = "Thank you. Nothing will be checked, and we won't contact you about this again."
    return render_template("exec_token_done.html", title="Choice recorded", message=msg)


@exec_bp.route("/exec/privacy")
def privacy():
    return render_template("exec_privacy.html", op=billing_flag.operator_settings(),
                           version=core.NOTICE_VERSION)


# ── Phase D3: executive results + withdraw (token pages; GET never changes state) ──

HARDENING_CHECKLIST = [
    "Turn on multi-factor authentication (MFA) for your work e-mail and every work system.",
    "Use a password manager, with a different password for every account.",
    "Change any password you have reused, starting with accounts that appear above.",
    "Check your devices for infostealer malware: run a full antivirus scan, keep the "
    "operating system updated, and ask IT to review any device you're unsure about.",
    "Keep personal accounts separate from work: don't use your work address or work "
    "passwords for personal sites.",
]

SOURCE_MEANING = {
    "hudsonrock": "Infostealer malware copies saved logins from an infected computer. An "
                  "infection means passwords saved on that device should be treated as known "
                  "to criminals.",
    "xposedornot": "Your address was in a company's data that was leaked. If passwords "
                   "were included, any password you used there (or reused elsewhere) "
                   "should be changed.",
    "hibp_breaches": "Your address was in a company's data that was leaked. If passwords "
                     "were included, any password you used there (or reused elsewhere) "
                     "should be changed.",
    "hibp_pastes": "Your address was published on a public paste site, often in lists used "
                   "for spam or phishing.",
}


@exec_bp.route("/exec/r/<token>", methods=["GET", "POST"])
def results_page(token):
    c, inv, eng = svc.check_for_results_token(token)
    if not c:
        return _invalid_link()
    con = svc.consent_for(inv)
    if request.method == "POST":                   # sharing on/off (CSRF)
        _check_csrf()
        svc.set_sharing(inv, request.form.get("share") == "1")
        return redirect(url_for("exec_exposure.results_page", token=token))
    audit("results_viewed", "executive", f"invite:{inv.id}", eng.id, "ok")
    _db().session.commit()
    results = svc.decrypt_results(c)
    from utils import exec_sources as _src
    return render_template(
        "exec_results.html", eng=eng, op=billing_flag.operator_settings(),
        results=results, sources=(results.get("sources") or {}), labels=_src.SOURCE_LABELS,
        meaning=SOURCE_MEANING, tier=core.TIER_LABELS.get(svc.tier_of(c), "Not assessed"),
        partial=c.partial, sharing=bool(con and con.share_tier), checklist=HARDENING_CHECKLIST,
        detail_deleted=not c.results_enc, csrf_token=_csrf_token(), token=token,
        detail_days=billing_flag.exec_check_settings()["results_detail_days"],
        pdf_sends_left=svc.PDF_MAX_SENDS - svc.pdf_send_count(f"check:{c.id}"))


def _withdraw_confirm(action_url):
    return render_template("exec_withdraw.html", action=action_url, csrf_token=_csrf_token(),
                           op=billing_flag.operator_settings())


def _withdrawn_page():
    return render_template("exec_token_done.html", title="Withdrawn",
                           message="Done. Your results and your address have been deleted, "
                                   "and nothing more will be checked or sent to you.")


@exec_bp.route("/exec/r/<token>/withdraw", methods=["GET", "POST"])
def results_withdraw(token):
    c, inv, _eng = svc.check_for_results_token(token)
    if not c:
        return _invalid_link()
    if request.method == "GET":
        return _withdraw_confirm(url_for("exec_exposure.results_withdraw", token=token))
    _check_csrf()
    svc.withdraw(inv, "results_page")
    return _withdrawn_page()


@exec_bp.route("/exec/w/<token>", methods=["GET", "POST"])
def withdraw_page(token):
    inv = svc.invite_for_withdraw_token(token)
    if not inv:
        return _invalid_link()
    if request.method == "GET":
        return _withdraw_confirm(url_for("exec_exposure.withdraw_page", token=token))
    _check_csrf()
    svc.withdraw(inv, "email_link")
    return _withdrawn_page()


@exec_bp.route("/exec/i/<token>/withdraw", methods=["POST"])
def consent_withdraw(token):
    """From the consent page: withdraw before deciding (deletes the address)."""
    inv, _eng = _invite_for(token)
    if not inv:
        return _invalid_link()
    _check_csrf()
    svc.withdraw(inv, "consent_page")
    return _withdrawn_page()




# ── Results PDF + group summary files (in memory; token-gated; no-store) ──

def _attachment(body, mimetype, filename):
    return Response(body, mimetype=mimetype,
                    headers={"Content-Disposition": f'attachment; filename="{filename}"'})


def _exec_pdf(c, inv):
    from reports.email_check_pdf import build_results_pdf
    results = svc.decrypt_results(c)
    con = svc.consent_for(inv)
    checked = results.get("checked_at") or (c.finished_at.strftime("%Y-%m-%d")
                                            if c.finished_at else "")
    pdf = build_results_pdf(
        kind="executive_check", address=exec_crypto.decrypt(inv.email_enc), checked_at=checked,
        tier_label=core.TIER_LABELS.get(svc.tier_of(c), "Not assessed"), partial=c.partial,
        sources=results.get("sources") or {}, labels=exec_sources.SOURCE_LABELS,
        meaning=SOURCE_MEANING, checklist=HARDENING_CHECKLIST,
        notice_version=(con.notice_version if con else core.NOTICE_VERSION),
        config=billing_flag._yaml(), detail_deleted=not c.results_enc)
    return pdf, f"SankofaEye-executive-check-{checked or 'report'}.pdf"


@exec_bp.route("/exec/r/<token>/pdf")
def results_pdf(token):
    c, inv, eng = svc.check_for_results_token(token)
    if not c:
        return _invalid_link()
    pdf, filename = _exec_pdf(c, inv)
    audit("results_pdf_downloaded", "executive", f"check:{c.id}", eng.id, "ok")
    _db().session.commit()
    return _attachment(pdf, "application/pdf", filename)


@exec_bp.route("/exec/r/<token>/email-pdf", methods=["POST"])
def results_email_pdf(token):
    """Only ever to this executive's own (invited, consenting) address."""
    c, inv, eng = svc.check_for_results_token(token)
    if not c:
        return _invalid_link()
    _check_csrf()
    pdf, filename = _exec_pdf(c, inv)
    ok, msg = svc.email_results_pdf(
        recipient=exec_crypto.decrypt(inv.email_enc), email_hmac=inv.email_hmac, pdf=pdf,
        filename=filename, ref=f"check:{c.id}", eng_id=eng.id,
        results_url=exec_mailer.link(f"/exec/r/{token}"))
    return render_template("exec_token_done.html", title="E-mailed" if ok else "Not sent",
                           message=msg)


def _published_summary(token):
    eng = _status_engagement(token)
    if not eng:
        return None, None
    view = svc.company_view(eng.id)
    return (eng, view) if view.get("summary") else (None, None)


@exec_bp.route("/exec/s/<token>/summary.pdf")
def summary_pdf(token):
    eng, view = _published_summary(token)
    if not eng:
        return _invalid_link()
    from reports.email_check_pdf import build_summary_pdf
    day = view["summary"]["published_at"].strftime("%Y-%m-%d")
    audit("summary_downloaded", "company", "contact", eng.id, "pdf")
    _db().session.commit()
    return _attachment(build_summary_pdf(view, eng, billing_flag._yaml()), "application/pdf",
                       f"SankofaEye-group-summary-{day}.pdf")


@exec_bp.route("/exec/s/<token>/summary.csv")
def summary_csv(token):
    eng, view = _published_summary(token)
    if not eng:
        return _invalid_link()
    from reports.email_check_pdf import summary_csv as _csv
    day = view["summary"]["published_at"].strftime("%Y-%m-%d")
    audit("summary_downloaded", "company", "contact", eng.id, "csv")
    _db().session.commit()
    return _attachment(_csv(view, eng), "text/csv", f"SankofaEye-group-summary-{day}.csv")
