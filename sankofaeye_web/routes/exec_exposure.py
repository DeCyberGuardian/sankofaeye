"""
Executive exposure check — routes (Phase D1: engagement codes and company
onboarding). Registered only when exec_exposure_enabled is true.

Operator (admin):  /admin/engagements            create, list, revoke
Company (login):   /exec/redeem                  enter the engagement code
                   /exec/engagement              status + domain verification
                   /exec/engagement/verify       check the DNS TXT token

Codes are shown once and stored only as a keyed hash. Every action is written
to exec_exposure_audit without codes, tokens or personal data.
"""

import hmac
import secrets
from datetime import timedelta
from functools import wraps

from flask import (Blueprint, render_template, request, redirect, url_for, flash,
                   abort, session, current_app)
from flask_login import login_required, current_user

from routes.admin import admin_required
from utils import billing_flag
from utils import exec_exposure as core

exec_bp = Blueprint("exec_exposure", __name__)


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


def audit(event, actor_type, actor_ref=None, engagement_id=None, outcome=None, detail=None):
    """Write one audit row. Callers must never pass codes, tokens or addresses."""
    _db().session.add(_m().Audit(
        actor_type=actor_type, actor_ref=str(actor_ref) if actor_ref is not None else None,
        engagement_id=engagement_id, event=event, outcome=outcome,
        detail=(detail or None) and str(detail)[:300]))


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
        return fn(*args, **kwargs)
    return wrapper


def _membership():
    m = _m()
    return (m.Member.query.filter_by(user_id=current_user.id)
            .order_by(m.Member.joined_at.desc()).first())


def _current_engagement():
    """The newest engagement linked to this account, or None."""
    mem = _membership()
    return _db().session.get(_m().Engagement, mem.engagement_id) if mem else None


def _latest_verification(eng):
    m = _m()
    return (m.DomainVerification.query.filter_by(engagement_id=eng.id)
            .order_by(m.DomainVerification.created_at.desc()).first())


def domain_currently_verified(eng) -> bool:
    """Re-check the DNS TXT record now (used before each invite batch)."""
    v = _latest_verification(eng)
    if not v or not v.verified_at:
        return False
    outcome, _reason = core.check_domain_token(v.domain, v.token)
    v.last_checked_at = core.utcnow()
    v.last_outcome = outcome
    audit("domain_recheck", "system", engagement_id=eng.id, outcome=outcome)
    _db().session.commit()
    return outcome == "verified"


# ── operator: /admin/engagements ──────────────────────────────

@exec_bp.route("/admin/engagements", methods=["GET", "POST"])
@admin_required
def admin_engagements():
    m, db = _m(), _db()
    new_code = None
    if request.method == "POST":
        _check_csrf()
        name = (request.form.get("company_name") or "").strip()[:200]
        domain = core.normalise_domain(request.form.get("primary_domain"))
        try:
            max_exec = int(request.form.get("max_executives") or core.DEFAULT_MAX_EXECUTIVES)
            term = int(request.form.get("term_days") or core.DEFAULT_TERM_DAYS)
        except ValueError:
            max_exec, term = 0, 0
        from utils.validator import validate_domain
        valid_domain, _ = validate_domain(domain) if domain else (False, "")
        now = core.utcnow()
        active_same = [e for e in m.Engagement.query.filter_by(primary_domain=domain).all()
                       if core.engagement_status(e, now) in ("awaiting_redemption", "active")]
        if not core.pepper_configured():
            flash("Cannot issue codes: EXEC_HMAC_PEPPER is not set (at least 16 characters). "
                  "Set it in the environment and restart.", "error")
        elif not name or not valid_domain:
            flash("Enter a company name and a valid primary domain.", "error")
        elif not (1 <= max_exec <= core.MAX_EXECUTIVES_LIMIT):
            flash(f"Max executives must be 1–{core.MAX_EXECUTIVES_LIMIT}.", "error")
        elif not (1 <= term <= core.MAX_TERM_DAYS):
            flash(f"Term must be 1–{core.MAX_TERM_DAYS} days.", "error")
        elif active_same:
            flash(f"{domain} already has an open engagement. Revoke it first.", "error")
        else:
            code = core.generate_code()
            while m.Engagement.query.filter_by(code_hmac=core.code_hash(code)).first():
                code = core.generate_code()
            ends = now + timedelta(days=term)
            eng = m.Engagement(
                company_name=name, primary_domain=domain, max_executives=max_exec,
                term_days=term, code_hmac=core.code_hash(code), code_last4=core.code_last4(code),
                created_by=current_user.email, created_at=now,
                code_expires_at=min(now + timedelta(days=core.CODE_UNUSED_DAYS), ends),
                ends_at=ends)
            db.session.add(eng)
            db.session.flush()
            audit("engagement_created", "operator", current_user.email, eng.id, "ok",
                  f"max_executives={max_exec} term_days={term}")
            db.session.commit()
            new_code = code            # rendered once, in this response only

    now = core.utcnow()
    rows = [(e, core.engagement_status(e, now))
            for e in m.Engagement.query.order_by(m.Engagement.created_at.desc()).all()]
    events = m.Audit.query.order_by(m.Audit.created_at.desc(), m.Audit.id.desc()).limit(50).all()
    return render_template(
        "admin_engagements.html", rows=rows, events=events, new_code=new_code,
        csrf_token=_csrf_token(), pepper_ok=core.pepper_configured(),
        operator_ok=_operator_ready(), defaults={
            "max_executives": core.DEFAULT_MAX_EXECUTIVES, "term_days": core.DEFAULT_TERM_DAYS})


@exec_bp.route("/admin/engagements/<int:eng_id>/revoke", methods=["POST"])
@admin_required
def admin_revoke(eng_id):
    _check_csrf()
    db = _db()
    eng = db.session.get(_m().Engagement, eng_id)
    if not eng:
        abort(404)
    if not eng.revoked_at:
        eng.revoked_at = core.utcnow()
        eng.revoked_by = current_user.email
        audit("engagement_revoked", "operator", current_user.email, eng.id, "ok")
        db.session.commit()
        flash(f"Revoked the engagement for {eng.company_name} (code …{eng.code_last4}).", "success")
    return redirect(url_for("exec_exposure.admin_engagements"))


# ── company: redeem ───────────────────────────────────────────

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
        audit("code_redeemed", "company", current_user.id, target.id, "ok")
        db.session.commit()
        flash(f"Your account is now linked to the {target.company_name} engagement.", "success")
        return redirect(url_for("exec_exposure.engagement"))

    return render_template("exec_redeem.html", csrf_token=_csrf_token())


# ── company: engagement + domain verification ─────────────────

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
    return render_template(
        "exec_engagement.html", eng=eng, v=v, csrf_token=_csrf_token(),
        record_host=core.verify_hosts(v.domain)[0], record_value=core.verify_record_value(v.token),
        operator=billing_flag.operator_settings())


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
        flash(f"{v.domain} is verified.", "success")
    elif outcome == "dns_error":
        flash(reason, "error")
    else:
        flash("The TXT record was not found yet. DNS changes can take a while; try again "
              "in a few minutes.", "warning")
    audit("domain_verify", "company", current_user.id, eng.id, outcome)
    db.session.commit()
    return redirect(url_for("exec_exposure.engagement"))
