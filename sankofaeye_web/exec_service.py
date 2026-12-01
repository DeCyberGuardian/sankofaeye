"""
Executive exposure check — Phase D2 service layer (state changes + sending).

Sending is restart-safe and never double-sends:
  * an invite is claimed with a conditional UPDATE queued → sending, committed
    BEFORE the SMTP call (two senders can never both claim it);
  * on app start, and from the admin "Send queued" button, queued invites are
    resumed; anything stuck in "sending" for more than 10 minutes becomes
    send_failed for the admin to retry — it is never re-sent automatically;
  * an SMTP failure never marks anyone as sent.
Max `emails_per_minute` (default 20) e-mails per engagement per rolling minute.
"""

import sys
import threading
import time
import traceback
from datetime import timedelta

from flask import current_app, render_template

from utils import billing_flag
from utils import exec_crypto
from utils import exec_exposure as core
from utils import exec_mailer

INVITE_SUBJECT = "Can we check your work email for leaked passwords?"


def _m():
    return current_app.config["EXEC_MODELS"]


def _db():
    return current_app.config["DB"]


def audit(event, actor_type, actor_ref=None, engagement_id=None, outcome=None, detail=None):
    """One audit row. Never pass codes, tokens, addresses, names or results."""
    _db().session.add(_m().Audit(
        actor_type=actor_type, actor_ref=str(actor_ref) if actor_ref is not None else None,
        engagement_id=engagement_id, event=event, outcome=outcome,
        detail=(detail or None) and str(detail)[:300]))


def get_flow(eng):
    """Flow row; engagements created in D1 (no row) are self-service."""
    m = _m()
    f = m.Flow.query.filter_by(engagement_id=eng.id).first()
    if not f:
        f = m.Flow(engagement_id=eng.id, flow="self_service")
        _db().session.add(f)
        _db().session.flush()
    return f


def is_managed(eng) -> bool:
    f = _m().Flow.query.filter_by(engagement_id=eng.id).first()
    return bool(f and f.flow == "operator_managed")


# ── counts (the only thing the company ever sees about invites) ──

def counts(eng_id) -> dict:
    m = _m()
    rows = m.Invite.query.filter_by(engagement_id=eng_id).all()
    st = [r.status for r in rows]
    invited = sum(1 for s in st if s in ("sent", "consented", "declined"))
    completed = sum(1 for s in st if s == "consented")      # D3: "checks done"
    return {"invited": invited, "completed": completed, "not_completed": invited - completed,
            # operator-only operational counts (never shown to the company)
            "awaiting_authorisation": st.count("pending_authorisation"),
            "queued": st.count("queued"), "sending": st.count("sending"),
            "send_failed": st.count("send_failed"),
            "total": sum(1 for s in st if s != "cancelled")}


# ── admin alerts ──────────────────────────────────────────────

def alert_admins(eng_id, kind, message):
    """Banner on /admin/engagements + a plain e-mail to ADMIN_EMAILS if SMTP is set."""
    m, db = _m(), _db()
    db.session.add(m.AdminAlert(engagement_id=eng_id, kind=kind, message=message[:300]))
    db.session.commit()
    s = exec_mailer.smtp_settings()
    if not (s["host"] and s["from"]):
        return
    for admin in sorted(billing_flag.admin_emails()):
        msg = exec_mailer.build_message(
            admin, f"[SankofaEye] {message[:120]}",
            render_template("email/exec_admin_alert.txt", message=message,
                            base=billing_flag.public_base_url()))
        ok, err = exec_mailer.send(msg)
        _log(eng_id, "admin_alert", _safe_hash(admin), ok, err)
    db.session.commit()


def _safe_hash(email):
    try:
        return core.email_hash(email)
    except core.PepperMissing:
        return None


# ── contact e-mails ───────────────────────────────────────────

def _console(msg):
    """Always visible on the console, whatever the logging setup. Ids and redacted text only."""
    print(f"[exec] {msg}", file=sys.stderr, flush=True)


def _log(eng_id, kind, recipient_hmac, ok, err):
    if not ok:
        _console(f"send failed: engagement={eng_id} kind={kind} error={core.redact(err, limit=240)}")
    _db().session.add(_m().EmailLog(engagement_id=eng_id, kind=kind,
                                    recipient_hmac=recipient_hmac,
                                    status="sent" if ok else "failed", error=err or None,
                                    created_at=core.utcnow()))     # same clock as the limiter


def send_contact_request(eng, contact, req) -> tuple:
    """(Re)issue the request's single-use token and e-mail it. Not marked sent on failure."""
    m, db = _m(), _db()
    blockers = exec_mailer.sending_blockers()
    if blockers:
        req.send_error = "blocked: " + "; ".join(blockers)
        db.session.commit()
        return False, req.send_error
    now = core.utcnow()
    token = core.new_token()
    req.token_hmac = core.token_hash(token, "contact")
    req.expires_at = now + timedelta(days=billing_flag.exec_settings()["contact_days"])
    addresses = [exec_crypto.decrypt(i.email_enc) for i in
                 m.Invite.query.filter_by(contact_request_id=req.id)
                 .filter(m.Invite.status != "cancelled").order_by(m.Invite.id)]
    op = billing_flag.operator_settings()
    ctx = dict(name=exec_crypto.decrypt(contact.name_enc) or "there",
               company=eng.company_name, domain=eng.primary_domain, addresses=addresses,
               operator=op["name"], privacy_contact=op["privacy_contact"],
               url=exec_mailer.link(f"/exec/c/{token}"),
               privacy_url=exec_mailer.link("/exec/privacy"),
               days=billing_flag.exec_settings()["contact_days"])
    msg = exec_mailer.build_message(
        exec_crypto.decrypt(contact.email_enc),
        f"Please confirm: executive exposure check for {eng.company_name}",
        render_template("email/exec_contact.txt", **ctx),
        render_template("email/exec_contact.html", **ctx))
    ok, err = exec_mailer.send(msg)
    _log(eng.id, "contact", contact.email_hmac, ok, err)
    if ok:
        req.sent_at, req.send_error = now, None
    else:
        req.token_hmac, req.send_error = None, err      # a failed send leaves no live token
    audit("contact_email", "system", engagement_id=eng.id, outcome="sent" if ok else "failed")
    db.session.commit()
    return ok, err


def send_contact_status_link(eng, contact) -> tuple:
    """E-mail the contact a reusable counts-only status link (valid until the term ends)."""
    db = _db()
    blockers = exec_mailer.sending_blockers()
    if blockers:
        return False, "blocked: " + "; ".join(blockers)
    token = core.new_token()
    contact.status_token_hmac = core.token_hash(token, "status")
    contact.status_token_expires_at = eng.ends_at
    op = billing_flag.operator_settings()
    ctx = dict(name=exec_crypto.decrypt(contact.name_enc) or "there", company=eng.company_name,
               operator=op["name"], url=exec_mailer.link(f"/exec/s/{token}"),
               ends=eng.ends_at.strftime("%d %B %Y"))
    msg = exec_mailer.build_message(
        exec_crypto.decrypt(contact.email_enc),
        f"Progress link: executive exposure check for {eng.company_name}",
        render_template("email/exec_status_link.txt", **ctx),
        render_template("email/exec_status_link.html", **ctx))
    ok, err = exec_mailer.send(msg)
    _log(eng.id, "contact", contact.email_hmac, ok, err)
    if not ok:
        contact.status_token_hmac = None
    audit("contact_status_link", "system", engagement_id=eng.id, outcome="sent" if ok else "failed")
    db.session.commit()
    return ok, err


# ── invite sending (restart-safe, no double-send) ─────────────

def release_stuck(eng_id=None) -> int:
    """'sending' for longer than the limit → send_failed (admin retries; never auto-resent)."""
    m, db = _m(), _db()
    limit = core.utcnow() - timedelta(minutes=billing_flag.exec_settings()["stuck_sending_minutes"])
    q = m.Invite.query.filter(m.Invite.status == "sending", m.Invite.sending_started_at < limit)
    if eng_id is not None:
        q = q.filter(m.Invite.engagement_id == eng_id)
    n = 0
    for inv in q.all():
        inv.status = "send_failed"
        inv.last_error = "interrupted; not resent automatically"
        inv.token_hmac = None
        n += 1
    if n:
        audit("invites_send_interrupted", "system", engagement_id=eng_id, outcome=str(n))
        db.session.commit()
    return n


def _sent_last_minute(eng_id, now):
    m = _m()
    return [r.created_at for r in m.EmailLog.query.filter(
        m.EmailLog.engagement_id == eng_id, m.EmailLog.created_at > now - timedelta(seconds=60))]


def _invite_message(eng, inv, token):
    op = billing_flag.operator_settings()
    email = exec_crypto.decrypt(inv.email_enc)
    days = billing_flag.exec_settings()["invite_days"]
    ctx = dict(name=exec_crypto.decrypt(inv.name_enc) or "there", company=eng.company_name,
               operator=op["name"], email=email,
               yes_url=exec_mailer.link(f"/exec/i/{token}?choice=yes"),
               no_url=exec_mailer.link(f"/exec/i/{token}?choice=no"),
               privacy_url=exec_mailer.link("/exec/privacy"), days=days)
    return exec_mailer.build_message(
        email, INVITE_SUBJECT,
        render_template("email/exec_invite.txt", **ctx),
        render_template("email/exec_invite.html", **ctx))


def send_queued(eng_id, sleep=None) -> dict:
    """Send every queued invite of one engagement, rate-limited. Returns a summary."""
    sleep = sleep or time.sleep          # looked up at call time (patchable in tests)
    m, db = _m(), _db()
    summary = {"sent": 0, "failed": 0, "blocked": ""}
    release_stuck(eng_id)
    blockers = exec_mailer.sending_blockers()
    if blockers:
        summary["blocked"] = "; ".join(blockers)
        return summary
    per_min = max(1, billing_flag.exec_settings()["emails_per_minute"])
    days = billing_flag.exec_settings()["invite_days"]
    _console(f"sender started: engagement={eng_id} queued="
             f"{m.Invite.query.filter_by(engagement_id=eng_id, status='queued').count()}")
    while True:
        eng = db.session.get(m.Engagement, eng_id)
        if not eng or core.engagement_status(eng) in ("revoked", "ended"):
            break
        inv = (m.Invite.query.filter_by(engagement_id=eng_id, status="queued")
               .order_by(m.Invite.id).first())
        if not inv:
            break
        now = core.utcnow()
        window = _sent_last_minute(eng_id, now)
        if len(window) >= per_min:
            wait = 60 - (now - min(window)).total_seconds() + 0.5
            sleep(max(wait, 0.5))
            continue
        # Claim: conditional update committed before any SMTP call
        claimed = (m.Invite.query.filter_by(id=inv.id, status="queued")
                   .update({"status": "sending", "sending_started_at": now,
                            "send_attempts": (inv.send_attempts or 0) + 1},
                           synchronize_session=False))
        db.session.commit()
        if claimed != 1:
            continue
        inv_id = inv.id
        try:
            inv = db.session.get(m.Invite, inv_id)
            # Fresh token on every send (incl. retries): only its hash is stored
            token = core.new_token()
            inv.token_hmac = core.token_hash(token, "invite")
            inv.token_expires_at = now + timedelta(days=days)
            db.session.commit()
            ok, err = exec_mailer.send(_invite_message(eng, inv, token))
            if ok:
                inv.status, inv.sent_at, inv.last_error = "sent", core.utcnow(), None
                summary["sent"] += 1
            else:
                inv.status, inv.last_error, inv.token_hmac = "send_failed", err, None
                summary["failed"] += 1
            _log(eng_id, "invite", inv.email_hmac, ok, err)
            db.session.commit()
        except Exception as e:           # never leave a claimed invite in "sending"
            summary["failed"] += 1
            _fail_claimed(eng_id, inv_id, e)
    if summary["sent"] or summary["failed"]:
        audit("invites_sent", "system", engagement_id=eng_id,
              outcome=f"sent={summary['sent']} failed={summary['failed']}")
        db.session.commit()
    _console(f"sender finished: engagement={eng_id} sent={summary['sent']} "
             f"failed={summary['failed']}")
    return summary


def _fail_claimed(eng_id, inv_id, exc):
    """An exception after the claim: record send_failed (retryable) and report it."""
    m, db = _m(), _db()
    err = exec_mailer.describe_error(exc)
    _console(f"send failed: engagement={eng_id} invite={inv_id} kind=invite error={err}")
    _console("  at " + _frames(exc))
    try:
        db.session.rollback()
        (m.Invite.query.filter_by(id=inv_id, status="sending")
         .update({"status": "send_failed", "last_error": err, "token_hmac": None},
                 synchronize_session=False))
        db.session.add(m.EmailLog(engagement_id=eng_id, kind="invite", recipient_hmac=None,
                                  status="failed", error=err, created_at=core.utcnow()))
        db.session.commit()
    except Exception as e2:
        db.session.rollback()
        _console(f"could not record send_failed: engagement={eng_id} invite={inv_id} "
                 f"error={exec_mailer.describe_error(e2)} (becomes send_failed after the "
                 "stuck limit)")


def _frames(exc) -> str:
    """file:line:function of the traceback — no locals, no values."""
    tb = traceback.extract_tb(exc.__traceback__)[-4:]
    return " <- ".join(f"{f.filename.rsplit('/', 1)[-1]}:{f.lineno}:{f.name}"
                       for f in reversed(tb)) or "?"


def start_sender(app, eng_id):
    """Background sender (inline when app.config['EXEC_SEND_INLINE'], e.g. tests)."""
    if app.config.get("EXEC_SEND_INLINE"):
        return send_queued(eng_id)

    def run():
        with app.app_context():
            try:
                send_queued(eng_id)
            except Exception as e:                       # never crash the app
                _console(f"sender error: engagement={eng_id} "
                         f"error={exec_mailer.describe_error(e)}")
                _console("  at " + _frames(e))
    threading.Thread(target=run, daemon=True, name=f"exec-sender-{eng_id}").start()
    return None


def resume_on_start(app):
    """App start: release stuck sends, then resume queued invites (never re-send)."""
    with app.app_context():
        m = _m()
        release_stuck()
        eng_ids = sorted({i.engagement_id for i in m.Invite.query.filter_by(status="queued")})
    for eng_id in eng_ids:
        start_sender(app, eng_id)
    return eng_ids


# ── D3 hook ───────────────────────────────────────────────────

def on_consent(invite):
    """Phase D3 runs the checks here. In D2 consent triggers no lookup."""
    return None
