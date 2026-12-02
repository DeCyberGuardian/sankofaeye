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

import re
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
    invited = sum(1 for s in st if s in ("sent", "consented", "declined", "withdrawn"))
    checks = [c.status for c in m.Check.query.filter_by(engagement_id=eng_id)]
    completed = checks.count("done")                         # D3: checks finished
    return {"invited": invited, "completed": completed, "not_completed": invited - completed,
            # operator-only operational counts (never shown to the company)
            "awaiting_authorisation": st.count("pending_authorisation"),
            "queued": st.count("queued"), "sending": st.count("sending"),
            "send_failed": st.count("send_failed"),
            "checks_pending": checks.count("queued") + checks.count("running"),
            "checks_done": completed, "checks_failed": checks.count("failed"),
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
               privacy_url=exec_mailer.link("/exec/privacy"), days=days,
               withdraw_url=withdraw_link(inv, eng))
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
    """App start: release stuck sends / checks, then resume queued invites and checks
    (never re-send, never re-run a check that was running)."""
    with app.app_context():
        m = _m()
        release_stuck()
        release_stuck_checks()
        eng_ids = sorted({i.engagement_id for i in m.Invite.query.filter_by(status="queued")})
        has_checks = m.Check.query.filter_by(status="queued").count() > 0
    for eng_id in eng_ids:
        start_sender(app, eng_id)
    if has_checks:
        start_checker(app)
    return eng_ids


# ══ Phase D3: checks, results, withdraw, group summary, retention ══════════

import json as _json                                    # noqa: E402

from utils import exec_sources                          # noqa: E402

RESULTS_SUBJECT = "Your results are ready"
_checker_lock = threading.Lock()
_checker_running = False


def _checks():
    return billing_flag.exec_check_settings()


def _sh(value):
    """Keyed hash for audit refs (never the value)."""
    return _safe_hash(value)


def on_consent(invite):
    """Consent = Yes: queue ONE check of this one address (idempotent). Decline or no
    reply never reaches here."""
    m, db = _m(), _db()
    if invite.status != "consented":
        return None
    if m.Check.query.filter_by(invite_id=invite.id).first():
        return None
    db.session.add(m.Check(invite_id=invite.id, engagement_id=invite.engagement_id,
                           status="queued", queued_at=core.utcnow()))
    audit("check_queued", "system", f"invite:{invite.id}", invite.engagement_id, "ok")
    db.session.commit()
    start_checker(current_app._get_current_object())
    return True


def release_stuck_checks(eng_id=None) -> int:
    """'running' longer than the limit → failed (admin retries; never auto-rerun)."""
    m, db = _m(), _db()
    limit = core.utcnow() - timedelta(minutes=_checks()["stuck_check_minutes"])
    q = m.Check.query.filter(m.Check.status == "running", m.Check.started_at < limit)
    if eng_id is not None:
        q = q.filter(m.Check.engagement_id == eng_id)
    n = 0
    for c in q.all():
        c.status, c.last_error, n = "failed", "interrupted; not re-run automatically", n + 1
    if n:
        audit("checks_interrupted", "system", engagement_id=eng_id, outcome=str(n))
        db.session.commit()
    return n


def run_checks(sleep=None) -> dict:
    """Run every queued check (one at a time, so source rate limits are global)."""
    m, db = _m(), _db()
    summary = {"done": 0, "failed": 0}
    release_stuck_checks()
    while True:
        c = m.Check.query.filter_by(status="queued").order_by(m.Check.id).first()
        if not c:
            break
        now = core.utcnow()
        claimed = (m.Check.query.filter_by(id=c.id, status="queued")
                   .update({"status": "running", "started_at": now,
                            "attempts": (c.attempts or 0) + 1}, synchronize_session=False))
        db.session.commit()                    # claim committed before any network call
        if claimed != 1:
            continue
        try:
            outcome = _run_one(c.id, sleep)
        except Exception as e:
            outcome = "failed"
            _fail_check(c.id, exec_sources._safe_error(e))
        if outcome in summary:
            summary[outcome] += 1
    return summary


def _fail_check(check_id, reason):
    m, db = _m(), _db()
    db.session.rollback()
    reason = core.redact(reason, limit=200)
    (m.Check.query.filter_by(id=check_id, status="running")
     .update({"status": "failed", "last_error": reason}, synchronize_session=False))
    c = db.session.get(m.Check, check_id)
    audit("check_failed", "system", f"check:{check_id}", c.engagement_id if c else None,
          "failed", reason)
    db.session.commit()
    _console(f"check failed: check={check_id} error={reason}")


def _source_outcomes(results) -> str:
    return " ".join(f"{k}={'ok' if v.get('status') == 'ok' else 'not_checked'}"
                    for k, v in sorted((results.get("sources") or {}).items()))


def _run_one(check_id, sleep=None) -> str:
    m, db = _m(), _db()
    c = db.session.get(m.Check, check_id)
    inv = db.session.get(m.Invite, c.invite_id) if c else None
    if not inv or inv.status != "consented" or not inv.email_enc:
        if c:                                      # withdrawn / cancelled meanwhile
            db.session.delete(c)
            db.session.commit()
        return "skipped"
    if not exec_crypto.data_key_configured():
        _fail_check(check_id, "EXEC_DATA_KEY not set")
        return "failed"
    email = exec_crypto.decrypt(inv.email_enc)
    audit("check_started", "system", f"check:{check_id}", c.engagement_id, "ok")
    db.session.commit()
    results, transient = exec_sources.run_all(email, _checks(), sleep)
    # Re-read: a withdrawal during the lookup wins — store nothing.
    db.session.expire_all()
    c = db.session.get(m.Check, check_id)
    inv = db.session.get(m.Invite, inv.id)
    if not c or not inv or inv.status != "consented":
        if c:
            db.session.delete(c)
        db.session.commit()
        return "skipped"
    if transient:
        reasons = "; ".join(f"{k}: {v.get('reason')}" for k, v in results["sources"].items()
                            if v.get("status") == "failed")
        _fail_check(check_id, reasons)
        return "failed"
    now = core.utcnow()
    tier, partial = core.assess_tier(results, now.date())
    results["checked_at"] = now.strftime("%Y-%m-%d")
    c.results_enc = exec_crypto.encrypt(_json.dumps(results))
    c.tier_enc = exec_crypto.encrypt(tier)
    c.partial, c.status, c.finished_at, c.last_error = partial, "done", now, None
    c.detail_delete_after = now + timedelta(days=_checks()["results_detail_days"])
    audit("check_finished", "system", f"check:{check_id}", c.engagement_id, "ok",
          _source_outcomes(results))
    db.session.commit()
    _console(f"check done: check={check_id} engagement={c.engagement_id}")
    send_results_email(c)
    return "done"


def start_checker(app):
    """One background checker per process (inline when EXEC_CHECK_INLINE, e.g. tests)."""
    global _checker_running
    if app.config.get("EXEC_CHECK_INLINE"):
        return run_checks()
    with _checker_lock:
        if _checker_running:
            return None
        _checker_running = True

    def run():
        global _checker_running
        try:
            while True:
                with app.app_context():
                    try:
                        run_checks()
                    except Exception as e:
                        _console(f"checker error: {exec_mailer.describe_error(e)}")
                    with _checker_lock:
                        if not _m().Check.query.filter_by(status="queued").count():
                            _checker_running = False
                            return
        finally:
            with _checker_lock:
                _checker_running = False
    threading.Thread(target=run, daemon=True, name="exec-checker").start()
    return None


def retry_failed_checks(eng_id) -> int:
    m, db = _m(), _db()
    release_stuck_checks(eng_id)
    n = 0
    for c in m.Check.query.filter_by(engagement_id=eng_id, status="failed"):
        c.status, n = "queued", n + 1
    db.session.commit()
    return n


def retry_results_emails(eng_id) -> int:
    m = _m()
    n = 0
    for c in m.Check.query.filter_by(engagement_id=eng_id, status="done",
                                     results_emailed_at=None):
        ok, _ = send_results_email(c)
        n += 1 if ok else 0
    return n


# ── tokens + e-mails ──────────────────────────────────────────

def withdraw_link(inv, eng) -> str:
    """A fresh withdraw token (hash stored) valid until the engagement ends."""
    m, db = _m(), _db()
    token = core.new_token()
    db.session.add(m.WithdrawToken(invite_id=inv.id, token_hmac=core.token_hash(token, "withdraw"),
                                   expires_at=eng.ends_at))
    return exec_mailer.link(f"/exec/w/{token}")


def send_results_email(c) -> tuple:
    """'Your results are ready' + private link (expires at engagement end) + withdraw link.
    No findings in the e-mail. A failure leaves no live results link."""
    m, db = _m(), _db()
    inv = db.session.get(m.Invite, c.invite_id)
    eng = db.session.get(m.Engagement, c.engagement_id)
    if not inv or not eng or not inv.email_enc:
        return False, "no recipient"
    blockers = exec_mailer.sending_blockers()
    if blockers:
        c.results_email_error = "blocked"
        db.session.commit()
        return False, "blocked: " + "; ".join(blockers)
    per_min = max(1, billing_flag.exec_settings()["emails_per_minute"])
    while len(_sent_last_minute(eng.id, core.utcnow())) >= per_min:
        time.sleep(1)
    token = core.new_token()
    c.results_token_hmac = core.token_hash(token, "results")
    c.results_token_expires_at = eng.ends_at
    op = billing_flag.operator_settings()
    ctx = dict(name=exec_crypto.decrypt(inv.name_enc) or "there", company=eng.company_name,
               operator=op["name"], url=exec_mailer.link(f"/exec/r/{token}"),
               withdraw_url=withdraw_link(inv, eng), ends=eng.ends_at.strftime("%d %B %Y"),
               privacy_url=exec_mailer.link("/exec/privacy"))
    msg = exec_mailer.build_message(
        exec_crypto.decrypt(inv.email_enc), RESULTS_SUBJECT,
        render_template("email/exec_results.txt", **ctx),
        render_template("email/exec_results.html", **ctx))
    ok, err = exec_mailer.send(msg)
    _log(eng.id, "results", inv.email_hmac, ok, err)
    if ok:
        c.results_emailed_at, c.results_email_error = core.utcnow(), None
    else:
        c.results_token_hmac, c.results_email_error = None, (err or "failed")[:120]
    audit("results_emailed", "system", f"check:{c.id}", eng.id, "sent" if ok else "failed")
    db.session.commit()
    return ok, err


def check_for_results_token(token):
    """(check, invite, engagement) for a live results link, else (None, None, None)."""
    m, db = _m(), _db()
    try:
        c = m.Check.query.filter_by(results_token_hmac=core.token_hash(token, "results")).first()
    except core.PepperMissing:
        return None, None, None
    if not c or c.status != "done" or not c.results_token_expires_at \
            or core.utcnow() >= c.results_token_expires_at:
        return None, None, None
    inv = db.session.get(m.Invite, c.invite_id)
    eng = db.session.get(m.Engagement, c.engagement_id)
    if not inv or inv.status != "consented" or not eng or eng.revoked_at \
            or core.utcnow() >= eng.ends_at:           # the link ends with the engagement
        return None, None, None
    return c, inv, eng


def invite_for_withdraw_token(token):
    m, db = _m(), _db()
    try:
        t = m.WithdrawToken.query.filter_by(token_hmac=core.token_hash(token, "withdraw")).first()
    except core.PepperMissing:
        return None
    if not t or core.utcnow() >= t.expires_at:
        return None
    inv = db.session.get(m.Invite, t.invite_id)
    eng = db.session.get(m.Engagement, inv.engagement_id) if inv else None
    if not eng or core.utcnow() >= eng.ends_at:
        return None
    return inv if inv.status != "withdrawn" and inv.email_enc else None


def decrypt_results(c) -> dict:
    return _json.loads(exec_crypto.decrypt(c.results_enc)) if c.results_enc else {}


def tier_of(c) -> str:
    return exec_crypto.decrypt(c.tier_enc) if c.tier_enc else core.NOT_ASSESSED


def consent_for(inv):
    return _m().Consent.query.filter_by(invite_id=inv.id).first()


def set_sharing(inv, share: bool):
    con = consent_for(inv)
    if con and con.decision == "consented":
        con.share_tier = bool(share)
        audit("sharing_changed", "executive", f"invite:{inv.id}", inv.engagement_id, "ok")
        _db().session.commit()


# ── withdraw (immediate deletion) ─────────────────────────────

def withdraw(inv, via) -> None:
    """Delete this executive's results and contact data now. The consent record keeps
    only the decision and time as evidence; counts update at once."""
    m, db = _m(), _db()
    m.Check.query.filter_by(invite_id=inv.id).delete(synchronize_session=False)
    m.WithdrawToken.query.filter_by(invite_id=inv.id).delete(synchronize_session=False)
    inv.email_enc, inv.name_enc = "", None
    inv.status, inv.token_hmac, inv.token_expires_at = "withdrawn", None, None
    con = consent_for(inv)
    if con:
        con.decision, con.share_tier = "withdrawn", False
    else:
        db.session.add(m.Consent(invite_id=inv.id, decision="withdrawn", share_tier=False,
                                 notice_version=core.NOTICE_VERSION, decided_at=core.utcnow()))
    audit("withdrawn", "executive", f"invite:{inv.id}", inv.engagement_id, "ok", f"via={via}")
    db.session.commit()


# ── company view (the ONLY reader of results for the company) ─

def _finished(eng_id):
    """[(check, invite, consent)] for finished checks of consenting executives."""
    m = _m()
    out = []
    for c in m.Check.query.filter_by(engagement_id=eng_id, status="done"):
        inv = _db().session.get(m.Invite, c.invite_id)
        con = consent_for(inv) if inv else None
        if inv and inv.status == "consented" and con and con.decision == "consented":
            out.append((c, inv, con))
    return out


def summary_candidates(eng_id) -> list:
    """Tiers of finished, NOT-sharing executives (opted-in people are shown individually
    and excluded). 'Not assessed' is never counted."""
    return [t for t in (tier_of(c) for c, _i, con in _finished(eng_id) if not con.share_tier)
            if t in core.TIER_ORDER]


def can_publish(eng_id) -> bool:
    return (_m().GroupSummary.query.filter_by(engagement_id=eng_id).first() is None
            and len(summary_candidates(eng_id)) >= _checks()["aggregate_min"])


def publish_summary(eng_id, trigger, by=None):
    """Publish the group summary ONCE; afterwards it is frozen."""
    m, db = _m(), _db()
    existing = m.GroupSummary.query.filter_by(engagement_id=eng_id).first()
    if existing:
        return existing
    tiers = summary_candidates(eng_id)
    partial = any(c.partial for c, _i, con in _finished(eng_id) if not con.share_tier)
    if len(tiers) < _checks()["aggregate_min"]:
        state, counts_json = "too_few", None
    elif len(set(tiers)) == 1:
        state, counts_json = "suppressed", None
    else:
        state = "shown"
        counts_json = _json.dumps({t: tiers.count(t) for t in core.TIER_ORDER})
    row = m.GroupSummary(engagement_id=eng_id, published_at=core.utcnow(), trigger=trigger,
                         published_by=by, state=state, counts_json=counts_json,
                         finished_count=len(tiers), partial=partial)
    db.session.add(row)
    audit("summary_published", "operator" if trigger == "admin" else "system", by, eng_id,
          state, f"trigger={trigger}")
    db.session.commit()
    return row


def company_view(eng_id) -> dict:
    """Counts; individual tiers for executives who chose to share; and the group
    summary only once published (then frozen). Never breach names or details."""
    m = _m()
    shared = []
    for c, inv, con in _finished(eng_id):
        if con.share_tier:
            shared.append({"email": exec_crypto.decrypt(inv.email_enc),
                           "tier": core.TIER_LABELS.get(tier_of(c), "Not assessed"),
                           "partial": bool(c.partial)})
    shared.sort(key=lambda x: x["email"])
    s = m.GroupSummary.query.filter_by(engagement_id=eng_id).first()
    summary = None
    if s:
        summary = {"state": s.state, "published_at": s.published_at,
                   "finished": s.finished_count, "partial": s.partial,
                   "counts": [(core.TIER_LABELS[t], n) for t, n in
                              _json.loads(s.counts_json).items()] if s.counts_json else []}
    return {"counts": counts(eng_id), "shared": shared, "summary": summary,
            "aggregate_min": _checks()["aggregate_min"]}


# ── retention ─────────────────────────────────────────────────

def publish_due_summaries(now=None) -> int:
    """Engagements that ended (not revoked) get their summary published automatically."""
    m = _m()
    now = now or core.utcnow()
    n = 0
    for e in m.Engagement.query.filter(m.Engagement.ends_at <= now,
                                       m.Engagement.revoked_at.is_(None)):
        if not m.GroupSummary.query.filter_by(engagement_id=e.id).first():
            publish_summary(e.id, "engagement_end")
            n += 1
    return n


def purge_expired(now=None) -> dict:
    """Retention per the plan doc §10 (run daily by the scheduler):
      * detailed results deleted 30 days after the check (the tier is kept);
      * at engagement end (or revocation): tiers, checks, addresses, names and tokens
        deleted — after the frozen group summary is published (counts only);
      * expired withdraw tokens deleted 30 days after expiry.
    Consent records and the audit log are kept (legal review)."""
    m, db = _m(), _db()
    now = now or core.utcnow()
    out = {"summaries": publish_due_summaries(now), "details": 0, "engagements": 0,
           "tokens": 0}
    for c in m.Check.query.filter(m.Check.detail_delete_after <= now,
                                  m.Check.results_enc.isnot(None)):
        c.results_enc, out["details"] = None, out["details"] + 1
    closed = m.Engagement.query.filter(
        (m.Engagement.ends_at <= now) | (m.Engagement.revoked_at.isnot(None))).all()
    for e in closed:
        invs = m.Invite.query.filter_by(engagement_id=e.id).all()
        touched = False
        for inv in invs:
            if m.Check.query.filter_by(invite_id=inv.id).delete(synchronize_session=False):
                touched = True
            m.WithdrawToken.query.filter_by(invite_id=inv.id).delete(synchronize_session=False)
            if inv.email_enc or inv.name_enc or inv.token_hmac:
                inv.email_enc, inv.name_enc, inv.token_hmac = "", None, None
                touched = True
        contact = m.Contact.query.filter_by(engagement_id=e.id).first()
        if contact and (contact.email_enc or contact.name_enc):
            contact.email_enc, contact.name_enc = "", None
            contact.status_token_hmac = None if e.revoked_at else contact.status_token_hmac
            touched = True
        out["engagements"] += 1 if touched else 0
    out["tokens"] = m.WithdrawToken.query.filter(
        m.WithdrawToken.expires_at <= now - timedelta(days=30)).delete(synchronize_session=False)
    out["self_checks"] = purge_self_checks(now)
    audit("purge_run", "system", None, None, "ok",
          " ".join(f"{k}={v}" for k, v in out.items()))
    db.session.commit()
    return out


# ══ Own-address e-mail check ("Email check" tab; switch email_check_enabled) ══
# Any address the user can receive mail at. Ownership + consent = the single-use link
# sent to that address: nothing goes to any source until its owner presses "Run the
# check". Same sources (exec_sources.run_all), minimisation, tiers and "Not checked"
# rules as the executive check; shares the source budgets (e.g. XposedOrNot).

SELF_CHECK_SUBJECT = "Confirm your SankofaEye email check"
SELF_NOTICE_VERSION = "2026-12-01.1"      # own-address privacy notice (⚖ legal review)
SELF_CONFIRM_HOURS = 24
SELF_RESULT_DAYS = 30
SELF_MAX_ATTEMPTS = 3
SELF_MAX_PENDING = 5                     # unused links per requesting user
SELF_MAX_LINKS_PER_ADDRESS_DAY = 3       # links to one address per 24 h (all users)
SELF_SAME_ADDRESS_DAYS = 7               # XposedOrNot caches ~8 days: no faster re-checks

_ADDR_RE = re.compile(r"^[^@\s,;<>]+@[^@\s,;<>]+\.[^@\s,;<>]{2,}$")


def mask_email(email) -> str:
    """'stepheno@gmail.com' → 's***o@g***.com' (who requested a link, shown to its owner)."""
    local, _, domain = str(email or "").partition("@")
    if not local or not domain:
        return "***"
    lm = local[0] + "***" + (local[-1] if len(local) > 1 else "")
    parts = domain.split(".")
    return f"{lm}@{parts[0][:1]}***.{parts[-1]}" if len(parts) > 1 else f"{lm}@***"


def _self_now():
    return core.utcnow()


def _period_start(days, now=None):
    """Start of the current period: 00:00 UTC today, minus (days - 1) days."""
    now = now or _self_now()
    return now.replace(hour=0, minute=0, second=0, microsecond=0) - timedelta(days=days - 1)


def self_check_runs_in_period(user, days, now=None) -> int:
    """Checks this user RAN (pressed "Run the check") in the current UTC period."""
    m = _m()
    return m.SelfCheck.query.filter(m.SelfCheck.user_id == user.id,
                                    m.SelfCheck.confirmed_at.isnot(None),
                                    m.SelfCheck.confirmed_at >= _period_start(days, now)).count()


def self_check_quota(user):
    """{"limit", "days", "used", "next", "exhausted"}; limit None = unlimited (admins).
    Periods follow UTC days, so a daily allowance resets at 00:00 UTC."""
    from utils import plans
    limit, days = plans.email_check_limit(user)
    used = self_check_runs_in_period(user, days) if limit is not None else 0
    exhausted = limit is not None and used >= limit
    nxt = _period_start(days) + timedelta(days=days) if exhausted else None
    return {"limit": limit, "days": days, "used": used, "next": nxt, "exhausted": exhausted}


def _recent_check_of(email_hmac, now=None):
    """A check of this address that ran in the last 7 days (any requester)."""
    m = _m()
    since = (now or _self_now()) - timedelta(days=SELF_SAME_ADDRESS_DAYS)
    return (m.SelfCheck.query.filter(m.SelfCheck.email_hmac == email_hmac,
                                     m.SelfCheck.confirmed_at.isnot(None),
                                     m.SelfCheck.confirmed_at > since,
                                     m.SelfCheck.status.in_(("queued", "running", "done", "failed")))
            .order_by(m.SelfCheck.confirmed_at.desc()).first())


def self_check_latest(user):
    m = _m()
    return (m.SelfCheck.query.filter_by(user_id=user.id)
            .order_by(m.SelfCheck.created_at.desc(), m.SelfCheck.id.desc()).first())


def _send_self_link(row, address, token, requester, kind="confirm") -> tuple:
    op = billing_flag.operator_settings()
    ctx = dict(url=exec_mailer.link(f"/email-check/c/{token}"), hours=SELF_CONFIRM_HOURS,
               operator=op["name"], requester=mask_email(requester), kind=kind,
               privacy_url=exec_mailer.link("/email-check/privacy"),
               until=row.expires_at.strftime("%d %B %Y"))
    subject = SELF_CHECK_SUBJECT if kind == "confirm" else "Your SankofaEye email check results"
    msg = exec_mailer.build_message(address, subject,
                                    render_template("email/self_check_confirm.txt", **ctx),
                                    render_template("email/self_check_confirm.html", **ctx))
    ok, err = exec_mailer.send(msg)
    _log(None, "selfcheck", row.email_hmac, ok, err)
    return ok, err


# Outcome codes (logged as "[email-check] refused: <code>", never the address)
REFUSALS = {
    "invalid_address": "Enter one valid email address.",
    "not_configured": "Email checks aren't available right now (email is not configured).",
    "address_daily_cap": "3 links have already been sent to this address today. "
                         "Try again tomorrow (00:00 UTC).",
    "pending_cap": "You have 5 unused links pending. Use one, or wait for them to expire "
                   "(after 24 hours), before requesting another.",
    "daily_limit": "You've used today's check(s). More available tomorrow (00:00 UTC).",
    "send_failed": "The email couldn't be sent. Please try again later.",
}


def _refuse(code) -> tuple:
    print(f"[email-check] refused: {code}", file=sys.stderr, flush=True)
    return False, code, REFUSALS[code]


def request_self_check(user, address) -> tuple:
    """(ok, code, message). Sends a single-use link to `address`; nothing is looked up yet.
    codes: link_sent, results_resent, or a REFUSALS key."""
    m, db = _m(), _db()
    address = str(address or "").strip().lower()
    if not _ADDR_RE.match(address) or len(address) > 254:
        return _refuse("invalid_address")
    if exec_mailer.sending_blockers() or not exec_crypto.data_key_configured():
        return _refuse("not_configured")
    now = _self_now()
    ehash = core.email_hash(address)
    masked = mask_email(address)
    # anti-spam: links to one address per day (all requesters), pending links per user
    if m.SelfCheck.query.filter(m.SelfCheck.email_hmac == ehash,
                                m.SelfCheck.created_at > now - timedelta(days=1)).count() \
            >= SELF_MAX_LINKS_PER_ADDRESS_DAY:
        return _refuse("address_daily_cap")
    if m.SelfCheck.query.filter(m.SelfCheck.user_id == user.id, m.SelfCheck.status == "pending",
                                m.SelfCheck.expires_at > now).count() >= SELF_MAX_PENDING:
        return _refuse("pending_cap")
    # same address checked in the last 7 days → re-send its results link (no allowance used)
    recent = _recent_check_of(ehash, now)
    if recent:
        token = core.new_token()
        recent.token_hmac = core.token_hash(token, "selfcheck")
        db.session.add(m.SelfCheck(          # counts toward the per-address daily cap only
            user_id=user.id, email_hmac=ehash, email_enc=exec_crypto.encrypt(address),
            status="cancelled", token_hmac=core.token_hash(core.new_token(), "selfcheck"),
            created_at=now, expires_at=now + timedelta(hours=SELF_CONFIRM_HOURS)))
        ok, _err = _send_self_link(recent, address, token, user.email, kind="existing")
        audit("selfcheck_resent", "user", f"user:{user.id}", None, "sent" if ok else "failed")
        db.session.commit()
        if not ok:
            return _refuse("send_failed")
        print("[email-check] results link re-sent (checked in the last 7 days)",
              file=sys.stderr, flush=True)
        return True, "results_resent", (
            f"This address was checked in the last {SELF_SAME_ADDRESS_DAYS} days "
            f"(on {recent.confirmed_at:%d %B %Y}), so we've re-sent its results link to "
            f"{masked} — check that inbox (and junk). This uses none of your allowance.")
    if self_check_quota(user)["exhausted"]:
        return _refuse("daily_limit")
    token = core.new_token()
    row = m.SelfCheck(user_id=user.id, email_hmac=ehash, email_enc=exec_crypto.encrypt(address),
                      status="pending", token_hmac=core.token_hash(token, "selfcheck"),
                      created_at=now, expires_at=now + timedelta(hours=SELF_CONFIRM_HOURS))
    db.session.add(row)
    db.session.flush()
    ok, _err = _send_self_link(row, address, token, user.email)
    if not ok:
        db.session.delete(row)
        db.session.commit()
        return _refuse("send_failed")
    audit("selfcheck_requested", "user", f"user:{user.id}", None, "ok")
    db.session.commit()
    return True, "link_sent", (f"Link sent to {masked} — check that inbox (and junk). "
                               "Nothing is checked until it's opened there and \"Run the "
                               "check\" is pressed.")


def self_check_for_token(token):
    m = _m()
    try:
        row = m.SelfCheck.query.filter_by(token_hmac=core.token_hash(token, "selfcheck")).first()
    except core.PepperMissing:
        return None
    if not row or row.status == "cancelled" or _self_now() >= row.expires_at:
        return None
    return row


def self_check_requester(row) -> str:
    from flask import current_app as _app
    u = _db().session.get(_app.config["USER_MODEL"], row.user_id)
    return mask_email(u.email) if u else "***"


def confirm_self_check(row) -> tuple:
    """The mailbox owner pressed "Run the check". (ok, message)."""
    db = _db()
    now = _self_now()
    if row.status == "pending":
        other = _recent_check_of(row.email_hmac, now)
        if other and other.id != row.id:
            row.status = "cancelled"
            db.session.commit()
            return False, (f"This address was already checked on {other.confirmed_at:%d %B %Y}. "
                           "Use the link in that results e-mail.")
        from flask import current_app as _app
        user = db.session.get(_app.config["USER_MODEL"], row.user_id)
        q = self_check_quota(user) if user else {"limit": 0, "used": 0, "days": 1}
        if q["limit"] is not None and q["used"] >= q["limit"]:
            return False, "The requester's plan limit for email checks has been reached. " \
                          "Nothing was checked."
        row.confirmed_at = now                      # counted against the plan from here
        row.expires_at = now + timedelta(days=SELF_RESULT_DAYS)
    if row.status in ("pending", "failed") and (row.attempts or 0) < SELF_MAX_ATTEMPTS:
        row.status = "queued"
        audit("selfcheck_confirmed", "user", f"user:{row.user_id}", None, "ok",
              f"notice={SELF_NOTICE_VERSION}")
        db.session.commit()
        start_self_checker(current_app._get_current_object(), row.id)
    return True, ""


def cancel_self_check(row) -> None:
    """'I didn't request this': nothing is checked; the requester is not told who."""
    db = _db()
    row.status = "cancelled"
    audit("selfcheck_not_requested", "user", f"user:{row.user_id}", None, "ok")
    db.session.commit()


def run_self_check(row_id, sleep=None) -> str:
    m, db = _m(), _db()
    claimed = (m.SelfCheck.query.filter_by(id=row_id, status="queued")
               .update({"status": "running", "started_at": _self_now(),
                        "attempts": m.SelfCheck.attempts + 1}, synchronize_session=False))
    db.session.commit()                              # claim before any network call
    if claimed != 1:
        return "skipped"
    row = db.session.get(m.SelfCheck, row_id)
    reason = ""
    try:
        if not exec_crypto.data_key_configured():
            raise RuntimeError("EXEC_DATA_KEY not set")
        email = exec_crypto.decrypt(row.email_enc)
        results, transient = exec_sources.run_all(email, _checks(), sleep)
    except Exception as e:
        results, transient = None, True
        reason = exec_sources._safe_error(e)
    db.session.expire_all()
    row = db.session.get(m.SelfCheck, row_id)
    if row is None or row.status == "cancelled":     # deleted meanwhile: store nothing
        return "skipped"
    now = _self_now()
    if transient:
        if results is not None:
            reason = "; ".join(f"{k}: {v.get('reason')}" for k, v in results["sources"].items()
                               if v.get("status") == "failed")
        row.status, row.last_error = "failed", core.redact(reason, limit=200)
        audit("selfcheck_failed", "system", f"selfcheck:{row.id}", None, "failed", row.last_error)
        db.session.commit()
        return "failed"
    tier, partial = core.assess_tier(results, now.date())
    results["checked_at"] = now.strftime("%Y-%m-%d")
    row.results_enc = exec_crypto.encrypt(_json.dumps(results))
    row.tier_enc = exec_crypto.encrypt(tier)
    row.partial, row.status, row.finished_at, row.last_error = partial, "done", now, None
    audit("selfcheck_finished", "system", f"selfcheck:{row.id}", None, "ok",
          _source_outcomes(results))
    db.session.commit()
    return "done"


def start_self_checker(app, row_id):
    """Background run (inline when EXEC_CHECK_INLINE, e.g. tests)."""
    if app.config.get("EXEC_CHECK_INLINE"):
        return run_self_check(row_id)

    def run():
        with app.app_context():
            try:
                run_self_check(row_id)
            except Exception as e:
                _console(f"self-check error: {exec_sources._safe_error(e)}")
    threading.Thread(target=run, daemon=True, name=f"exec-selfcheck-{row_id}").start()
    return None


def delete_self_check(row) -> None:
    db = _db()
    audit("selfcheck_deleted", "user", f"user:{row.user_id}", None, "ok")
    db.session.delete(row)
    db.session.commit()


def purge_self_checks(now=None) -> int:
    """Unconfirmed/cancelled links after 24 h; results after 30 days."""
    m = _m()
    now = now or _self_now()
    return m.SelfCheck.query.filter(m.SelfCheck.expires_at <= now).delete(
        synchronize_session=False)


# ══ Results PDFs: e-mailed only to the checked (verified) address ═════════════

PDF_SUBJECT = "Your SankofaEye security report (PDF)"
PDF_MAX_SENDS = 2


def pdf_send_count(ref) -> int:
    """Successful PDF e-mails for one check (ref "selfcheck:<id>" / "check:<id>"),
    counted from the audit log — no schema change."""
    m = _m()
    return m.Audit.query.filter_by(event="results_pdf_emailed", actor_ref=ref,
                                   outcome="sent").count()


def email_results_pdf(*, recipient, email_hmac, pdf, filename, ref, eng_id, results_url) -> tuple:
    """Send the PDF to `recipient` — the caller passes the checked address read from the
    stored, verified row, never a form value. (ok, message)."""
    db = _db()
    if pdf_send_count(ref) >= PDF_MAX_SENDS:
        _console(f"pdf e-mail refused: {ref} limit {PDF_MAX_SENDS} reached")
        return False, f"You've already e-mailed this report {PDF_MAX_SENDS} times."
    blockers = exec_mailer.sending_blockers()
    if blockers:
        _console(f"pdf e-mail blocked: {ref} — " + "; ".join(blockers))   # names, never values
        return False, "E-mail is not available right now."
    op = billing_flag.operator_settings()
    ctx = dict(operator=op["name"], results_url=results_url)
    msg = exec_mailer.build_message(recipient, PDF_SUBJECT,
                                    render_template("email/results_pdf.txt", **ctx),
                                    render_template("email/results_pdf.html", **ctx))
    msg.add_attachment(pdf, maintype="application", subtype="pdf", filename=filename)
    ok, err = exec_mailer.send(msg)
    _log(eng_id, "results_pdf", email_hmac, ok, err)
    audit("results_pdf_emailed", "user", ref, eng_id, "sent" if ok else "failed")
    db.session.commit()
    return (True, "We've e-mailed the PDF to the checked address.") if ok else \
        (False, "The e-mail could not be sent. Try again later.")
