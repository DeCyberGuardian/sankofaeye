"""
Executive exposure check — Phase D2: operator-managed onboarding, invitations and
consent. SMTP mocked (exec_mailer.send), DNS mocked, sender run inline.

    venv/bin/python -m pytest tests/test_exec_invitations.py
"""

import re
import smtplib
import threading
from datetime import timedelta
from unittest import mock

import pytest

import exec_service as svc
from utils import billing_flag
from utils import exec_exposure as core
from utils import exec_mailer


@pytest.fixture(autouse=True)
def _enterprise_plan(monkeypatch):
    # Company users here exercise the exec flow (plan gating: tests/test_plans.py).
    monkeypatch.setattr("utils.plans.plan_for", lambda user: "enterprise")

BASE = "https://sankofaeye.example"
DOMAIN = "bog.gov.gh"
CONTACT = f"kofi.it@{DOMAIN}"
EXECS = [f"ama.ceo@{DOMAIN}", f"yaw.cfo@{DOMAIN}", f"esi.coo@hq.{DOMAIN}"]
TOKEN_RE = re.compile(re.escape(BASE) + r"/exec/([csi])/([A-Za-z0-9_\-]+)")


# ── fixtures ──────────────────────────────────────────────────

@pytest.fixture
def m(app, db, monkeypatch):
    models = app.config["EXEC_MODELS"]
    monkeypatch.setenv("PUBLIC_BASE_URL", BASE)
    monkeypatch.setenv("SMTP_HOST", "smtp.test.invalid")
    monkeypatch.setenv("SMTP_FROM", "SankofaEye <no-reply@test.invalid>")
    monkeypatch.setenv("OPERATOR_NAME", "Test Operator Ltd")
    monkeypatch.setenv("OPERATOR_PRIVACY_CONTACT", "privacy@operator.test")
    app.config["EXEC_SEND_INLINE"] = True

    def wipe():
        for model in (models.SelfCheck, models.Check, models.WithdrawToken, models.GroupSummary,
                      models.Consent, models.EmailLog, models.AdminAlert, models.Invite,
                      models.ContactRequest, models.Contact, models.Flow, models.Member,
                      models.DomainVerification, models.RedeemAttempt, models.Audit,
                      models.Engagement):
            model.query.delete()
        db.session.commit()
    wipe()
    yield models
    wipe()
    app.config.pop("EXEC_SEND_INLINE", None)


class Outbox:
    def __init__(self):
        self.msgs, self.fail = [], None

    def send(self, msg):
        if self.fail:
            return False, self.fail
        self.msgs.append(msg)
        return True, ""

    def to(self, addr):
        return [x for x in self.msgs if x["To"] == addr]

    def invites(self):
        return [x for x in self.msgs
                if x["Subject"] == "Can we check your work email for leaked passwords?"]


def text(msg):
    return msg.get_body(preferencelist=("plain",)).get_content()


def tokens(msg, kind):
    return [t for k, t in TOKEN_RE.findall(text(msg)) if k == kind]


@pytest.fixture
def outbox(m):
    box = Outbox()
    with mock.patch.object(exec_mailer, "send", side_effect=box.send):
        yield box


def _csrf(c, token="tok-123"):
    with c.session_transaction() as s:
        s["exec_csrf"] = token
    return token


def _admin(make_user, client_for):
    return client_for(make_user("admin@test.local"))


def _create(c, domain=DOMAIN, contact=CONTACT, execs=None, max_exec=15, **extra):
    data = {"csrf_token": _csrf(c), "company_name": "Bank of Test", "primary_domain": domain,
            "max_executives": str(max_exec), "term_days": "90", "contact_name": "Kofi",
            "contact_email": contact, "executives": "\n".join(execs or EXECS)}
    data.update(extra)
    return c.post("/admin/engagements", data=data)


def _contact_token(outbox, idx=-1):
    return tokens(outbox.to(CONTACT)[idx], "c")[0]


def _confirm(client, token, action="confirm"):
    return client.post(f"/exec/c/{token}", data={"csrf_token": _csrf(client), "action": action})


def _setup_confirmed(m, outbox, make_user, client_for, execs=None, **kw):
    adm = _admin(make_user, client_for)
    assert _create(adm, execs=execs, **kw).status_code == 302
    anon = client_for(None)
    assert _confirm(anon, _contact_token(outbox)).status_code == 200
    return adm, anon


# ── domain and address rules ──────────────────────────────────

@pytest.mark.parametrize("domain,ok", [("gov.gh", False), ("com.gh", False), ("co.uk", False),
                                       ("edu.gh", False), ("bog.gov.gh", True),
                                       ("mail.bog.gov.gh", True), ("example.com.gh", True)])
def test_registrable_domain(domain, ok):
    assert core.registrable_domain_ok(domain) is ok


@pytest.mark.parametrize("host", ["gmail.com", "yahoo.co.uk", "yahoo.com.gh", "hotmail.fr",
                                  "outlook.com.gh", "outlook.com", "icloud.com", "proton.me",
                                  "protonmail.ch", "gmx.de", "aol.co.uk", "live.co.za"])
def test_freemail_matched_by_provider_name_any_suffix(host):
    assert core.is_freemail(host)


@pytest.mark.parametrize("host", ["bog.gov.gh", "mtn.com.gh", "orange.ci", "gcb.com.gh"])
def test_company_domains_not_freemail(host):
    assert not core.is_freemail(host)


def test_bare_public_suffix_engagement_rejected(m, outbox, make_user, client_for):
    adm = _admin(make_user, client_for)
    r = _create(adm, domain="gov.gh", contact="it@gov.gh", execs=["a@gov.gh"])
    assert r.status_code == 400 and "not a public suffix such as gov.gh" in r.get_data(as_text=True)
    assert m.Engagement.query.count() == 0 and not outbox.msgs
    assert _create(adm).status_code == 302                         # bog.gov.gh accepted


@pytest.mark.parametrize("field,value,needle", [
    ("contact", "kofi@gmail.com", "free-mail"),
    ("contact", "kofi@yahoo.co.uk", "free-mail"),
    ("contact", "kofi@notbog.gov.gh", "is not on bog.gov.gh"),
    ("exec", "ama@hotmail.fr", "free-mail"),
    ("exec", "ama@outlook.com.gh", "free-mail"),
    ("exec", "ama@other.gov.gh", "is not on bog.gov.gh"),
    ("exec", "ama@evilbog.gov.gh", "is not on bog.gov.gh"),
])
def test_off_domain_and_freemail_rejected(m, outbox, make_user, client_for, field, value, needle):
    adm = _admin(make_user, client_for)
    r = (_create(adm, contact=value) if field == "contact"
         else _create(adm, execs=[EXECS[0], value]))
    assert r.status_code == 400 and needle in r.get_data(as_text=True)
    assert m.Engagement.query.count() == 0 and not outbox.msgs


def test_freemail_engagement_domain_rejected(m, outbox, make_user, client_for):
    r = _create(_admin(make_user, client_for), domain="yahoo.co.uk",
                contact="a@yahoo.co.uk", execs=["b@yahoo.co.uk"])
    assert r.status_code == 400 and "free-mail provider" in r.get_data(as_text=True)


def test_dedupe_cap_and_names():
    entries, errs = core.parse_address_list(
        f"Ama Mensah <AMA@{DOMAIN}>, ama@{DOMAIN}\n yaw@{DOMAIN}; not-an-email")
    assert entries == [(f"ama@{DOMAIN}", "Ama Mensah"), (f"yaw@{DOMAIN}", "")]
    assert errs == ["Not a valid e-mail address: not-an-email"]


def test_cap_enforced(m, outbox, make_user, client_for):
    r = _create(_admin(make_user, client_for), max_exec=2)
    assert r.status_code == 400 and "only 2 more fit" in r.get_data(as_text=True)


# ── contact authorisation ─────────────────────────────────────

def test_create_sends_only_the_contact_email(m, outbox, make_user, client_for):
    _create(_admin(make_user, client_for))
    assert len(outbox.msgs) == 1 and outbox.msgs[0]["To"] == CONTACT
    body = text(outbox.msgs[0])
    assert "Bank of Test" in body and DOMAIN in body
    for e in EXECS:
        assert e in body
    assert not outbox.invites()
    assert {i.status for i in m.Invite.query} == {"pending_authorisation"}
    flow = m.Flow.query.one()
    assert flow.flow == "operator_managed" and flow.verification_method is None


def test_no_exec_email_until_contact_confirms(m, outbox, make_user, client_for):
    _create(_admin(make_user, client_for))
    anon = client_for(None)
    tok = _contact_token(outbox)
    page = anon.get(f"/exec/c/{tok}")                  # GET (or a mail scanner) changes nothing
    assert page.status_code == 200 and "Confirm and authorise" in page.get_data(as_text=True)
    assert not outbox.invites() and m.ContactRequest.query.one().used_at is None
    assert _confirm(anon, tok).status_code == 200
    assert sorted(x["To"] for x in outbox.invites()) == sorted(EXECS)
    req = m.ContactRequest.query.one()
    assert req.decision == "confirmed" and req.notice_version == core.NOTICE_VERSION
    assert req.ip_hash and len(req.ip_hash) == 64 and req.ip_hash != "127.0.0.1"
    flow = m.Flow.query.one()
    assert flow.verification_method == "contact_mailbox" and flow.verified_at
    assert core.engagement_status(m.Engagement.query.one()) == "active"
    assert tokens(outbox.to(CONTACT)[-1], "s")          # status link e-mailed to the contact


def test_contact_link_single_use_and_expiring(m, outbox, make_user, client_for):
    _create(_admin(make_user, client_for))
    anon = client_for(None)
    tok = _contact_token(outbox)
    later = core.utcnow() + timedelta(days=7, minutes=1)
    with mock.patch.object(core, "utcnow", return_value=later):
        assert anon.get(f"/exec/c/{tok}").status_code == 404
        assert _confirm(anon, tok).status_code == 404
    assert not outbox.invites()
    assert _confirm(anon, tok).status_code == 200
    second = _confirm(anon, tok)
    assert second.status_code == 404 and "not valid" in second.get_data(as_text=True)
    unknown = anon.get("/exec/c/not-a-real-token")
    assert unknown.status_code == 404 and unknown.get_data() == second.get_data()


def test_this_is_wrong_cancels_and_sends_nothing(m, outbox, make_user, client_for):
    adm = _admin(make_user, client_for)
    _create(adm)
    anon = client_for(None)
    assert _confirm(anon, _contact_token(outbox), "reject").status_code == 200
    eng = m.Engagement.query.one()
    assert eng.revoked_at and eng.revoked_by == "contact"
    assert core.engagement_status(eng) == "revoked"
    assert {i.status for i in m.Invite.query} == {"cancelled"}
    assert not outbox.invites()
    assert m.Audit.query.filter_by(event="contact_rejected").count() == 1
    assert m.AdminAlert.query.filter_by(kind="contact_rejected", acknowledged_at=None).count() == 1
    assert outbox.to("admin@test.local")                    # admin e-mail alert
    banner = adm.get("/admin/engagements").get_data(as_text=True)
    assert "This is wrong" in banner and "Acknowledge" in banner
    # even a mail-scanner GET afterwards is invalid; and nothing can be sent later
    assert anon.get(f"/exec/c/{_contact_token(outbox)}").status_code == 404
    svc.send_queued(eng.id)
    assert not outbox.invites()


def test_add_executives_after_confirm_needs_fresh_confirmation(m, outbox, make_user, client_for):
    adm, anon = _setup_confirmed(m, outbox, make_user, client_for)
    n_before = len(outbox.invites())
    eng = m.Engagement.query.one()
    adm.post(f"/admin/engagements/{eng.id}/add",
             data={"csrf_token": _csrf(adm), "executives": f"new.exec@{DOMAIN}"})
    assert len(outbox.invites()) == n_before                 # not sent yet
    new_req_tok = _contact_token(outbox)
    assert f"new.exec@{DOMAIN}" in text(outbox.to(CONTACT)[-1])
    _confirm(anon, new_req_tok)
    assert len(outbox.invites()) == n_before + 1
    assert outbox.invites()[-1]["To"] == f"new.exec@{DOMAIN}"


def test_add_executives_before_confirm_joins_pending_batch(m, outbox, make_user, client_for):
    adm = _admin(make_user, client_for)
    _create(adm)
    eng = m.Engagement.query.one()
    adm.post(f"/admin/engagements/{eng.id}/add",
             data={"csrf_token": _csrf(adm), "executives": f"late@{DOMAIN}"})
    assert m.ContactRequest.query.count() == 1
    old = _contact_token(outbox, 0)
    assert _confirm(client_for(None), old).status_code == 404       # superseded
    _confirm(client_for(None), _contact_token(outbox))
    assert len(outbox.invites()) == len(EXECS) + 1


def test_contact_resend_once_invalidates_old_link(m, outbox, make_user, client_for):
    adm = _admin(make_user, client_for)
    _create(adm)
    eng = m.Engagement.query.one()
    first = _contact_token(outbox)
    adm.post(f"/admin/engagements/{eng.id}/resend-contact", data={"csrf_token": _csrf(adm)})
    assert len(outbox.to(CONTACT)) == 2
    second = _contact_token(outbox)
    assert first != second
    anon = client_for(None)
    assert anon.get(f"/exec/c/{first}").status_code == 404
    r = adm.post(f"/admin/engagements/{eng.id}/resend-contact", data={"csrf_token": _csrf(adm)},
                 follow_redirects=True)
    assert "already been resent once" in r.get_data(as_text=True)
    assert len(outbox.to(CONTACT)) == 2
    assert _confirm(anon, second).status_code == 200


def test_executive_resend_once_in_bulk(m, outbox, make_user, client_for):
    adm, anon = _setup_confirmed(m, outbox, make_user, client_for)
    eng = m.Engagement.query.one()
    # one executive responds
    tok = tokens(outbox.invites()[0], "i")[0]
    anon.post(f"/exec/i/{tok}", data={"csrf_token": _csrf(anon), "decision": "no"})
    n = len(outbox.invites())
    adm.post(f"/admin/engagements/{eng.id}/resend-invites", data={"csrf_token": _csrf(adm)})
    assert len(outbox.invites()) == n + len(EXECS) - 1        # only non-responders
    adm.post(f"/admin/engagements/{eng.id}/resend-invites", data={"csrf_token": _csrf(adm)})
    assert len(outbox.invites()) == n + len(EXECS) - 1        # once only


# ── SMTP failure, rate limit, restart safety ──────────────────

def test_smtp_failure_marks_nothing_sent_and_retry_works(m, outbox, make_user, client_for):
    adm = _admin(make_user, client_for)
    outbox.fail = "SMTP error (ConnectionRefusedError)"
    _create(adm)
    req = m.ContactRequest.query.one()
    assert req.sent_at is None and req.token_hmac is None and "SMTP error" in req.send_error
    eng = m.Engagement.query.one()
    page = adm.get("/admin/engagements").get_data(as_text=True)
    assert "contact e-mail failed" in page and "Retry contact e-mail" in page
    outbox.fail = None
    adm.post(f"/admin/engagements/{eng.id}/retry-contact", data={"csrf_token": _csrf(adm)})
    assert m.ContactRequest.query.one().sent_at is not None
    assert not m.Contact.query.one().resent                  # retry is not the resend
    anon = client_for(None)
    outbox.fail = "SMTP error (timeout)"
    _confirm(anon, _contact_token(outbox))
    assert {i.status for i in m.Invite.query} == {"send_failed"}
    assert not outbox.invites() and all(i.sent_at is None for i in m.Invite.query)
    outbox.fail = None
    adm.post(f"/admin/engagements/{eng.id}/retry-failed", data={"csrf_token": _csrf(adm)})
    assert {i.status for i in m.Invite.query} == {"sent"}
    assert len(outbox.invites()) == len(EXECS)


class FakeClock:
    def __init__(self, start):
        self.t = start
        self.sleeps = []

    def now(self):
        return self.t

    def sleep(self, s):
        self.sleeps.append(s)
        self.t += timedelta(seconds=s)


def test_rate_limit_20_per_minute(m, outbox, make_user, client_for):
    execs = [f"exec{i:02d}@{DOMAIN}" for i in range(25)]
    adm = _admin(make_user, client_for)
    _create(adm, execs=execs, max_exec=30)
    clock = FakeClock(core.utcnow() + timedelta(hours=1))
    stamps = []
    orig = outbox.send

    def timed(msg):
        stamps.append(clock.now())
        return orig(msg)
    with mock.patch.object(core, "utcnow", side_effect=clock.now), \
         mock.patch.object(svc.time, "sleep", side_effect=clock.sleep), \
         mock.patch.object(exec_mailer, "send", side_effect=timed):
        tok = _contact_token(outbox)
        _confirm(client_for(None), tok)
    assert len(outbox.invites()) == 25
    assert clock.sleeps, "never waited for the rate limit"
    for t in stamps:
        in_window = [s for s in stamps if t - timedelta(seconds=60) < s <= t]
        assert len(in_window) <= 20


def test_restart_resumes_queued_and_never_auto_resends_stuck(app, m, outbox, make_user,
                                                             client_for):
    adm, anon = _setup_confirmed(m, outbox, make_user, client_for)
    eng = m.Engagement.query.one()
    inv = m.Invite.query.order_by(m.Invite.id).all()
    now = core.utcnow()
    inv[0].status, inv[0].sending_started_at = "sending", now - timedelta(minutes=11)
    inv[1].status, inv[1].sending_started_at = "sending", now - timedelta(minutes=2)
    inv[2].status = "queued"
    m.Invite.query.session.commit()
    outbox.msgs.clear()
    started = svc.resume_on_start(app)                 # what app start does
    assert started == [eng.id]
    states = {i.id: i.status for i in m.Invite.query}
    assert states[inv[0].id] == "send_failed"           # stuck > 10 min: for the admin
    assert states[inv[1].id] == "sending"               # recent: left alone
    assert states[inv[2].id] == "sent"                  # queued: resumed
    from utils import exec_crypto
    queued_addr = exec_crypto.decrypt(m.Invite.query.get(inv[2].id).email_enc)
    assert [x["To"] for x in outbox.invites()] == [queued_addr]   # nothing auto-resent
    assert "interrupted" in m.Invite.query.get(inv[0].id).last_error


def test_send_queued_button_and_claim_prevents_double_send(m, outbox, make_user, client_for):
    adm, anon = _setup_confirmed(m, outbox, make_user, client_for)
    eng = m.Engagement.query.one()
    inv = m.Invite.query.order_by(m.Invite.id).first()
    inv.status = "queued"
    m.Invite.query.session.commit()
    # another process has already claimed it
    other = m.Invite.query.filter_by(id=inv.id).first()
    other.status, other.sending_started_at = "sending", core.utcnow()
    m.Invite.query.session.commit()
    outbox.msgs.clear()
    svc.send_queued(eng.id)
    assert not outbox.msgs                              # already claimed: not sent twice
    other.status = "queued"
    m.Invite.query.session.commit()
    adm.post(f"/admin/engagements/{eng.id}/send-queued", data={"csrf_token": _csrf(adm)})
    assert len(outbox.invites()) == 1
    svc.send_queued(eng.id)
    assert len(outbox.invites()) == 1                   # sent exactly once


# ── background sender: real threaded path, failures surfaced ──

SHARE_LINE = "Share my risk level (not the details)"


def _join_senders(timeout=15):
    for t in threading.enumerate():
        if t.name.startswith("exec-sender"):
            t.join(timeout)
            assert not t.is_alive(), "sender thread did not finish"


def _assert_fresh_link_opens(m, outbox, client_for, old_hmac=None):
    tok = tokens(outbox.invites()[-1], "i")[0]
    inv = m.Invite.query.one()
    assert inv.token_hmac == core.token_hash(tok, "invite") and inv.token_hmac != old_hmac
    assert inv.token_expires_at > core.utcnow()
    r = client_for(None).get(f"/exec/i/{tok}")
    assert r.status_code == 200 and SHARE_LINE in r.get_data(as_text=True)


def test_threaded_sender_real_path_reaches_sent(app, db, m, outbox, make_user, client_for):
    app.config.pop("EXEC_SEND_INLINE", None)            # the real background thread
    adm = _admin(make_user, client_for)
    assert _create(adm, execs=[EXECS[0]]).status_code == 302
    assert _confirm(client_for(None), _contact_token(outbox)).status_code == 200
    _join_senders()
    db.session.expire_all()
    assert [i.status for i in m.Invite.query] == ["sent"]
    assert [x["To"] for x in outbox.invites()] == [EXECS[0]]
    _assert_fresh_link_opens(m, outbox, client_for)


def test_threaded_sender_exception_logged_redacted_and_retry_gets_fresh_token(
        app, db, m, outbox, make_user, client_for, capfd, monkeypatch):
    app.config.pop("EXEC_SEND_INLINE", None)
    monkeypatch.setenv("SMTP_PASSWORD", "hunter2-secret-pw")
    fake_token = "AbCdEfGhIjKlMnOpQrStUvWxYz012345"
    real = outbox.send

    def boom(msg):
        if msg["Subject"] == svc.INVITE_SUBJECT:
            raise ValueError(f"bad header for {msg['To']} near {fake_token} pw=hunter2-secret-pw")
        return real(msg)
    adm = _admin(make_user, client_for)
    _create(adm, execs=[EXECS[0]])
    with mock.patch.object(exec_mailer, "send", side_effect=boom):
        _confirm(client_for(None), _contact_token(outbox))
        _join_senders()
    db.session.expire_all()
    inv = m.Invite.query.one()
    assert inv.status == "send_failed"                  # never left in "sending"
    assert inv.sent_at is None and inv.token_hmac is None and not outbox.invites()
    assert inv.last_error.startswith("ValueError: bad header for")
    err = capfd.readouterr().err
    assert "send failed" in err and "ValueError: bad header for" in err
    assert f"invite={inv.id}" in err
    for secret in (EXECS[0], fake_token, "hunter2-secret-pw"):
        assert secret not in err and secret not in inv.last_error
    # Retry: a fresh token is issued and the e-mailed link opens the consent page
    adm.post(f"/admin/engagements/{inv.engagement_id}/retry-failed",
             data={"csrf_token": _csrf(adm)})
    _join_senders()
    db.session.expire_all()
    assert m.Invite.query.one().status == "sent" and len(outbox.invites()) == 1
    _assert_fresh_link_opens(m, outbox, client_for)


def test_smtp_failure_is_printed_to_console(m, outbox, make_user, client_for, capfd):
    adm = _admin(make_user, client_for)
    outbox.fail = "SMTPServerDisconnected: Connection unexpectedly closed"
    _create(adm)
    err = capfd.readouterr().err
    assert "send failed: engagement=" in err and "kind=contact" in err
    assert "SMTPServerDisconnected: Connection unexpectedly closed" in err
    assert CONTACT not in err


def test_mailer_send_never_raises_and_redacts(monkeypatch):
    monkeypatch.setenv("SMTP_HOST", "smtp.test.invalid")
    monkeypatch.setenv("SMTP_FROM", "no-reply@test.invalid")
    monkeypatch.setenv("SMTP_USER", "mailer")
    monkeypatch.setenv("SMTP_PASSWORD", "pw-SECRET-123")
    addr = EXECS[0]
    msg = exec_mailer.build_message(addr, "s", "t")

    def refused(*a, **k):
        raise smtplib.SMTPRecipientsRefused({addr: (550, b"no such user " + addr.encode())})

    def odd(*a, **k):
        raise RuntimeError("login with pw-SECRET-123 rejected")
    with mock.patch.object(exec_mailer.smtplib, "SMTP", side_effect=refused):
        ok, err = exec_mailer.send(msg)
    assert not ok and err.startswith("SMTPRecipientsRefused:")
    assert addr not in err and "<address>" in err
    with mock.patch.object(exec_mailer.smtplib, "SMTP", side_effect=odd):
        ok, err = exec_mailer.send(msg)
    assert not ok and err.startswith("RuntimeError: login with")
    assert "pw-SECRET-123" not in err


def test_retry_failed_releases_stuck_sending_only_after_limit(db, m, outbox, make_user,
                                                              client_for):
    adm, anon = _setup_confirmed(m, outbox, make_user, client_for, execs=[EXECS[0]])
    inv = m.Invite.query.one()
    old_hmac = inv.token_hmac
    inv.status, inv.sending_started_at = "sending", core.utcnow() - timedelta(minutes=2)
    db.session.commit()
    outbox.msgs.clear()
    r = adm.post(f"/admin/engagements/{inv.engagement_id}/retry-failed",
                 data={"csrf_token": _csrf(adm)}, follow_redirects=True)
    assert "1 still sending" in r.get_data(as_text=True)
    db.session.expire_all()
    assert m.Invite.query.one().status == "sending" and not outbox.msgs   # may be in flight
    inv = m.Invite.query.one()
    inv.sending_started_at = core.utcnow() - timedelta(minutes=11)
    db.session.commit()
    adm.post(f"/admin/engagements/{inv.engagement_id}/retry-failed",
             data={"csrf_token": _csrf(adm)})
    db.session.expire_all()
    assert m.Invite.query.one().status == "sent" and len(outbox.invites()) == 1
    _assert_fresh_link_opens(m, outbox, client_for, old_hmac)


# ── PUBLIC_BASE_URL and token pages ───────────────────────────

def test_public_base_url_required_and_host_header_ignored(m, outbox, make_user, client_for,
                                                          monkeypatch):
    adm = _admin(make_user, client_for)
    monkeypatch.delenv("PUBLIC_BASE_URL")
    r = _create(adm)
    assert r.status_code == 400 and "PUBLIC_BASE_URL is not set" in r.get_data(as_text=True)
    assert not outbox.msgs and m.Engagement.query.count() == 0
    monkeypatch.setenv("PUBLIC_BASE_URL", BASE)
    assert _create(adm).status_code == 302
    body = text(outbox.msgs[0])
    assert BASE + "/exec/c/" in body
    for url in re.findall(r"https?://\S+", body):
        assert "@" not in url and url.startswith(BASE)      # token only, never an address
    # Inside a request whose Host header is spoofed, links still come from PUBLIC_BASE_URL
    from flask import current_app, request
    with current_app.test_request_context("/admin/engagements",
                                          base_url="http://evil.example"):
        assert request.host == "evil.example"
        assert exec_mailer.link("/exec/c/x") == BASE + "/exec/c/x"


def test_token_pages_headers_and_no_third_party_assets(m, outbox, make_user, client_for):
    adm, _ = _setup_confirmed(m, outbox, make_user, client_for)
    anon = client_for(None)
    s_tok = tokens(outbox.to(CONTACT)[-1], "s")[0]
    i_tok = tokens(outbox.invites()[0], "i")[0]
    _create(adm, domain="example.com.gh",
            contact="it@example.com.gh", execs=["boss@example.com.gh"])
    c_tok = _contact_token_for(outbox, "it@example.com.gh")
    for url in (f"/exec/c/{c_tok}", f"/exec/s/{s_tok}", f"/exec/i/{i_tok}", "/exec/privacy",
                "/exec/i/bogus-token"):
        r = anon.get(url)
        assert r.headers["Referrer-Policy"] == "no-referrer", url
        assert "noindex" in r.headers["X-Robots-Tag"], url
        assert r.headers["Cache-Control"] == "no-store", url
        html = r.get_data(as_text=True)
        assert not re.search(r"""(src|href)\s*=\s*["']https?://""", html), url
        assert "<script" not in html.lower(), url


def _contact_token_for(outbox, addr):
    return tokens(outbox.to(addr)[-1], "c")[0]


def test_status_page_counts_only(m, outbox, make_user, client_for):
    _setup_confirmed(m, outbox, make_user, client_for)
    anon = client_for(None)
    html = anon.get(f"/exec/s/{tokens(outbox.to(CONTACT)[-1], 's')[0]}").get_data(as_text=True)
    assert "invited" in html and "not completed" in html
    for e in EXECS:
        assert e not in html


# ── consent page ──────────────────────────────────────────────

def test_consent_get_records_nothing_and_checkbox_unticked(m, outbox, make_user, client_for):
    _setup_confirmed(m, outbox, make_user, client_for)
    anon = client_for(None)
    tok = tokens(outbox.invites()[0], "i")[0]
    html = anon.get(f"/exec/i/{tok}?choice=no").get_data(as_text=True)
    assert "Yes, check my email" in html and "No thanks" in html
    box = re.search(r'<input type="checkbox" name="share"[^>]*>', html).group(0)
    assert "checked" not in box
    assert "Share my risk level (not the details) with Bank of Test" in html
    assert m.Consent.query.count() == 0


def test_decline_never_triggers_check_and_looks_like_no_reply(m, outbox, make_user, client_for):
    _setup_confirmed(m, outbox, make_user, client_for)
    anon = client_for(None)
    eng = m.Engagement.query.one()
    before = svc.counts(eng.id)
    tok = tokens(outbox.invites()[0], "i")[0]
    with mock.patch.object(svc, "on_consent") as hook:
        r = anon.post(f"/exec/i/{tok}", data={"csrf_token": _csrf(anon), "decision": "no",
                                               "share": "1"})
    assert r.status_code == 200 and not hook.called
    c = m.Consent.query.one()
    assert c.decision == "declined" and c.share_tier is False
    after = svc.counts(eng.id)
    assert {k: after[k] for k in ("invited", "completed", "not_completed")} == \
           {k: before[k] for k in ("invited", "completed", "not_completed")}
    assert anon.post(f"/exec/i/{tok}", data={"csrf_token": _csrf(anon),
                                             "decision": "yes"}).status_code == 404


def test_consent_records_time_version_iphash_and_share(m, outbox, make_user, client_for):
    _setup_confirmed(m, outbox, make_user, client_for)
    anon = client_for(None)
    tok = tokens(outbox.invites()[1], "i")[0]
    with mock.patch.object(svc, "on_consent") as hook:
        anon.post(f"/exec/i/{tok}", data={"csrf_token": _csrf(anon), "decision": "yes",
                                          "share": "1"})
    assert hook.called
    c = m.Consent.query.one()
    assert c.decision == "consented" and c.share_tier is True
    assert c.notice_version == core.NOTICE_VERSION and c.decided_at
    assert c.ip_hash and len(c.ip_hash) == 64 and "127.0.0.1" not in c.ip_hash
    # D3: "completed" means the check finished; consent alone doesn't count
    assert svc.counts(m.Engagement.query.one().id)["completed"] == 0


def test_consent_requires_csrf(m, outbox, make_user, client_for):
    _setup_confirmed(m, outbox, make_user, client_for)
    tok = tokens(outbox.invites()[0], "i")[0]
    assert client_for(None).post(f"/exec/i/{tok}", data={"decision": "yes"}).status_code == 400
    assert m.Consent.query.count() == 0


# ── operator env override, global pause, managed code ─────────

def test_operator_env_overrides_config(monkeypatch):
    with mock.patch.object(billing_flag, "_yaml",
                           return_value={"operator": {"name": "Config Co",
                                                      "privacy_contact": "c@config"}}):
        monkeypatch.setenv("OPERATOR_NAME", "Env Co")
        monkeypatch.setenv("OPERATOR_PRIVACY_CONTACT", "e@env")
        pick = lambda: {k: billing_flag.operator_settings()[k]       # noqa: E731
                        for k in ("name", "privacy_contact")}
        assert pick() == {"name": "Env Co", "privacy_contact": "e@env"}
        monkeypatch.setenv("OPERATOR_NAME", "  ")
        monkeypatch.delenv("OPERATOR_PRIVACY_CONTACT")
        assert pick() == {"name": "Config Co", "privacy_contact": "c@config"}


def test_global_code_entry_pause(m, outbox, make_user, client_for):
    users = [make_user(f"u{i}@test.local") for i in range(6)]
    now = core.utcnow()
    for i in range(51):
        m.RedeemAttempt.query.session.add(m.RedeemAttempt(
            user_id=users[i % 6].id, ip_hash=f"{i:064d}", success=False,
            created_at=now - timedelta(minutes=5)))
    m.RedeemAttempt.query.session.commit()
    c = client_for(make_user("fresh@test.local"))
    r = c.post("/exec/redeem", data={"csrf_token": _csrf(c), "code": "SKE-AAAA-BBBB"})
    assert r.status_code == 429 and "temporarily paused" in r.get_data(as_text=True)
    assert m.Audit.query.filter_by(event="code_entry_paused").count() == 1
    assert "Code entry is paused for everyone" in \
        _admin(make_user, client_for).get("/admin/engagements").get_data(as_text=True)
    with mock.patch.object(core, "utcnow", return_value=now + timedelta(minutes=61)):
        r = c.post("/exec/redeem", data={"csrf_token": _csrf(c), "code": "SKE-AAAA-BBBB"})
        assert r.status_code == 400


def test_managed_engagement_code_never_redeemable(m, outbox, make_user, client_for):
    with mock.patch.object(core, "generate_code", return_value="SKE-ABCD-2345"):
        _create(_admin(make_user, client_for))
    c = client_for(make_user("co@test.local"))
    r = c.post("/exec/redeem", data={"csrf_token": _csrf(c), "code": "SKE-ABCD-2345"})
    assert r.status_code == 400 and m.Member.query.count() == 0


# ── self-service route: DNS re-check before each batch ────────

def test_self_service_batch_requires_dns_recheck(m, outbox, make_user, client_for):
    adm = _admin(make_user, client_for)
    r = adm.post("/admin/engagements", data={
        "csrf_token": _csrf(adm), "company_name": "SelfCo", "primary_domain": DOMAIN,
        "max_executives": "5", "term_days": "90", "mode": "self_service"})
    code = re.search(r"SKE-[A-Z2-9]{4}-[A-Z2-9]{4}", r.get_data(as_text=True)).group(0)
    co = client_for(make_user("co@test.local"))
    co.post("/exec/redeem", data={"csrf_token": _csrf(co), "code": code})
    co.get("/exec/engagement")
    v = m.DomainVerification.query.one()
    good = mock.patch.object(core, "_txt_values", return_value=[f"sankofaeye-verify={v.token}"])
    with good:
        co.post("/exec/engagement/verify", data={"csrf_token": _csrf(co)})
    assert m.Flow.query.one().verification_method == "dns_txt"
    with mock.patch.object(core, "_txt_values", return_value=[]):
        r = co.post("/exec/engagement/invites", data={"csrf_token": _csrf(co),
                                                      "executives": EXECS[0]},
                    follow_redirects=True)
    assert "could not be found just now" in r.get_data(as_text=True)
    assert m.Invite.query.count() == 0 and not outbox.invites()
    with good:
        co.post("/exec/engagement/invites", data={"csrf_token": _csrf(co),
                                                  "executives": "\n".join(EXECS)})
    assert sorted(x["To"] for x in outbox.invites()) == sorted(EXECS)
    page = co.get("/exec/engagement").get_data(as_text=True)
    assert "<b>3</b> invited" in page
    for e in EXECS:
        assert e not in page                           # company never sees who


# ── nothing personal in the logs ──────────────────────────────

def test_logs_hold_only_hashes(m, outbox, make_user, client_for):
    _setup_confirmed(m, outbox, make_user, client_for)
    anon = client_for(None)
    tok = tokens(outbox.invites()[0], "i")[0]
    anon.post(f"/exec/i/{tok}", data={"csrf_token": _csrf(anon), "decision": "yes"})
    secrets_ = EXECS + [CONTACT, "Kofi", tok, _contact_token(outbox, 0)]
    for a in m.Audit.query.all():
        blob = " ".join(str(x) for x in (a.actor_ref, a.event, a.outcome, a.detail))
        for s in secrets_:
            assert s not in blob
    for log in m.EmailLog.query.all():
        blob = " ".join(str(x) for x in (log.recipient_hmac, log.kind, log.status, log.error))
        for s in secrets_:
            assert s not in blob
    for inv in m.Invite.query.all():
        assert inv.email_enc and EXECS[0] not in inv.email_enc     # encrypted at rest
