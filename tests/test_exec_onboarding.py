"""
Executive exposure check — Phase D1: engagement codes and company onboarding.
No real DNS; operator settings patched.

    venv/bin/python -m pytest tests/test_exec_onboarding.py
"""

import os
import re
import subprocess
import sys
from datetime import timedelta
from unittest import mock

import pytest
import yaml

from utils import billing_flag
from utils import exec_exposure as core


@pytest.fixture(autouse=True)
def _enterprise_plan(monkeypatch):
    # Company users here exercise the exec flow, so they're on a plan that includes
    # exec_email_check. Plan gating itself is covered by tests/test_plans.py.
    monkeypatch.setattr("utils.plans.plan_for", lambda user: "enterprise")

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CODE_RE = re.compile(r"SKE-[A-Z2-9]{4}-[A-Z2-9]{4}")
OPERATOR = {"name": "Example Operator Ltd", "privacy_contact": "privacy@operator.example"}
DOMAIN = "example.com.gh"


@pytest.fixture
def m(app, db):
    models = app.config["EXEC_MODELS"]

    def wipe():
        for model in (models.SelfCheck, models.Check, models.WithdrawToken, models.GroupSummary,
                      models.Consent, models.EmailLog, models.AdminAlert, models.Invite,
                      models.ContactRequest, models.Contact, models.Flow,
                      models.Member, models.DomainVerification, models.RedeemAttempt,
                      models.Audit, models.Engagement):
            model.query.delete()
        db.session.commit()
    wipe()
    yield models
    wipe()


@pytest.fixture(autouse=True)
def operator_ready():
    with mock.patch.object(billing_flag, "operator_settings", return_value=dict(OPERATOR)):
        yield


def _csrf(c, token="tok-123"):
    with c.session_transaction() as s:
        s["exec_csrf"] = token
    return token


def _admin(make_user, client_for):
    return client_for(make_user("admin@test.local"))


def _create(c, name="Acme Bank", domain=DOMAIN, max_exec=5, term=90):
    tok = _csrf(c)
    return c.post("/admin/engagements", data={
        "csrf_token": tok, "company_name": name, "primary_domain": domain,
        "max_executives": str(max_exec), "term_days": str(term),
        "mode": "self_service"})            # D1 = the self-service code route


def _new_code(make_user, client_for, **kw):
    r = _create(_admin(make_user, client_for), **kw)
    assert r.status_code == 200
    found = CODE_RE.findall(r.get_data(as_text=True))
    assert found, "code not shown"
    return found[0]


def _redeem(c, code):
    tok = _csrf(c)
    return c.post("/exec/redeem", data={"csrf_token": tok, "code": code})


# ── master switch ─────────────────────────────────────────────

def test_switch_defaults_off_and_off_registers_no_routes(tmp_path):
    assert yaml.safe_load(open(os.path.join(REPO, "config.yaml")))["exec_exposure_enabled"] is False
    env = dict(os.environ)
    env.update({"DATABASE_URL": "sqlite:///" + str(tmp_path / "off.db"),
                "EXEC_EXPOSURE_ENABLED": "", "PYTHONWARNINGS": "ignore"})
    code = ("import app\n"
            "rules=[r.rule for r in app.app.url_map.iter_rules()]\n"
            "print('EXEC_ROUTES', [r for r in rules if r.startswith('/exec') "
            "or r.startswith('/admin/engagements')])\n"
            "print('FLAG', app.app.config['EXEC_EXPOSURE_ENABLED'])")
    r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True,
                       cwd=os.path.join(REPO, "sankofaeye_web"), env=env, timeout=60)
    assert r.returncode == 0, r.stderr
    assert "EXEC_ROUTES []" in r.stdout and "FLAG False" in r.stdout


# ── operator: create / list / revoke ──────────────────────────

def test_create_shows_code_once_and_stores_only_hash(m, make_user, client_for):
    c = _admin(make_user, client_for)
    r = _create(c)
    html = r.get_data(as_text=True)
    code = CODE_RE.findall(html)[0]
    eng = m.Engagement.query.one()
    assert eng.code_hmac == core.code_hash(code) and eng.code_hmac != code
    assert eng.code_last4 == code[-4:]
    row_text = " ".join(str(getattr(eng, col.name)) for col in eng.__table__.columns)
    assert code not in row_text and code.replace("-", "") not in row_text
    # term + 14-day unused expiry
    assert (eng.code_expires_at - eng.created_at) == timedelta(days=14)
    assert (eng.ends_at - eng.created_at) == timedelta(days=90)
    # Listing afterwards never shows the code again
    again = c.get("/admin/engagements").get_data(as_text=True)
    assert code not in again and f"…{code[-4:]}" in again
    assert "awaiting redemption" in again
    a = m.Audit.query.filter_by(event="engagement_created").one()
    assert a.actor_type == "operator" and code not in (a.detail or "")


def test_admin_pages_forbidden_for_non_admin(make_user, client_for):
    c = client_for(make_user("user@test.local"))
    assert c.get("/admin/engagements").status_code == 403
    assert c.post("/admin/engagements/1/revoke").status_code == 403


def test_csrf_required(m, make_user, client_for):
    c = _admin(make_user, client_for)
    r = c.post("/admin/engagements", data={"company_name": "X", "primary_domain": DOMAIN})
    assert r.status_code == 400 and m.Engagement.query.count() == 0


def test_create_validation_and_one_open_per_domain(m, make_user, client_for):
    c = _admin(make_user, client_for)
    assert "valid primary domain" in _create(c, domain="not a domain").get_data(as_text=True)
    assert "Max executives" in _create(c, max_exec=0).get_data(as_text=True)
    assert "Term must be" in _create(c, term=999).get_data(as_text=True)
    assert m.Engagement.query.count() == 0
    _create(c)
    r = _create(c, domain="https://www." + DOMAIN + "/")      # same domain, normalised
    assert "already has an open engagement" in r.get_data(as_text=True)
    assert m.Engagement.query.count() == 1


def test_short_term_caps_code_expiry(m, make_user, client_for):
    _create(_admin(make_user, client_for), term=5)
    eng = m.Engagement.query.one()
    assert eng.code_expires_at == eng.ends_at


def test_create_blocked_without_pepper(m, make_user, client_for, monkeypatch):
    monkeypatch.delenv("EXEC_HMAC_PEPPER")
    r = _create(_admin(make_user, client_for))
    assert "EXEC_HMAC_PEPPER is not set" in r.get_data(as_text=True)
    assert m.Engagement.query.count() == 0 and not CODE_RE.findall(r.get_data(as_text=True))


def test_revoke(m, make_user, client_for):
    c = _admin(make_user, client_for)
    code = CODE_RE.findall(_create(c).get_data(as_text=True))[0]
    eng = m.Engagement.query.one()
    c.post(f"/admin/engagements/{eng.id}/revoke", data={"csrf_token": _csrf(c)})
    assert core.engagement_status(m.Engagement.query.one()) == "revoked"
    assert m.Audit.query.filter_by(event="engagement_revoked").count() == 1
    u = client_for(make_user("co@test.local"))
    assert _redeem(u, code).status_code == 400


# ── company: redeem ───────────────────────────────────────────

def test_redeem_links_account_and_code_is_single_use(m, make_user, client_for):
    code = _new_code(make_user, client_for)
    user = make_user("co@test.local")
    c = client_for(user)
    r = _redeem(c, "  " + code.lower().replace("-", " ") + " ")      # normalised input
    assert r.status_code == 302 and r.location.endswith("/exec/engagement")
    mem = m.Member.query.one()
    assert mem.user_id == user.id
    assert core.engagement_status(m.Engagement.query.one()) == "active"
    assert m.Audit.query.filter_by(event="code_redeemed").count() == 1
    other = client_for(make_user("other@test.local"))
    assert _redeem(other, code).status_code == 400                    # already used
    assert m.Member.query.count() == 1


def test_failed_redeem_message_is_generic(m, make_user, client_for):
    code = _new_code(make_user, client_for)
    eng = m.Engagement.query.one()
    eng.revoked_at = core.utcnow()
    m.Engagement.query.session.commit()
    c = client_for(make_user("co@test.local"))
    a = _redeem(c, code).get_data(as_text=True)
    b = _redeem(c, "SKE-AAAA-BBBB").get_data(as_text=True)
    msg = "That code is not valid"
    assert msg in a and msg in b
    assert "revoked" not in a.lower() and "expired" not in a.lower()


def test_code_expires_after_14_days_unused(m, make_user, client_for):
    code = _new_code(make_user, client_for)
    later = core.utcnow() + timedelta(days=14, minutes=1)
    with mock.patch.object(core, "utcnow", return_value=later):
        assert _redeem(client_for(make_user("co@test.local")), code).status_code == 400
        assert core.engagement_status(m.Engagement.query.one()) == "code_expired"


def test_lockout_after_5_failures_even_with_right_code(m, make_user, client_for):
    code = _new_code(make_user, client_for)
    c = client_for(make_user("co@test.local"))
    for _ in range(5):
        assert _redeem(c, "SKE-AAAA-BBBB").status_code == 400
    r = _redeem(c, code)
    assert r.status_code == 429 and "locked for 24 hours" in r.get_data(as_text=True)
    assert m.Member.query.count() == 0
    assert m.Audit.query.filter_by(event="code_redeem_blocked", outcome="locked").count() == 1
    # after 24 h the lock lifts
    with mock.patch.object(core, "utcnow", return_value=core.utcnow() + timedelta(hours=25)):
        assert _redeem(c, code).status_code == 302


def test_lockout_applies_per_ip_across_accounts(m, make_user, client_for):
    code = _new_code(make_user, client_for)
    a = client_for(make_user("a@test.local"))
    for _ in range(5):
        _redeem(a, "SKE-AAAA-BBBB")
    b = client_for(make_user("b@test.local"))          # same test-client IP
    assert _redeem(b, code).status_code == 429


def test_lockout_state_rate_limit_unit():
    now = core.utcnow()
    recent_ok = [(now - timedelta(minutes=i), True) for i in range(10)]
    assert core.lockout_state(recent_ok, [], now) == "rate_limited"
    old_fails = [(now - timedelta(hours=30), False)] * 9
    assert core.lockout_state(old_fails, [], now) == ""


def test_company_flow_blocked_without_operator(m, make_user, client_for):
    with mock.patch.object(billing_flag, "operator_settings",
                           return_value={"name": "", "privacy_contact": "x@y"}):
        c = client_for(make_user("co@test.local"))
        r = c.get("/exec/redeem")
        assert r.status_code == 503
        assert "operator of this service and its privacy contact" in r.get_data(as_text=True)
        assert c.get("/exec/engagement").status_code == 503
        adm = _admin(make_user, client_for).get("/admin/engagements")
        assert adm.status_code == 200 and "operator.name" in adm.get_data(as_text=True)


# ── domain verification ───────────────────────────────────────

def _linked(make_user, client_for):
    code = _new_code(make_user, client_for)
    c = client_for(make_user("co@test.local"))
    _redeem(c, code)
    return c


def test_engagement_page_shows_txt_record(m, make_user, client_for):
    c = _linked(make_user, client_for)
    html = c.get("/exec/engagement").get_data(as_text=True)
    v = m.DomainVerification.query.one()
    assert f"sankofaeye-verify={v.token}" in html
    assert f"_sankofaeye-verify.{DOMAIN}" in html
    assert "Operated by Example Operator Ltd" in html
    assert m.Audit.query.filter_by(event="domain_token_issued").count() == 1


def _verify(c):
    return c.post("/exec/engagement/verify", data={"csrf_token": _csrf(c)})


def test_verify_domain_match_mismatch_and_dns_error(m, make_user, client_for):
    c = _linked(make_user, client_for)
    c.get("/exec/engagement")
    v = m.DomainVerification.query.one()
    with mock.patch.object(core, "_txt_values", return_value=["v=spf1 -all"]):
        _verify(c)
    assert m.DomainVerification.query.one().verified_at is None
    import dns.exception
    with mock.patch.object(core, "_txt_values", side_effect=dns.exception.Timeout()):
        r = c.post("/exec/engagement/verify", data={"csrf_token": _csrf(c)},
                   follow_redirects=True)
    assert "may block TXT lookups" in r.get_data(as_text=True)
    with mock.patch.object(core, "_txt_values",
                           side_effect=lambda name: [f"sankofaeye-verify={v.token}"]
                           if name.startswith("_sankofaeye-verify.") else []):
        _verify(c)
    assert m.DomainVerification.query.one().verified_at is not None
    outcomes = [a.outcome for a in m.Audit.query.filter_by(event="domain_verify")]
    assert outcomes == ["mismatch", "dns_error", "verified"]


def test_apex_record_also_accepted(m, make_user, client_for):
    c = _linked(make_user, client_for)
    c.get("/exec/engagement")
    v = m.DomainVerification.query.one()
    with mock.patch.object(core, "_txt_values",
                           side_effect=lambda name: [f"sankofaeye-verify={v.token}"]
                           if name == DOMAIN else []):
        _verify(c)
    assert m.DomainVerification.query.one().verified_at is not None


def test_recheck_before_invites_detects_removed_record(app, m, make_user, client_for):
    from routes.exec_exposure import domain_currently_verified
    c = _linked(make_user, client_for)
    c.get("/exec/engagement")
    v = m.DomainVerification.query.one()
    with mock.patch.object(core, "_txt_values", return_value=[f"sankofaeye-verify={v.token}"]):
        _verify(c)
        with app.test_request_context():
            assert domain_currently_verified(m.Engagement.query.one()) is True
    with mock.patch.object(core, "_txt_values", return_value=[]):
        with app.test_request_context():
            assert domain_currently_verified(m.Engagement.query.one()) is False
    assert m.DomainVerification.query.one().last_outcome == "mismatch"


def test_revoked_engagement_closes_company_pages(m, make_user, client_for):
    c = _linked(make_user, client_for)
    eng = m.Engagement.query.one()
    eng.revoked_at = core.utcnow()
    m.Engagement.query.session.commit()
    assert c.get("/exec/engagement").status_code == 410


def test_audit_never_contains_codes_or_tokens(m, make_user, client_for):
    code = _new_code(make_user, client_for)
    c = client_for(make_user("co@test.local"))
    _redeem(c, "SKE-ZZZZ-ZZZZ")
    _redeem(c, code)
    c.get("/exec/engagement")
    token = m.DomainVerification.query.one().token
    for a in m.Audit.query.all():
        blob = " ".join(str(x) for x in (a.actor_ref, a.event, a.outcome, a.detail))
        for secret in (code, code.replace("-", ""), "SKE-ZZZZ-ZZZZ", token, "co@test.local"):
            assert secret not in blob
    for att in m.RedeemAttempt.query.all():
        assert att.ip_hash not in ("127.0.0.1", "") and len(att.ip_hash) == 64


def test_code_format_and_normalisation():
    for _ in range(50):
        code = core.generate_code()
        assert CODE_RE.fullmatch(code) and not set(code[4:]) & set("01OIL")
    assert core.normalise_code(" ske abcd 2345 ") == "SKE-ABCD-2345"
    assert core.normalise_code("SKE-ABCD-2340") == ""          # 0 not in alphabet
    assert core.normalise_code("XYZ-ABCD-2345") == ""
