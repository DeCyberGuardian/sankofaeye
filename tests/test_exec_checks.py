"""
Executive exposure check — Phase D3: checks, minimisation, tiers, results, company
view (frozen group summary), withdraw, retention, scheduling. Sources mocked.

    venv/bin/python -m pytest tests/test_exec_checks.py
"""

import json
import re
from datetime import timedelta
from unittest import mock

import pytest

import exec_service as svc
from utils import billing_flag
from utils import exec_crypto
from utils import exec_exposure as core
from utils import exec_sources
from tests.test_exec_invitations import (  # noqa: F401  (fixtures)
    m, outbox, _enterprise_plan, _admin, _csrf, _setup_confirmed, text, BASE, DOMAIN, EXECS)

LINK_RE = re.compile(re.escape(BASE) + r"/exec/([a-z])/([A-Za-z0-9_\-]+)")
HR_DAY_RECENT = "2026-06-01T00:00:00.000Z"
HR_DAY_OLD = "2021-01-01T00:00:00.000Z"
HIBP_KEY = "0123456789abcdef0123456789abcdef"

HR_INFECTED = {
    "message": "This email address is associated with a computer that was infected",
    "total_corporate_services": 3, "total_user_services": 9,
    "stealers": [{"date_compromised": HR_DAY_RECENT, "computer_name": "CEO-LAPTOP-7",
                  "operating_system": "Windows 11 Pro", "ip": "41.66.12.34",
                  "malware_path": "C:\\Users\\ceo\\AppData\\evil.exe",
                  "antiviruses": ["Defender"], "top_passwords": ["Hun***r2"],
                  "top_logins": ["ama.ceo@bog.gov.gh"], "total_corporate_services": 3}]}
HR_OLD = {"stealers": [{"date_compromised": HR_DAY_OLD, "computer_name": "OLD-PC"}]}
HR_CLEAN = {"message": "not associated", "stealers": [],
            "total_corporate_services": 0, "total_user_services": 0}
BREACHES = [
    {"Name": "Adobe", "Title": "Adobe", "BreachDate": "2013-10-04", "PwnCount": 152445165,
     "Description": "SECRET-DESCRIPTION", "DataClasses": ["Email addresses", "Passwords"],
     "IsSensitive": False, "LogoPath": "https://logo.example/x.png"},
    {"Name": "AdultSiteX", "Title": "AdultSiteX", "BreachDate": "2025-02-01",
     "DataClasses": ["Passwords"], "IsSensitive": True},
]
XON_NONE = {"ExposedBreaches": None, "BreachesSummary": {"site": ""}, "BreachMetrics": None,
            "PastesSummary": {"cnt": 0}, "ExposedPastes": None}
XON_FOUND = {
    "ExposedBreaches": {"breaches_details": [
        {"breach": "LinkedIn", "xposed_date": "2021", "xposed_data": "Email addresses;Passwords",
         "details": "XON-SECRET-DETAILS", "domain": "linkedin.com", "industry": "Tech",
         "logo": "https://xon-logo.example/l.png", "password_risk": "plaintext",
         "references": "https://ref.example/x", "searchable": "Yes", "verified": "Yes",
         "xposed_records": 999},
        {"breach": "OldForum", "xposed_date": "2014", "xposed_data": "Usernames"}]},
    "BreachMetrics": {"passwords_strength": [{"PlainText": 1}], "risk": [{"risk_score": 9}]},
    "ExposedPastes": {"pastes": [{"id": "XON-PASTE"}]}}
PASTES = [{"Source": "Pastebin", "Id": "PASTE-ID-1", "Title": "PASTE-TITLE",
           "Date": "2024-05-01T00:00:00Z", "EmailCount": 1000}]


class Resp:
    def __init__(self, code=200, data=None, headers=None):
        self.status_code, self._data, self.headers = code, data, headers or {}

    def json(self):
        return self._data


@pytest.fixture
def cfg(monkeypatch):
    """Check settings for tests (no real config); returns a dict you can tweak."""
    s = {"hudsonrock_enabled": True, "hudsonrock_permission_confirmed": False,
         "hudsonrock_requests_per_minute": 60000, "hibp_enabled": False,
         "hibp_requests_per_minute": 60000, "xposedornot_enabled": True,
         "xposedornot_license_confirmed": False, "xposedornot_requests_per_minute": 60,
         "aggregate_min": 3, "results_detail_days": 30,
         "stuck_check_minutes": 10, "summary_view_days": 30}
    monkeypatch.setattr(billing_flag, "exec_check_settings", lambda: dict(s))
    return s


@pytest.fixture
def sources(monkeypatch):
    """Route mocked HTTP: per-address Hudson Rock data, HIBP breaches/pastes."""
    state = {"hr": {}, "hr_default": HR_CLEAN, "breaches": BREACHES, "pastes": PASTES,
             "calls": [], "hibp_code": 200, "hr_code": 200, "xon": {}, "xon_code": 200}

    def fake_get(url, headers=None, params=None):
        state["calls"].append(url)
        if url == exec_sources.HR_URL:
            if state["hr_code"] != 200:
                return Resp(state["hr_code"])
            return Resp(200, state["hr"].get(params["email"], state["hr_default"]))
        if url == exec_sources.XON_URL:
            if state["xon_code"] != 200:
                return Resp(state["xon_code"], {"Error": "Not found"})
            return Resp(200, state["xon"].get(params["email"], XON_NONE))
        if "/breachedaccount/" in url:
            return Resp(state["hibp_code"], state["breaches"])
        if "/pasteaccount/" in url:
            return Resp(state["hibp_code"], state["pastes"])
        raise AssertionError(f"unexpected URL {url}")
    monkeypatch.setattr(exec_sources, "_get", fake_get)
    return state


def _invite_tokens(outbox):
    """{address: consent token} from the invite e-mails."""
    out = {}
    for msg in outbox.invites():
        for kind, tok in LINK_RE.findall(text(msg)):
            if kind == "i":
                out[msg["To"]] = tok
    return out


def _decide(client_for, tok, decision="yes", share=False):
    anon = client_for(None)
    data = {"csrf_token": _csrf(anon), "decision": decision}
    if share:
        data["share"] = "1"
    return anon.post(f"/exec/i/{tok}", data=data)


def _results_link(outbox, addr, kind="r"):
    msgs = [x for x in outbox.msgs if x["To"] == addr and x["Subject"] == svc.RESULTS_SUBJECT]
    assert msgs, f"no results e-mail for {addr}; subjects: {[x['Subject'] for x in outbox.msgs]}"
    return [t for k, t in LINK_RE.findall(text(msgs[-1])) if k == kind][0]


def _eng(m):
    return m.Engagement.query.one()


# ── trigger ───────────────────────────────────────────────────

def test_no_check_before_consent_and_decline_never_checks(m, outbox, make_user, client_for,
                                                          cfg, sources):
    _setup_confirmed(m, outbox, make_user, client_for)
    assert m.Check.query.count() == 0 and not sources["calls"]        # invited only
    toks = _invite_tokens(outbox)
    _decide(client_for, toks[EXECS[0]], "no")
    assert m.Check.query.count() == 0 and not sources["calls"]        # declined
    # no reply (EXECS[1], EXECS[2]) → nothing either
    assert svc.counts(_eng(m).id)["completed"] == 0


def test_consent_runs_one_check_and_emails_results_without_findings(m, outbox, make_user,
                                                                   client_for, cfg, sources):
    sources["hr"][EXECS[0]] = HR_INFECTED
    _setup_confirmed(m, outbox, make_user, client_for)
    _decide(client_for, _invite_tokens(outbox)[EXECS[0]], "yes")
    [c] = m.Check.query.all()
    assert c.status == "done" and c.attempts == 1
    assert sources["calls"] == [exec_sources.HR_URL, exec_sources.XON_URL]   # HIBP off
    assert svc.counts(_eng(m).id)["completed"] == 1
    [msg] = [x for x in outbox.msgs if x["Subject"] == svc.RESULTS_SUBJECT]
    body = text(msg)
    assert msg["To"] == EXECS[0]
    for leak in ("2026-06-01", "infection", "Adobe", "High", "CEO-LAPTOP"):
        assert leak not in body
    assert "/exec/r/" in body and "/exec/w/" in body                  # results + withdraw
    # a second "Yes" can't queue another check
    svc.on_consent(m.Invite.query.filter_by(status="consented").one())
    assert m.Check.query.count() == 1


def test_invite_email_has_withdraw_link(m, outbox, make_user, client_for, cfg, sources):
    _setup_confirmed(m, outbox, make_user, client_for)
    for msg in outbox.invites():
        assert "/exec/w/" in text(msg)


# ── minimisation ──────────────────────────────────────────────

FORBIDDEN_KEYS = {"computer_name", "operating_system", "ip", "malware_path", "antiviruses",
                  "top_passwords", "top_logins", "cookies", "Description", "PwnCount",
                  "LogoPath", "Id", "Title", "EmailCount", "total_corporate_services", "message"}
FORBIDDEN_VALUES = ("CEO-LAPTOP-7", "Windows 11", "41.66.12.34", "evil.exe", "Defender",
                    "Hun***r2", "SECRET-DESCRIPTION", "AdultSiteX", "PASTE-ID-1",
                    "PASTE-TITLE", "logo.example")


def _keys(obj):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield k
            yield from _keys(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from _keys(v)


def test_minimisation_and_sensitive_breaches_count_only(m, outbox, make_user, client_for, cfg,
                                                       sources, monkeypatch):
    cfg["hibp_enabled"] = True
    monkeypatch.setenv("HIBP_API_KEY", HIBP_KEY)
    sources["hr"][EXECS[0]] = HR_INFECTED
    _setup_confirmed(m, outbox, make_user, client_for)
    _decide(client_for, _invite_tokens(outbox)[EXECS[0]], "yes")
    c = m.Check.query.one()
    assert "CEO" not in (c.results_enc or "")                         # encrypted at rest
    stored = svc.decrypt_results(c)
    raw = json.dumps(stored)
    assert not FORBIDDEN_KEYS & set(_keys(stored)), FORBIDDEN_KEYS & set(_keys(stored))
    for v in FORBIDDEN_VALUES:
        assert v not in raw, v
    hr = stored["sources"]["hudsonrock"]
    assert hr == {"status": "ok", "reason": "", "count": 1, "infections": [{"date": "2026-06-01"}]}
    br = stored["sources"]["hibp_breaches"]
    assert br["sensitive_count"] == 1 and [b["name"] for b in br["breaches"]] == ["Adobe"]
    assert stored["sources"]["hibp_pastes"]["pastes"] == [{"source": "Pastebin",
                                                          "date": "2024-05-01"}]
    page = client_for(None).get(f"/exec/r/{_results_link(outbox, EXECS[0])}")
    html = page.get_data(as_text=True)
    assert "1 further breach from" in html and "AdultSiteX" not in html
    assert "Have I Been Pwned</a> (CC BY 4.0)" in html                # attribution
    for v in FORBIDDEN_VALUES:
        assert v not in html


# ── failures never look clean ─────────────────────────────────

def test_transient_failure_marks_check_failed_then_retry(m, outbox, make_user, client_for, cfg,
                                                         sources):
    sources["hr_code"] = 503
    admin, _anon = _setup_confirmed(m, outbox, make_user, client_for)
    _decide(client_for, _invite_tokens(outbox)[EXECS[0]], "yes")
    c = m.Check.query.one()
    assert c.status == "failed" and "HTTP 503" in c.last_error and c.results_enc is None
    assert not [x for x in outbox.msgs if x["Subject"] == svc.RESULTS_SUBJECT]
    assert svc.counts(_eng(m).id)["completed"] == 0
    sources["hr_code"] = 200
    page = admin.get("/admin/engagements").get_data(as_text=True)
    assert "Retry failed checks" in page and "failed <strong" in page
    admin.post(f"/admin/engagements/{_eng(m).id}/retry-checks",
               data={"csrf_token": _csrf(admin)})
    assert m.Check.query.one().status == "done"


@pytest.mark.parametrize("setup,expected", [
    ("disabled", "Not checked: HIBP not enabled"),
    ("no_key", "Not checked: HIBP key not set"),
    ("rejected", "Not checked: HIBP key rejected"),
])
def test_skipped_hibp_shown_as_not_checked_never_clean(m, outbox, make_user, client_for, cfg,
                                                      sources, monkeypatch, setup, expected):
    if setup != "disabled":
        cfg["hibp_enabled"] = True
    if setup == "rejected":
        monkeypatch.setenv("HIBP_API_KEY", HIBP_KEY)
        sources["hibp_code"] = 401
    else:
        monkeypatch.delenv("HIBP_API_KEY", raising=False)
    _setup_confirmed(m, outbox, make_user, client_for)
    _decide(client_for, _invite_tokens(outbox)[EXECS[0]], "yes")
    c = m.Check.query.one()
    assert c.status == "done" and c.partial is True
    html = client_for(None).get(f"/exec/r/{_results_link(outbox, EXECS[0])}").get_data(as_text=True)
    assert html.count(expected) == 2                                  # breaches + pastes
    assert "No breaches found in Have I Been Pwned" not in html
    assert "No public pastes found" not in html


def test_nothing_checked_is_not_assessed_not_low(cfg):
    results = {"sources": {"hudsonrock": {"status": "not_checked", "reason": "x"},
                           "hibp_breaches": {"status": "not_checked", "reason": "x"}}}
    assert core.assess_tier(results) == (core.NOT_ASSESSED, True)


def test_hibp_429_honours_retry_after(cfg, monkeypatch):
    cfg["hibp_enabled"] = True
    monkeypatch.setenv("HIBP_API_KEY", HIBP_KEY)
    replies = [Resp(429, headers={"retry-after": "3"}), Resp(404)]
    monkeypatch.setattr(exec_sources, "_get", lambda *a, **k: replies.pop(0))
    slept = []
    r = exec_sources.check_hibp_breaches("x@bog.gov.gh", billing_flag.exec_check_settings(),
                                         sleep=slept.append)
    assert 3 in slept and r["status"] == "ok" and r["breaches"] == []
    replies[:] = [Resp(429), Resp(429)]                               # no Retry-After
    slept.clear()
    r = exec_sources.check_hibp_breaches("x@bog.gov.gh", billing_flag.exec_check_settings(),
                                         sleep=slept.append)
    assert exec_sources.RETRY_AFTER_DEFAULT in slept and r["status"] == "failed"
    assert r["reason"] == "HIBP rate limited"


def test_source_errors_are_redacted_everywhere(m, outbox, make_user, client_for, cfg, capfd,
                                               monkeypatch):
    secret_token = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"

    def boom(url, headers=None, params=None):
        raise ValueError(f"boom for ama.ceo@{DOMAIN} token {secret_token} at 41.66.12.34 "
                         'body: {"top_passwords": ["hunter2"], "computer_name": "CEO-PC"}')
    monkeypatch.setattr(exec_sources, "_get", boom)
    _setup_confirmed(m, outbox, make_user, client_for)
    _decide(client_for, _invite_tokens(outbox)[EXECS[0]], "yes")
    c = m.Check.query.one()
    assert c.status == "failed" and c.last_error.startswith("hudsonrock: Hudson Rock ValueError")
    audit_text = " ".join(f"{a.actor_ref} {a.detail} {a.outcome}" for a in m.Audit.query)
    out = capfd.readouterr().err
    for where in (c.last_error, audit_text, out):
        for leak in (EXECS[0], secret_token, "41.66.12.34", "hunter2", "CEO-PC", "top_passwords"):
            assert leak not in where, (leak, where[:200])


# ── tiers (one function) ──────────────────────────────────────

TODAY = core.utcnow().date().replace(year=2026, month=12, day=1)


def _res(hr=None, breaches=None, pastes=None):
    s = {"hudsonrock": {"status": "ok", **(hr or {"count": 0, "infections": []})},
         "hibp_breaches": {"status": "ok", "breaches": breaches or [], "sensitive_count": 0},
         "hibp_pastes": {"status": "ok", "pastes": pastes or []}}
    return {"sources": s}


@pytest.mark.parametrize("results,tier", [
    (_res(), core.TIER_LOW),
    (_res(hr={"count": 1, "infections": [{"date": "2025-06-01"}]}), core.TIER_HIGH),
    (_res(hr={"count": 1, "infections": [{"date": "2022-01-01"}]}), core.TIER_MEDIUM),
    (_res(hr={"count": 1, "infections": []}), core.TIER_HIGH),       # date unknown
    (_res(breaches=[{"date": "2026-03-01", "data_classes": ["Passwords"]}]), core.TIER_HIGH),
    (_res(breaches=[{"date": "2024-06-01", "data_classes": ["Passwords"]}]), core.TIER_MEDIUM),
    (_res(breaches=[{"date": "2019-06-01", "data_classes": ["Passwords"]}]), core.TIER_LOW),
    (_res(breaches=[{"date": "2026-06-01", "data_classes": ["Email addresses"]}]), core.TIER_LOW),
    (_res(pastes=[{"date": "2025-01-01"}]), core.TIER_MEDIUM),
    (_res(pastes=[{"date": "2020-01-01"}]), core.TIER_LOW),
])
def test_tier_rules(results, tier):
    assert core.assess_tier(results, TODAY)[0] == tier


def test_sensitive_breaches_never_affect_tier():
    r = _res()
    r["sources"]["hibp_breaches"]["sensitive_count"] = 5
    assert core.assess_tier(r, TODAY)[0] == core.TIER_LOW


# ── company view: frozen group summary, opt-in sharing ────────

FIVE = [f"exec{i}@{DOMAIN}" for i in range(5)]


def _run_people(m, outbox, make_user, client_for, sources, hr_by_addr, share=()):
    for addr, data in hr_by_addr.items():
        sources["hr"][addr] = data
    adm, _anon = _setup_confirmed(m, outbox, make_user, client_for, execs=FIVE)
    toks = _invite_tokens(outbox)
    for addr in hr_by_addr:
        _decide(client_for, toks[addr], "yes", share=addr in share)
    return adm


def _status_page(m, client_for, outbox):
    tok = [t for x in outbox.msgs if "Progress link" in x["Subject"]
           for k, t in LINK_RE.findall(text(x)) if k == "s"][-1]
    return client_for(None).get(f"/exec/s/{tok}").get_data(as_text=True)


def test_no_aggregate_before_publish_button_disabled_below_minimum(m, outbox, make_user,
                                                                  client_for, cfg, sources):
    adm = _run_people(m, outbox, make_user, client_for, sources,
                      {FIVE[0]: HR_INFECTED, FIVE[1]: HR_CLEAN})
    eng = _eng(m)
    page = _status_page(m, client_for, outbox)
    assert "<b>2</b> checks finished" in page and "published once" in page
    assert "High" not in page and "Low</strong>" not in page
    assert not svc.can_publish(eng.id)
    admin_page = adm.get("/admin/engagements").get_data(as_text=True)
    assert re.search(r'Publish group summary</button>', admin_page)
    assert re.search(r'disabled>Publish group summary', admin_page)
    adm.post(f"/admin/engagements/{eng.id}/publish-summary", data={"csrf_token": _csrf(adm)})
    assert m.GroupSummary.query.count() == 0


def test_publish_once_then_frozen(m, outbox, make_user, client_for, cfg, sources):
    adm = _run_people(m, outbox, make_user, client_for, sources,
                      {FIVE[0]: HR_INFECTED, FIVE[1]: HR_CLEAN, FIVE[2]: HR_OLD})
    eng = _eng(m)
    assert svc.can_publish(eng.id)
    adm.post(f"/admin/engagements/{eng.id}/publish-summary", data={"csrf_token": _csrf(adm)})
    s = m.GroupSummary.query.one()
    assert s.state == "shown" and s.trigger == "admin" and s.published_by == "admin@test.local"
    assert json.loads(s.counts_json) == {"low": 1, "medium": 1, "high": 1}
    assert m.Audit.query.filter_by(event="summary_published").count() == 1
    page = _status_page(m, client_for, outbox)
    assert "<strong>Low</strong> 1 · <strong>Medium</strong> 1 · <strong>High</strong> 1" in page
    # later completions and withdrawals don't change the published numbers
    _decide(client_for, _invite_tokens(outbox)[FIVE[3]], "yes")
    client_for(None).post(f"/exec/w/{_results_link(outbox, FIVE[0], 'w')}",
                          data={"csrf_token": _csrf(client_for(None))})
    anon = client_for(None)
    wtok = _results_link(outbox, FIVE[0], "w")
    anon.post(f"/exec/w/{wtok}", data={"csrf_token": _csrf(anon)})
    assert json.loads(m.GroupSummary.query.one().counts_json) == {"low": 1, "medium": 1, "high": 1}
    assert "<strong>Low</strong> 1 · <strong>Medium</strong> 1 · <strong>High</strong> 1" in \
        _status_page(m, client_for, outbox)
    adm.post(f"/admin/engagements/{eng.id}/publish-summary", data={"csrf_token": _csrf(adm)})
    assert m.GroupSummary.query.count() == 1                         # once only


def test_same_tier_suppressed(m, outbox, make_user, client_for, cfg, sources):
    _run_people(m, outbox, make_user, client_for, sources,
                {FIVE[0]: HR_INFECTED, FIVE[1]: HR_INFECTED, FIVE[2]: HR_INFECTED})
    s = svc.publish_summary(_eng(m).id, "admin", "admin@test.local")
    assert s.state == "suppressed" and s.counts_json is None
    page = _status_page(m, client_for, outbox)
    assert "hidden to protect individuals" in page and "High" not in page


def test_opt_in_sharing_individual_and_excluded_from_aggregate(m, outbox, make_user, client_for,
                                                               cfg, sources):
    _run_people(m, outbox, make_user, client_for, sources,
                {FIVE[0]: HR_INFECTED, FIVE[1]: HR_CLEAN, FIVE[2]: HR_OLD, FIVE[3]: HR_CLEAN},
                share={FIVE[0]})
    eng = _eng(m)
    view = svc.company_view(eng.id)
    assert view["shared"] == [{"email": FIVE[0], "tier": "High", "partial": True}]
    assert sorted(svc.summary_candidates(eng.id)) == ["low", "low", "medium"]
    page = _status_page(m, client_for, outbox)
    assert f"{FIVE[0]}: <strong>High</strong>" in page
    for other in FIVE[1:]:
        assert other not in page
    for leak in ("2026-06-01", "Adobe", "infection"):
        assert leak not in page
    # the executive can stop sharing from their results page
    anon = client_for(None)
    tok = _results_link(outbox, FIVE[0])
    anon.post(f"/exec/r/{tok}", data={"csrf_token": _csrf(anon), "share": "0"})
    assert svc.company_view(eng.id)["shared"] == []


def test_summary_published_automatically_at_engagement_end(m, outbox, make_user, client_for,
                                                           cfg, sources):
    _run_people(m, outbox, make_user, client_for, sources,
                {FIVE[0]: HR_INFECTED, FIVE[1]: HR_CLEAN})
    eng = _eng(m)
    eng.ends_at = core.utcnow() - timedelta(minutes=1)
    m.Engagement.query.session.commit()
    page = _status_page(m, client_for, outbox)                       # still viewable after end
    s = m.GroupSummary.query.one()
    assert s.trigger == "engagement_end" and s.state == "too_few"
    assert "Not enough executives finished" in page


# ── results page + withdraw ───────────────────────────────────

def test_results_page_headers_assets_and_expiry(m, outbox, make_user, client_for, cfg, sources):
    sources["hr"][EXECS[0]] = HR_INFECTED
    _setup_confirmed(m, outbox, make_user, client_for)
    _decide(client_for, _invite_tokens(outbox)[EXECS[0]], "yes")
    tok = _results_link(outbox, EXECS[0])
    r = client_for(None).get(f"/exec/r/{tok}")
    assert r.status_code == 200
    assert r.headers["Referrer-Policy"] == "no-referrer"
    assert "noindex" in r.headers["X-Robots-Tag"] and r.headers["Cache-Control"] == "no-store"
    html = r.get_data(as_text=True)
    assert not re.search(r'<(script|link|img)[^>]+(src|href)="https?://', html)
    assert "Turn on multi-factor authentication" in html and "password manager" in html
    assert "infostealer infection" in html and "2026-06-01" in html and ">High<" in html
    eng = _eng(m)
    eng.ends_at = core.utcnow() - timedelta(seconds=1)
    m.Engagement.query.session.commit()
    assert client_for(None).get(f"/exec/r/{tok}").status_code == 404   # expires at the end


def test_withdraw_deletes_immediately_and_counts_update(m, outbox, make_user, client_for, cfg,
                                                       sources):
    _setup_confirmed(m, outbox, make_user, client_for)
    _decide(client_for, _invite_tokens(outbox)[EXECS[0]], "yes")
    eng = _eng(m)
    assert svc.counts(eng.id)["completed"] == 1
    rtok, wtok = _results_link(outbox, EXECS[0]), _results_link(outbox, EXECS[0], "w")
    anon = client_for(None)
    assert anon.get(f"/exec/w/{wtok}").status_code == 200              # GET changes nothing
    assert m.Check.query.count() == 1
    r = anon.post(f"/exec/w/{wtok}", data={"csrf_token": _csrf(anon)})
    assert r.status_code == 200 and "deleted" in r.get_data(as_text=True)
    inv = m.Invite.query.filter_by(status="withdrawn").one()
    assert inv.email_enc == "" and inv.name_enc is None
    assert m.Check.query.count() == 0 and m.WithdrawToken.query.filter_by(invite_id=inv.id).count() == 0
    assert m.Consent.query.filter_by(invite_id=inv.id).one().decision == "withdrawn"
    assert svc.counts(eng.id)["completed"] == 0
    assert anon.get(f"/exec/r/{rtok}").status_code == 404
    assert anon.get(f"/exec/w/{wtok}").status_code == 404


def test_withdraw_during_running_check_stores_nothing(m, outbox, make_user, client_for, cfg,
                                                      monkeypatch):
    def lookup_then_withdraw(url, headers=None, params=None):
        inv = m.Invite.query.filter_by(status="consented").one()
        svc.withdraw(inv, "test")                                    # arrives mid-lookup
        return Resp(200, HR_INFECTED)
    monkeypatch.setattr(exec_sources, "_get", lookup_then_withdraw)
    _setup_confirmed(m, outbox, make_user, client_for)
    _decide(client_for, _invite_tokens(outbox)[EXECS[0]], "yes")
    assert m.Check.query.count() == 0
    assert not [x for x in outbox.msgs if x["Subject"] == svc.RESULTS_SUBJECT]


def test_withdraw_from_consent_page(m, outbox, make_user, client_for, cfg, sources):
    _setup_confirmed(m, outbox, make_user, client_for)
    tok = _invite_tokens(outbox)[EXECS[1]]
    anon = client_for(None)
    assert "Withdraw and delete my address" in anon.get(f"/exec/i/{tok}").get_data(as_text=True)
    anon.post(f"/exec/i/{tok}/withdraw", data={"csrf_token": _csrf(anon)})
    inv = m.Invite.query.filter_by(status="withdrawn").one()
    assert inv.email_enc == "" and not sources["calls"]


# ── restart safety ────────────────────────────────────────────

def test_stuck_check_becomes_failed_and_claim_prevents_double_run(m, outbox, make_user,
                                                                  client_for, cfg, sources):
    _setup_confirmed(m, outbox, make_user, client_for)
    with mock.patch.object(svc, "start_checker"):
        _decide(client_for, _invite_tokens(outbox)[EXECS[0]], "yes")
    c = m.Check.query.one()
    c.status, c.started_at = "running", core.utcnow() - timedelta(minutes=2)
    m.Check.query.session.commit()
    svc.run_checks()                                                 # someone else has it
    assert m.Check.query.one().status == "running" and not sources["calls"]
    c = m.Check.query.one()
    c.started_at = core.utcnow() - timedelta(minutes=11)
    m.Check.query.session.commit()
    assert svc.release_stuck_checks() == 1
    assert m.Check.query.one().status == "failed" and not sources["calls"]   # never auto-rerun
    assert svc.retry_failed_checks(_eng(m).id) == 1
    svc.run_checks()
    assert m.Check.query.one().status == "done"


# ── retention + scheduling ────────────────────────────────────

def test_purge_expired(m, outbox, make_user, client_for, cfg, sources):
    _setup_confirmed(m, outbox, make_user, client_for)
    _decide(client_for, _invite_tokens(outbox)[EXECS[0]], "yes")
    tok = _results_link(outbox, EXECS[0])
    later = core.utcnow() + timedelta(days=31)
    out = svc.purge_expired(later)
    c = m.Check.query.one()
    assert out["details"] == 1 and c.results_enc is None and c.tier_enc   # tier kept
    html = client_for(None).get(f"/exec/r/{tok}").get_data(as_text=True)
    assert "deleted 30 days after the check" in html
    eng = _eng(m)
    out = svc.purge_expired(eng.ends_at + timedelta(days=1))
    assert m.Check.query.count() == 0 and out["summaries"] == 1
    assert all(i.email_enc == "" for i in m.Invite.query)
    run = m.Audit.query.filter_by(event="purge_run").order_by(m.Audit.id.desc()).first()
    keys = r"(summaries|details|engagements|tokens|self_checks)"
    assert run and re.fullmatch(rf"{keys}=\d+( {keys}=\d+)*", run.detail)   # counts only


def test_purge_job_registered_only_when_enabled(monkeypatch):
    import scheduler.scan_scheduler as ss
    monkeypatch.setattr(billing_flag, "email_check_enabled", lambda: False)   # separate job
    monkeypatch.setattr(billing_flag, "exec_exposure_enabled", lambda: False)
    assert ss.maintenance_jobs() == []
    monkeypatch.setattr(billing_flag, "exec_exposure_enabled", lambda: True)
    jobs = ss.maintenance_jobs()
    assert [(n, i) for n, i, _f in jobs] == [("exec_purge", 24 * 3600)]
    ran, last = [], {}
    monkeypatch.setattr(ss, "maintenance_jobs", lambda: [("exec_purge", 100, ran.append)])
    assert ss.run_due_maintenance("app", last, now=1000) == ["exec_purge"]
    assert ss.run_due_maintenance("app", last, now=1050) == []        # not due yet
    assert ss.run_due_maintenance("app", last, now=1101) == ["exec_purge"]


# ── admin + config ────────────────────────────────────────────

def test_hudsonrock_permission_warning_and_check_setup(m, make_user, client_for, cfg, capsys):
    adm = _admin(make_user, client_for)
    assert "Hudson Rock written permission pending" in adm.get("/admin/engagements").get_data(as_text=True)
    cfg["hudsonrock_permission_confirmed"] = True
    assert "Hudson Rock written permission pending" not in \
        adm.get("/admin/engagements").get_data(as_text=True)
    import importlib.util
    import os
    path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                        "scripts", "check_setup.py")
    spec = importlib.util.spec_from_file_location("check_setup_d3", path)
    cs = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(cs)
    cfg["hudsonrock_permission_confirmed"] = False
    cs.check_exec_sources()
    assert "written permission pending" in capsys.readouterr().out


def test_admin_never_sees_individual_results(m, outbox, make_user, client_for, cfg, sources):
    sources["hr"][EXECS[0]] = HR_INFECTED
    adm, _ = _setup_confirmed(m, outbox, make_user, client_for)
    _decide(client_for, _invite_tokens(outbox)[EXECS[0]], "yes")
    page = adm.get("/admin/engagements").get_data(as_text=True)
    assert "done <strong>1</strong>" in page
    for leak in ("2026-06-01", "High", "infection"):
        assert leak not in page


def test_audit_holds_no_addresses_or_results(m, outbox, make_user, client_for, cfg, sources,
                                             monkeypatch):
    cfg["hibp_enabled"] = True
    monkeypatch.setenv("HIBP_API_KEY", HIBP_KEY)
    sources["hr"][EXECS[0]] = HR_INFECTED
    _setup_confirmed(m, outbox, make_user, client_for)
    _decide(client_for, _invite_tokens(outbox)[EXECS[0]], "yes", share=True)
    tok = _results_link(outbox, EXECS[0])
    client_for(None).get(f"/exec/r/{tok}")
    rows = " ".join(f"{a.event} {a.actor_ref} {a.outcome} {a.detail}" for a in m.Audit.query)
    assert "check_finished" in rows and "results_viewed" in rows
    for leak in EXECS + ["Adobe", "2026-06-01", "high", "High", "medium", tok, HIBP_KEY]:
        assert leak not in rows, leak


def test_real_background_checker_thread(app, m, outbox, make_user, client_for, cfg, sources,
                                        monkeypatch):
    import threading
    monkeypatch.delitem(app.config, "EXEC_CHECK_INLINE")
    sources["hr"][EXECS[0]] = HR_INFECTED
    _setup_confirmed(m, outbox, make_user, client_for)
    _decide(client_for, _invite_tokens(outbox)[EXECS[0]], "yes")
    for t in threading.enumerate():
        if t.name == "exec-checker":
            t.join(15)
            assert not t.is_alive()
    m.Check.query.session.expire_all()
    c = m.Check.query.one()
    assert c.status == "done", f"status={c.status} error={c.last_error}"
    assert [x for x in outbox.msgs if x["Subject"] == svc.RESULTS_SUBJECT]


# ── XposedOrNot ───────────────────────────────────────────────

XON_FORBIDDEN = ("XON-SECRET-DETAILS", "linkedin.com", "xon-logo", "plaintext", "ref.example",
                 "999", "XON-PASTE", "risk_score")


def test_xposedornot_minimised_with_attribution(m, outbox, make_user, client_for, cfg, sources):
    sources["xon"][EXECS[0]] = XON_FOUND
    _setup_confirmed(m, outbox, make_user, client_for)
    _decide(client_for, _invite_tokens(outbox)[EXECS[0]], "yes")
    stored = svc.decrypt_results(m.Check.query.one())
    assert stored["sources"]["xposedornot"] == {"status": "ok", "reason": "", "breaches": [
        {"name": "LinkedIn", "date": "2021", "data_classes": ["Email addresses", "Passwords"]},
        {"name": "OldForum", "date": "2014", "data_classes": ["Usernames"]}]}
    raw = json.dumps(stored)
    html = client_for(None).get(f"/exec/r/{_results_link(outbox, EXECS[0])}").get_data(as_text=True)
    for leak in XON_FORBIDDEN:
        assert leak not in raw and leak not in html, leak
    assert "LinkedIn" in html and 'Breach data: <a href="https://xposedornot.com/">XposedOrNot</a>' in html


@pytest.mark.parametrize("code,status,text_on_page", [
    (404, "ok", "No breaches found in XposedOrNot"),
    (429, "failed", None),
    (500, "failed", None),
])
def test_xposedornot_statuses(m, outbox, make_user, client_for, cfg, sources, code, status,
                              text_on_page):
    sources["xon_code"] = code
    _setup_confirmed(m, outbox, make_user, client_for)
    _decide(client_for, _invite_tokens(outbox)[EXECS[0]], "yes")
    c = m.Check.query.one()
    if status == "failed":                       # transient: retryable, never shown clean
        assert c.status == "failed" and "XposedOrNot" in c.last_error
        assert not [x for x in outbox.msgs if x["Subject"] == svc.RESULTS_SUBJECT]
    else:
        html = client_for(None).get(f"/exec/r/{_results_link(outbox, EXECS[0])}").get_data(as_text=True)
        assert text_on_page in html


def test_xposedornot_disabled_is_not_checked(m, outbox, make_user, client_for, cfg, sources):
    cfg["xposedornot_enabled"] = False
    _setup_confirmed(m, outbox, make_user, client_for)
    _decide(client_for, _invite_tokens(outbox)[EXECS[0]], "yes")
    assert exec_sources.XON_URL not in sources["calls"]
    html = client_for(None).get(f"/exec/r/{_results_link(outbox, EXECS[0])}").get_data(as_text=True)
    assert "Not checked: XposedOrNot not enabled" in html
    assert "No breaches found in XposedOrNot" not in html


def test_xposedornot_errors_redacted(cfg, monkeypatch):
    def boom(url, headers=None, params=None):
        raise ValueError("fail for ama.ceo@bog.gov.gh at 41.66.12.34 "
                         'body: {"breaches": [["SecretBreach"]]}')
    monkeypatch.setattr(exec_sources, "_get", boom)
    r = exec_sources.check_xposedornot("ama.ceo@bog.gov.gh", billing_flag.exec_check_settings())
    assert r["status"] == "failed"
    for leak in ("ama.ceo", "41.66.12.34", "SecretBreach"):
        assert leak not in r["reason"]


def test_xposedornot_year_only_date_and_tier():
    # year-only dates are read as 31 Dec of that year (never older than they might be)
    r = {"sources": {"xposedornot": {"status": "ok", "breaches": [
        {"name": "X", "date": "2026", "data_classes": ["Passwords"]}]}}}
    assert core.assess_tier(r, TODAY)[0] == core.TIER_HIGH
    r["sources"]["xposedornot"]["breaches"][0]["date"] = "2024"
    assert core.assess_tier(r, TODAY)[0] == core.TIER_MEDIUM


def test_xposedornot_rate_never_above_one_per_second(monkeypatch):
    monkeypatch.setattr(billing_flag, "_yaml", lambda: {"exec_exposure": {"checks": {
        "xposedornot_requests_per_minute": 500}}})
    assert billing_flag.exec_check_settings()["xposedornot_requests_per_minute"] == 60
    slept = []
    lim = exec_sources._Limiter()
    lim.wait("xon", 60, slept.append)
    lim.wait("xon", 60, slept.append)
    assert slept and 0.9 < slept[0] <= 1.0


def test_xposedornot_licence_warning(m, make_user, client_for, cfg):
    adm = _admin(make_user, client_for)
    assert "XposedOrNot commercial licence pending" in adm.get("/admin/engagements").get_data(as_text=True)
    cfg["xposedornot_license_confirmed"] = True
    assert "XposedOrNot commercial licence pending" not in \
        adm.get("/admin/engagements").get_data(as_text=True)


def test_xposedornot_daily_budget_shared_and_not_checked(m, outbox, make_user, client_for, cfg,
                                                         sources, monkeypatch, tmp_path):
    from utils import source_budget
    monkeypatch.setenv("SOURCE_BUDGET_DB", str(tmp_path / "budget.db"))
    monkeypatch.setattr(source_budget, "settings", lambda: {
        "daily": {"xposedornot": 2}, "scheduled_max_fraction": 0.5})
    assert source_budget.try_consume("xposedornot", "manual")    # used elsewhere (shared)
    _setup_confirmed(m, outbox, make_user, client_for)
    toks = _invite_tokens(outbox)
    _decide(client_for, toks[EXECS[0]], "yes")                   # uses the last unit
    _decide(client_for, toks[EXECS[1]], "yes")                   # budget reached
    assert sources["calls"].count(exec_sources.XON_URL) == 1
    assert source_budget.used_today("xposedornot") == 2
    html = client_for(None).get(f"/exec/r/{_results_link(outbox, EXECS[1])}").get_data(as_text=True)
    assert "Not checked: daily budget reached" in html
    assert "No breaches found in XposedOrNot" not in html
    c = [c for c in m.Check.query if c.partial]
    assert c and all(x.status == "done" for x in c)


def test_config_xposedornot_budget_is_90():
    import yaml, os
    with open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                           "config.yaml")) as f:
        cfg = yaml.safe_load(f)
    assert cfg["source_budgets"]["daily"]["xposedornot"] == 90
