"""
Own-address e-mail check ("Email check" dashboard tab; switch email_check_enabled):
any address the user can receive mail at, proven by a single-use link to it; same
exec_sources functions as the executive check. Sources mocked.

    venv/bin/python -m pytest tests/test_self_check.py
"""

import json
import re
from datetime import timedelta

import pytest

import exec_service as svc
from utils import billing_flag
from utils import exec_exposure as core
from utils import exec_sources
from utils import source_budget
from tests.test_exec_invitations import m, outbox, _enterprise_plan, _csrf, text, BASE  # noqa: F401
from tests.test_exec_checks import (cfg, sources, HR_INFECTED, XON_FOUND,  # noqa: F401
                                    FORBIDDEN_VALUES, XON_FORBIDDEN)

LINK_RE = re.compile(re.escape(BASE) + r"/email-check/c/([A-Za-z0-9_\-]+)")
USER = "stepheno@gmail.com"
OTHER = "someone.else@org.test"


@pytest.fixture(autouse=True)
def _plans_from_defaults(monkeypatch):
    """Spec defaults (free 1 per 7 days, basic 3/day, …), not the real config; and the
    real plan lookup (the imported exec fixture pins everyone to enterprise)."""
    from utils import plans
    monkeypatch.setattr(plans, "_raw_config", lambda: plans.DEFAULT_PLANS)
    monkeypatch.setattr(plans, "plan_for", _real_plan_for)


def _real_plan_for(user):
    from utils import plans
    row = plans.plan_row(user)
    if not row or row.plan not in plans.catalog() or plans.is_expired(row):
        return "free"
    return row.plan


def _request(client, address=USER):
    return client.post("/email-check", data={"csrf_token": _ec_csrf(client), "address": address},
                       follow_redirects=True)


def _ec_csrf(c, token="ec-tok"):
    with c.session_transaction() as s:
        s["email_check_csrf"] = token
    return token


def _links(outbox, address=USER):
    return [LINK_RE.search(text(x)).group(1) for x in outbox.msgs if x["To"] == address]


def _link(outbox, address=USER):
    found = _links(outbox, address)
    assert found, [(x["To"], x["Subject"]) for x in outbox.msgs]
    return found[-1]


def _post(client_for, tok, action="run"):
    anon = client_for(None)
    return anon.post(f"/email-check/c/{tok}", data={"csrf_token": _ec_csrf(anon), "action": action})


# ── UI ────────────────────────────────────────────────────────

def test_dashboard_tab_prefilled_and_nav(m, make_user, client_for, cfg):
    c = client_for(make_user(USER))
    home = c.get("/dashboard").get_data(as_text=True)
    assert ">Domain scan</a>" in home and ">Email check</a>" in home
    assert "New Passive Exposure Scan" in home and "email-check-card" not in home
    tab = c.get("/dashboard?tab=email").get_data(as_text=True)
    assert "email-check-card" in tab and f'name="address" value="{USER}"' in tab
    assert "New Passive Exposure Scan" not in tab
    assert 'href="/email-check/privacy"' in tab
    assert re.search(r"1 check\(s\) per\s+7 days", tab)               # free plan


def test_switch_is_independent(app, monkeypatch):
    assert "email_check.request_check" in app.view_functions         # on in tests
    monkeypatch.setattr(billing_flag, "_yaml", lambda: {"email_check_enabled": False,
                                                        "exec_exposure_enabled": True})
    monkeypatch.delenv("EMAIL_CHECK_ENABLED")
    assert billing_flag.email_check_enabled() is False
    monkeypatch.setattr(billing_flag, "_yaml", lambda: {"email_check_enabled": True})
    monkeypatch.delenv("EXEC_EXPOSURE_ENABLED")
    assert billing_flag.email_check_enabled() is True and billing_flag.exec_exposure_enabled() is False


def test_check_setup_reports_switch(capsys):
    import importlib.util, os
    path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                        "scripts", "check_setup.py")
    spec = importlib.util.spec_from_file_location("check_setup_ec", path)
    cs = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(cs)
    cs.check_exec_sources()
    assert "Email check (own address)" in capsys.readouterr().out


def test_mask_email():
    assert svc.mask_email("stepheno@gmail.com") == "s***o@g***.com"
    assert svc.mask_email("a@b.co.uk") == "a***@b***.uk"


# ── any address; ownership via the mailbox ────────────────────

def test_any_address_nothing_checked_until_run(m, outbox, make_user, client_for, cfg, sources):
    c = client_for(make_user(USER))
    r = _request(c, OTHER)                                           # not the account address
    assert b"Nothing is checked until" in r.data
    tok = _link(outbox, OTHER)
    row = m.SelfCheck.query.one()
    assert row.status == "pending" and OTHER not in row.email_enc and not sources["calls"]
    page = client_for(None).get(f"/email-check/c/{tok}")
    html = page.get_data(as_text=True)
    assert page.status_code == 200 and "s***o@g***.com" in html     # who requested it
    assert "Run the check" in html and "I didn't request this" in html
    assert page.headers["Referrer-Policy"] == "no-referrer" and page.headers["Cache-Control"] == "no-store"
    assert 'href="/email-check/privacy"' in html
    assert not sources["calls"] and m.SelfCheck.query.one().status == "pending"   # GET: nothing
    assert client_for(None).post(f"/email-check/c/{tok}", data={"action": "run"}).status_code == 400
    _post(client_for, tok)
    assert sources["calls"] == [exec_sources.HR_URL, exec_sources.XON_URL]   # same sources
    assert m.SelfCheck.query.one().status == "done"


def test_i_didnt_request_this_cancels(m, outbox, make_user, client_for, cfg, sources):
    _request(client_for(make_user(USER)), OTHER)
    tok = _link(outbox, OTHER)
    r = _post(client_for, tok, "not_me")
    assert "Nothing was checked" in r.get_data(as_text=True)
    assert m.SelfCheck.query.one().status == "cancelled" and not sources["calls"]
    assert client_for(None).get(f"/email-check/c/{tok}").status_code == 404
    assert _post(client_for, tok).status_code == 404


# ── anti-spam ─────────────────────────────────────────────────

def test_max_5_pending_links_per_user(m, outbox, make_user, client_for, cfg, sources):
    c = client_for(make_user(USER))
    for i in range(5):
        _request(c, f"addr{i}@org.test")
    r = _request(c, "addr5@org.test")
    assert b"5 unused links waiting" in r.data and not _links(outbox, "addr5@org.test")


def test_max_3_links_to_same_address_per_day(m, outbox, make_user, client_for, cfg, sources):
    for i in range(3):
        _request(client_for(make_user(f"u{i}@org.test")), OTHER)
    r = _request(client_for(make_user("u9@org.test")), OTHER)
    assert b"Too many links have been sent to that address today" in r.data
    assert len(_links(outbox, OTHER)) == 3


# ── plan limits (counted when a check runs) ───────────────────

def test_free_plan_one_run_per_7_days_counted_on_run(m, outbox, make_user, client_for, cfg,
                                                    sources):
    u = make_user(USER)
    c = client_for(u)
    _request(c, "a@org.test")
    _request(c, "b@org.test")                                        # requests don't count
    assert svc.self_check_quota(u)["used"] == 0
    _post(client_for, _link(outbox, "a@org.test"))
    r = _post(client_for, _link(outbox, "b@org.test"))               # run → over the limit
    assert "plan limit" in r.get_data(as_text=True)
    assert sources["calls"].count(exec_sources.HR_URL) == 1
    r = _request(c, "c@org.test")
    assert b"1 email check(s) per 7 days" in r.data and not _links(outbox, "c@org.test")


def test_basic_plan_three_per_day(m, outbox, make_user, client_for, cfg, sources, set_plan):
    u = set_plan(make_user(USER), "basic")
    c = client_for(u)
    for i in range(3):
        _request(c, f"x{i}@org.test")
        _post(client_for, _link(outbox, f"x{i}@org.test"))
    assert svc.self_check_quota(u) == {"limit": 3, "days": 1, "used": 3,
                                       "next": svc.self_check_quota(u)["next"]}
    r = _request(c, "x3@org.test")
    assert b"3 email check(s) per day" in r.data


def test_same_address_once_per_7_days_points_to_existing(m, outbox, make_user, client_for, cfg,
                                                         sources):
    sources["hr"][OTHER] = HR_INFECTED
    _request(client_for(make_user(USER)), OTHER)
    _post(client_for, _link(outbox, OTHER))
    calls = len(sources["calls"])
    r = _request(client_for(make_user("second@org.test")), OTHER)
    assert b"was checked on" in r.data and b"e-mailed the link to those results" in r.data
    resent = [x for x in outbox.msgs if x["To"] == OTHER][-1]
    assert "existing results" in text(resent)
    tok = LINK_RE.search(text(resent)).group(1)
    html = client_for(None).get(f"/email-check/c/{tok}").get_data(as_text=True)
    assert ">High<" in html                                          # the existing results
    assert len(sources["calls"]) == calls                            # nothing re-run
    second = svc.current_app.config["USER_MODEL"].query.filter_by(email="second@org.test").one()
    assert svc.self_check_quota(second)["used"] == 0                 # no quota used


def test_second_pending_link_to_same_address_doesnt_run(m, outbox, make_user, client_for, cfg,
                                                       sources, set_plan):
    a = set_plan(make_user(USER), "basic")
    b = set_plan(make_user("b@org.test"), "basic")
    _request(client_for(a), OTHER)
    _request(client_for(b), OTHER)
    first, second = _links(outbox, OTHER)
    _post(client_for, first)
    r = _post(client_for, second)
    assert "already checked on" in r.get_data(as_text=True)
    assert sources["calls"].count(exec_sources.HR_URL) == 1


# ── same rules as the executive check ─────────────────────────

def test_minimisation_tiers_attribution(m, outbox, make_user, client_for, cfg, sources):
    sources["hr"][USER] = HR_INFECTED
    sources["xon"][USER] = XON_FOUND
    _request(client_for(make_user(USER)))
    tok = _link(outbox)
    _post(client_for, tok)
    raw = json.dumps(svc.decrypt_results(m.SelfCheck.query.one()))
    html = client_for(None).get(f"/email-check/c/{tok}").get_data(as_text=True)
    for leak in FORBIDDEN_VALUES + XON_FORBIDDEN:
        assert leak not in raw and leak not in html, leak
    assert ">High<" in html and "LinkedIn" in html
    assert 'Breach data: <a href="https://xposedornot.com/">XposedOrNot</a>' in html
    assert "Not checked: HIBP not enabled" in html


def test_failed_source_never_clean_and_retry(m, outbox, make_user, client_for, cfg, sources):
    sources["hr_code"] = 503
    _request(client_for(make_user(USER)))
    tok = _link(outbox)
    _post(client_for, tok)
    row = m.SelfCheck.query.one()
    assert row.status == "failed" and "HTTP 503" in row.last_error and not row.results_enc
    html = client_for(None).get(f"/email-check/c/{tok}").get_data(as_text=True)
    assert "could not finish" in html and "No infostealer infections" not in html
    sources["hr_code"] = 200
    _post(client_for, tok, "retry")
    assert m.SelfCheck.query.one().status == "done"


def test_shared_xposedornot_budget(m, outbox, make_user, client_for, cfg, sources, monkeypatch,
                                   tmp_path):
    monkeypatch.setenv("SOURCE_BUDGET_DB", str(tmp_path / "b.db"))
    monkeypatch.setattr(source_budget, "settings", lambda: {
        "daily": {"xposedornot": 1}, "scheduled_max_fraction": 0.5})
    assert source_budget.try_consume("xposedornot", "manual")       # e.g. an executive check
    _request(client_for(make_user(USER)))
    tok = _link(outbox)
    _post(client_for, tok)
    html = client_for(None).get(f"/email-check/c/{tok}").get_data(as_text=True)
    assert exec_sources.XON_URL not in sources["calls"]
    assert "Not checked: daily budget reached" in html


def test_delete_purge_and_scheduler_job(m, outbox, make_user, client_for, cfg, sources,
                                        monkeypatch):
    _request(client_for(make_user(USER)))
    tok = _link(outbox)
    _post(client_for, tok)
    _post(client_for, tok, "delete")
    assert m.SelfCheck.query.count() == 0
    assert client_for(None).get(f"/email-check/c/{tok}").status_code == 404
    _request(client_for(make_user("p@org.test")), "p@org.test")
    assert svc.purge_self_checks(core.utcnow() + timedelta(hours=25)) == 1
    import scheduler.scan_scheduler as ss
    monkeypatch.setattr(billing_flag, "exec_exposure_enabled", lambda: False)
    monkeypatch.setattr(billing_flag, "email_check_enabled", lambda: True)
    assert [n for n, _i, _f in ss.maintenance_jobs()] == ["email_check_purge"]


def test_privacy_notice_versioned_for_legal_review(m, client_for):
    r = client_for(None).get("/email-check/privacy")
    html = r.get_data(as_text=True)
    assert r.status_code == 200 and svc.SELF_NOTICE_VERSION in html and "legal review" in html
    assert r.headers["Referrer-Policy"] == "no-referrer"
    # its own version constant, separate from the executive notice
    assert "SELF_NOTICE_VERSION" in dir(svc) and core.NOTICE_VERSION not in html


def test_audit_has_no_address_or_results(m, outbox, make_user, client_for, cfg, sources):
    sources["hr"][USER] = HR_INFECTED
    _request(client_for(make_user(USER)), OTHER)
    _post(client_for, _link(outbox, OTHER))
    rows = " ".join(f"{a.event} {a.actor_ref} {a.outcome} {a.detail}" for a in m.Audit.query
                    if a.event.startswith("selfcheck"))
    assert "selfcheck_finished" in rows and f"notice={svc.SELF_NOTICE_VERSION}" in rows
    for leak in (USER, OTHER, "High", "high"):
        assert leak not in rows


def test_not_checked_wording_is_neutral_on_both_pages(m, outbox, make_user, client_for, cfg,
                                                     sources):
    """Shared sources say e.g. "Not checked: HIBP not enabled" — never 'executive checks' —
    on the executive results page and on the email-check page."""
    from tests.test_exec_checks import _setup_confirmed, _invite_tokens, _decide, _results_link
    from tests.test_exec_invitations import EXECS
    cfg.update(hudsonrock_enabled=False, xposedornot_enabled=False, hibp_enabled=False)
    expected = ("Not checked: Hudson Rock not enabled", "Not checked: XposedOrNot not enabled",
                "Not checked: HIBP not enabled")
    # executive check
    _setup_confirmed(m, outbox, make_user, client_for)
    _decide(client_for, _invite_tokens(outbox)[EXECS[0]], "yes")
    exec_html = client_for(None).get(
        f"/exec/r/{_results_link(outbox, EXECS[0])}").get_data(as_text=True)
    # email check
    _request(client_for(make_user(USER)))
    tok = _link(outbox)
    _post(client_for, tok)
    self_html = client_for(None).get(f"/email-check/c/{tok}").get_data(as_text=True)
    for html in (exec_html, self_html):
        for text_ in expected:
            assert text_ in html, text_
        assert "executive checks" not in html
        assert ">Not assessed<" in html                              # nothing ran → never Low
    assert not sources["calls"]
