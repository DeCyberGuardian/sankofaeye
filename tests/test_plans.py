"""
Plans without online payment: defaults, limits, expiry, feature gating, admin-only
changes with audit, downgrades that delete nothing, honest reports, and no payment
routes.

    venv/bin/python -m pytest tests/test_plans.py
"""

import importlib.util
import os
import re
import sys
from datetime import date, timedelta
from unittest import mock

import pytest

from utils import billing_flag
from utils import coverage as cov
from utils import plans
from utils.completeness import assess

ADMIN = "admin@test.local"
TODAY = date(2026, 12, 1)


@pytest.fixture(autouse=True)
def _fixed_today(monkeypatch):
    monkeypatch.setattr(plans, "_today", lambda: TODAY)


def _admin_client(client_for, make_user, token="tok-1"):
    c = client_for(make_user(ADMIN))
    with c.session_transaction() as s:
        s["admin_csrf"] = token
    return c, token


def _job(db, models, app, user, domain="example.com", status="complete"):
    """A finished scan with real files on disk (pdf, exec, json)."""
    import uuid
    jid = str(uuid.uuid4())
    d = os.path.join(app.config["SCAN_OUTPUT_DIR"], jid)
    os.makedirs(d, exist_ok=True)
    paths = {}
    for kind, name in (("pdf", "full.pdf"), ("exec", "exec.pdf"), ("json", "f.json")):
        p = os.path.join(d, name)
        with open(p, "w") as f:
            f.write('{"findings": {"target": "%s"}, "scoring": {"findings": []}}' % domain
                    if kind == "json" else "%PDF-1.4 test")
        paths[kind] = p
    job = models.ScanJob(id=jid, user_id=user.id, domain=domain, status=status,
                         pdf_path=paths["pdf"], exec_path=paths["exec"],
                         json_path=paths["json"])
    db.session.add(job)
    db.session.commit()
    return job


def _api(client, user, path="/api/v1/me"):
    return client.get(path, headers={"X-API-Key": user.api_key})


# ── defaults ──────────────────────────────────────────────────

def test_new_account_defaults_to_free(app, db, models, client_for):
    r = client_for().post("/register", data={"email": "new@org.test", "password": "longpassword",
                                             "confirm_password": "longpassword"},
                          follow_redirects=True)
    assert b"Free plan (3 scans a day)" in r.data
    u = models.User.query.filter_by(email="new@org.test").one()
    assert models.UserPlan.query.filter_by(user_id=u.id).first() is None
    assert plans.plan_for(u) == "free" and u.daily_scan_limit == 3
    assert plans.features_for(u) == {"domain_scan", "pdf_report"}


def test_legacy_users_plan_column_is_ignored(make_user):
    u = make_user("old@org.test", plan="professional")       # e.g. create_admin default
    assert plans.plan_for(u) == "free" and not plans.has_feature(u, "api")


def test_config_defaults_match_spec():
    cat = plans.catalog()
    assert list(cat) == ["free", "basic", "professional", "enterprise"]
    assert [cat[k]["daily_scan_limit"] for k in cat] == [3, 10, 25, 200]
    assert cat["free"]["features"] == ["domain_scan", "pdf_report"]
    assert set(cat["basic"]["features"]) == {"domain_scan", "pdf_report", "exec_onepager",
                                            "alerts"}
    assert set(cat["professional"]["features"]) - set(cat["basic"]["features"]) == \
        {"lookalike_domains", "api", "monitoring"}
    assert set(cat["enterprise"]["features"]) - set(cat["professional"]["features"]) == \
        {"exec_email_check", "name_watch", "siem_export"}
    assert plans.note("exec_onepager") == "Available on Basic"
    assert plans.note("siem_export") == "Available on Enterprise"


def test_unknown_feature_in_config_is_dropped(monkeypatch):
    monkeypatch.setattr(plans, "_raw_config", lambda: {
        "free": {"name": "Free", "daily_scan_limit": 2, "features": ["domain_scan", "teleport"]}})
    cat = plans.catalog()
    assert cat["free"]["features"] == ["domain_scan"] and cat["free"]["daily_scan_limit"] == 2


# ── limits per plan ───────────────────────────────────────────

@pytest.mark.parametrize("plan,limit", [("free", 3), ("basic", 10), ("professional", 25),
                                        ("enterprise", 200)])
def test_daily_limit_per_plan(db, models, make_user, client_for, set_plan, plan, limit):
    u = make_user(f"{plan}@org.test")
    if plan != "free":
        set_plan(u, plan)
    assert u.daily_scan_limit == limit
    for i in range(limit):
        db.session.add(models.ScanJob(user_id=u.id, domain=f"d{i}.example", status="complete"))
    db.session.commit()
    c = client_for(u)
    r = c.post("/scan", data={"domain": "new.example", "authorized": "yes"},
               follow_redirects=True)
    name = plans.plan_name(plan).encode()
    assert b"Daily limit reached for the " + name + b" plan (%d/%d)" % (limit, limit) in r.data
    r = c.post("/api/v1/scan", json={"domain": "new.example", "authorized": True},
               headers={"X-API-Key": u.api_key})
    if plans.has_feature(u, "api"):
        assert r.status_code == 429 and r.json["error"] == "daily_limit_reached"
    else:
        assert r.status_code == 403 and r.json["error"] == "feature_unavailable"
    assert models.ScanJob.query.filter_by(user_id=u.id).count() == limit


def test_admins_uncapped(make_user):
    admin = make_user(ADMIN)
    assert admin.daily_scan_limit == -1 and plans.plan_info(admin)["left"] == -1


def test_dashboard_badge_scans_left_and_beta_pill(db, models, make_user, client_for):
    u = make_user("alice@org.test")
    db.session.add(models.ScanJob(user_id=u.id, domain="a.example", status="complete"))
    db.session.commit()
    html = client_for(u).get("/dashboard").data.decode()
    assert re.search(r'class="plan-badge"[^>]*>Free<', html)
    assert "beta-pill" in html and ">Beta<" in html
    assert re.search(r"Scans left today</div>\s*<div[^>]*>\s*2 of 3", html)
    admin_html = client_for(make_user(ADMIN)).get("/dashboard").data.decode()
    assert re.search(r'class="plan-badge"[^>]*>Admin<', admin_html) and "Unlimited" in admin_html


# ── expiry ────────────────────────────────────────────────────

def test_expired_plan_falls_back_to_free(db, models, make_user, client_for, set_plan):
    u = make_user("exp@org.test")
    set_plan(u, "basic", TODAY)                    # valid through today (UTC)
    assert plans.plan_for(u) == "basic"
    set_plan(u, "basic", TODAY - timedelta(days=1))
    assert plans.plan_for(u) == "free" and u.daily_scan_limit == 3
    assert not plans.has_feature(u, "exec_onepager")
    row = models.UserPlan.query.filter_by(user_id=u.id).one()      # kept, not deleted
    assert row.plan == "basic"
    html = client_for(u).get("/dashboard").data.decode()
    assert "Basic plan has expired; you are on Free" in html


# ── gating ────────────────────────────────────────────────────

def test_free_gates_show_notes_not_errors(app, db, models, make_user, client_for):
    u = make_user("free@org.test")
    job = _job(db, models, app, u)
    c = client_for(u)
    assert c.get(f"/reports/{job.id}/download/full").status_code == 200       # pdf_report
    r = c.get(f"/reports/{job.id}/download/exec", follow_redirects=True)
    assert r.status_code == 200 and b"Executive one-pager: Available on Basic" in r.data
    assert b"Available on Basic" in c.get("/reports").data                    # inline note
    alerts = c.get("/tracker/alerts").data.decode()
    assert "Alerts:</strong> Available on Basic" in alerts and "<fieldset disabled" in alerts
    r = _api(client_for(), u)
    assert r.status_code == 403 and r.json["error"] == "feature_unavailable"
    assert "Available on Professional" in r.json["message"]
    assert b"API access:</strong> Available on Professional" in c.get("/settings/api").data


def test_plan_unlocks_features(app, db, models, make_user, client_for, set_plan):
    u = make_user("payer@org.test")
    job = _job(db, models, app, u)
    c = client_for(u)
    set_plan(u, "basic")
    assert c.get(f"/reports/{job.id}/download/exec").status_code == 200
    assert b"<fieldset disabled" not in c.get("/tracker/alerts").data
    assert _api(client_for(), u).status_code == 403
    set_plan(u, "professional")
    assert _api(client_for(), u).status_code == 200
    r = _api(client_for(), u, f"/api/v1/export/splunk/{job.id}")
    assert r.status_code == 403 and "Available on Enterprise" in r.json["message"]
    set_plan(u, "enterprise")
    assert _api(client_for(), u, f"/api/v1/export/splunk/{job.id}").status_code == 200
    assert _api(client_for(), u, f"/api/v1/export/elastic/{job.id}").status_code == 200


def test_admins_bypass_every_gate(app, db, models, make_user, client_for):
    admin = make_user(ADMIN)
    assert all(plans.has_feature(admin, f) for f in plans.FEATURES)
    job = _job(db, models, app, admin)
    assert client_for(admin).get(f"/reports/{job.id}/download/exec").status_code == 200
    assert _api(client_for(), admin, f"/api/v1/export/splunk/{job.id}").status_code == 200


def test_exec_self_service_gated_by_plan(monkeypatch, make_user, client_for, set_plan):
    monkeypatch.setenv("OPERATOR_NAME", "Op Ltd")
    monkeypatch.setenv("OPERATOR_PRIVACY_CONTACT", "privacy@op.test")
    u = make_user("co@org.test")
    r = client_for(u).get("/exec/redeem")
    assert r.status_code == 200 and b"Available on Enterprise" in r.data
    assert b'name="code"' not in r.data
    set_plan(u, "enterprise")
    assert b'name="code"' in client_for(u).get("/exec/redeem").data


def test_aegis_ai_available_to_all_logged_in(app, db, models, make_user, client_for):
    u = make_user("free@org.test")
    job = _job(db, models, app, u)
    with open(job.json_path, "w") as f:
        f.write("{}")                                   # page without findings detail
    r = client_for(u).get(f"/reports/{job.id}/findings")
    assert r.status_code == 200 and b'id="aegis-question"' in r.data


def test_alert_engine_dispatches_only_with_alerts_feature(app):
    import alerts.alert_engine as ae
    from utils import notify
    sent, owner = [], []
    with mock.patch.object(ae, "send_email_alert", side_effect=lambda *a, **k: sent.append(a) or True), \
         mock.patch.object(notify, "send_owner_alert",
                           side_effect=lambda *a, **k: owner.append(a) or True):
        with billing_flag.scan_owner("free@org.test", {"domain_scan", "pdf_report"}):
            assert ae.dispatch_alert("NEW_FINDING", "x.example", "d", channels=["email"],
                                     email="soc@org.test") == {}
        assert not sent and not owner
        with billing_flag.scan_owner("basic@org.test", {"domain_scan", "alerts"}):
            ae.dispatch_alert("NEW_FINDING", "x.example", "d", channels=["email"],
                              email="soc@org.test")
        assert owner and owner[0][0] == "basic@org.test" and not sent   # owner only
        with billing_flag.scan_owner(ADMIN, set()):                 # admins bypass
            ae.dispatch_alert("NEW_FINDING", "x.example", "d", channels=["email"],
                              email="soc@org.test")
        assert len(sent) == 1 and sent[0][0] == "soc@org.test"


def test_scheduler_picks_only_monitoring_users(make_user, set_plan):
    free, pro, admin = make_user("f@org.test"), make_user("p@org.test"), make_user(ADMIN)
    set_plan(pro, "professional")
    picked = {u.email: days for u, days in plans.scheduled_users([free, pro, admin])}
    assert picked == {"p@org.test": 7, ADMIN: 7}


# ── honest reports ────────────────────────────────────────────

def _real_pipeline():
    """Load the real sankofaeye.py (conftest stubs the module) without loading .env."""
    if "sankofaeye_real" in sys.modules:
        return sys.modules["sankofaeye_real"]
    path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                        "sankofaeye.py")
    spec = importlib.util.spec_from_file_location("sankofaeye_real", path)
    mod = importlib.util.module_from_spec(spec)
    with mock.patch("dotenv.load_dotenv", lambda *a, **k: False):
        spec.loader.exec_module(mod)
    sys.modules["sankofaeye_real"] = mod
    return mod


class _Log:
    def __getattr__(self, name):
        return lambda *a, **k: None


def test_lookalike_check_skipped_by_plan_is_reported_not_clean():
    sk = _real_pipeline()
    findings, scoring = {"data_coverage": []}, {"score": 10}
    with mock.patch.object(sk, "detect_phishing_infrastructure") as det, \
         billing_flag.scan_owner("free@org.test", {"domain_scan", "pdf_report"}):
        sk.lookalike_check("x.example", findings, scoring, {}, _Log())
    det.assert_not_called()
    assert findings["phishing_intel"] == {"status": "skipped",
                                          "reason": "available on Professional"}
    row = cov.lookup(findings["data_coverage"], "lookalike")
    assert row["state"] == "Skipped" and row.get("plan_skipped")
    assert cov.coverage_note(row) == "Not checked: available on Professional"
    assert cov.count_or_na(0, findings["data_coverage"], "lookalike") == "n/a"   # never "0"
    assert "Lookalike / phishing domains available on Professional" in \
        cov.not_checked_text(findings["data_coverage"], "lookalike")

    findings = {"data_coverage": []}
    with mock.patch.object(sk, "detect_phishing_infrastructure",
                           return_value={"total_threats": 0, "lookalike_domains": []}) as det, \
         billing_flag.scan_owner("pro@org.test", {"lookalike_domains"}):
        sk.lookalike_check("x.example", findings, scoring, {}, _Log())
    det.assert_called_once()
    assert cov.lookup(findings["data_coverage"], "lookalike")["state"] == "OK"


def test_plan_skipped_row_in_pdf_coverage_box():
    import reports.pdf_generator as pdfgen
    S = pdfgen.build_styles()
    box = pdfgen.build_coverage_box([cov.plan_skipped("lookalike", "available on Professional")], S)
    cells = [p.getPlainText() for p in box._cellvalues[1]]
    assert cells[0] == "Lookalike / phishing domains"
    assert "Skipped" in cells[1] and "OK" not in cells[1]
    assert cells[2] == "Not checked: available on Professional"


def test_plan_skipped_counts_like_any_not_checked_source():
    skipped = {"data_coverage": [cov.plan_skipped("lookalike", "available on Professional")]}
    res = assess(skipped, {"core_checks": ["lookalike"]})
    assert res["provisional"] and res["core_checks_failed"] == ["lookalike / phishing domains"]
    ok = {"data_coverage": [cov.entry("lookalike", "ok")]}
    assert not assess(ok, {"core_checks": ["lookalike"]})["provisional"]
    # same treatment as any other source that wasn't checked
    other = {"data_coverage": [cov.entry("hibp", "skipped")]}
    assert assess(other, {"core_checks": ["hibp"]})["provisional"]


# ── downgrades and expiry delete nothing ──────────────────────

def test_downgrade_keeps_settings_reports_and_schedule(app, db, models, make_user, client_for,
                                                       set_plan):
    u = make_user("down@org.test")
    set_plan(u, "professional")
    c = client_for(u)
    c.post("/tracker/alerts", data={"alert_email": "soc@org.test", "channels": ["email"],
                                    "webhook_url": "https://hooks.example/x"})
    job = _job(db, models, app, u)
    assert plans.scheduled_users([u])

    set_plan(u, "free")                                   # downgrade
    db.session.expire_all()
    u = db.session.get(models.User, u.id)
    assert u.alert_email == "soc@org.test" and u.alert_webhook == "https://hooks.example/x"
    page = c.get("/tracker/alerts").data.decode()
    assert "<fieldset disabled" in page and 'value="soc@org.test"' in page   # kept, inactive
    c.post("/tracker/alerts", data={"alert_email": "", "channels": [], "webhook_url": ""})
    db.session.expire_all()
    assert db.session.get(models.User, u.id).alert_email == "soc@org.test"  # not wiped
    assert c.get(f"/reports/{job.id}/download/exec").status_code == 302     # gated
    assert os.path.exists(job.exec_path) and db.session.get(models.ScanJob, job.id)
    assert plans.scheduled_users([u]) == []                                 # inactive

    set_plan(u, "professional")                           # restored
    assert c.get(f"/reports/{job.id}/download/exec").status_code == 200
    assert b"<fieldset disabled" not in c.get("/tracker/alerts").data
    assert plans.scheduled_users([u])


def test_expiry_also_deletes_nothing(app, db, models, make_user, client_for, set_plan):
    u = make_user("lapse@org.test")
    set_plan(u, "basic", TODAY - timedelta(days=3))
    u.alert_email = "soc@org.test"
    db.session.commit()
    job = _job(db, models, app, u)
    c = client_for(u)
    assert c.get(f"/reports/{job.id}/download/exec").status_code == 302
    set_plan(u, "basic", TODAY + timedelta(days=30))       # renewed
    assert c.get(f"/reports/{job.id}/download/exec").status_code == 200
    assert db.session.get(models.User, u.id).alert_email == "soc@org.test"


# ── admin-only plan changes + audit ───────────────────────────

def test_plan_changes_admin_only(make_user, client_for, models):
    u = make_user("alice@org.test")
    c = client_for(u)
    with c.session_transaction() as s:
        s["admin_csrf"] = "tok"
    assert c.get("/admin/users").status_code == 403
    r = c.post(f"/admin/users/{u.id}/plan", data={"plan": "enterprise", "csrf_token": "tok"})
    assert r.status_code == 403
    anon = client_for().get("/admin/users")
    assert anon.status_code == 302 and "/login" in anon.headers["Location"]
    assert models.UserPlan.query.count() == 0 and models.PlanChange.query.count() == 0


def test_admin_sets_plan_and_every_change_is_audited(db, make_user, client_for, models):
    u = make_user("alice@org.test")
    c, tok = _admin_client(client_for, make_user)
    assert b"alice@org.test" in c.get("/admin/users").data
    url = f"/admin/users/{u.id}/plan"
    assert c.post(url, data={"plan": "basic"}).status_code == 400              # no CSRF
    c.post(url, data={"plan": "platinum", "csrf_token": tok})                  # unknown plan
    c.post(url, data={"plan": "basic", "expires_on": "2026-11-30", "csrf_token": tok})  # past
    assert models.PlanChange.query.count() == 0 and plans.plan_for(u) == "free"

    c.post(url, data={"plan": "basic", "expires_on": "2027-01-31", "csrf_token": tok})
    c.post(url, data={"plan": "basic", "expires_on": "2027-01-31", "csrf_token": tok})  # no-op
    c.post(url, data={"plan": "basic", "expires_on": "2027-03-31", "csrf_token": tok})  # expiry only
    c.post(url, data={"plan": "free", "csrf_token": tok})
    db.session.expire_all()
    rows = models.PlanChange.query.order_by(models.PlanChange.id).all()
    assert [(r.old_plan, r.new_plan, r.old_expires_on, r.new_expires_on) for r in rows] == [
        ("free", "basic", None, date(2027, 1, 31)),
        ("basic", "basic", date(2027, 1, 31), date(2027, 3, 31)),
        ("basic", "free", date(2027, 3, 31), None),
    ]
    assert all(r.changed_by == ADMIN and r.user_email == "alice@org.test" for r in rows)
    html = c.get("/admin/users").data.decode()
    assert "Plan changes" in html and html.count(ADMIN) >= 3


# ── pricing, no payment ───────────────────────────────────────

def test_pricing_public_contact_us_and_mailto(monkeypatch, client_for, make_user):
    monkeypatch.setenv("OPERATOR_SALES_CONTACT", "sales@op.test")
    html = client_for().get("/pricing").data.decode()
    for name in ("Free", "Basic", "Professional", "Enterprise"):
        assert f">{name}</h2>" in html
    assert html.count("Contact us") >= 4                       # empty price_text
    assert "mailto:sales@op.test?subject=SankofaEye%20plan%3A%20Basic" in html
    assert "<form" not in html.split('<div class="container">', 2)[-1]
    u = make_user("alice@org.test")
    page = client_for(u).get("/pricing").data.decode()
    assert "Your current plan" in page and "alice%40org.test" in page


def test_sales_contact_falls_back_to_privacy_contact(monkeypatch):
    monkeypatch.delenv("OPERATOR_SALES_CONTACT", raising=False)
    monkeypatch.setenv("OPERATOR_PRIVACY_CONTACT", "privacy@op.test")
    assert plans.sales_contact() == "privacy@op.test"


def test_no_payment_routes_registered(app, client_for):
    assert app.config["BILLING_ENABLED"] is False and app.config["TWILIO_ENABLED"] is False
    rules = [r.rule.lower() for r in app.url_map.iter_rules()]
    for word in ("billing", "checkout", "paystack", "stripe", "webhook", "subscribe"):
        assert not [r for r in rules if word in r], word
    assert "routes.billing" not in sys.modules
    assert client_for().get("/billing/checkout/basic").status_code == 404
