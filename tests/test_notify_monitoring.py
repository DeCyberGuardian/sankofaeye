"""
Owner-only e-mail routing (with confirmed alert address), report-ready e-mails
without attachments or findings, opt-in weekly monitoring, per-source daily
budgets, and access control between users.

    venv/bin/python -m pytest tests/test_notify_monitoring.py
"""

import json
import os
import re
import sys
import uuid
from datetime import timedelta
from unittest import mock

import pytest

from utils import billing_flag
from utils import coverage as cov
from utils import exec_exposure as core
from utils import exec_mailer
from utils import notify
from utils import source_budget

ADMIN = "admin@test.local"
BASE = "https://sankofaeye.example"
CONFIG_ALERTS = "operator-soc@config.example"


@pytest.fixture(autouse=True)
def _hermetic_config(monkeypatch):
    """Never read the real config.yaml here: default plans, no budgets, no operator,
    no config.alerts. (Env is already scrubbed in conftest.)"""
    monkeypatch.setattr(billing_flag, "_yaml", lambda: {})
    for k in ("SMTP_USER", "SMTP_PASSWORD", "SMTP_PORT", "ALERT_WEBHOOK_URL",
              "OPERATOR_NAME", "OPERATOR_PRIVACY_CONTACT", "OPERATOR_SALES_CONTACT"):
        monkeypatch.delenv(k, raising=False)


class Mailbox(list):
    def subjects(self):
        return [m["Subject"] for m in self]

    def with_subject(self, subject):
        found = [m for m in self if m["Subject"] == subject]
        assert len(found) == 1, f"expected one {subject!r}; captured: {self.subjects()}"
        return found[0]


@pytest.fixture
def mail(monkeypatch):
    """SMTP mocked (fake host/sender/base URL); every message is captured."""
    monkeypatch.setenv("PUBLIC_BASE_URL", BASE)
    monkeypatch.setenv("SMTP_HOST", "smtp.test.invalid")
    monkeypatch.setenv("SMTP_FROM", "SankofaEye <no-reply@test.invalid>")
    box = Mailbox()
    with mock.patch.object(exec_mailer, "send", side_effect=lambda m: box.append(m) or (True, "")):
        yield box


def _body(msg):
    return msg.get_body(preferencelist=("plain",)).get_content()


def _no_attachments(msg):
    return not list(msg.iter_attachments()) and "application/pdf" not in msg.as_string()


def _basic(set_plan, user):
    return set_plan(user, "basic")


def _save_alert_address(client, address):
    return client.post("/tracker/alerts", data={"alert_email": address, "channels": ["email"],
                                                "webhook_url": ""})


def _confirm_token(mail):
    msg = [m for m in mail if m["Subject"] == "Confirm your SankofaEye alert address"][-1]
    return re.search(re.escape(BASE) + r"/tracker/alerts/confirm/([A-Za-z0-9_\-]+)",
                     _body(msg)).group(1)


def test_real_env_is_never_loaded_in_tests():
    # Guard: tests/test_phase_a_setup.py imports the real sankofaeye.py, which calls
    # load_dotenv(); conftest neutralises it so no real SMTP / base URL leaks in.
    import dotenv
    assert dotenv.load_dotenv() is False
    for k in ("SMTP_HOST", "SMTP_USER", "SMTP_PASSWORD", "PUBLIC_BASE_URL", "ALERT_WEBHOOK_URL"):
        assert not os.environ.get(k), f"{k} leaked into the test environment"


# ── 1. recipient routing + confirmation ───────────────────────

def test_recipient_is_account_email_until_alert_address_confirmed(db, models, make_user,
                                                                   client_for, set_plan, mail):
    u = _basic(set_plan, make_user("alice@org.test"))
    c = client_for(u)
    assert notify.recipient_for(u) == "alice@org.test"
    _save_alert_address(c, "SOC@Org.test")
    db.session.expire_all()
    u = db.session.get(models.User, u.id)
    assert u.alert_email == "soc@org.test"
    assert notify.recipient_for(u) == "alice@org.test"            # not yet confirmed
    conf = mail.with_subject("Confirm your SankofaEye alert address")
    assert conf["To"] == "soc@org.test"
    tok = _confirm_token(mail)
    row = models.AlertEmailToken.query.one()
    assert row.token_hmac == core.token_hash(tok, "alert_confirm") and tok not in row.token_hmac
    assert row.expires_at - row.created_at == timedelta(days=7)

    anon = client_for()
    page = anon.get(f"/tracker/alerts/confirm/{tok}")              # GET changes nothing
    assert page.status_code == 200 and b"Confirm" in page.data
    assert page.headers["Referrer-Policy"] == "no-referrer"
    assert "noindex" in page.headers["X-Robots-Tag"] and page.headers["Cache-Control"] == "no-store"
    assert notify.recipient_for(u) == "alice@org.test"
    assert anon.post(f"/tracker/alerts/confirm/{tok}", data={}).status_code == 400   # CSRF
    csrf = re.search(r'name="csrf_token" value="([^"]+)"', page.data.decode()).group(1)
    assert anon.post(f"/tracker/alerts/confirm/{tok}",
                     data={"csrf_token": csrf}).status_code == 200
    db.session.expire_all()
    assert notify.recipient_for(db.session.get(models.User, u.id)) == "soc@org.test"
    # single use
    assert anon.get(f"/tracker/alerts/confirm/{tok}").status_code == 404
    # changing the address again drops back to the account e-mail until re-confirmed
    _save_alert_address(c, "new-soc@org.test")
    db.session.expire_all()
    assert notify.recipient_for(db.session.get(models.User, u.id)) == "alice@org.test"


def test_confirmation_link_expiry_resend_and_address_change(db, models, make_user, client_for,
                                                            set_plan, mail, monkeypatch):
    u = _basic(set_plan, make_user("bob@org.test"))
    c = client_for(u)
    _save_alert_address(c, "soc@org.test")
    first = _confirm_token(mail)
    c.post("/tracker/alerts/resend-confirmation")
    second = _confirm_token(mail)
    assert first != second
    anon = client_for()
    assert anon.get(f"/tracker/alerts/confirm/{first}").status_code == 404     # replaced
    real_now = core.utcnow
    monkeypatch.setattr(core, "utcnow", lambda: real_now() + timedelta(days=8))
    assert anon.get(f"/tracker/alerts/confirm/{second}").status_code == 404    # expired
    monkeypatch.setattr(core, "utcnow", real_now)
    _save_alert_address(c, "other@org.test")                     # address changed
    assert anon.get(f"/tracker/alerts/confirm/{second}").status_code == 404
    assert anon.get("/tracker/alerts/confirm/not-a-real-token").status_code == 404


def test_scan_alert_targets_never_config_for_user_scans():
    cfg = {"alerts": {"email": CONFIG_ALERTS, "phone": "+233200000000"}}
    assert billing_flag.scan_alert_targets(cfg) == (CONFIG_ALERTS, "+233200000000")   # CLI
    with billing_flag.scan_owner(ADMIN, None):
        assert billing_flag.scan_alert_targets(cfg) == (CONFIG_ALERTS, "+233200000000")
    with billing_flag.scan_owner("alice@org.test", {"alerts"}, alert_to="soc@org.test"):
        assert billing_flag.scan_alert_targets(cfg) == ("soc@org.test", None)
    with billing_flag.scan_owner("bob@org.test", {"alerts"}):
        assert billing_flag.scan_alert_targets(cfg) == ("bob@org.test", None)


def test_user_scan_alert_goes_to_owner_only_without_details(app, mail, monkeypatch):
    import alerts.alert_engine as ae
    monkeypatch.setenv("ALERT_WEBHOOK_URL", "https://operator-webhook.example/x")
    posted = []
    monkeypatch.setattr(ae, "send_webhook_alert", lambda *a, **k: posted.append(a) or True)
    with billing_flag.scan_owner("alice@org.test", {"alerts"}, alert_to="soc@org.test"):
        email, phone = billing_flag.scan_alert_targets({"alerts": {"email": CONFIG_ALERTS}})
        res = ae.dispatch_alert("NEW_FINDING", "bank.example",
                                "2 critical/high finding(s): Exposed RDP on 10.0.0.5; SPF missing",
                                score=71, email=email, phone=phone)
    assert res == {"email": True} and not posted
    [msg] = mail
    assert msg["To"] == "soc@org.test" and CONFIG_ALERTS not in msg.as_string()
    text = _body(msg)
    assert "Exposed RDP" not in text and "SPF missing" not in text
    assert f"{BASE}/login" in text and _no_attachments(msg)


# ── 2. "report ready" e-mails ─────────────────────────────────

SECRET_FINDING = "Exposed admin panel at secret-host.bank.example"


def _fake_scan_with_findings(domain, config, output_dir, sector=None):
    with open(os.path.join(output_dir, f"SankofaEye_{domain}_20260101.json"), "w") as f:
        json.dump({"findings": {"target": domain},
                   "scoring": {"score": 64, "rating": "HIGH", "findings": [
                       {"finding": SECRET_FINDING, "severity": "critical"},
                       {"finding": "Weak DMARC", "severity": "high"},
                       {"finding": "Old TLS", "severity": "medium"}]}}, f)
    return None


def test_manual_scan_sends_report_ready_to_owner_only(app, db, models, make_user, client_for,
                                                     mail, wait_jobs, monkeypatch):
    monkeypatch.setattr(sys.modules["sankofaeye"], "run_scan", _fake_scan_with_findings)
    u = make_user("alice@org.test")
    r = client_for(u).post("/scan", data={"domain": "bank.example", "authorized": "yes"})
    assert r.status_code == 302 and "/scan/" in r.headers["Location"]
    wait_jobs()                                  # waits for the notification step too
    [job] = app.config["JOBS"].values()
    assert job["notify"] == "sent", f"notify={job['notify']}; captured: {mail.subjects()}"
    msg = mail.with_subject("Your report for bank.example is ready")
    assert msg["To"] == "alice@org.test" and _no_attachments(msg)
    text = _body(msg)
    assert "Risk score 64/100; 2 high or critical findings." in text
    assert SECRET_FINDING not in text and "Weak DMARC" not in text
    assert f"{BASE}/login" in text


def test_slow_smtp_job_completes_first_and_wait_covers_the_email(app, make_user, client_for,
                                                                 mail, wait_jobs, monkeypatch):
    # Regression for the race: the job is marked complete before the e-mail is sent
    # (SMTP can be slow); wait_jobs must wait for the notification step as well.
    import threading
    monkeypatch.setattr(sys.modules["sankofaeye"], "run_scan", _fake_scan_with_findings)
    release = threading.Event()
    seen_complete_before_send = []

    def slow_send(m):
        jobs = list(app.config["JOBS"].values())
        seen_complete_before_send.append(all(j["status"] == "complete" for j in jobs))
        release.wait(2)
        mail.append(m)
        return True, ""
    monkeypatch.setattr(exec_mailer, "send", slow_send)
    client_for(make_user("slow@org.test")).post(
        "/scan", data={"domain": "bank.example", "authorized": "yes"})
    import time
    time.sleep(0.2)
    [job] = app.config["JOBS"].values()
    assert job["status"] == "complete" and job["notify"] == "pending"   # UI not held up
    release.set()
    wait_jobs()
    assert seen_complete_before_send == [True] and job["notify"] == "sent"
    mail.with_subject("Your report for bank.example is ready")


def test_report_ready_setting_off_sends_nothing(app, db, models, make_user, client_for, mail,
                                                wait_jobs, monkeypatch):
    monkeypatch.setattr(sys.modules["sankofaeye"], "run_scan", _fake_scan_with_findings)
    u = make_user("quiet@org.test")
    c = client_for(u)
    page = c.get("/tracker/alerts").data.decode()
    assert 'name="report_ready" value="1" checked' in page               # default on
    c.post("/tracker/notifications", data={})                             # unticked
    assert notify.report_ready_enabled(u) is False
    c.post("/scan", data={"domain": "bank.example", "authorized": "yes"})
    wait_jobs()                                  # notification step finished
    [job] = app.config["JOBS"].values()
    assert job["status"] == "complete" and job["notify"] == "not_sent"
    assert not [m for m in mail if "is ready" in m["Subject"]], f"captured: {mail.subjects()}"


def _scheduled_setup(app, db, models, make_user, set_plan, tmp_path, domain="bank.example"):
    u = set_plan(make_user("pro@org.test"), "professional")
    db.session.add(models.MonitoredDomain(user_id=u.id, domain=domain, enabled=True))
    db.session.commit()
    jp = tmp_path / "s.json"
    _fake_scan_with_findings(domain, {}, str(tmp_path))
    jp = next(tmp_path.glob("SankofaEye_*.json"))
    pdf = tmp_path / "full.pdf"
    pdf.write_bytes(b"%PDF-1.4 secret report body")
    return u, {"success": True, "pdf_path": str(pdf), "exec_path": str(pdf),
               "json_path": str(jp), "scoring": {"score": 64, "rating": "HIGH"}}


def test_scheduled_report_email_no_pdf_to_confirmed_address(app, db, models, make_user, set_plan,
                                                           mail, tmp_path, monkeypatch):
    import scheduler.scan_scheduler as ss
    u, result = _scheduled_setup(app, db, models, make_user, set_plan, tmp_path)
    u.alert_email = "soc@org.test"
    db.session.add(models.NotifySetting(user_id=u.id, report_ready_email=True,
                                        confirmed_alert_email="soc@org.test"))
    db.session.commit()
    seen = {}

    def fake_run(email, uid, domain, plan, out, config):
        seen.update(kind=billing_flag.current_scan_kind(),
                    targets=billing_flag.scan_alert_targets({"alerts": {"email": CONFIG_ALERTS}}))
        return result
    monkeypatch.setattr(ss, "run_scheduled_scan", fake_run)
    ss.run_all_scheduled(app)
    assert seen == {"kind": "scheduled", "targets": ("soc@org.test", None)}
    msg = mail.with_subject("Your report for bank.example is ready")
    assert msg["To"] == "soc@org.test" and _no_attachments(msg)
    assert SECRET_FINDING not in _body(msg) and b"secret report body" not in msg.as_bytes()


# ── 3. monitoring is opt-in ───────────────────────────────────

def test_existing_scans_are_not_auto_scheduled(app, db, models, make_user, set_plan, monkeypatch):
    import scheduler.scan_scheduler as ss
    u = set_plan(make_user("pro@org.test"), "professional")
    db.session.add(models.ScanJob(user_id=u.id, domain="bank.example", status="complete"))
    db.session.commit()
    ran = []
    monkeypatch.setattr(ss, "run_scheduled_scan", lambda *a, **k: ran.append(a) or {"success": False})
    ss.run_all_scheduled(app)
    assert ran == []


def test_monitoring_toggle_only_for_attested_domains(app, db, models, make_user, client_for,
                                                     set_plan, wait_jobs, monkeypatch):
    import scheduler.scan_scheduler as ss
    u = set_plan(make_user("pro@org.test"), "professional")
    c = client_for(u)
    c.post("/scan", data={"domain": "bank.example", "authorized": "yes"}); wait_jobs()
    c.post("/scan", data={"domain": "nottick.example"})                  # refused: no tick
    page = c.get("/monitoring").data.decode()
    assert "bank.example" in page and "nottick.example" not in page
    assert re.search(r'class="monitor-status">\s*Off', page)             # default off
    tok = re.search(r'name="csrf_token" value="([^"]+)"', page).group(1)
    assert c.post("/monitoring/toggle", data={"domain": "bank.example",
                                              "enabled": "1"}).status_code == 400   # CSRF
    c.post("/monitoring/toggle", data={"domain": "nottick.example", "enabled": "1",
                                       "csrf_token": tok})
    c.post("/monitoring/toggle", data={"domain": "other.example", "enabled": "1",
                                       "csrf_token": tok})
    assert models.MonitoredDomain.query.count() == 0
    c.post("/monitoring/toggle", data={"domain": "bank.example", "enabled": "1",
                                       "csrf_token": tok})
    ran = []
    monkeypatch.setattr(ss, "run_scheduled_scan",
                        lambda email, uid, domain, *a, **k: ran.append(domain) or {"success": False})
    # last scan is recent → not due yet; make it old
    for j in models.ScanJob.query.filter_by(user_id=u.id):
        j.created_at = j.created_at - timedelta(days=8)
    db.session.commit()
    ss.run_all_scheduled(app)
    assert ran == ["bank.example"]
    c.post("/monitoring/toggle", data={"domain": "bank.example", "enabled": "0",
                                       "csrf_token": tok})
    ran.clear()
    ss.run_all_scheduled(app)
    assert ran == [] and models.MonitoredDomain.query.one().enabled is False   # kept, off


def test_monitoring_needs_plan_but_keeps_choices(db, models, make_user, client_for, set_plan,
                                                 wait_jobs):
    u = make_user("free@org.test")
    c = client_for(u)
    c.post("/scan", data={"domain": "bank.example", "authorized": "yes"}); wait_jobs()
    page = c.get("/monitoring").data.decode()
    assert "Weekly monitoring:</strong> Available on Professional" in page
    tok = re.search(r'name="csrf_token" value="([^"]+)"', page).group(1)
    c.post("/monitoring/toggle", data={"domain": "bank.example", "enabled": "1",
                                       "csrf_token": tok})
    assert models.MonitoredDomain.query.count() == 0


# ── 4. per-source daily budgets ───────────────────────────────

@pytest.fixture
def budgets(monkeypatch, tmp_path):
    monkeypatch.setenv("SOURCE_BUDGET_DB", str(tmp_path / "budget.db"))
    monkeypatch.setattr(source_budget, "settings", lambda: {
        "daily": {"hunter": 4, "vt_urlscan": 2, "otx": 10}, "scheduled_max_fraction": 0.5})


def test_budget_manual_first_scheduled_uses_only_whats_left(budgets):
    # scheduled scans stop at half the budget (2 of 4) ...
    assert [source_budget.try_consume("hunter", "scheduled") for _ in range(3)] == \
        [True, True, False]
    # ... leaving the rest for manual scans, which may use the whole budget
    assert [source_budget.try_consume("hunter", "manual") for _ in range(3)] == \
        [True, True, False]
    assert source_budget.used_today("hunter") == 4
    assert source_budget.try_consume("github", "manual")             # no budget configured


def test_budget_reached_source_is_not_checked_never_clean(budgets):
    from tests.test_plans import _real_pipeline, _Log
    sk = _real_pipeline()
    for _ in range(2):
        assert source_budget.try_consume("vt_urlscan", "manual")
    defaults = {"vt_urlscan": {"module": "vt_urlscan", "virustotal": {}, "urlscan": {},
                               "status": "skipped", "error": None},
                "hunter": {"module": "hunter", "status": "skipped", "error": None}}
    module_map = {"vt_urlscan": (None, (), {}), "hunter": (None, (), {})}
    with billing_flag.scan_owner("alice@org.test", set(), kind="manual"):
        sk.apply_source_budgets(module_map, defaults, _Log())
    assert list(module_map) == ["hunter"]                            # hunter still runs
    vt = defaults["vt_urlscan"]
    coverage = cov.build_coverage({"virustotal": vt["virustotal"], "urlscan": vt["urlscan"]})
    for key in ("virustotal", "urlscan"):
        row = cov.lookup(coverage, key)
        assert row["state"] == "Skipped"
        assert cov.coverage_note(row) == "Not checked: daily budget reached"
    assert cov.count_or_na(0, coverage, "virustotal") == "n/a"
    assert "daily budget reached" in cov.not_checked_text(coverage, "virustotal")


def test_scheduled_scan_skips_source_manual_still_gets_it(budgets):
    from tests.test_plans import _real_pipeline, _Log
    sk = _real_pipeline()
    for _ in range(5):
        source_budget.try_consume("otx", "manual")                   # half of 10 used
    mm = {"otx": (None, (), {})}
    res = {"otx": {"module": "otx", "status": "skipped", "error": None}}
    with billing_flag.scan_owner("pro@org.test", set(), kind="scheduled"):
        sk.apply_source_budgets(mm, res, _Log())
    assert mm == {} and res["otx"]["status"] == source_budget.STATUS
    mm = {"otx": (None, (), {})}
    with billing_flag.scan_owner("alice@org.test", set(), kind="manual"):
        sk.apply_source_budgets(mm, res, _Log())
    assert "otx" in mm


# ── 5. access control ─────────────────────────────────────────

def _own_job(app, db, models, user):
    jid = str(uuid.uuid4())
    d = os.path.join(app.config["SCAN_OUTPUT_DIR"], jid)
    os.makedirs(d, exist_ok=True)
    p = os.path.join(d, "f.json")
    with open(p, "w") as f:
        f.write("{}")
    job = models.ScanJob(id=jid, user_id=user.id, domain="alice.example", status="complete",
                         pdf_path=p, exec_path=p, json_path=p, risk_score=50, risk_rating="medium")
    db.session.add(job)
    db.session.commit()
    return job


def test_users_cannot_see_each_others_scans(app, db, models, make_user, client_for, set_plan):
    alice = set_plan(make_user("alice@org.test"), "enterprise")
    mallory = set_plan(make_user("mallory@org.test"), "enterprise")
    job = _own_job(app, db, models, alice)
    app.config["JOBS"][job.id] = {"status": "running", "progress": 50, "message": "x",
                                  "domain": "alice.example", "score": 50}
    m = client_for(mallory)
    for jid in (job.id, str(uuid.uuid4())):                          # theirs, or a guess
        for path in (f"/scan/{jid}", f"/scan/status/{jid}", f"/reports/{jid}/findings",
                     f"/reports/{jid}/download/full", f"/reports/{jid}/download/exec",
                     f"/reports/{jid}/download/json", f"/tracker/{jid}"):
            assert m.get(path).status_code == 404, path
        assert m.post(f"/tracker/{jid}/update",
                      json={"fingerprint": "x", "status": "fixed"}).status_code == 404
        assert m.post("/intelligence/query",
                      json={"job_id": jid, "question": "q"}).status_code == 404
        api = client_for()
        h = {"X-API-Key": mallory.api_key}
        for path in (f"/api/v1/scan/{jid}", f"/api/v1/export/splunk/{jid}",
                     f"/api/v1/export/elastic/{jid}"):
            assert api.get(path, headers=h).status_code == 404, path
    assert b"alice.example" not in m.get("/reports").data
    assert b"alice.example" not in m.get("/dashboard").data
    # the owner can
    a = client_for(alice)
    assert a.get(f"/scan/status/{job.id}").status_code == 200
    assert a.get(f"/reports/{job.id}/download/json").status_code == 200
    app.config["JOBS"].pop(job.id, None)


def test_admin_pages_403_for_non_admins(make_user, client_for):
    c = client_for(make_user("alice@org.test"))
    for path in ("/admin/audit", "/admin/audit?format=csv", "/admin/blocked-domains",
                 "/admin/engagements", "/admin/users"):
        assert c.get(path).status_code == 403, path
    for path in ("/admin/blocked-domains", "/admin/blocked-domains/1/delete",
                 "/admin/users/1/plan", "/admin/engagements", "/admin/engagements/1/revoke",
                 "/admin/engagements/1/send-queued", "/admin/alerts/1/ack"):
        assert c.post(path, data={}).status_code == 403, path
    anon = client_for()
    for path in ("/admin/audit", "/admin/users", "/admin/engagements"):
        r = anon.get(path)
        assert r.status_code == 302 and "/login" in r.headers["Location"], path
