"""Attestation, blocked domains, per-domain cap, scan audit log and admin pages."""

import csv
import io
import re
from datetime import datetime, timedelta

import pytest

from utils.scan_audit import ATTESTATION_VERSION

ADMIN = "admin@test.local"


@pytest.fixture(autouse=True)
def _free_plan_with_api(monkeypatch):
    # These tests drive web + API scans as free users (3/day). Plans normally keep
    # the API for Professional; here the free plan also gets "api" so the domain
    # controls stay under test (plan gating itself: tests/test_plans.py).
    from utils import plans
    cfg = {k: dict(v) for k, v in plans.DEFAULT_PLANS.items()}
    cfg["free"]["features"] = list(cfg["free"]["features"]) + ["api"]
    monkeypatch.setattr(plans, "_raw_config", lambda: cfg)


def web_scan(client, domain, attest=True):
    data = {"domain": domain, "sector": "auto"}
    if attest:
        data["authorized"] = "yes"
    return client.post("/scan", data=data, follow_redirects=True)


def api_scan(client, user, body):
    return client.post("/api/v1/scan", json=body, headers={"X-API-Key": user.api_key})


def csrf_from(html):
    return re.search(r'name="csrf_token" value="([0-9a-f]+)"', html).group(1)


# ── 1. Attestation ────────────────────────────────────────────────────────────

def test_web_scan_without_attestation_is_refused_and_audited(make_user, client_for, models, audit_rows):
    u = make_user("alice@org.test")
    r = web_scan(client_for(u), "example.com", attest=False)

    assert b"written authorisation" in r.data
    assert models.ScanJob.query.count() == 0
    [row] = audit_rows()
    assert (row.outcome, row.source, row.domain, row.user_email) == \
           ("blocked_attestation", "web", "example.com", "alice@org.test")
    assert row.attestation_version is None and row.scan_job_id is None


def test_web_form_shows_required_checkbox(make_user, client_for):
    html = client_for(make_user("alice@org.test")).get("/dashboard").data.decode()
    assert re.search(r'<input type="checkbox" name="authorized" value="yes" required', html)
    assert "I own this domain or have written authorisation to assess it." in html


def test_api_requires_authorized_json_true(make_user, client_for, models, audit_rows, wait_jobs):
    u = make_user("alice@org.test")
    c = client_for()
    for body in ({"domain": "example.com"},
                 {"domain": "example.com", "authorized": False},
                 {"domain": "example.com", "authorized": "true"},
                 {"domain": "example.com", "authorized": 1}):
        r = api_scan(c, u, body)
        assert r.status_code == 400, body
        assert r.json["error"] == "attestation_required"
        assert '"authorized": true' in r.json["message"]
    assert models.ScanJob.query.count() == 0

    r = api_scan(c, u, {"domain": "example.com", "authorized": True})
    assert r.status_code == 202
    wait_jobs()
    rows = audit_rows(source="api")
    assert [x.outcome for x in rows] == ["blocked_attestation"] * 4 + ["allowed"]
    assert rows[-1].scan_job_id == r.json["job_id"]
    assert rows[-1].attestation_version == ATTESTATION_VERSION


# ── 2. Audit rows for allowed requests ────────────────────────────────────────

def test_allowed_web_scan_writes_full_audit_row(make_user, client_for, models, audit_rows, wait_jobs):
    u = make_user("alice@org.test")
    c = client_for(u)
    c.post("/scan", data={"domain": "WWW.Example.COM", "authorized": "yes"},
           headers={"User-Agent": "pytest-agent"})
    wait_jobs()
    job = models.ScanJob.query.one()
    [row] = audit_rows()
    assert row.outcome == "allowed" and row.source == "web"
    assert row.domain == "example.com"            # normalised
    assert row.user_id == u.id and row.user_email == "alice@org.test"
    assert row.scan_job_id == job.id
    assert row.attestation_version == ATTESTATION_VERSION
    assert row.ip == "127.0.0.1" and row.user_agent == "pytest-agent"
    assert abs((datetime.utcnow() - row.created_at).total_seconds()) < 60


def test_cli_scan_is_audited_without_user(app, audit_rows):
    from utils.scan_audit import log_cli_scan
    assert log_cli_scan("https://www.Example.org/") is True
    [row] = audit_rows()
    assert (row.source, row.outcome, row.domain) == ("cli", "allowed", "example.org")
    assert row.user_id is None and row.user_email is None


# ── 3a. Blocked domains ───────────────────────────────────────────────────────

def test_blocked_domain_refused_for_non_admin(db, make_user, client_for, models, audit_rows, wait_jobs):
    db.session.add(models.BlockedDomain(domain="bank.example", reason="owner opt-out",
                                        created_by=ADMIN))
    db.session.commit()
    u = make_user("alice@org.test")
    c = client_for(u)

    r = web_scan(c, "www.bank.example")            # variant of the blocked domain
    assert b"Scanning is not available for this domain." in r.data
    assert b"opt-out" not in r.data                # neutral: reason isn't disclosed
    r = api_scan(c, u, {"domain": "bank.example", "authorized": True})
    assert r.status_code == 403 and r.json["error"] == "domain_unavailable"
    assert models.ScanJob.query.count() == 0
    assert [x.outcome for x in audit_rows()] == ["blocked_domain", "blocked_domain"]

    admin = make_user(ADMIN, plan="professional")
    web_scan(client_for(admin), "bank.example")
    wait_jobs()
    assert audit_rows(user_id=admin.id)[0].outcome == "allowed"


def _block(db, models, domain):
    db.session.add(models.BlockedDomain(domain=domain, reason="opt-out", created_by=ADMIN))
    db.session.commit()


def test_subdomains_of_blocked_domain_are_blocked_everywhere(db, make_user, client_for,
                                                             models, audit_rows):
    from routes.scan_guard import is_blocked
    from utils.scan_audit import log_cli_scan
    _block(db, models, "bank.example")
    u = make_user("alice@org.test")
    c = client_for(u)

    for d in ("bank.example", "www.bank.example", "mail.bank.example", "a.b.mail.bank.example"):
        assert is_blocked(d), d
    r = web_scan(c, "mail.bank.example")
    assert b"Scanning is not available for this domain." in r.data
    r = api_scan(c, u, {"domain": "deep.mail.bank.example", "authorized": True})
    assert r.status_code == 403 and r.json["error"] == "domain_unavailable"
    assert log_cli_scan("mail.bank.example") is False            # CLI refuses too
    assert models.ScanJob.query.count() == 0
    assert [(x.source, x.outcome, x.domain) for x in audit_rows()] == [
        ("web", "blocked_domain", "mail.bank.example"),
        ("api", "blocked_domain", "deep.mail.bank.example"),
        ("cli", "blocked_domain", "mail.bank.example"),
    ]


def test_lookalike_suffix_is_not_blocked(db, make_user, client_for, models, audit_rows, wait_jobs):
    from routes.scan_guard import is_blocked
    from utils.scan_audit import log_cli_scan
    _block(db, models, "bank.example")
    for d in ("notbank.example", "bank.example.evil.test", "mybank.example", "example"):
        assert not is_blocked(d), d

    u = make_user("alice@org.test")
    web_scan(client_for(u), "notbank.example")
    wait_jobs()
    assert log_cli_scan("mybank.example") is True
    assert [x.outcome for x in audit_rows()] == ["allowed", "allowed"]


def test_scheduler_skips_blocked_subdomain_for_non_admin(app, db, make_user, models,
                                                        audit_rows, monkeypatch):
    import scheduler.scan_scheduler as ss
    _block(db, models, "bank.example")
    monkeypatch.setenv("BILLING_ENABLED", "true")      # scheduler runs non-admins only with billing on
    u = make_user("payer@org.test", plan="starter")
    for d in ("mail.bank.example", "notbank.example"):
        db.session.add(models.ScanJob(user_id=u.id, domain=d, status="failed"))
        # monitoring is opt-in per domain
        db.session.add(models.MonitoredDomain(user_id=u.id, domain=d, enabled=True))
    db.session.commit()
    ran = []
    monkeypatch.setattr(ss, "run_scheduled_scan",
                        lambda email, uid, domain, *a, **k: ran.append(domain) or
                        {"success": False, "error": "stub"})
    ss.run_all_scheduled(app)
    assert ran == ["notbank.example"]
    outcomes = {(x.domain, x.outcome) for x in audit_rows(source="cli")}
    assert outcomes == {("mail.bank.example", "blocked_domain"), ("notbank.example", "allowed")}


def test_blocked_domain_management_admin_only_with_csrf(db, make_user, client_for, models):
    admin = make_user(ADMIN, plan="professional")
    c = client_for(admin)
    tok = csrf_from(c.get("/admin/blocked-domains").data.decode())

    assert c.post("/admin/blocked-domains", data={"domain": "x.example"}).status_code == 400  # no token
    c.post("/admin/blocked-domains", data={"domain": "not a domain", "csrf_token": tok})
    c.post("/admin/blocked-domains", data={"domain": "HTTPS://WWW.Corp.Example/",
                                          "reason": "ticket 42", "csrf_token": tok})
    db.session.expire_all()
    [entry] = models.BlockedDomain.query.all()
    assert (entry.domain, entry.reason, entry.created_by) == ("corp.example", "ticket 42", ADMIN)

    c.post(f"/admin/blocked-domains/{entry.id}/delete", data={"csrf_token": tok})
    db.session.expire_all()
    assert models.BlockedDomain.query.count() == 0


# ── 3b. Per-domain cap ────────────────────────────────────────────────────────

def test_per_domain_cap_across_non_admins(db, make_user, client_for, models, audit_rows, wait_jobs):
    users = [make_user(f"user{i}@org.test") for i in range(5)]
    for u in users[:3]:
        web_scan(client_for(u), "target.example")
        wait_jobs()
    assert models.ScanJob.query.count() == 3

    r = web_scan(client_for(users[3]), "target.example")
    assert b"This domain has reached its daily scan limit" in r.data
    r = api_scan(client_for(), users[4], {"domain": "www.target.example", "authorized": True})
    assert r.status_code == 429 and r.json["error"] == "domain_limit_reached"
    assert models.ScanJob.query.count() == 3
    assert [x.outcome for x in audit_rows()][-2:] == ["blocked_domain_cap"] * 2

    # A failed scan frees its slot.
    models.ScanJob.query.first().status = "failed"
    db.session.commit()
    web_scan(client_for(users[3]), "target.example")
    wait_jobs()
    assert audit_rows(user_id=users[3].id)[-1].outcome == "allowed"

    # Admins are exempt and don't consume the cap.
    admin = make_user(ADMIN, plan="professional")
    for _ in range(2):
        web_scan(client_for(admin), "target.example")
        wait_jobs()
    assert [x.outcome for x in audit_rows(user_id=admin.id)] == ["allowed", "allowed"]


def test_per_user_daily_cap_unchanged_and_audited(make_user, client_for, models, audit_rows, wait_jobs):
    u = make_user("alice@org.test")
    c = client_for(u)
    for i in range(3):
        web_scan(c, f"site{i}.example")
        wait_jobs()
    r = web_scan(c, "site9.example")
    assert b"Daily limit reached for the Free plan (3/3)" in r.data
    r = api_scan(c, u, {"domain": "site8.example", "authorized": True})
    assert r.status_code == 429 and r.json["error"] == "daily_limit_reached"
    assert models.ScanJob.query.count() == 3
    assert [x.outcome for x in audit_rows()] == ["allowed"] * 3 + ["blocked_user_cap"] * 2


# ── 4. Admin audit page ───────────────────────────────────────────────────────

def test_admin_pages_forbidden_for_non_admins(make_user, client_for):
    u = make_user("alice@org.test")
    c = client_for(u)
    for path in ("/admin/audit", "/admin/audit?format=csv", "/admin/blocked-domains"):
        assert c.get(path).status_code == 403, path
    assert c.post("/admin/blocked-domains", data={"domain": "x.example"}).status_code == 403
    assert c.post("/admin/blocked-domains/1/delete").status_code == 403
    anon = client_for().get("/admin/audit")
    assert anon.status_code == 302 and "/login" in anon.headers["Location"]


def test_admin_nav_links_only_for_admins(make_user, client_for):
    plain = client_for(make_user("alice@org.test")).get("/dashboard").data
    admin = client_for(make_user(ADMIN, plan="professional")).get("/dashboard").data
    assert b'href="/admin/audit"' not in plain and b'href="/admin/blocked-domains"' not in plain
    assert b'href="/admin/audit"' in admin and b'href="/admin/blocked-domains"' in admin


def test_audit_page_newest_first_and_filters(make_user, client_for, wait_jobs):
    a, b = make_user("alice@org.test"), make_user("bob@org.test")
    web_scan(client_for(a), "one.example"); wait_jobs()
    web_scan(client_for(b), "two.example", attest=False)
    admin = client_for(make_user(ADMIN, plan="professional"))

    html = admin.get("/admin/audit").data.decode()
    assert html.index("two.example") < html.index("one.example")      # newest first
    html = admin.get("/admin/audit?domain=one.example").data.decode()
    assert "one.example" in html and "two.example" not in html
    html = admin.get("/admin/audit?user=BOB@").data.decode()
    assert "two.example" in html and "one.example" not in html


def test_csv_export(make_user, client_for, wait_jobs):
    a = make_user("alice@org.test")
    client_for(a).post("/scan", data={"domain": "csv.example", "authorized": "yes"},
                       headers={"User-Agent": "=HYPERLINK(\"http://evil\")"})
    wait_jobs()
    web_scan(client_for(make_user("bob@org.test")), "other.example", attest=False)
    admin = client_for(make_user(ADMIN, plan="professional"))

    r = admin.get("/admin/audit?format=csv&domain=csv.example")
    assert r.status_code == 200 and r.mimetype == "text/csv"
    assert "attachment" in r.headers["Content-Disposition"]
    rows = list(csv.DictReader(io.StringIO(r.data.decode())))
    assert len(rows) == 1
    row = rows[0]
    assert (row["domain"], row["user_email"], row["source"], row["outcome"]) == \
           ("csv.example", "alice@org.test", "web", "allowed")
    assert row["attestation_version"] == ATTESTATION_VERSION and row["scan_job_id"]
    assert row["user_agent"].startswith("'=")          # formula injection neutralised

    full = list(csv.DictReader(io.StringIO(admin.get("/admin/audit?format=csv").data.decode())))
    assert [x["domain"] for x in full] == ["other.example", "csv.example"]


# ── 5. Retention ──────────────────────────────────────────────────────────────

def test_purge_scan_audit_removes_only_old_rows(db, models, audit_rows):
    from routes.scan_guard import purge_scan_audit
    now = datetime.utcnow()
    for days, dom in ((400, "old.example"), (366, "older.example"), (10, "recent.example")):
        db.session.add(models.ScanAudit(domain=dom, source="web", outcome="allowed",
                                        created_at=now - timedelta(days=days)))
    db.session.commit()
    assert purge_scan_audit() == 2                    # default: audit_retention_days=365
    assert [r.domain for r in audit_rows()] == ["recent.example"]
    assert purge_scan_audit(older_than_days=5) == 1
