"""
Pytest fixtures for the SankofaEye web app.

Runs against a throwaway SQLite DB with the real scan pipeline stubbed out
(no network, no recon). Env is fixed BEFORE the app is imported, because the
app reads its flags at import time.

    venv/bin/python -m pytest tests/
"""

import os
import sys
import json
import time
import types
import tempfile

import pytest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WEB = os.path.join(REPO, "sankofaeye_web")
for p in (WEB, REPO):
    if p not in sys.path:
        sys.path.insert(0, p)

_TMP = tempfile.mkdtemp(prefix="sankofaeye-tests-")

# Never load the real .env in tests. sankofaeye.py calls load_dotenv() on import,
# and some tests import the real module during collection; without this, real
# SMTP / PUBLIC_BASE_URL values would reach background workers (real e-mails,
# slow timeouts, late sends landing in other tests' mocks).
import dotenv as _dotenv            # noqa: E402
import dotenv.main as _dotenv_main  # noqa: E402


def _no_dotenv(*_a, **_k):
    return False


_dotenv.load_dotenv = _no_dotenv
_dotenv_main.load_dotenv = _no_dotenv

# Hermetic: nothing from the developer's environment (e.g. an IDE that injects .env)
# may reach a real service. Tests that need these set fake values themselves.
for _k in [k for k in os.environ if k.startswith(("SMTP_", "TWILIO_", "OPERATOR_"))] + [
        "PUBLIC_BASE_URL", "APP_BASE_URL", "ALERT_WEBHOOK_URL", "ANTHROPIC_API_KEY",
        "STRIPE_SECRET_KEY", "PAYSTACK_SECRET_KEY", "EXEC_DATA_KEY"]:
    os.environ.pop(_k, None)

os.environ.update({
    "DATABASE_URL": "sqlite:///" + os.path.join(_TMP, "test.db"),
    "BILLING_ENABLED": "false",
    "TWILIO_ENABLED": "false",
    "ADMIN_EMAILS": "admin@test.local",
    "BETA_INVITE_CODE": "",
    "BETA_DAILY_SCAN_LIMIT": "3",
    "DOMAIN_DAILY_SCAN_LIMIT": "3",
    "AUDIT_RETENTION_DAYS": "365",
    # Executive exposure routes are registered for the web tests; the default-off
    # behaviour is tested in a subprocess (tests/test_exec_onboarding.py).
    "EXEC_EXPOSURE_ENABLED": "true",
    "EMAIL_CHECK_ENABLED": "true",
    "EXEC_HMAC_PEPPER": "test-pepper-0123456789abcdef",
    "SOURCE_BUDGET_DB": os.path.join(_TMP, "source_budget.db"),
})
from cryptography.fernet import Fernet as _Fernet          # noqa: E402
os.environ["EXEC_DATA_KEY"] = _Fernet.generate_key().decode()   # fresh test key, never stored

# Stub the scan pipeline: routes/scan.py's worker does `from sankofaeye import run_scan`.
_fake = types.ModuleType("sankofaeye")


def _fake_run_scan(domain, config, output_dir, sector=None):
    with open(os.path.join(output_dir, f"SankofaEye_{domain}_20260101.json"), "w") as f:
        json.dump({"findings": {"target": domain},
                   "scoring": {"score": 10, "rating": "LOW", "findings": []}}, f)
    return None


_fake.run_scan = _fake_run_scan
sys.modules["sankofaeye"] = _fake

from app import (app as flask_app, db as _db, User, ScanJob, ScanAudit,  # noqa: E402
                 BlockedDomain, UserPlan, PlanChange, NotifySetting,
                 AlertEmailToken, MonitoredDomain)

flask_app.config["TESTING"] = True
# Executive checks run inline (no background thread leaking between tests).
flask_app.config["EXEC_CHECK_INLINE"] = True


@pytest.fixture(autouse=True)
def _no_source_network(monkeypatch):
    """Executive-check sources never reach the network in tests; tests that need a
    response patch utils.exec_sources._get themselves."""
    from utils import exec_sources

    def _blocked(*_a, **_k):
        raise ConnectionError("network disabled in tests")
    monkeypatch.setattr(exec_sources, "_get", _blocked)
flask_app.config["SCAN_OUTPUT_DIR"] = os.path.join(_TMP, "output")
os.makedirs(flask_app.config["SCAN_OUTPUT_DIR"], exist_ok=True)


@flask_app.before_request
def _clear_login_cache():
    # Tests hold one app context open; Flask reuses it for test-client
    # requests, so drop Flask-Login's cached user at the start of each request.
    from flask import g
    g.pop("_login_user", None)


@pytest.fixture
def app():
    with flask_app.app_context():
        for model in (MonitoredDomain, AlertEmailToken, NotifySetting, PlanChange, UserPlan,
                      ScanAudit, BlockedDomain, ScanJob, User):
            model.query.delete()
        _db.session.commit()
        flask_app.config["JOBS"].clear()
        yield flask_app
        _db.session.remove()


@pytest.fixture
def db(app):
    return _db


@pytest.fixture
def models():
    return types.SimpleNamespace(User=User, ScanJob=ScanJob, ScanAudit=ScanAudit,
                                 BlockedDomain=BlockedDomain, UserPlan=UserPlan,
                                 PlanChange=PlanChange, NotifySetting=NotifySetting,
                                 AlertEmailToken=AlertEmailToken,
                                 MonitoredDomain=MonitoredDomain)


@pytest.fixture
def make_user(db):
    def _make(email, plan="free"):
        u = User(email=email, plan=plan)
        u.password_hash = "unused-in-tests"
        db.session.add(u)
        db.session.commit()
        return u
    return _make


@pytest.fixture
def set_plan(db):
    """Assign a plan directly (as an admin would on /admin/users)."""
    from utils import plans

    def _set(user, plan, expires_on=None, by="admin@test.local"):
        plans.set_plan(user, plan, expires_on, by)
        return user
    return _set


@pytest.fixture
def client_for(app):
    """Test client logged in as `user` (None = anonymous)."""
    def _client(user=None):
        c = app.test_client()
        if user is not None:
            with c.session_transaction() as s:
                s["_user_id"] = str(user.id)
                s["_fresh"] = True
        return c
    return _client


def _job_done(j) -> bool:
    """Finished AND its post-scan work (the report-ready e-mail) is over."""
    return (j.get("status") in ("complete", "failed")
            and j.get("notify") not in (None, "pending"))


@pytest.fixture
def wait_jobs(app):
    def _wait(timeout=10.0):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if all(_job_done(j) for j in app.config["JOBS"].values()):
                return
            time.sleep(0.02)
        states = {k[:8]: (j.get("status"), j.get("notify"))
                  for k, j in app.config["JOBS"].items()}
        raise AssertionError(f"scan jobs still running after {timeout}s: {states}")
    yield _wait
    # Never let a worker from this test send into the next test's mocks.
    _wait()


@pytest.fixture
def audit_rows(db, models):
    def _rows(**filters):
        db.session.expire_all()
        return (models.ScanAudit.query.filter_by(**filters)
                .order_by(models.ScanAudit.id).all())
    return _rows
