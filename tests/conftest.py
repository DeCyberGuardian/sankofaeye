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
    "EXEC_HMAC_PEPPER": "test-pepper-0123456789abcdef",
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

from app import app as flask_app, db as _db, User, ScanJob, ScanAudit, BlockedDomain  # noqa: E402

flask_app.config["TESTING"] = True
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
        for model in (ScanAudit, BlockedDomain, ScanJob, User):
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
                                 BlockedDomain=BlockedDomain)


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


@pytest.fixture
def wait_jobs(app):
    def _wait():
        for _ in range(200):
            if all(j["status"] in ("complete", "failed") for j in app.config["JOBS"].values()):
                return
            time.sleep(0.02)
    return _wait


@pytest.fixture
def audit_rows(db, models):
    def _rows(**filters):
        db.session.expire_all()
        return (models.ScanAudit.query.filter_by(**filters)
                .order_by(models.ScanAudit.id).all())
    return _rows
