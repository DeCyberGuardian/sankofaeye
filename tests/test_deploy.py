"""
Deployment readiness: gunicorn config + single background runner, production guard,
ProxyFix (TRUSTED_PROXY_COUNT), cookie flags (COOKIE_SECURE), invite-only registration,
DATA_DIR, /healthz, Dockerfile/.dockerignore, and scripts/demo_up.sh checks.

Settings read at import are tested in clean subprocesses (minimal env, temp DATA_DIR,
never the real .env).

    venv/bin/python -m pytest tests/test_deploy.py
"""

import json
import os
import runpy
import subprocess
import sys
import textwrap
import time

import pytest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PY = sys.executable
GOOD_KEY = "k" * 48


def _env(tmp_path, **extra):
    env = {"PATH": os.environ.get("PATH", ""), "HOME": str(tmp_path),
           "DATA_DIR": str(tmp_path / "data"), "ADMIN_EMAILS": "admin@test.local",
           "RUN_BACKGROUND_JOBS": "0"}
    env.update({k: str(v) for k, v in extra.items()})
    return env


def _run_app(tmp_path, code="", **extra):
    """Import the app in a clean subprocess, then run `code` (prints JSON)."""
    script = textwrap.dedent(f"""
        import sys, json
        sys.path[:0] = [{REPO!r}, {os.path.join(REPO, 'sankofaeye_web')!r}]
        import app as A
        app = A.app
    """) + textwrap.dedent(code)
    return subprocess.run([PY, "-c", script], cwd=str(tmp_path), env=_env(tmp_path, **extra),
                          capture_output=True, text=True, timeout=60)


# ── 1. gunicorn config, background lock, production guard ─────

def test_gunicorn_config_one_worker_threads_local_bind(monkeypatch):
    monkeypatch.delenv("BIND", raising=False)
    monkeypatch.setenv("WEB_CONCURRENCY", "4")                     # must be ignored
    c = runpy.run_path(os.path.join(REPO, "gunicorn.conf.py"))
    assert c["workers"] == 1 and c["threads"] >= 4 and c["worker_class"] == "gthread"
    assert c["bind"] == "127.0.0.1:8000" and c["preload_app"] is False
    assert c["wsgi_app"] == "app:app" and c["chdir"].endswith("sankofaeye_web")
    assert callable(c["post_worker_init"])
    assert c["logger_class"] == "gunicorn_logging.RedactingLogger"


def test_access_log_masks_tokens():
    sys.path.insert(0, os.path.join(REPO, "sankofaeye_web"))
    from gunicorn_logging import redact_path
    tok = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-"
    assert redact_path(f"/exec/r/{tok}/pdf") == "/exec/r/<token>/pdf"
    assert redact_path(f"/email-check/c/{tok}") == "/email-check/c/<token>"
    assert redact_path("/dashboard") == "/dashboard"


@pytest.mark.parametrize("extra,expect", [
    ({"APP_ENV": "production"}, "SECRET_KEY is not set"),
    ({"APP_ENV": "production", "SECRET_KEY": "short-key"}, "shorter than 32"),
    ({"APP_ENV": "production", "SECRET_KEY": GOOD_KEY, "FLASK_DEBUG": "1"}, "debug mode is on"),
])
def test_production_guard_refuses(tmp_path, extra, expect):
    r = _run_app(tmp_path, **extra)
    assert r.returncode != 0 and "Refusing to start with APP_ENV=production" in r.stderr
    assert expect in r.stderr
    for v in ("short-key", GOOD_KEY):
        assert v not in r.stderr and v not in r.stdout                # never the value


@pytest.mark.parametrize("extra", [
    {"APP_ENV": "production", "SECRET_KEY": GOOD_KEY},
    {"APP_ENV": "production", "FLASK_SECRET_KEY": GOOD_KEY},          # older name accepted
    {},                                                               # development: no key OK
])
def test_production_guard_allows(tmp_path, extra):
    r = _run_app(tmp_path, "print(json.dumps({'key_set': bool(app.config['SECRET_KEY'])}))",
                 **extra)
    assert r.returncode == 0, r.stderr[-800:]
    assert json.loads(r.stdout.strip().splitlines()[-1]) == {"key_set": True}


_HOLD_LOCK = textwrap.dedent("""
    import sys, time
    sys.path[:0] = [{repo!r}, {web!r}]
    from background import acquire_lock
    f = acquire_lock()
    print("held" if f else "busy", flush=True)
    time.sleep(30)
""")


def _hold_lock(tmp_path):
    code = _HOLD_LOCK.format(repo=REPO, web=os.path.join(REPO, "sankofaeye_web"))
    p = subprocess.Popen([PY, "-c", code], env=_env(tmp_path), stdout=subprocess.PIPE, text=True)
    assert p.stdout.readline().strip() == "held"
    return p


def test_background_jobs_run_once(tmp_path, monkeypatch):
    holder = _hold_lock(tmp_path)
    try:
        monkeypatch.setenv("DATA_DIR", str(tmp_path / "data"))
        monkeypatch.setenv("RUN_BACKGROUND_JOBS", "1")
        sys.path.insert(0, os.path.join(REPO, "sankofaeye_web"))
        import background
        from background import acquire_lock
        assert acquire_lock() is None                               # another process holds it
        monkeypatch.setattr(background, "_started", False)
        started = []
        monkeypatch.setattr(background.threading, "Thread",
                            lambda *a, **k: started.append(1) or type("T", (), {"start": lambda s: None})())
        assert background.start(object()) is False and not started
        # the standalone scheduler refuses too
        r = subprocess.run([PY, os.path.join(REPO, "scheduler", "scan_scheduler.py")],
                           env=_env(tmp_path), capture_output=True, text=True, timeout=60)
        assert r.returncode == 1 and "already running" in (r.stdout + r.stderr)
    finally:
        holder.kill()
        holder.wait()
    # once released, this process can take it
    f = acquire_lock()
    assert f is not None
    f.close()


def test_background_disabled_by_env(monkeypatch, tmp_path):
    monkeypatch.setenv("DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("RUN_BACKGROUND_JOBS", "0")
    sys.path.insert(0, os.path.join(REPO, "sankofaeye_web"))
    import background
    monkeypatch.setattr(background, "_started", False)
    assert background.start(object()) is False


# ── 2. ProxyFix ───────────────────────────────────────────────

_IP_ROUTE = """
from flask import request
app.add_url_rule("/__ip", "ip", lambda: request.remote_addr)
c = app.test_client()
out = {}
for name, xff in (("single", "203.0.113.9"), ("chain", "1.1.1.1, 2.2.2.2"), ("none", None)):
    h = {"X-Forwarded-For": xff} if xff else {}
    out[name] = c.get("/__ip", headers=h, environ_base={"REMOTE_ADDR": "127.0.0.1"}).get_data(as_text=True)
import routes.exec_exposure as ex
with app.test_request_context("/", environ_base={"REMOTE_ADDR": "198.51.100.7"}):
    out["exec_client_ip"] = ex._client_ip()
print(json.dumps(out))
"""


def test_proxy_count_zero_ignores_forwarded_for(tmp_path):
    r = _run_app(tmp_path, _IP_ROUTE, EXEC_EXPOSURE_ENABLED="true")
    assert r.returncode == 0, r.stderr[-800:]
    out = json.loads(r.stdout.strip().splitlines()[-1])
    assert out["single"] == out["chain"] == out["none"] == "127.0.0.1"   # can't be spoofed
    assert out["exec_client_ip"] == "198.51.100.7"                      # lockouts use remote_addr


def test_proxy_count_one_uses_real_client_ip(tmp_path):
    r = _run_app(tmp_path, _IP_ROUTE, TRUSTED_PROXY_COUNT="1", EXEC_EXPOSURE_ENABLED="true")
    assert r.returncode == 0, r.stderr[-800:]
    out = json.loads(r.stdout.strip().splitlines()[-1])
    assert out["single"] == "203.0.113.9"
    assert out["chain"] == "2.2.2.2"            # only the hop the trusted proxy appended
    assert out["none"] == "127.0.0.1"


@pytest.mark.parametrize("bad", ["-1", "x", "9"])
def test_proxy_count_invalid_refuses_to_start(tmp_path, bad):
    r = _run_app(tmp_path, TRUSTED_PROXY_COUNT=bad)
    assert r.returncode != 0 and "TRUSTED_PROXY_COUNT" in r.stderr


# ── 3. cookies ────────────────────────────────────────────────

_COOKIE = """
from flask import session
def _set():
    session["x"] = 1
    return "ok"
app.add_url_rule("/__set", "set", _set)
r = app.test_client().get("/__set")
print(json.dumps({"cookie": r.headers.get("Set-Cookie", ""),
                  "remember": app.config["REMEMBER_COOKIE_SECURE"]}))
"""


@pytest.mark.parametrize("extra,secure", [
    ({"PUBLIC_BASE_URL": "https://demo.trycloudflare.com"}, True),
    ({"PUBLIC_BASE_URL": "http://127.0.0.1:8000"}, False),
    ({}, False),
    ({"PUBLIC_BASE_URL": "https://demo.trycloudflare.com", "COOKIE_SECURE": "false"}, False),
    ({"PUBLIC_BASE_URL": "http://127.0.0.1:8000", "COOKIE_SECURE": "true"}, True),
    ({"PUBLIC_BASE_URL": "https://x.example", "COOKIE_SECURE": "auto"}, True),
])
def test_cookie_flags(tmp_path, extra, secure):
    r = _run_app(tmp_path, _COOKIE, **extra)
    assert r.returncode == 0, r.stderr[-800:]
    out = json.loads(r.stdout.strip().splitlines()[-1])
    cookie = out["cookie"]
    assert "HttpOnly" in cookie and "SameSite=Lax" in cookie
    assert ("Secure" in cookie) is secure and out["remember"] is secure


def test_cookie_secure_invalid_value_refuses(tmp_path):
    r = _run_app(tmp_path, COOKIE_SECURE="sometimes")
    assert r.returncode != 0 and "COOKIE_SECURE must be auto, true or false" in r.stderr


# ── 4. invite-only registration (end to end) ──────────────────

def _register(client, email, code=None):
    data = {"email": email, "password": "long-password-1", "confirm_password": "long-password-1"}
    if code is not None:
        data["invite_code"] = code
    return client.post("/register", data=data, follow_redirects=True)


def test_registration_invite_only_end_to_end(app, models, client_for, monkeypatch):
    monkeypatch.setenv("BETA_INVITE_CODE", "Demo-Invite-Code-2026")
    c = client_for()
    page = c.get("/register").get_data(as_text=True)
    assert 'name="invite_code"' in page and "Demo-Invite-Code-2026" not in page
    for code in (None, "", "wrong-code", "demo-invite-code-2026"):  # case matters
        r = _register(client_for(), "eve@org.test", code)
        assert b"A valid beta invite code is required" in r.data
    assert models.User.query.filter_by(email="eve@org.test").count() == 0
    c = client_for()
    r = _register(c, "ama@org.test", "Demo-Invite-Code-2026")
    assert models.User.query.filter_by(email="ama@org.test").count() == 1
    assert r.request.path == "/dashboard" and b"Account created" in r.data
    assert c.get("/dashboard").status_code == 200                       # logged in


def test_registration_open_without_invite_code(app, models, client_for, monkeypatch):
    monkeypatch.setenv("BETA_INVITE_CODE", "")
    assert 'name="invite_code"' not in client_for().get("/register").get_data(as_text=True)
    _register(client_for(), "open@org.test")
    assert models.User.query.filter_by(email="open@org.test").count() == 1


# ── 5. DATA_DIR ───────────────────────────────────────────────

_PATHS = """
from utils import source_budget
from utils.paths import data_path
print(json.dumps({"db": app.config["SQLALCHEMY_DATABASE_URI"],
                  "output": app.config["SCAN_OUTPUT_DIR"],
                  "budget": source_budget._db_path(),
                  "lock": data_path("lock"), "logs": data_path("logs")}))
"""


def test_data_dir_holds_everything(tmp_path):
    r = _run_app(tmp_path, _PATHS)
    assert r.returncode == 0, r.stderr[-800:]
    out = json.loads(r.stdout.strip().splitlines()[-1])
    d = str(tmp_path / "data")
    assert out["db"] == "sqlite:///" + os.path.join(d, "sankofaeye.db")
    assert out["output"] == os.path.join(d, "output")
    assert out["budget"] == os.path.join(d, "source_budget.db")
    assert out["lock"] == os.path.join(d, "background.lock")
    assert out["logs"] == os.path.join(d, "logs")
    assert os.path.isfile(os.path.join(d, "sankofaeye.db"))
    assert os.path.isdir(os.path.join(d, "output"))


def test_explicit_overrides_still_win(tmp_path):
    db = tmp_path / "elsewhere.db"
    budget = tmp_path / "budget-elsewhere.db"
    r = _run_app(tmp_path, _PATHS, DATABASE_URL=f"sqlite:///{db}", SOURCE_BUDGET_DB=str(budget))
    out = json.loads(r.stdout.strip().splitlines()[-1])
    assert out["db"] == f"sqlite:///{db}" and out["budget"] == str(budget)


def test_legacy_paths_without_data_dir(monkeypatch):
    monkeypatch.delenv("DATA_DIR", raising=False)
    from utils import paths
    assert paths.data_path("db") == os.path.join(REPO, "sankofaeye_web", "instance", "sankofaeye.db")
    assert paths.data_path("output") == os.path.join(REPO, "output")


# ── 6. /healthz, Dockerfile ───────────────────────────────────

def test_healthz(app, client_for, monkeypatch):
    r = client_for().get("/healthz")                                   # no login
    assert r.status_code == 200 and r.json == {"status": "ok", "db": "ok"}
    assert r.headers["Cache-Control"] == "no-store"
    from app import db
    monkeypatch.setattr(db.session, "execute",
                        lambda *a, **k: (_ for _ in ()).throw(RuntimeError("down")))
    r = client_for().get("/healthz")
    assert r.status_code == 503 and r.json == {"status": "error", "db": "error"}


def test_dockerfile_and_dockerignore():
    df = open(os.path.join(REPO, "Dockerfile")).read()
    di = open(os.path.join(REPO, ".dockerignore")).read().split()
    assert "subfinder" in df and "theHarvester" in df
    assert "\nUSER sankofa" in df and "/healthz" in df and "gunicorn.conf.py" in df
    assert "DATA_DIR=/data" in df and "APP_ENV=production" in df
    assert ".env" in di and "venv/" in di and "*.db" in di


# ── 8. scripts/demo_up.sh checks ──────────────────────────────

DEMO = os.path.join(REPO, "scripts", "demo_up.sh")
INVITE = "Invite-Code-For-Demo-77"
SECRET = "s" * 64


def _demo(tmp_path, env_lines=None, **env):
    env_file = tmp_path / "demo.env"
    env_file.write_text("\n".join(env_lines or []) + "\n")
    full = {"PATH": os.environ.get("PATH", ""), "HOME": str(tmp_path),
            "ENV_FILE": str(env_file), "PYTHON": PY}
    full.update(env)
    r = subprocess.run(["bash", DEMO, "--check-only"], env=full, capture_output=True, text=True,
                       timeout=60)
    return r.returncode, r.stdout + r.stderr


GOOD = [f"BETA_INVITE_CODE={INVITE}", "PUBLIC_BASE_URL=https://abc-def.trycloudflare.com",
        "TRUSTED_PROXY_COUNT=1", f"SECRET_KEY={SECRET}"]


def test_demo_up_all_set_prints_steps_never_values(tmp_path):
    code, out = _demo(tmp_path, GOOD)
    assert code == 0, out
    assert "cloudflared tunnel --url http://127.0.0.1:8000" in out
    assert "Check only: not starting the app." in out
    for v in (INVITE, SECRET, "abc-def.trycloudflare.com"):
        assert v not in out


@pytest.mark.parametrize("drop,replace,expect", [
    ("BETA_INVITE_CODE", None, "BETA_INVITE_CODE is not set"),
    ("BETA_INVITE_CODE", "BETA_INVITE_CODE=short", "shorter than 12 characters"),
    ("PUBLIC_BASE_URL", None, "PUBLIC_BASE_URL is not set"),
    ("PUBLIC_BASE_URL", "PUBLIC_BASE_URL=http://abc-def.trycloudflare.com", "must start with https://"),
    ("TRUSTED_PROXY_COUNT", "TRUSTED_PROXY_COUNT=0", "TRUSTED_PROXY_COUNT must be 1"),
    ("SECRET_KEY", None, "SECRET_KEY is not set or shorter than 32"),
])
def test_demo_up_refuses(tmp_path, drop, replace, expect):
    lines = [l for l in GOOD if not l.startswith(drop + "=")] + ([replace] if replace else [])
    code, out = _demo(tmp_path, lines)
    assert code == 1 and "REFUSED" in out and expect in out
    for v in (INVITE, SECRET, "short", "abc-def.trycloudflare.com"):
        assert f"={v}" not in out and v not in out.replace(expect, "")


def test_demo_up_environment_overrides_file(tmp_path):
    code, out = _demo(tmp_path, [l for l in GOOD if not l.startswith("BETA_INVITE_CODE")],
                      BETA_INVITE_CODE=INVITE)
    assert code == 0 and INVITE not in out
