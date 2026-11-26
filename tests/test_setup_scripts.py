"""No hardcoded admin seed; scripts/create_admin.py behaviour.

Each case runs in a subprocess against its own fresh SQLite file, because the
app reads DATABASE_URL at import time and the test session already imported it.
"""

import os
import re
import sqlite3
import subprocess
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WEB = os.path.join(REPO, "sankofaeye_web")
PY = sys.executable


def _env(db_path):
    env = dict(os.environ)
    env.update({"DATABASE_URL": "sqlite:///" + str(db_path), "ADMIN_EMAILS": "",
                "PYTHONWARNINGS": "ignore"})
    return env


def _run(args, db_path, stdin="", cwd=REPO):
    # start_new_session=True: the child gets no controlling terminal, so getpass
    # can't open /dev/tty and falls back to the piped stdin. Without it, running
    # pytest from an interactive terminal makes the scripts prompt the real
    # keyboard. timeout=30 turns any hang into a failure instead of a wait.
    return subprocess.run([PY, *args], input=stdin, capture_output=True, text=True,
                          cwd=cwd, env=_env(db_path), timeout=30,
                          start_new_session=True)


def test_fresh_database_starts_with_zero_users(tmp_path):
    db = tmp_path / "fresh.db"
    r = _run(["-c", "import app; from app import app as a, User\n"
                    "with a.app_context(): print('USERS', User.query.count())"], db, cwd=WEB)
    assert r.returncode == 0, r.stderr
    assert "USERS 0" in r.stdout
    assert "python scripts/create_admin.py <email>" in r.stderr     # one-line hint
    con = sqlite3.connect(db)
    assert con.execute("select count(*) from users").fetchone()[0] == 0
    tables = {t for (t,) in con.execute("select name from sqlite_master where type='table'")}
    assert {"users", "scan_jobs", "scan_audit", "blocked_domains"} <= tables


def test_app_source_has_no_hardcoded_password_seed():
    src = open(os.path.join(WEB, "app.py")).read()
    assert not re.search(r"set_password\(\s*[\"']", src)
    assert "Default admin created" not in src


def test_create_admin_creates_refuses_duplicate_and_backs_up(tmp_path):
    db = tmp_path / "app.db"
    script = os.path.join("scripts", "create_admin.py")

    # Fresh DB: created, no backup possible, password never echoed.
    r = _run([script, " Admin@Example.COM "], db, stdin="Str0ng!pass\nStr0ng!pass\n")
    assert r.returncode == 0, r.stderr
    assert "created admin@example.com" in r.stdout
    assert "Str0ng!pass" not in r.stdout + r.stderr
    con = sqlite3.connect(db)
    [(email, h)] = con.execute("select email, password_hash from users").fetchall()
    assert email == "admin@example.com" and h.startswith(("scrypt:", "pbkdf2:")) and "Str0ng" not in h
    con.close()

    # Duplicate (any case) is refused before prompting; nothing written, no backup.
    r = _run([script, "ADMIN@example.com"], db, stdin="")
    assert r.returncode == 1 and "admin@example.com already exists" in r.stdout
    assert not list(tmp_path.glob("*.bak"))

    # Mismatched / short passwords: nothing created.
    for pw in ("Str0ng!pass\nDifferent!1\n", "short\nshort\n"):
        r = _run([script, "second@example.com"], db, stdin=pw)
        assert r.returncode == 1
    assert sqlite3.connect(db).execute("select count(*) from users").fetchone()[0] == 1

    # Existing DB: a timestamped .bak is written before the new account.
    r = _run([script, "second@example.com"], db, stdin="An0ther!pass\nAn0ther!pass\n")
    assert r.returncode == 0, r.stderr
    [bak] = tmp_path.glob("app.db.*.bak")
    assert sqlite3.connect(bak).execute("select count(*) from users").fetchone()[0] == 1
    assert sqlite3.connect(db).execute("select count(*) from users").fetchone()[0] == 2
