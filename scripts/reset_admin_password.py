#!/usr/bin/env python3
"""
SankofaEye — admin account maintenance for the web app's DB.

Reset passwords of existing accounts (one password for all listed):
    python scripts/reset_admin_password.py                    # default accounts
    python scripts/reset_admin_password.py a@x.com b@y.com

Rename accounts (new password + API key rotation per account):
    python scripts/reset_admin_password.py --rename OLD NEW [--rename OLD NEW ...]

- Resolves the DB from the app itself (app.config["SQLALCHEMY_DATABASE_URI"]),
  so it honours DATABASE_URL exactly like the running app does.
- Writes a timestamped .bak of the .db next to it before every write.
- Passwords come from getpass (twice, min 8 chars) and are never echoed,
  printed or logged. Hashing uses the app's User.set_password(), verified with
  User.check_password() before committing.
- Never creates accounts. A rename updates the email on the existing row, so
  the user id, scans and settings are preserved.
"""

import os
import re
import sys
import uuid
import sqlite3
import getpass
import argparse
from datetime import datetime

DEFAULT_EMAILS = ["admin@eitbs.com", "stepheno@eitbs.com"]
MIN_LEN = 8  # same minimum the registration route enforces
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

HERE    = os.path.dirname(os.path.abspath(__file__))
BASE    = os.path.dirname(HERE)
WEB_DIR = os.path.join(BASE, "sankofaeye_web")
sys.path.insert(0, WEB_DIR)
sys.path.insert(0, BASE)


def err(msg: str):
    print(f"error: {msg}", file=sys.stderr)


def die(msg: str, code: int = 1):
    err(msg)
    sys.exit(code)


# ── Import the app without letting it write to the DB ───────────────────────
# app.py calls db.create_all() at import time; suppress it so nothing touches
# the database before a backup exists.
import flask_sqlalchemy  # noqa: E402
_real_create_all = flask_sqlalchemy.SQLAlchemy.create_all
flask_sqlalchemy.SQLAlchemy.create_all = lambda self, *a, **k: None
try:
    from app import app, db, User  # noqa: E402
finally:
    flask_sqlalchemy.SQLAlchemy.create_all = _real_create_all


# ── Helpers ─────────────────────────────────────────────────────────────────

def resolve_db_path() -> str:
    url = db.engine.url
    if url.get_backend_name() != "sqlite" or not url.database or url.database == ":memory:":
        die(f"app DB is not a SQLite file ({url.render_as_string(hide_password=True)}); aborting")
    path = os.path.abspath(url.database)
    if not os.path.isfile(path):
        die(f"database file does not exist: {path}")
    return path


def backup(db_path: str) -> str:
    """Consistent copy via SQLite's backup API (safe while the app is running)."""
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    bak = f"{db_path}.{stamp}.bak"
    n = 1
    while os.path.exists(bak):  # never overwrite an earlier backup
        bak = f"{db_path}.{stamp}-{n}.bak"
        n += 1
    src = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    dst = sqlite3.connect(bak)
    try:
        src.backup(dst)
    finally:
        dst.close()
        src.close()
    print(f"backup:   {bak}")
    return bak


def prompt_password():
    """Returns the password, or None (with a reason on stderr) if rejected."""
    pw1 = getpass.getpass("New password: ")
    pw2 = getpass.getpass("Confirm new password: ")
    if pw1 != pw2:
        err("passwords do not match")
        return None
    if len(pw1) < MIN_LEN:
        err(f"password must be at least {MIN_LEN} characters")
        return None
    return pw1


def hasher_works(pw: str) -> bool:
    """Run the app's own hasher on a throwaway object (never added to the DB)."""
    probe = User(email="probe@invalid")
    try:
        probe.set_password(pw)
        return probe.check_password(pw)
    except Exception as e:
        err(f"the app's password hasher failed ({type(e).__name__})")
        return False
    finally:
        # Detach only the probe — expunging everything would silently detach
        # rows the caller already loaded and drop their pending changes.
        if probe in db.session:
            db.session.expunge(probe)


def find_user(email: str):
    return User.query.filter(db.func.lower(User.email) == email).first()


# ── Modes ───────────────────────────────────────────────────────────────────

def reset_mode(db_path: str, emails: list):
    pw = prompt_password()
    if pw is None or not hasher_works(pw):
        die("nothing changed")
    backup(db_path)
    results = []
    for email in emails:
        user = find_user(email)
        if not user:
            results.append(f"not found {email}")
            continue
        user.set_password(pw)
        if not user.check_password(pw):
            db.session.rollback()
            die("hash verification failed; nothing changed")
        results.append(f"updated {email}")
    db.session.commit()
    db.session.expire_all()
    for email in emails:  # re-read: only report what really persisted
        user = find_user(email)
        if user and not user.check_password(pw):
            die(f"password for {email} did not persist; restore from the backup above")
    for line in results:
        print(line)


def rename_mode(db_path: str, pairs: list):
    for old_raw, new_raw in pairs:
        old = old_raw.strip().lower()
        new = new_raw.strip().lower()

        if not _EMAIL_RE.match(new):
            err(f"invalid new email for {old}; skipped")
            continue
        user = find_user(old)
        if not user:
            print(f"not found {old}")
            continue
        if find_user(new):
            print(f"{new} already exists")
            continue

        pw = prompt_password()
        if pw is None or not hasher_works(pw):
            err(f"{old} unchanged")
            continue

        backup(db_path)
        uid, old_key = user.id, user.api_key
        try:
            user.email = new
            user.set_password(pw)
            if not user.check_password(pw):
                raise RuntimeError("hash verification failed")
            # Same generator the app uses in api_regenerate_key().
            user.api_key = uuid.uuid4().hex
            db.session.commit()

            # Re-read from the DB: report success only if it really persisted.
            db.session.expire_all()
            saved = db.session.get(User, uid)
            if not (saved and saved.email == new and saved.api_key != old_key
                    and saved.check_password(pw)):
                raise RuntimeError("change did not persist")
        except Exception as e:
            db.session.rollback()
            err(f"{old}: rename failed ({type(e).__name__}); restore from the backup above if needed")
            continue
        finally:
            del pw

        print(f"renamed {old} -> {new}")
        print(f"api key rotated {new}")


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("emails", nargs="*", help="accounts to reset (reset mode)")
    ap.add_argument("--rename", nargs=2, action="append", metavar=("OLD", "NEW"),
                    help="rename OLD to NEW (repeatable)")
    args = ap.parse_args()
    if args.rename and args.emails:
        ap.error("use either --rename pairs or emails to reset, not both")

    with app.app_context():
        db_path = resolve_db_path()
        print(f"database: {db_path}")
        if args.rename:
            rename_mode(db_path, args.rename)
        else:
            emails = [e.strip().lower() for e in (args.emails or DEFAULT_EMAILS) if e.strip()]
            reset_mode(db_path, emails)


if __name__ == "__main__":
    main()
