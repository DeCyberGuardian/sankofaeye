#!/usr/bin/env python3
"""
SankofaEye — create a new account in the web app's DB (e.g. the first admin).

    python scripts/create_admin.py admin@example.com

- Resolves the DB from the app itself (app.config["SQLALCHEMY_DATABASE_URI"],
  honouring DATABASE_URL like the running app) and prints its path.
- Refuses if an account with that email already exists (use
  reset_admin_password.py to change a password).
- Prompts for the password via getpass (twice, min 8 chars); it is never
  echoed, printed or logged. Hashes with the app's User.set_password().
- Writes a timestamped .bak of the existing .db before any write.
- Admin rights come from env ADMIN_EMAILS, not from this script: add the
  email there too.
"""

import os
import re
import sys
import argparse

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

# Reuses the app import (with create_all suppressed until after the backup),
# password prompt, hasher probe and backup helpers.
from reset_admin_password import (app, db, User, err, die,  # noqa: E402
                                  backup, prompt_password, hasher_works)

_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("email", help="email address of the account to create")
    ap.add_argument("--plan", default="professional",
                    help="stored plan (default: professional)")
    args = ap.parse_args()

    email = args.email.strip().lower()
    if not _EMAIL_RE.match(email):
        die("invalid email address")

    with app.app_context():
        url = db.engine.url
        if url.get_backend_name() != "sqlite" or not url.database or url.database == ":memory:":
            die(f"app DB is not a SQLite file ({url.render_as_string(hide_password=True)}); aborting")
        db_path = os.path.abspath(url.database)
        print(f"database: {db_path}")
        # SQLite creates an empty file on first connect (the app's import-time
        # user check already connected), so only a non-empty file needs a backup.
        db_existed = os.path.isfile(db_path) and os.path.getsize(db_path) > 0

        # Read-only existence check (the users table may not exist yet).
        from sqlalchemy import inspect as sa_inspect
        has_users_table = sa_inspect(db.engine).has_table(User.__tablename__)
        if has_users_table and User.query.filter(db.func.lower(User.email) == email).first():
            print(f"{email} already exists")
            sys.exit(1)

        pw = prompt_password()
        if pw is None or not hasher_works(pw):
            die("nothing changed")

        if db_existed:
            backup(db_path)
        else:
            print("backup:   (no existing database — creating a new one)")

        db.create_all()  # creates missing tables only
        user = User(email=email, plan=args.plan)
        user.set_password(pw)
        if not user.check_password(pw):
            die("hash verification failed; nothing changed")
        db.session.add(user)
        db.session.commit()

        db.session.expire_all()
        saved = User.query.filter(db.func.lower(User.email) == email).first()
        if not (saved and saved.check_password(pw)):
            die("account was not saved; restore from the backup above if needed")
        del pw
        print(f"created {email}")
        admins = {e.strip().lower() for e in (os.getenv("ADMIN_EMAILS") or "").split(",")}
        if email not in admins:
            err(f"note: add {email} to ADMIN_EMAILS for admin rights")


if __name__ == "__main__":
    main()
