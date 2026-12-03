#!/usr/bin/env bash
# SankofaEye — quick demo behind a cloudflared quick tunnel (docs/DEPLOY.md, section A).
#
#   scripts/demo_up.sh               check settings, print the steps, start gunicorn
#   scripts/demo_up.sh --check-only  check settings and print the steps only
#   ENV_FILE=/path/to/.env scripts/demo_up.sh   (default: .env next to sankofaeye.py)
#
# Settings come from the environment, then the env file. Only their presence and
# form are checked; no value is ever printed.
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PY="${PYTHON:-$REPO/venv/bin/python}"
ENV_FILE="${ENV_FILE:-$REPO/.env}"
CHECK_ONLY=0
[[ "${1:-}" == "--check-only" ]] && CHECK_ONLY=1

if [[ ! -x "$PY" ]]; then
  echo "REFUSED: Python not found at $PY (create the venv first)." >&2
  exit 1
fi

# Checks run in Python so the env file is parsed (not executed) and nothing is echoed.
"$PY" - "$ENV_FILE" <<'PYCHECK'
import os, sys
env_file = sys.argv[1]
values = {}
if os.path.isfile(env_file):
    try:
        from dotenv import dotenv_values
        values = {k: v for k, v in dotenv_values(env_file).items() if v is not None}
    except Exception:
        print("REFUSED: could not parse the env file (python-dotenv missing?).", file=sys.stderr)
        sys.exit(1)

def get(name):
    v = os.environ.get(name)
    return (v if v is not None else values.get(name, "")).strip()

problems = []
invite = get("BETA_INVITE_CODE")
if not invite:
    problems.append("BETA_INVITE_CODE is not set (registration would be open to anyone with the URL)")
elif len(invite) < 12:
    problems.append("BETA_INVITE_CODE is shorter than 12 characters")
url = get("PUBLIC_BASE_URL")
if not url:
    problems.append("PUBLIC_BASE_URL is not set (copy the https://…trycloudflare.com URL from the tunnel)")
elif not url.lower().startswith("https://"):
    problems.append("PUBLIC_BASE_URL must start with https://")
if get("TRUSTED_PROXY_COUNT") != "1":
    problems.append("TRUSTED_PROXY_COUNT must be 1 behind the cloudflared tunnel")
secret = get("SECRET_KEY") or get("FLASK_SECRET_KEY")
if len(secret) < 32:
    problems.append("SECRET_KEY is not set or shorter than 32 characters")
try:
    import gunicorn  # noqa: F401
except ImportError:
    problems.append("gunicorn is not installed (venv/bin/python -m pip install -r requirements.txt)")

if problems:
    print("REFUSED: the demo is not safe to start yet:", file=sys.stderr)
    for p in problems:
        print(f"  - {p}", file=sys.stderr)
    print("See docs/DEPLOY.md, section A.", file=sys.stderr)
    sys.exit(1)
print("Settings: BETA_INVITE_CODE set · PUBLIC_BASE_URL https · TRUSTED_PROXY_COUNT=1 · "
      "SECRET_KEY set")
PYCHECK

cat <<'STEPS'

Demo steps (docs/DEPLOY.md, section A):
  1. In another terminal, the tunnel is ALREADY running:
       cloudflared tunnel --url http://127.0.0.1:8000
  2. .env has PUBLIC_BASE_URL = that https URL, BETA_INVITE_CODE, TRUSTED_PROXY_COUNT=1,
     APP_ENV=production and SECRET_KEY.
  3. This script starts the app on 127.0.0.1:8000 only (never 0.0.0.0).
  4. Share the URL and the invite code separately.
  5. Afterwards: Ctrl-C here, Ctrl-C the tunnel, rotate/clear BETA_INVITE_CODE.
STEPS

if [[ "$CHECK_ONLY" == "1" ]]; then
  echo "Check only: not starting the app."
  exit 0
fi

cd "$REPO"
# Load the env file for the app process without printing it (python-dotenv parses it).
exec "$PY" - "$ENV_FILE" <<'PYRUN'
import os, sys
env_file = sys.argv[1]
if os.path.isfile(env_file):
    from dotenv import load_dotenv
    load_dotenv(env_file, override=False)
os.environ["APP_ENV"] = os.environ.get("APP_ENV") or "production"
os.environ["BIND"] = "127.0.0.1:8000"
os.execv(os.path.join(os.path.dirname(sys.executable), "gunicorn"),
         ["gunicorn", "-c", "gunicorn.conf.py"])
PYRUN
