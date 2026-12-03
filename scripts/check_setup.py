#!/usr/bin/env python3
"""
SankofaEye — setup check

    venv/bin/python scripts/check_setup.py [--env PATH] [--skip-network]

One line per item: OK / MISSING / FAILED, plus the next step when not OK.
Never prints a key value, the Censys organization ID or any response body:
env keys are reported only as set / not set, and the Censys check prints a
fixed outcome (OK, auth failed, no API access on this plan, unreachable).
Exit code 1 if any item FAILED (MISSING optional keys do not fail).
"""

import argparse
import os
import re
import shutil
import subprocess
import sys
import warnings

# requests warns about urllib3/chardet versions on import; noise for this report
warnings.filterwarnings("ignore", message=".*doesn't match a supported version")

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO not in sys.path:
    sys.path.insert(0, REPO)

# (env key, next step when missing)
ENV_KEYS = [
    ("ABUSECH_AUTH_KEY", "get a free Auth-Key at auth.abuse.ch, add ABUSECH_AUTH_KEY=... to .env"),
    ("OTX_API_KEY", "copy your key from otx.alienvault.com (Settings), add OTX_API_KEY=... to .env"),
    ("CENSYS_API_TOKEN", "Censys Platform > user menu > API Access > create a Personal Access "
                         "Token, add CENSYS_API_TOKEN=... to .env"),
    ("CENSYS_ORG_ID", "optional on Censys Free (Free accounts have no organization ID); paid "
                      "plans: copy it from the Personal Access Tokens page"),
    ("HIBP_API_KEY", "buy a key at haveibeenpwned.com/API/Key, add HIBP_API_KEY=... to .env "
                     "and set modules.hibp: true"),
    ("VIRUSTOTAL_API_KEY", "copy your key from virustotal.com (profile > API key)"),
    ("URLSCAN_API_KEY", "create a key at urlscan.io (Settings & API)"),
    ("HUNTER_API_KEY", "copy your key from hunter.io (API section)"),
    ("GITHUB_TOKEN", "create a fine-grained token (public repositories, read-only) at "
                     "github.com/settings/tokens"),
    ("SECURITYTRAILS_API_KEY", "create a key at securitytrails.com (API keys)"),
    ("EXEC_HMAC_PEPPER", "needed only for the executive exposure check: generate one with "
                         "python -c \"import secrets; print(secrets.token_hex(32))\" and add "
                         "EXEC_HMAC_PEPPER=... to .env (keep it stable: changing it invalidates "
                         "issued codes)"),
    ("EXEC_DATA_KEY", "needed only for the executive exposure check: generate one with "
                      "python -c \"from cryptography.fernet import Fernet; "
                      "print(Fernet.generate_key().decode())\" and add EXEC_DATA_KEY=... to .env "
                      "(keep it stable: changing it makes stored addresses unreadable)"),
    ("OPERATOR_NAME", "legal name of the entity operating the service (data controller), "
                      "or set operator.name in config.yaml"),
    ("OPERATOR_PRIVACY_CONTACT", "privacy contact e-mail shown to executives, or set "
                                 "operator.privacy_contact in config.yaml"),
    ("OPERATOR_SALES_CONTACT", "optional: e-mail for plan upgrades on the pricing page "
                               "(falls back to the privacy contact), or set "
                               "operator.sales_contact in config.yaml"),
    ("PUBLIC_BASE_URL", "public https:// address of the web app, used for every e-mailed "
                        "link (e.g. https://sankofaeye.example.com)"),
    ("SMTP_HOST", "your mail provider's SMTP server (needed to send e-mails)"),
    ("SMTP_PORT", "587 (STARTTLS) or 465 (SSL); defaults to 587 when unset"),
    ("SMTP_USER", "SMTP login, if your provider requires one"),
    ("SMTP_PASSWORD", "SMTP password or app password, if your provider requires one"),
    ("SMTP_FROM", "sender address, e.g. SankofaEye <no-reply@your-domain>"),
]

CENSYS_BASE = "https://api.platform.censys.io"
CENSYS_PROBE_IP = "8.8.8.8"

_failed = False


def line(status: str, item: str, detail: str = "", fix: str = "") -> None:
    global _failed
    if status == "FAILED":
        _failed = True
    out = f"[{status:<7}] {item:<28} {detail}".rstrip()
    if fix and status != "OK":
        out += f" — next: {fix}"
    print(out, flush=True)


# ── env keys ──────────────────────────────────────────────────

def check_env() -> None:
    for key, fix in ENV_KEYS:
        if os.environ.get(key, "").strip():
            line("OK", key, "set")
        else:
            line("MISSING", key, "not set", fix)


# ── plans (config.yaml, no secrets) ───────────────────────────

def check_plans() -> None:
    from utils import plans
    from utils.billing_flag import _yaml
    raw = _yaml().get("plans")
    cat = plans.catalog()
    for p in cat.values():
        line("OK", f"plan {p['key']}",
             f"{p['name']}: {p['daily_scan_limit']}/day, {len(p['features'])} features, "
             f"price {p['price_text'] or 'Contact us'}")
    unknown = sorted({str(f) for p in (raw or {}).values() if isinstance(p, dict)
                      for f in (p.get("features") or []) if str(f) not in plans.FEATURES})
    if unknown:
        line("FAILED", "plan features", "unknown: " + ", ".join(unknown),
             "use only: " + ", ".join(plans.FEATURES))


def check_deploy() -> None:
    """Registration mode and deployment settings (never the invite code or secret)."""
    from utils.billing_flag import beta_invite_code
    from utils import deploy
    line("OK", "Registration", "invite-only (BETA_INVITE_CODE set)" if beta_invite_code()
         else "open to anyone (BETA_INVITE_CODE not set)")
    probs = deploy.production_problems()
    line("FAILED" if probs else "OK", "APP_ENV",
         ("production" if deploy.is_production() else "development")
         + (": " + "; ".join(probs) if probs else ""),
         "set SECRET_KEY (>= 32 characters) and unset FLASK_DEBUG")
    try:
        n = deploy.trusted_proxy_count()
        line("OK", "TRUSTED_PROXY_COUNT",
             f"{n} ({'X-Forwarded-For ignored' if n == 0 else 'behind a proxy'})")
    except ValueError as e:
        line("FAILED", "TRUSTED_PROXY_COUNT", str(e))
    try:
        line("OK", "Secure cookies", "on" if deploy.cookie_secure() else "off")
    except ValueError as e:
        line("FAILED", "COOKIE_SECURE", str(e))


def check_exec_sources() -> None:
    """Executive-check sources (config only; never values)."""
    from utils.billing_flag import exec_check_settings, email_check_enabled, exec_exposure_enabled
    line("OK", "Email check (own address)",
         "enabled" if email_check_enabled() else "disabled (email_check_enabled: false)")
    line("OK", "Executive check",
         "enabled" if exec_exposure_enabled() else "disabled (exec_exposure_enabled: false)")
    s = exec_check_settings()
    if not s["hudsonrock_enabled"]:
        line("OK", "Hudson Rock (exec)", "disabled")
    elif s["hudsonrock_permission_confirmed"]:
        line("OK", "Hudson Rock (exec)", "written permission confirmed")
    else:
        line("MISSING", "Hudson Rock (exec)", "written permission pending — test use only",
             "get written permission from Hudson Rock (or use their paid API), then set "
             "exec_exposure.checks.hudsonrock_permission_confirmed: true")
    if not s["xposedornot_enabled"]:
        line("OK", "XposedOrNot (exec)", "disabled")
    elif s["xposedornot_license_confirmed"]:
        line("OK", "XposedOrNot (exec)", "commercial licence confirmed")
    else:
        line("MISSING", "XposedOrNot (exec)", "commercial licence pending — test use only",
             "get a licence or paid plan from XposedOrNot, then set "
             "exec_exposure.checks.xposedornot_license_confirmed: true")
    if s["hibp_enabled"]:
        line("OK" if os.environ.get("HIBP_API_KEY", "").strip() else "MISSING",
             "HIBP (exec)", "enabled" + ("" if os.environ.get("HIBP_API_KEY", "").strip()
                                         else ", HIBP_API_KEY not set"),
             "add HIBP_API_KEY to .env (a paid Core plan or higher)")
    else:
        line("OK", "HIBP (exec)", "disabled (exec_exposure.checks.hibp_enabled: false)")


# ── tools ─────────────────────────────────────────────────────

def _run(cmd, timeout=30):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except subprocess.TimeoutExpired:
        return None, "timed out"
    except OSError as e:
        return None, type(e).__name__


def check_subfinder() -> None:
    fix = "go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"
    binary = shutil.which("subfinder")
    if not binary:
        line("MISSING", "subfinder", "not on PATH", fix)
        return
    rc, out = _run([binary, "-version"], timeout=20)
    m = re.search(r"v?\d+\.\d+\.\d+", out or "")
    if rc == 0 or m:
        line("OK", "subfinder", m.group(0) if m else "runs")
    else:
        line("FAILED", "subfinder", "installed but did not run", f"reinstall: {fix}")


def check_harvester() -> None:
    from modules.harvester_module import find_binary, SOURCES
    fix = "venv/bin/pip install theHarvester"
    binary = find_binary()
    if not binary:
        line("MISSING", "theHarvester", "not installed", fix)
        return
    rc, out = _run([binary, "-h"], timeout=60)
    if rc != 0:
        line("FAILED", "theHarvester", "installed but did not run", f"reinstall: {fix}")
        return
    m = re.search(r"theHarvester (\d+\.\d+\.\d+)", out)
    version = m.group(1) if m else "unknown version"
    # Source list from the -b help text ("Sources: a, b, c ...")
    sm = re.search(r"Sources:(.*?)(?:\n\S|\Z)", out, re.S)
    supported = {s.strip().replace("\n", "") for s in
                 re.sub(r"\s+", " ", sm.group(1)).replace(". ", ",").split(",")} if sm else set()
    supported = {s.strip(" .") for s in supported if s.strip(" .")}
    wanted = [s for s in SOURCES.split(",") if s]
    missing = [s for s in wanted if supported and s not in supported]
    if missing:
        line("FAILED", "theHarvester", f"{version}; module source(s) not supported: "
             f"{', '.join(missing)}", "update SOURCES in modules/harvester_module.py")
    else:
        line("OK", "theHarvester", f"{version}; module sources supported")


# ── DNS health ────────────────────────────────────────────────

def _resolve(rtype: str, nameserver=None) -> bool:
    import dns.resolver
    if nameserver:
        r = dns.resolver.Resolver(configure=False)
        r.nameservers = [nameserver]
    else:
        r = dns.resolver.Resolver()
    try:
        return len(list(r.resolve("google.com", rtype, lifetime=5.0))) > 0
    except Exception:
        return False


def check_dns() -> None:
    for label, ns in (("system resolver", None), ("1.1.1.1", "1.1.1.1")):
        for rtype in ("A", "TXT"):
            item = f"DNS {rtype} via {label}"
            if _resolve(rtype, ns):
                line("OK", item, "google.com answered")
            elif rtype == "TXT":
                line("FAILED", item, "no answer",
                     "this network blocks TXT lookups; SPF/DMARC/DKIM will fail — use a "
                     "different network")
            else:
                line("FAILED", item, "no answer", "check internet connection / DNS settings")


# ── Censys ────────────────────────────────────────────────────

def censys_outcome(status_code) -> str:
    """Fixed outcome for one Censys response code (None = no response)."""
    if status_code == 200:
        return "OK"
    if status_code == 401:
        return "auth failed"
    if status_code == 403:
        return "no API access on this plan"
    if status_code in (404, 422):          # organization ID missing / not found / invalid
        return "auth failed"
    return "unreachable"


def check_censys() -> None:
    import requests
    token = os.environ.get("CENSYS_API_TOKEN", "").strip()
    org = os.environ.get("CENSYS_ORG_ID", "").strip()
    if not token:
        line("MISSING", "Censys API", "CENSYS_API_TOKEN not set",
             dict(ENV_KEYS)["CENSYS_API_TOKEN"])
        return
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/json",
               "User-Agent": "SankofaEye-setup-check/1.0"}
    if org:
        # Account credits: costs no credits; needs an organization ID
        url = f"{CENSYS_BASE}/v3/accounts/organizations/{org}/credits"
    else:
        # Censys Free: host lookup endpoints only, 1 credit
        url = f"{CENSYS_BASE}/v3/global/asset/host/{CENSYS_PROBE_IP}"
    try:
        resp = requests.get(url, headers=headers, timeout=15, allow_redirects=False)
        code = resp.status_code
    except Exception:
        code = None
    outcome = censys_outcome(code)
    fixes = {
        "auth failed": "check CENSYS_API_TOKEN (and CENSYS_ORG_ID if set), or create a new token",
        "no API access on this plan": "ask your Censys admin for the API Access role, or "
                                      "check the plan includes API access",
        "unreachable": "check the network (or Censys rate limit) and re-run",
    }
    line("OK" if outcome == "OK" else "FAILED", "Censys API", outcome, fixes.get(outcome, ""))


# ── main ──────────────────────────────────────────────────────

def main(argv=None) -> int:
    global _failed
    _failed = False
    ap = argparse.ArgumentParser(description="SankofaEye setup check (prints no secrets)")
    ap.add_argument("--env", default=os.path.join(REPO, ".env"),
                    help="dotenv file to load (default: .env next to sankofaeye.py)")
    ap.add_argument("--skip-network", action="store_true",
                    help="skip the DNS and Censys checks")
    args = ap.parse_args(argv)

    if os.path.exists(args.env):
        from dotenv import load_dotenv
        load_dotenv(args.env, override=False)     # values stay in os.environ only

    print("SankofaEye setup check — values are never printed\n")
    check_env()
    check_plans()
    check_deploy()
    check_exec_sources()
    check_subfinder()
    check_harvester()
    if not args.skip_network:
        check_dns()
        check_censys()
    return 1 if _failed else 0


if __name__ == "__main__":
    sys.exit(main())
