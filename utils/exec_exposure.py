"""
SankofaEye — Executive exposure check: core logic (no Flask).

See docs/EXEC_EXPOSURE_PLAN.md. Phase D1: engagement codes, redemption
lockout, domain verification by DNS TXT.

Secrets: codes and IPs are stored only as HMAC-SHA256 with the pepper from env
EXEC_HMAC_PEPPER (never in the database). Without the pepper no code can be
issued or checked.
"""

import hashlib
import hmac
import os
import re
import secrets
from datetime import datetime, timedelta

import dns.exception
import dns.resolver

# Code: SKE-XXXX-XXXX from an alphabet without look-alikes (no 0/O, 1/I/L).
CODE_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
CODE_PREFIX = "SKE"
CODE_UNUSED_DAYS = 14
DEFAULT_TERM_DAYS = 90
DEFAULT_MAX_EXECUTIVES = 15
MAX_EXECUTIVES_LIMIT = 100
MAX_TERM_DAYS = 365

# Redemption: lockout after 5 failed attempts (per account or per IP) in 24 h,
# plus a cap of 10 attempts per account per hour.
LOCKOUT_FAILURES = 5
LOCKOUT_WINDOW = timedelta(hours=24)
RATE_LIMIT_ATTEMPTS = 10
RATE_LIMIT_WINDOW = timedelta(hours=1)

# Domain verification
VERIFY_PREFIX = "sankofaeye-verify="
VERIFY_HOST_LABEL = "_sankofaeye-verify"
VERIFY_TOKEN_DAYS = 7
DNS_LIFETIME = 5.0

_CODE_RE = re.compile(rf"^{CODE_PREFIX}-[{CODE_ALPHABET}]{{4}}-[{CODE_ALPHABET}]{{4}}$")


class PepperMissing(RuntimeError):
    """EXEC_HMAC_PEPPER is not set."""


def utcnow() -> datetime:
    return datetime.utcnow()


# ── keyed hashing ─────────────────────────────────────────────

def _pepper() -> bytes:
    p = os.environ.get("EXEC_HMAC_PEPPER", "")
    if len(p.strip()) < 16:
        raise PepperMissing("EXEC_HMAC_PEPPER is not set (or shorter than 16 characters)")
    return p.encode()


def pepper_configured() -> bool:
    try:
        _pepper()
        return True
    except PepperMissing:
        return False


def keyed_hash(value: str, purpose: str) -> str:
    """HMAC-SHA256(pepper, purpose|value) hex. `purpose` separates code / ip / email hashes."""
    msg = f"{purpose}|{value}".encode()
    return hmac.new(_pepper(), msg, hashlib.sha256).hexdigest()


def ip_hash(ip: str) -> str:
    try:
        return keyed_hash(str(ip or ""), "ip")
    except PepperMissing:
        return ""


# ── engagement codes ──────────────────────────────────────────

def generate_code() -> str:
    pick = lambda n: "".join(secrets.choice(CODE_ALPHABET) for _ in range(n))
    return f"{CODE_PREFIX}-{pick(4)}-{pick(4)}"


def normalise_code(raw: str) -> str:
    """Accept 'ske xxxx xxxx', 'SKEXXXXXXXX', etc. Returns canonical form or ''."""
    s = re.sub(r"[\s\-_]", "", str(raw or "")).upper()
    if not s.startswith(CODE_PREFIX) or len(s) != len(CODE_PREFIX) + 8:
        return ""
    canon = f"{CODE_PREFIX}-{s[3:7]}-{s[7:11]}"
    return canon if _CODE_RE.match(canon) else ""


def code_hash(code: str) -> str:
    return keyed_hash(normalise_code(code), "engagement-code")


def code_last4(code: str) -> str:
    return normalise_code(code)[-4:]


# ── engagement status ─────────────────────────────────────────

def engagement_status(eng, now: datetime = None) -> str:
    """revoked | ended | code_expired | awaiting_redemption | active"""
    now = now or utcnow()
    if eng.revoked_at:
        return "revoked"
    if eng.ends_at and now >= eng.ends_at:
        return "ended"
    if not eng.redeemed_at:
        if now >= eng.code_expires_at:
            return "code_expired"
        return "awaiting_redemption"
    return "active"


def code_redeemable(eng, now: datetime = None) -> bool:
    return engagement_status(eng, now) == "awaiting_redemption"


# ── redemption lockout ────────────────────────────────────────

def lockout_state(attempts_by_user, attempts_by_ip, now: datetime = None) -> str:
    """
    attempts_*: iterables of (created_at, success). Returns "" (allowed),
    "locked" (5+ failures in 24 h for the account or IP) or "rate_limited".
    """
    now = now or utcnow()
    fails = lambda rows: sum(1 for ts, ok in rows if not ok and now - ts < LOCKOUT_WINDOW)
    by_user, by_ip = list(attempts_by_user), list(attempts_by_ip)
    if fails(by_user) >= LOCKOUT_FAILURES or fails(by_ip) >= LOCKOUT_FAILURES:
        return "locked"
    recent = sum(1 for ts, _ok in by_user if now - ts < RATE_LIMIT_WINDOW)
    if recent >= RATE_LIMIT_ATTEMPTS:
        return "rate_limited"
    return ""


# ── domain verification ───────────────────────────────────────

def normalise_domain(raw: str) -> str:
    d = str(raw or "").strip().lower().rstrip(".")
    d = re.sub(r"^https?://", "", d).split("/")[0]
    if d.startswith("www."):
        d = d[4:]
    return d


def new_verify_token() -> str:
    return secrets.token_hex(16)


def verify_record_value(token: str) -> str:
    return f"{VERIFY_PREFIX}{token}"


def verify_hosts(domain: str) -> list:
    """Names checked, in order: _sankofaeye-verify.<domain>, then the apex."""
    return [f"{VERIFY_HOST_LABEL}.{domain}", domain]


def _txt_values(name: str) -> list:
    answer = dns.resolver.resolve(name, "TXT", lifetime=DNS_LIFETIME)
    out = []
    for rdata in answer:
        strings = getattr(rdata, "strings", None)
        if strings is not None:
            out.append(b"".join(strings).decode("utf-8", "replace").strip())
        else:
            out.append(str(rdata).strip('"'))
    return out


def check_domain_token(domain: str, token: str) -> tuple:
    """
    Look up the verification TXT record. Returns (outcome, reason):
      ("verified", "") | ("mismatch", "record not found") | ("dns_error", reason)
    Only these TXT names are queried; no other request is made to the domain.
    """
    want = verify_record_value(token)
    errors = []
    for name in verify_hosts(domain):
        try:
            if any(v == want for v in _txt_values(name)):
                return "verified", ""
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            continue
        except dns.exception.Timeout:
            errors.append("timed out")
        except dns.resolver.NoNameservers:
            errors.append("no nameserver answered")
        except Exception as e:
            errors.append(type(e).__name__)
    if errors and len(errors) == len(verify_hosts(domain)):
        return "dns_error", ("DNS lookup failed (" + errors[0] + "). This network may block "
                             "TXT lookups; try again from a different network.")
    return "mismatch", "record not found"


def email_on_domain(email: str, domain: str) -> bool:
    """True if `email` is on `domain` or one of its subdomains (used from D2)."""
    e = str(email or "").strip().lower()
    if e.count("@") != 1:
        return False
    host = e.split("@", 1)[1]
    return host == domain or host.endswith("." + domain)
