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


# ══ Phase D2: operator-managed onboarding, invitations, consent ══════════════

import tldextract
from email.utils import parseaddr

NOTICE_VERSION = "2026-12-01.2"          # bump when the consent / privacy wording changes
# 2026-12-01.2: XposedOrNot added as a breach source.
# 2026-12-01.1: risk levels Low / Medium / High; withdraw deletes immediately.
TOKEN_BYTES = 32

# Bundled public-suffix snapshot only: no network fetch, no cache writes.
_PSL = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

# Free-mail providers, matched on the provider NAME (the registrable label), so every
# country suffix is caught: yahoo.co.uk, hotmail.fr, outlook.com.gh, gmx.de ...
# Consumer-only providers. Telecoms / ISPs whose own staff use the same domain for work
# (orange, free, sky, att, verizon, naver ...) are deliberately NOT listed: rejecting them
# would block legitimate clients such as Orange's West African operators.
FREEMAIL_PROVIDERS = frozenset({
    "gmail", "googlemail", "yahoo", "ymail", "rocketmail", "myyahoo", "outlook", "hotmail",
    "live", "msn", "windowslive", "icloud", "me", "mac", "proton", "protonmail", "pm",
    "aol", "aim", "gmx", "mail", "zoho", "zohomail", "yandex", "tutanota", "tuta",
    "tutamail", "fastmail", "hey", "mailinator", "rediffmail", "qq", "163", "126",
    "rambler", "mailfence", "posteo", "disroot", "hushmail", "lycos", "seznam", "libero",
})

_EMAIL_RE = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}"
                       r"[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$")


def _split(host: str):
    r = _PSL(host or "")
    return r.domain.lower(), r.suffix.lower()


def registrable_domain_ok(domain: str) -> bool:
    """True for a registrable domain or a subdomain of one; False for a bare public
    suffix (gov.gh, com.gh, co.uk ...) or anything without a known suffix."""
    d = normalise_domain(domain)
    label, suffix = _split(d)
    return bool(label and suffix)


def is_freemail(host: str) -> bool:
    label, _suffix = _split(normalise_domain(host))
    return label in FREEMAIL_PROVIDERS


def email_hash(email: str) -> str:
    return keyed_hash(str(email or "").strip().lower(), "email")


def new_token() -> str:
    return secrets.token_urlsafe(TOKEN_BYTES)


def token_hash(token: str, purpose: str) -> str:
    return keyed_hash(str(token or ""), "token:" + purpose)


_REDACT_EMAIL = re.compile(r"[^\s<>()\[\]'\",;:]+@[^\s<>()\[\]'\",;:]+")
# Token-like: 32+ URL-safe chars, or 20+ containing a digit (keeps exception names readable)
_REDACT_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_REDACT_TOKEN = re.compile(r"[A-Za-z0-9_\-]{32,}|(?=[A-Za-z_\-]*\d)[A-Za-z0-9_\-]{20,}")


def redact(text, secrets=(), limit: int = 200) -> str:
    """Error text safe for logs: no addresses, token-like strings or given secrets."""
    out = str(text or "")
    for s in secrets:
        if s:
            out = out.replace(s, "<redacted>")
    out = _REDACT_EMAIL.sub("<address>", out)
    out = _REDACT_IPV4.sub("<ip>", out)
    out = _REDACT_TOKEN.sub("<token>", out)
    return out[:limit]


def parse_address(raw: str):
    """'Ama Mensah <ama@x.gh>' or 'ama@x.gh' → (email_lower, name_or_''), or None."""
    raw = str(raw or "").strip()
    if not raw:
        return None
    name, addr = parseaddr(raw)
    addr = (addr or "").strip().lower()
    if not _EMAIL_RE.match(addr) or len(addr) > 254:
        return None
    name = " ".join(str(name or "").split())[:80]
    return addr, name


def parse_address_list(text: str):
    """Split a pasted box (newlines, commas or semicolons). Returns (entries, errors)
    with entries = [(email, name)] deduplicated case-insensitively, in input order."""
    entries, errors, seen = [], [], set()
    for chunk in re.split(r"[\n\r;,]+", str(text or "")):
        chunk = chunk.strip()
        if not chunk:
            continue
        parsed = parse_address(chunk)
        if not parsed:
            errors.append(f"Not a valid e-mail address: {chunk[:80]}")
            continue
        if parsed[0] in seen:
            continue
        seen.add(parsed[0])
        entries.append(parsed)
    return entries, errors


def address_errors(email: str, domain: str, label: str = "Address") -> list:
    """Rules for every contact / executive address: on the engagement domain (or a
    subdomain) and never a free-mail provider."""
    errs = []
    host = email.split("@", 1)[1] if "@" in email else ""
    if is_freemail(host):
        errs.append(f"{label} {email} is a personal (free-mail) address; use a work address.")
    elif not email_on_domain(email, domain):
        errs.append(f"{label} {email} is not on {domain} or one of its subdomains.")
    return errs


def global_code_entry_paused(failed_last_hour: int, limit: int) -> bool:
    """More than `limit` failed code entries (all accounts) in the last hour pauses entry."""
    return failed_last_hour > limit


# ── Phase D3: risk tier (the ONE place the rules live; see the plan doc §9) ──

TIER_LOW, TIER_MEDIUM, TIER_HIGH, NOT_ASSESSED = "low", "medium", "high", "not_assessed"
TIER_LABELS = {TIER_LOW: "Low", TIER_MEDIUM: "Medium", TIER_HIGH: "High",
               NOT_ASSESSED: "Not assessed"}
TIER_ORDER = (TIER_LOW, TIER_MEDIUM, TIER_HIGH)


def _parse_day(value):
    """'YYYY-MM-DD'; a bare 'YYYY' (XposedOrNot) is read as 31 Dec of that year, so a
    breach is never treated as older than it might be."""
    v = str(value or "")
    if re.fullmatch(r"\d{4}", v):
        return datetime(int(v), 12, 31).date()
    try:
        return datetime.strptime(v[:10], "%Y-%m-%d").date()
    except (TypeError, ValueError):
        return None


def assess_tier(results: dict, today=None) -> tuple:
    """(tier, partial) from minimised results. Rules:
      High   — an infostealer infection in the last 24 months, or a breach that
               exposed passwords in the last 12 months.
      Medium — an older infostealer infection; a password breach in the last 3
               years; or any paste in the last 3 years.
      Low    — anything else (nothing found; only old breaches, or breaches
               without passwords).
      Not assessed — no source ran. Never reported as Low.
    Sensitive-category breaches never count. Only sources that ran are used;
    `partial` is True when any source was not checked."""
    today = today or utcnow().date()
    sources = (results or {}).get("sources") or {}
    ran = {k: v for k, v in sources.items() if (v or {}).get("status") == "ok"}
    partial = any((v or {}).get("status") != "ok" for v in sources.values()) or not sources
    if not ran:
        return NOT_ASSESSED, True

    def age_days(d):
        day = _parse_day(d)
        return (today - day).days if day else None

    infections = [age_days(i.get("date")) for i in
                  (ran.get("hudsonrock") or {}).get("infections") or []]
    if (ran.get("hudsonrock") or {}).get("count", 0) and not infections:
        infections = [None]                       # infected, date unknown
    all_breaches = (((ran.get("hibp_breaches") or {}).get("breaches") or [])
                    + ((ran.get("xposedornot") or {}).get("breaches") or []))
    pw_breaches = [age_days(b.get("date")) for b in all_breaches
                   if any("password" in str(c).lower() for c in b.get("data_classes") or [])]
    pastes = [age_days(p.get("date")) for p in (ran.get("hibp_pastes") or {}).get("pastes") or []]

    if any(a is None or a <= 730 for a in infections) or \
            any(a is not None and a <= 365 for a in pw_breaches):
        return TIER_HIGH, partial
    if infections or any(a is not None and a <= 1095 for a in pw_breaches) or \
            any(a is None or a <= 1095 for a in pastes):
        return TIER_MEDIUM, partial
    return TIER_LOW, partial
