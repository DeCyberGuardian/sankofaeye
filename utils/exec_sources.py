"""
Executive exposure check — Phase D3 sources (one consented work address).

  * Hudson Rock Cavalier free OSINT lookup (infostealer exposure), no key:
      GET https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-email?email=
    ⚠ Hudson Rock's ToS has no clause for the free tools; written permission is
    needed before production (config hudsonrock_permission_confirmed).
  * XposedOrNot breach analytics (exec_exposure.checks.xposedornot_enabled), no key:
      GET https://api.xposedornot.com/v1/breach-analytics?email=
    Kept: breach name, year, data categories (it never returns leaked values).
    ⚠ Free API is for personal/low-volume use; commercial use needs a licence
    (config xposedornot_license_confirmed). Attribution required (results page).
  * Have I Been Pwned v3 (only if exec_exposure.checks.hibp_enabled and HIBP_API_KEY):
      GET /api/v3/breachedaccount/{email}?truncateResponse=false
      GET /api/v3/pasteaccount/{email}
    CC BY 4.0: results shown to others must credit HIBP (the results page does).

Every response is reduced to an allowlist ON RECEIPT (minimise_*): passwords,
logins, cookies, IPs, computer names, OS, antivirus, file paths, descriptions and
everything else are dropped unread. Errors pass through redact() so no response
body, address, token or key can reach storage or logs.

Each source returns {"status": "ok" | "not_checked" | "failed", "reason": str, ...}:
  ok          — looked up (an empty result is "none found", never "clean")
  not_checked — permanent / by configuration (disabled, key missing or rejected)
  failed      — transient (timeout, rate limit, HTTP 5xx): the check is retried
"""

import os
import re
import threading
import time

import requests

from utils import billing_flag
from utils import exec_exposure as core

HR_URL = "https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-email"
HIBP_BASE = "https://haveibeenpwned.com/api/v3"
XON_URL = "https://api.xposedornot.com/v1/breach-analytics"
USER_AGENT = "SankofaEye-ExecutiveExposureCheck/1.0"
TIMEOUT = 20
RETRY_AFTER_DEFAULT = 6        # edge 429s may omit Retry-After
RETRY_AFTER_MAX = 60

_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}")


def _get(url, headers=None, params=None):
    """The only network call in this module (patched in tests)."""
    return requests.get(url, headers=headers, params=params, timeout=TIMEOUT)


class _Limiter:
    """Process-wide minimum spacing between calls to one source."""

    def __init__(self):
        self._lock = threading.Lock()
        self._last = {}

    def wait(self, source, per_minute, sleep=None):
        sleep = sleep or time.sleep
        gap = 60.0 / max(1, per_minute)
        with self._lock:
            now = time.monotonic()
            due = self._last.get(source, 0.0) + gap
            if due > now:
                sleep(due - now)
                now = time.monotonic()
            self._last[source] = now


LIMITER = _Limiter()


def _day(value):
    """'YYYY-MM-DD', or 'YYYY' when a source gives only the year (XposedOrNot)."""
    v = str(value or "").strip()
    if _DATE.match(v):
        return v[:10]
    return v if re.fullmatch(r"(19|20)\d{2}", v) else None


def _safe_error(exc, secrets=()) -> str:
    """'<Type>: <message>' through redact(): no address, token, IP or given secret. Any
    embedded response body (from the first '{' or '<') is cut off first."""
    msg = re.split(r"[{<]", str(exc), maxsplit=1)[0].strip()
    return f"{type(exc).__name__}: {core.redact(msg, secrets=secrets)}"[:200]


def _not_checked(reason):
    return {"status": "not_checked", "reason": reason}


def _failed(reason):
    return {"status": "failed", "reason": core.redact(reason, limit=200)}


# ── minimisation (allowlists) ─────────────────────────────────

def minimise_hudsonrock(data) -> dict:
    """Keep only the infection count and dates."""
    stealers = (data or {}).get("stealers") if isinstance(data, dict) else None
    stealers = stealers if isinstance(stealers, list) else []
    dates = sorted(d for d in (_day((s or {}).get("date_compromised")) for s in stealers
                               if isinstance(s, dict)) if d)
    return {"count": len(stealers), "infections": [{"date": d} for d in dates]}


def minimise_breaches(items) -> dict:
    """Keep name, date and data classes. Sensitive breaches: a count only."""
    kept, sensitive = [], 0
    for b in items if isinstance(items, list) else []:
        if not isinstance(b, dict):
            continue
        if b.get("IsSensitive"):
            sensitive += 1
            continue
        kept.append({
            "name": str(b.get("Title") or b.get("Name") or "Unnamed breach")[:100],
            "date": _day(b.get("BreachDate")),
            "data_classes": [str(c)[:60] for c in (b.get("DataClasses") or [])][:30],
        })
    kept.sort(key=lambda x: x["date"] or "", reverse=True)
    return {"breaches": kept, "sensitive_count": sensitive}


def minimise_xposedornot(data) -> dict:
    """Keep breach name, year and data categories (never values). Everything else in the
    breach-analytics response (details, domain, logo, references, record counts,
    password-risk labels, metrics, pastes) is dropped unread."""
    exposed = (data or {}).get("ExposedBreaches") if isinstance(data, dict) else None
    details = (exposed or {}).get("breaches_details") if isinstance(exposed, dict) else None
    kept = []
    for d in details if isinstance(details, list) else []:
        if not isinstance(d, dict) or not d.get("breach"):
            continue
        kept.append({
            "name": str(d.get("breach"))[:100],
            "date": _day(d.get("xposed_date")),
            "data_classes": [c.strip()[:60] for c in str(d.get("xposed_data") or "").split(";")
                             if c.strip()][:30],
        })
    kept.sort(key=lambda x: x["date"] or "", reverse=True)
    return {"breaches": kept}


def minimise_pastes(items) -> dict:
    """Keep the paste source and date only."""
    kept = []
    for p in items if isinstance(items, list) else []:
        if isinstance(p, dict):
            kept.append({"source": str(p.get("Source") or "unknown")[:40],
                         "date": _day(p.get("Date"))})
    kept.sort(key=lambda x: x["date"] or "", reverse=True)
    return {"pastes": kept}


# ── sources ───────────────────────────────────────────────────

def _http_failure(resp) -> str:
    return "rate limited" if resp.status_code == 429 else f"HTTP {resp.status_code}"


def check_hudsonrock(email, settings, sleep=None) -> dict:
    if not settings["hudsonrock_enabled"]:
        return _not_checked("Hudson Rock not enabled")
    LIMITER.wait("hudsonrock", settings["hudsonrock_requests_per_minute"], sleep)
    try:
        resp = _get(HR_URL, headers={"User-Agent": USER_AGENT}, params={"email": email})
    except requests.Timeout:
        return _failed("Hudson Rock timed out")
    except Exception as e:
        return _failed("Hudson Rock " + _safe_error(e, (email,)))
    if resp.status_code != 200:
        return _failed("Hudson Rock " + _http_failure(resp))
    try:
        data = resp.json()
    except ValueError:
        return _failed("Hudson Rock unexpected response")
    return {"status": "ok", "reason": "", **minimise_hudsonrock(data)}


def check_xposedornot(email, settings, sleep=None) -> dict:
    """XposedOrNot breach-analytics (no key). Free API: 2 req/s, 25/hour, 100/day per IP;
    we pace at most 1/second. 429 → failed (retryable), never clean."""
    if not settings["xposedornot_enabled"]:
        return _not_checked("XposedOrNot not enabled")
    # Shared daily budget (config source_budgets.daily.xposedornot), counted in the same
    # store as the scan pipeline's budgets; consented checks count as "manual".
    from utils import source_budget
    if not source_budget.try_consume("xposedornot", "manual"):
        return _not_checked("daily budget reached")
    LIMITER.wait("xposedornot", settings["xposedornot_requests_per_minute"], sleep)
    try:
        resp = _get(XON_URL, headers={"User-Agent": USER_AGENT}, params={"email": email})
    except requests.Timeout:
        return _failed("XposedOrNot timed out")
    except Exception as e:
        return _failed("XposedOrNot " + _safe_error(e, (email,)))
    if resp.status_code == 404:                        # not found (docs: {"Error":"Not found"})
        return {"status": "ok", "reason": "", "breaches": []}
    if resp.status_code != 200:
        return _failed("XposedOrNot " + _http_failure(resp))
    try:
        data = resp.json()
    except ValueError:
        return _failed("XposedOrNot unexpected response")
    return {"status": "ok", "reason": "", **minimise_xposedornot(data)}


def _hibp_get(path, email, key, settings, sleep):
    """(status_code, json or None, error) with one Retry-After retry on 429."""
    sleep = sleep or time.sleep
    headers = {"hibp-api-key": key, "user-agent": USER_AGENT}
    for attempt in (1, 2):
        LIMITER.wait("hibp", settings["hibp_requests_per_minute"], sleep)
        try:
            resp = _get(f"{HIBP_BASE}/{path}/{requests.utils.quote(email)}", headers=headers,
                        params={"truncateResponse": "false"} if path == "breachedaccount" else None)
        except requests.Timeout:
            return None, None, "HIBP timed out"
        except Exception as e:
            return None, None, "HIBP " + _safe_error(e, (email, key))
        if resp.status_code == 429 and attempt == 1:
            try:
                wait = int(resp.headers.get("retry-after") or RETRY_AFTER_DEFAULT)
            except (TypeError, ValueError):
                wait = RETRY_AFTER_DEFAULT
            sleep(min(max(wait, 1), RETRY_AFTER_MAX))
            continue
        if resp.status_code == 200:
            try:
                return 200, resp.json(), None
            except ValueError:
                return None, None, "HIBP unexpected response"
        return resp.status_code, None, None
    return 429, None, None


def _check_hibp(kind, email, settings, sleep):
    if not settings["hibp_enabled"]:
        return _not_checked("HIBP not enabled")
    key = (os.getenv("HIBP_API_KEY") or "").strip()
    if not key:
        return _not_checked("HIBP key not set")
    path = "breachedaccount" if kind == "breaches" else "pasteaccount"
    code, data, err = _hibp_get(path, email, key, settings, sleep)
    if err:
        return _failed(core.redact(err, secrets=(key,)))
    if code in (401, 403):
        return _not_checked("HIBP key rejected")
    if code == 404:
        data = []                                   # none found (not proof of "clean")
    elif code != 200:
        return _failed("HIBP rate limited" if code == 429 else f"HIBP HTTP {code}")
    minimised = minimise_breaches(data) if kind == "breaches" else minimise_pastes(data)
    return {"status": "ok", "reason": "", **minimised}


def check_hibp_breaches(email, settings, sleep=None) -> dict:
    return _check_hibp("breaches", email, settings, sleep)


def check_hibp_pastes(email, settings, sleep=None) -> dict:
    return _check_hibp("pastes", email, settings, sleep)


def run_all(email, settings=None, sleep=None) -> tuple:
    """({"sources": {...}}, transient_failure). One address only; nothing else is sent."""
    settings = settings or billing_flag.exec_check_settings()
    sources = {"hudsonrock": check_hudsonrock(email, settings, sleep),
               "xposedornot": check_xposedornot(email, settings, sleep),
               "hibp_breaches": check_hibp_breaches(email, settings, sleep)}
    # pastes only make sense once the key works for breaches
    if sources["hibp_breaches"]["status"] == "not_checked":
        sources["hibp_pastes"] = dict(sources["hibp_breaches"])
        sources["hibp_pastes"].pop("breaches", None)
    else:
        sources["hibp_pastes"] = check_hibp_pastes(email, settings, sleep)
    transient = any(s["status"] == "failed" for s in sources.values())
    return {"sources": sources}, transient


SOURCE_LABELS = {"hudsonrock": "Infostealer records (Hudson Rock)",
                 "xposedornot": "Data breaches (XposedOrNot)",
                 "hibp_breaches": "Data breaches (Have I Been Pwned)",
                 "hibp_pastes": "Public pastes (Have I Been Pwned)"}
