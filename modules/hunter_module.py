"""
SankofaEye — Hunter.io module (optional, HUNTER_API_KEY)

Reports the organisation's e-mail address PATTERN and COUNTS only:
  1. Email Count  GET https://api.hunter.io/v2/email-count?domain=<d>
     → total / personal / generic counts and per-department counts.
  2. Domain Search GET https://api.hunter.io/v2/domain-search?domain=<d>&type=generic
     → the address pattern and ROLE addresses (info@, finance@ ...), counted by
       local part. type=generic means personal addresses are never requested;
       any personal entry that still comes back is dropped unread.
No personal e-mail address is stored or reported.

Auth: X-API-KEY header. Domain Search costs 1 credit per address found
(Free plan: 50 credits/month), so `hunter.max_role_results` caps it (default 10,
the Free-plan page size). Errors per Hunter docs: 401 no valid key,
403 rate limit, 429 usage limit reached.
"""

import os

from utils.logger import SankofaLogger
from modules.keyed_http import base_result, call, now

log = SankofaLogger("hunter")

COUNT_URL  = "https://api.hunter.io/v2/email-count"
SEARCH_URL = "https://api.hunter.io/v2/domain-search"
SRC_HUNTER = "hunter_io"
MAX_ROLE_RESULTS = 10


def _reason(code, err) -> tuple:
    """(status, error) for a failed call."""
    if code == 401:
        return "error", "authentication failed (HTTP 401)"
    if code == 403:
        return "rate_limited", "rate limit (HTTP 403)"
    if code == 429:
        return "rate_limited", "usage limit reached (HTTP 429)"
    return "error", err or "request failed"


def run(domain: str, timeout: int = 15, max_role_results: int = MAX_ROLE_RESULTS) -> dict:
    result = base_result("hunter", domain, SRC_HUNTER)
    result.update({"pattern": "", "total": None, "personal_count": None,
                   "generic_count": None, "departments": {}, "role_counts": {}})
    key = os.environ.get("HUNTER_API_KEY", "").strip()
    if not key:
        result["status"] = "no_key"
        return result
    headers = {"X-API-KEY": key}
    try:
        code, data, err = call(COUNT_URL, timeout, headers, {"domain": domain})
        result["retrieved_at"] = now()
        if code != 200 or not isinstance(data, dict):
            result["status"], result["error"] = _reason(code, err if code != 200 else "invalid JSON")
            return result
        d = data.get("data") or {}
        result["total"] = _int(d.get("total"))
        result["personal_count"] = _int(d.get("personal_emails"))
        result["generic_count"] = _int(d.get("generic_emails"))
        result["departments"] = {str(k)[:40]: _int(v) for k, v in
                                 (d.get("department") or {}).items()
                                 if isinstance(v, int) and v > 0}

        limit = max(1, min(int(max_role_results or MAX_ROLE_RESULTS), 100))
        code, data, err = call(SEARCH_URL, timeout, headers,
                               {"domain": domain, "type": "generic", "limit": limit})
        if code != 200 or not isinstance(data, dict):
            result["status"], result["error"] = _reason(code, err if code != 200 else "invalid JSON")
            return result
        sd = data.get("data") or {}
        result["pattern"] = str(sd.get("pattern") or "")[:40]
        roles = {}
        for e in sd.get("emails") or []:
            if not isinstance(e, dict) or e.get("type") != "generic":
                continue                       # never keep a personal address
            value = str(e.get("value") or "").lower()
            local, _, dom = value.partition("@")
            if not local or not (dom == domain or dom.endswith("." + domain)):
                continue
            roles[local[:40]] = roles.get(local[:40], 0) + 1
        result["role_counts"] = dict(sorted(roles.items()))
    except Exception as e:                      # never fail the scan
        log.error(f"[Hunter] unexpected error: {type(e).__name__}")
        result["status"], result["error"] = "error", "unexpected error"
    log.info(f"[Hunter] {result['status']} | pattern: {result['pattern'] or '—'} | "
             f"total: {result['total']} | role addresses: {len(result['role_counts'])}")
    return result


def _int(v):
    return v if isinstance(v, int) else None
