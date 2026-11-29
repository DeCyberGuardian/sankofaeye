"""
SankofaEye — SecurityTrails module (optional, SECURITYTRAILS_API_KEY)

  1. GET https://api.securitytrails.com/v1/domain/<d>/subdomains
     → subdomain COUNT (labels are not stored or reported).
  2. GET https://api.securitytrails.com/v1/history/<d>/dns/a
     → first page of historical A records: IPs, organisations, first/last seen.

Auth: APIKEY header (never the apikey query parameter, so the key cannot
appear in a URL or log). Errors per SecurityTrails docs: 401 invalid API key,
429 API rate limit exceeded. Informational only, never scored.
"""

import os
import time

from utils.logger import SankofaLogger
from modules.keyed_http import base_result, call, now

log = SankofaLogger("securitytrails")

BASE = "https://api.securitytrails.com/v1"
SUBDOMAINS_URL = BASE + "/domain/{domain}/subdomains"
HISTORY_A_URL  = BASE + "/history/{domain}/dns/a"
SRC_ST = "securitytrails"
MAX_HISTORY = 20
CALL_DELAY = 0.3


def _reason(code, err) -> tuple:
    if code in (401, 403):
        return "error", f"authentication failed (HTTP {code})"
    if code == 429:
        return "rate_limited", "API rate limit exceeded (HTTP 429)"
    return "error", err or "request failed"


def run(domain: str, timeout: int = 15, max_history: int = MAX_HISTORY) -> dict:
    result = base_result("securitytrails", domain, SRC_ST)
    result.update({"subdomain_count": None, "dns_history_a": [], "history_pages": None})
    key = os.environ.get("SECURITYTRAILS_API_KEY", "").strip()
    if not key:
        result["status"] = "no_key"
        return result
    headers = {"APIKEY": key}
    try:
        code, data, err = call(SUBDOMAINS_URL.format(domain=domain), timeout, headers,
                               {"children_only": "false"},
                               retry_codes=(429, 500, 502, 503, 504))
        result["retrieved_at"] = now()
        if code != 200 or not isinstance(data, dict):
            result["status"], result["error"] = _reason(code, err if code != 200 else "invalid JSON")
            return result
        subs = data.get("subdomains")
        count = data.get("subdomain_count")
        result["subdomain_count"] = (count if isinstance(count, int)
                                     else len(subs) if isinstance(subs, list) else None)

        time.sleep(CALL_DELAY)
        code, data, err = call(HISTORY_A_URL.format(domain=domain), timeout, headers,
                               retry_codes=(429, 500, 502, 503, 504))
        if code != 200 or not isinstance(data, dict):
            result["status"], result["error"] = _reason(code, err if code != 200 else "invalid JSON")
            return result
        result["history_pages"] = data.get("pages") if isinstance(data.get("pages"), int) else None
        for rec in (data.get("records") or [])[:max_history]:
            if not isinstance(rec, dict):
                continue
            ips = [str(v.get("ip"))[:45] for v in rec.get("values") or []
                   if isinstance(v, dict) and v.get("ip")][:8]
            result["dns_history_a"].append({
                "ips":           ips,
                "organizations": [str(o)[:80] for o in rec.get("organizations") or []][:3],
                "first_seen":    str(rec.get("first_seen") or "")[:10],
                "last_seen":     str(rec.get("last_seen") or "")[:10],
                "source": SRC_ST, "retrieved_at": result["retrieved_at"],
            })
    except Exception as e:                      # never fail the scan
        log.error(f"[SecurityTrails] unexpected error: {type(e).__name__}")
        result["status"], result["error"] = "error", "unexpected error"
    log.info(f"[SecurityTrails] {result['status']} | subdomains: {result['subdomain_count']} | "
             f"A-history records: {len(result['dns_history_a'])}")
    return result
