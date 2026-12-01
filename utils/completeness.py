"""
SankofaEye — Score completeness

A score built while core checks failed can only go up once they are re-run,
so it is shown as provisional. Core checks are listed in config.yaml
(`core_checks`); a check counts as completed only when its source is OK.
"""

from utils.coverage import get_coverage, lookup

DEFAULT_CORE_CHECKS = ["dns_spf", "dns_dmarc", "dns_dkim", "ssl", "subdomains", "network"]

CORE_LABELS = {
    "dns_spf":    "DNS SPF",
    "dns_dmarc":  "DNS DMARC",
    "dns_dkim":   "DNS DKIM",
    "ssl":        "SSL/TLS certificates",
    "subdomains": "subdomain enumeration",
    "network":    "network/InternetDB",
    "lookalike":  "lookalike / phishing domains",
}

INCOMPLETE_TEXT = ("Some core checks could not be completed; re-run the scan "
                   "before relying on this score.")


def _ok(coverage, key) -> bool:
    return lookup(coverage, key).get("state") == "OK"


def _completed(check: str, findings: dict, coverage: list) -> bool:
    if check.startswith("dns_"):
        from modules.dns_module import dns_check_known
        part = check[4:]
        dns = findings.get("dns_security", {}) or {}
        return (_ok(coverage, "dns")
                and lookup(coverage, check).get("state") != "Failed"
                and dns_check_known(dns.get(part) or {}))
    if check == "ssl":
        return _ok(coverage, "ssl")
    if check == "subdomains":
        return _ok(coverage, "subfinder")
    if check == "network":
        if not _ok(coverage, "network"):
            return False
        st = ((findings.get("network") or {}).get("stats") or {})
        ips = int(st.get("public_ips", 0) or 0)
        # Every InternetDB lookup failed → exposure was not actually checked
        return not (ips and int(st.get("internetdb_errors", 0) or 0) >= ips)
    return _ok(coverage, check)        # any other coverage key


def assess(findings: dict, config: dict = None) -> dict:
    """{"provisional": bool, "core_checks_failed": [labels]}"""
    checks = (config or {}).get("core_checks") or DEFAULT_CORE_CHECKS
    coverage = get_coverage(findings or {})
    failed = [CORE_LABELS.get(c, c) for c in checks
              if not _completed(c, findings or {}, coverage)]
    return {"provisional": bool(failed), "core_checks_failed": failed}


_FILE_CACHE = {}   # json_path -> (mtime, result)


def from_json_file(path) -> dict:
    """Completeness fields from a saved scan JSON (old JSON → not provisional)."""
    import json
    import os
    empty = {"provisional": False, "core_checks_failed": []}
    if not path or not os.path.exists(path):
        return empty
    try:
        mtime = os.path.getmtime(path)
        hit = _FILE_CACHE.get(path)
        if hit and hit[0] == mtime:
            return hit[1]
        with open(path, "r") as f:
            sc = json.load(f).get("scoring") or {}
        val = {"provisional": bool(sc.get("provisional")),
               "core_checks_failed": list(sc.get("core_checks_failed") or [])}
        _FILE_CACHE[path] = (mtime, val)
        return val
    except Exception:
        return empty


def is_provisional(scoring: dict) -> bool:
    return bool((scoring or {}).get("provisional"))


def score_text(scoring: dict) -> str:
    """'6/100' or '6/100 (provisional)'."""
    s = f"{(scoring or {}).get('score', 0)}/100"
    return s + " (provisional)" if is_provisional(scoring) else s


def provisional_line(scoring: dict) -> str:
    """One-line explanation, or "" for a complete scan."""
    if not is_provisional(scoring):
        return ""
    failed = scoring.get("core_checks_failed") or []
    n = len(failed)
    listed = f" ({', '.join(failed)})" if failed else ""
    return (f"Provisional: {n} core check{'s' if n != 1 else ''} could not be "
            f"completed{listed}. The score may rise when they are re-run.")
