"""
SankofaEye — Data Coverage
AfriWealth Cyber Intelligence

Turns per-module status/error values into a report-safe coverage list.
Reasons come from a fixed vocabulary, so raw exception text, URLs or
API keys can never reach a report.
"""

import re

OK_STATES     = {"ok", "not_found"}
SKIP_STATES   = {"skipped", "disabled", "unknown", "", "unsupported", "no_key",
                 "disabled_licence", "budget_exhausted"}
BUDGET_REASON      = "daily budget reached"
UNSUPPORTED_REASON = "no RDAP service for this TLD"
NO_KEY_REASON      = "key not configured"
LICENCE_REASON     = "disabled (licence approval pending)"
DISABLED_REASON    = "disabled in config"
# Reasons shown verbatim as "Not checked: <reason>" (no "<label> unavailable")
FULL_NOTE_REASONS  = {UNSUPPORTED_REASON, NO_KEY_REASON, LICENCE_REASON, DISABLED_REASON,
                      BUDGET_REASON}
# Fixed module-set reasons passed through verbatim (crt.sh sanity checks)
PASSTHROUGH_REASONS = {"empty or invalid response",
                       "result inconsistent with observed certificates"}

# (coverage key, report label)
SOURCES = [
    ("subfinder",  "Subfinder"),
    ("harvester",  "theHarvester"),
    ("censys",     "Censys"),
    ("network",    "Shodan InternetDB / RIPEstat"),
    ("hibp",       "Have I Been Pwned"),
    ("virustotal", "VirusTotal"),
    ("urlscan",    "URLScan.io"),
    ("darkweb",    "Dark web (Ahmia)"),
    ("hudsonrock", "HudsonRock"),
    ("dns",        "DNS records"),
    ("ssl",        "SSL/TLS certificates"),
    ("rdap",       "RDAP (rdap.org)"),
    ("crtsh",      "crt.sh certificate transparency"),
    ("wayback",    "Wayback Machine CDX"),
    ("otx",        "AlienVault OTX"),
    ("urlhaus",    "abuse.ch URLhaus"),
    ("threatfox",  "abuse.ch ThreatFox"),
    ("ransomware", "ransomware.live"),
    ("hunter",     "Hunter.io"),
    ("github",     "GitHub code search"),
    ("securitytrails", "SecurityTrails"),
]
LABELS = dict(SOURCES)
LABELS["persona"] = "Persona monitoring (Ahmia)"
LABELS["lookalike"] = "Lookalike / phishing domains"

# A check skipped because the account's plan doesn't include it. Reported as
# "Not checked: available on <Plan>", never as clean; counts as not completed.
PLAN_REASON_PREFIX = "available on "


def plan_skipped(key: str, reason: str) -> dict:
    """Coverage row for a check skipped by plan (`reason` = 'available on <Plan>')."""
    return {"key": key, "label": LABELS.get(key, key), "state": "Skipped",
            "reason": reason, "plan_skipped": True}


def _is_plan_reason(reason) -> bool:
    return str(reason or "").startswith(PLAN_REASON_PREFIX)


def short_reason(status: str, error) -> str:
    """Map a module status + raw error to a short, fixed, report-safe reason."""
    s = (status or "").lower()
    e = str(error or "").lower()
    if s in OK_STATES:
        return ""
    if s == "unsupported":
        return UNSUPPORTED_REASON
    if s == "no_key":
        return NO_KEY_REASON
    if s == "disabled_licence":
        return LICENCE_REASON
    if s == "budget_exhausted":
        return BUDGET_REASON
    if e in PASSTHROUGH_REASONS:
        return e
    if "resolver unreachable" in e:
        return "DNS lookup failed (resolver unreachable)"
    if "dns lookup failed" in e:
        return "DNS lookup failed"
    if s == "rate_limited" or "rate limit" in e or "429" in e:
        return "rate limited"
    if s == "timeout" or "timed out" in e or "timeout" in e:
        return "timed out"
    if "api key" in e or "not set" in e or "token not set" in e:
        return "API key not configured"
    if "not found. install" in e or "binary not found" in e or "install:" in e:
        return "tool not installed"
    if "no personas" in e or "not configured for" in e:
        return "no personas configured for this domain"
    if "auth" in e or "401" in e or "403" in e:
        return "authentication failed"
    m = re.search(r"http (\d{3})", e)
    if m:
        return f"HTTP {m.group(1)}"
    if any(k in e for k in ("connection", "resolve", "dns", "unreachable", "ssl")):
        return "connection failed"
    if s in SKIP_STATES:
        return DISABLED_REASON if not e else "not run"
    return "request failed"


def state_of(status: str) -> str:
    s = (status or "").lower()
    if s in OK_STATES:
        return "OK"
    if s in SKIP_STATES:
        return "Skipped"
    return "Failed"


def entry(key: str, status: str, error=None) -> dict:
    return {
        "key":    key,
        "label":  LABELS.get(key, key),
        "state":  state_of(status),
        "reason": short_reason(status, error),
    }


def _lookup_counts(key: str, r: dict) -> tuple:
    """(failed, attempted) lookups for sources that make many calls."""
    if key == "hibp":
        return int(r.get("lookups_failed", 0) or 0), len(r.get("emails_checked", []) or [])
    if key == "dns" and r.get("status") == "ok" and "unknown_checks" in r:
        return len(r.get("unknown_checks") or []), 5     # spf, dmarc, dkim, mx, ns
    if key == "network":
        st = r.get("stats", {}) or {}
        return (int(st.get("internetdb_errors", 0)) + int(st.get("ripe_errors", 0)),
                int(st.get("public_ips", 0)) * 2)
    return 0, 0


def build_coverage(results: dict) -> list:
    """
    results: {coverage key: module result dict}. Missing/empty = Skipped.
    """
    out = []
    for key, _label in SOURCES:
        r = results.get(key) or {}
        e = entry(key, r.get("status", "skipped"), r.get("error"))
        failed, attempted = _lookup_counts(key, r)
        if attempted:
            e["failed"], e["attempted"] = failed, attempted
        out.append(e)
        # DNS: one Failed row per check whose lookup failed (module itself OK)
        if key == "dns" and e["state"] == "OK":
            for chk in r.get("unknown_checks", []) or []:
                out.append({"key": f"dns_{chk}", "label": f"DNS: {chk.upper()}",
                            "state": "Failed", "reason": "DNS lookup failed"})
    return out


def coverage_note(c: dict) -> str:
    """Report text for one coverage row."""
    if c.get("state") == "OK":
        if c.get("failed"):
            return f"OK, {c['failed']} of {c['attempted']} lookups failed"
        return ""
    if c.get("reason") in FULL_NOTE_REASONS or _is_plan_reason(c.get("reason")):
        return f"Not checked: {c['reason']}"
    return f"Not checked: {c['label']} unavailable ({c.get('reason') or 'not run'})"


def from_module_statuses(statuses: dict) -> list:
    """Fallback for older JSON files that only carry module_statuses."""
    alias = {"censys": "censys", "theharvester": "harvester"}
    out = []
    for k, v in (statuses or {}).items():
        key = alias.get(k, k)
        if key == "vt_urlscan":
            continue
        out.append(entry(key, v))
    return out


def lookup(coverage: list, key: str) -> dict:
    for c in coverage or []:
        if c.get("key") == key:
            return c
    return {"key": key, "label": LABELS.get(key, key), "state": "Skipped", "reason": "not run"}


def checked(coverage: list, *keys) -> bool:
    """True if at least one of the given sources returned data."""
    return any(lookup(coverage, k)["state"] == "OK" for k in keys)


def get_coverage(findings: dict) -> list:
    """Coverage list from findings; falls back to module_statuses for old JSON."""
    return (findings.get("data_coverage")
            or from_module_statuses(findings.get("module_statuses", {})))


def count_or_na(value, coverage: list, *keys) -> str:
    """A zero from a source that didn't run is 'n/a', never a clean 0."""
    if value or checked(coverage, *keys):
        return str(value)
    return "n/a"


def not_checked_text(coverage: list, *keys) -> str:
    """'Not checked: <source> unavailable (<reason>)' for the given source(s)."""
    parts = []
    for k in keys:
        c = lookup(coverage, k)
        if c["state"] != "OK":
            if c.get("reason") in (DISABLED_REASON, BUDGET_REASON):
                parts.append(f"{c['label']}: {c['reason']}" if c["reason"] == BUDGET_REASON
                             else f"{c['label']} {DISABLED_REASON}")
            elif _is_plan_reason(c.get("reason")):
                parts.append(f"{c['label']} {c['reason']}")
            else:
                parts.append(f"{c['label']} unavailable ({c['reason'] or 'not run'})")
    return "Not checked: " + "; ".join(parts) if parts else ""
