"""
SankofaEye — Threat Context Module
AfriWealth Cyber Intelligence

Third-party threat-intelligence lookups for the target domain. No request is
made to the target's own servers.

  1. AlienVault OTX: pulses that reference the domain (informational only),
     plus passive-DNS and URL-list counts. API key optional (OTX_API_KEY).
  2. abuse.ch URLhaus (host lookup) and ThreatFox (IOC search). Both require
     an Auth-Key (ABUSECH_AUTH_KEY); without one they are not run.
  3. ransomware.live PRO victim search (RANSOMWARE_LIVE_API_KEY). Disabled by
     default: commercial use requires written approval from ransomware.live.

Keys are read from the process environment only. URLs are built on fixed
hosts, redirects are never followed, and any failure is reported in the
coverage box without failing the scan. Only in-scope results (the domain or
its subdomains) are kept. Leak-site records are reduced to group + date +
matched website immediately; descriptions, screenshots, file listings and
other leaked-content fields are never stored.
"""

import os
import time
from datetime import datetime, timezone
from urllib.parse import quote, urlsplit

import requests
import tldextract

from utils.logger import SankofaLogger
from modules.history_module import sanitize_url

log = SankofaLogger("threatintel")

OTX_URL        = "https://otx.alienvault.com/api/v1/indicators/domain/{domain}/{section}"
URLHAUS_URL    = "https://urlhaus-api.abuse.ch/v1/host/"
THREATFOX_URL  = "https://threatfox-api.abuse.ch/api/v1/"
RANSOMWARE_URL = "https://api-pro.ransomware.live/victims/search?q={q}"

SRC_OTX        = "alienvault_otx"
SRC_URLHAUS    = "abusech_urlhaus"
SRC_THREATFOX  = "abusech_threatfox"
SRC_RANSOMWARE = "ransomware_live"

RANSOMWARE_ATTRIBUTION = "Source: Ransomware.live (https://www.ransomware.live)"
CLAIM_CAVEAT = ("Leak-site claims are made by criminal groups and have not been "
                "independently verified.")

USER_AGENT       = "SankofaEye/1.0"
URLHAUS_MAX_HOSTS = 10
CALL_DELAY       = 0.3
MAX_PULSES       = 10

# Bundled public-suffix snapshot only: no network fetch, no cache writes.
_REG = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _base(module: str, domain: str, source: str) -> dict:
    return {"module": module, "target": domain, "source": source, "sources": [source],
            "started_at": _now(), "retrieved_at": None, "status": "ok", "error": None}


def _in_scope(host: str, domain: str) -> bool:
    h = (host or "").lower().rstrip(".")
    return bool(h) and (h == domain or h.endswith("." + domain))


def _host_of(value: str) -> str:
    raw = str(value or "").strip()
    if "://" not in raw:
        raw = "http://" + raw
    try:
        return (urlsplit(raw).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""


def registered_domain(host: str) -> str:
    try:
        r = _REG(host or "")
    except Exception:
        return ""
    reg = getattr(r, "top_domain_under_public_suffix", None)
    if reg is None:
        reg = r.registered_domain
    return (reg or "").lower()


def _request(method: str, url: str, timeout: int, attempts: int = 2, headers=None,
             data=None, json=None, backoff: float = 1.0):
    """
    One fixed third-party call. Never follows redirects; retries on network
    error, 429 or 5xx. Returns (status, data, error) with status
    "ok" | "no_data" | "auth_failed" | "error".
    """
    hdrs = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    hdrs.update(headers or {})
    last_err = None
    for attempt in range(attempts):
        try:
            resp = requests.request(method, url, timeout=timeout, allow_redirects=False,
                                    headers=hdrs, data=data, json=json)
            code = resp.status_code
            if code == 200:
                try:
                    return "ok", resp.json(), None
                except ValueError:
                    return "error", None, "invalid JSON"
            if code == 404:
                return "no_data", None, None
            if code in (401, 403):
                return "auth_failed", None, f"HTTP {code} auth"
            if 300 <= code < 400:
                return "error", None, f"HTTP {code} redirect not followed"
            last_err = f"HTTP {code}"
            if code != 429 and code < 500:
                return "error", None, last_err
        except requests.Timeout:
            last_err = "timed out"
        except requests.RequestException as e:
            last_err = f"connection failed ({type(e).__name__})"
        if attempt < attempts - 1:
            time.sleep(backoff * (2 ** attempt))
    return "error", None, last_err


# ── AlienVault OTX ────────────────────────────────────────────

def _list_len(data, key):
    if not isinstance(data, dict):
        return None
    for size_key in ("full_size", "actual_size", "count"):
        if isinstance(data.get(size_key), int):
            return data[size_key]
    items = data.get(key)
    return len(items) if isinstance(items, list) else None


def run_otx(domain: str, timeout: int = 15) -> dict:
    result = _base("otx", domain, SRC_OTX)
    result.update({"pulse_count": 0, "pulses": [], "passive_dns_count": None,
                   "url_count": None})
    key = os.environ.get("OTX_API_KEY", "").strip()
    headers = {"X-OTX-API-KEY": key} if key else {}
    try:
        status, data, err = _request("GET", OTX_URL.format(domain=domain, section="general"),
                                     timeout, headers=headers)
        result["retrieved_at"] = _now()
        if status == "auth_failed":
            result["status"] = "no_key" if not key else "error"
            result["error"] = None if not key else err
            return result
        if status == "no_data":
            return result
        if status != "ok" or not isinstance(data, dict):
            result["status"], result["error"] = "error", err or "invalid JSON"
            return result
        info = data.get("pulse_info") or {}
        pulses = [p for p in info.get("pulses") or [] if isinstance(p, dict)]
        result["pulse_count"] = int(info.get("count") or len(pulses))
        result["pulses"] = [{
            "name":     str(p.get("name") or "")[:120],
            "tags":     [str(t)[:40] for t in (p.get("tags") or [])][:8],
            "created":  str(p.get("created") or "")[:10],
            "modified": str(p.get("modified") or "")[:10],
            "source": SRC_OTX, "retrieved_at": result["retrieved_at"],
        } for p in pulses[:MAX_PULSES]]

        for section, key_name, field in (("passive_dns", "passive_dns", "passive_dns_count"),
                                         ("url_list", "url_list", "url_count")):
            time.sleep(CALL_DELAY)
            st, d, _e = _request("GET", OTX_URL.format(domain=domain, section=section),
                                 timeout, headers=headers)
            if st == "ok":
                result[field] = _list_len(d, key_name)
            elif st == "no_data":
                result[field] = 0
    except Exception as e:  # never fail the scan
        log.error(f"[ThreatIntel] OTX unexpected error: {e}")
        result["status"], result["error"] = "error", str(e)[:200]
    log.info(f"[ThreatIntel] OTX: {result['status']} | pulses: {result['pulse_count']} "
             "(informational)")
    return result


# ── abuse.ch URLhaus ──────────────────────────────────────────

def _abusech_key() -> str:
    return os.environ.get("ABUSECH_AUTH_KEY", "").strip()


def run_urlhaus(domain: str, hosts: list = None, timeout: int = 15,
                max_hosts: int = URLHAUS_MAX_HOSTS) -> dict:
    result = _base("urlhaus", domain, SRC_URLHAUS)
    result.update({"online": [], "historical": [], "hosts_checked": []})
    key = _abusech_key()
    if not key:
        result["status"] = "no_key"
        return result
    try:
        candidates = [domain, f"www.{domain}"] + [h for h in (hosts or []) if _in_scope(h, domain)]
        targets = list(dict.fromkeys(h.lower() for h in candidates))[:max(int(max_hosts), 1)]
        errors, seen = 0, set()
        for i, host in enumerate(targets):
            if i:
                time.sleep(CALL_DELAY)
            status, data, err = _request("POST", URLHAUS_URL, timeout,
                                         headers={"Auth-Key": key}, data={"host": host})
            result["hosts_checked"].append(host)
            if status == "auth_failed":
                result["status"], result["error"] = "error", err
                break
            if status == "no_data":
                continue
            if status != "ok" or not isinstance(data, dict):
                errors += 1
                result["error"] = err
                continue
            qs = data.get("query_status") or data.get("query_staus")
            if qs != "ok":
                continue                    # no_results / invalid_host
            for u in data.get("urls") or []:
                if not isinstance(u, dict):
                    continue
                url_host, url_path = sanitize_url(u.get("url"))
                if not url_host or not _in_scope(url_host, domain):
                    continue
                rec = {
                    "url_host":   url_host,
                    "url_path":   url_path,
                    "url_status": str(u.get("url_status") or "unknown").lower(),
                    "date_added": str(u.get("date_added") or "")[:10],
                    "threat":     str(u.get("threat") or "")[:40],
                    "tags":       [str(t)[:30] for t in (u.get("tags") or [])][:5],
                    "source": SRC_URLHAUS, "retrieved_at": _now(),
                }
                k = (rec["url_host"], rec["url_path"])
                if k in seen:
                    continue
                seen.add(k)
                (result["online"] if rec["url_status"] == "online"
                 else result["historical"]).append(rec)
        result["retrieved_at"] = _now()
        if result["status"] == "ok" and errors and errors == len(targets):
            result["status"] = "error"
    except Exception as e:  # never fail the scan
        log.error(f"[ThreatIntel] URLhaus unexpected error: {e}")
        result["status"], result["error"] = "error", str(e)[:200]
    log.info(f"[ThreatIntel] URLhaus: {result['status']} | hosts: "
             f"{len(result['hosts_checked'])} | online: {len(result['online'])} | "
             f"historical: {len(result['historical'])}")
    return result


# ── abuse.ch ThreatFox ────────────────────────────────────────

def run_threatfox(domain: str, timeout: int = 15) -> dict:
    result = _base("threatfox", domain, SRC_THREATFOX)
    result["iocs"] = []
    key = _abusech_key()
    if not key:
        result["status"] = "no_key"
        return result
    try:
        status, data, err = _request("POST", THREATFOX_URL, timeout,
                                     headers={"Auth-Key": key},
                                     json={"query": "search_ioc", "search_term": domain})
        result["retrieved_at"] = _now()
        if status in ("auth_failed", "error"):
            result["status"], result["error"] = "error", err
        elif status == "ok" and isinstance(data, dict):
            qs = data.get("query_status")
            if qs == "ok" and isinstance(data.get("data"), list):
                for d in data["data"]:
                    if not isinstance(d, dict):
                        continue
                    host = _host_of(d.get("ioc"))
                    if not _in_scope(host, domain):
                        continue
                    result["iocs"].append({
                        "ioc_host":    host,
                        "ioc_type":    str(d.get("ioc_type") or "")[:30],
                        "threat_type": str(d.get("threat_type") or "")[:40],
                        "malware":     str(d.get("malware_printable") or "")[:60],
                        "first_seen":  str(d.get("first_seen") or "")[:10],
                        "last_seen":   str(d.get("last_seen") or "")[:10],
                        "confidence":  d.get("confidence_level"),
                        "source": SRC_THREATFOX, "retrieved_at": result["retrieved_at"],
                    })
            elif qs not in ("no_result", "no_results"):
                result["status"], result["error"] = "error", "unexpected query_status"
        elif status != "no_data":
            result["status"], result["error"] = "error", "invalid JSON"
    except Exception as e:  # never fail the scan
        log.error(f"[ThreatIntel] ThreatFox unexpected error: {e}")
        result["status"], result["error"] = "error", str(e)[:200]
    log.info(f"[ThreatIntel] ThreatFox: {result['status']} | in-scope IOCs: "
             f"{len(result['iocs'])} (informational)")
    return result


# ── ransomware.live ───────────────────────────────────────────

def _site_host(value: str) -> str:
    h = _host_of(value)
    return h[4:] if h.startswith("www.") else h


def match_victim(record: dict, domain: str):
    """
    Match a victim record ONLY on its website/domain field, never on the
    organisation name. Returns the reduced match dict or None.
    """
    site = _site_host(record.get("website") or record.get("domain") or "")
    if not site:
        return None
    target = domain.lower()
    target_reg = registered_domain(target)
    site_reg = registered_domain(site)
    if site == target:
        kind = "exact"
    elif target_reg and site_reg == target_reg:
        # The claim concerns the target's registered domain (or one of its hosts).
        kind = "exact" if target_reg == target else "registered"
    else:
        return None
    return {
        "group":             str(record.get("group") or record.get("group_name") or "unknown group")[:60],
        "date":              str(record.get("attackdate") or record.get("discovered")
                                 or record.get("published") or "")[:10],
        "matched_site":      site,
        "match":             kind,
        "registered_domain": target_reg,
    }


def ransomware_claim_text(match: dict, target: str) -> str:
    """The careful report sentence for one leak-site match."""
    date = match.get("date") or "an unknown date"
    group = match.get("group") or "an unknown group"
    if match.get("match") == "registered":
        subject = f"{match.get('registered_domain')} (the registered domain of {target})"
    else:
        subject = target
    return (f"{subject} appears as a claimed victim of {group} on {date} per "
            f"ransomware.live. {CLAIM_CAVEAT}")


def run_ransomware(domain: str, timeout: int = 20) -> dict:
    result = _base("ransomware", domain, SRC_RANSOMWARE)
    result.update({"matches": [], "attribution": RANSOMWARE_ATTRIBUTION, "records_seen": 0})
    key = os.environ.get("RANSOMWARE_LIVE_API_KEY", "").strip()
    if not key:
        result["status"] = "no_key"
        return result
    try:
        q = registered_domain(domain) or domain
        status, data, err = _request("GET", RANSOMWARE_URL.format(q=quote(q, safe="")),
                                     timeout, headers={"X-API-KEY": key})
        result["retrieved_at"] = _now()
        if status in ("auth_failed", "error"):
            result["status"], result["error"] = "error", err
        elif status == "ok":
            if isinstance(data, list):
                rows = data
            elif isinstance(data, dict):
                rows = data.get("victims") or data.get("results") or data.get("data") or []
            else:
                rows = []
            seen = set()
            for row in rows if isinstance(rows, list) else []:
                if not isinstance(row, dict):
                    continue
                result["records_seen"] += 1
                m = match_victim(row, domain)     # reduced immediately
                if m and (m["group"], m["date"], m["matched_site"]) not in seen:
                    seen.add((m["group"], m["date"], m["matched_site"]))
                    m.update({"source": SRC_RANSOMWARE, "retrieved_at": result["retrieved_at"]})
                    result["matches"].append(m)
    except Exception as e:  # never fail the scan
        log.error(f"[ThreatIntel] ransomware.live unexpected error: {e}")
        result["status"], result["error"] = "error", str(e)[:200]
    log.info(f"[ThreatIntel] ransomware.live: {result['status']} | matches: "
             f"{len(result['matches'])}")
    return result
