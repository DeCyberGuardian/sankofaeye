"""
SankofaEye — Domain History Module
AfriWealth Cyber Intelligence

Passive domain-history enrichment from three keyless third-party datasets:
  1. RDAP (rdap.org, following only IANA-bootstrap redirects to the
     registry's own RDAP service): registrar, dates, nameservers, status.
  2. crt.sh certificate transparency: names seen in issued certificates,
     issuance count over the last 12 months, issuing CAs.
  3. Wayback Machine CDX index: historical URLs matching sensitive path
     patterns. Only the index is queried; archived pages and live URLs are
     never fetched.

No request is made to the target's own servers. URLs are built on fixed
hosts from an already-validated domain, redirects are never followed
automatically, and a failure in any source never fails the scan.

Personal data: RDAP contact names, emails, phone numbers and addresses are
never read or stored. Only the registrant *organisation* is kept, and only
if the registry publishes it unredacted. Wayback query-string values and
token-like path segments are removed before anything is stored.
"""

import re
import time
from datetime import datetime, timedelta, timezone
from urllib.parse import urljoin, urlsplit, parse_qsl

import requests

from utils.logger import SankofaLogger

log = SankofaLogger("history")

RDAP_URL           = "https://rdap.org/domain/{domain}"
IANA_BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"
CRTSH_URL          = "https://crt.sh/?q=%25.{domain}&output=json"
WAYBACK_URL        = ("https://web.archive.org/cdx/search/cdx?url=*.{domain}/*"
                      "&output=json&fl=original,timestamp,statuscode"
                      "&collapse=urlkey&limit=2000")
SRC_RDAP    = "rdap"
SRC_CRTSH   = "crt.sh"
SRC_WAYBACK = "wayback_cdx"

USER_AGENT        = "SankofaEye/1.0"
CRTSH_CONTACT_CAP = 30      # new crt.sh names passed to SSL/network modules
CRTSH_EMPTY_REASON        = "empty or invalid response"
CRTSH_INCONSISTENT_REASON = "result inconsistent with observed certificates"
RDAP_MAX_HOPS     = 2       # bootstrap redirects followed from rdap.org
EXPIRY_SCORED_DAYS = 60
EXPIRY_INFO_DAYS   = 90
MAX_WAYBACK_RECORDS = 300   # stored records (stats count every match)

_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$")
_REDACTED_ORG = ("redact", "privacy", "withheld", "data protected", "not disclosed",
                 "gdpr")

# Sensitive-path matching works on whole path segments and filenames, never
# substrings (so "jnews-social-login/assets" is not a "login" match).
STATIC_EXTS = (".jpg", ".jpeg", ".png", ".gif", ".svg", ".ico", ".css", ".js",
               ".woff", ".woff2", ".ttf", ".map")
DOC_EXTS = (".pdf", ".doc", ".docx", ".xls", ".xlsx", ".csv", ".sql", ".zip", ".bak",
            ".tar", ".gz", ".7z", ".txt", ".json", ".xml")

# Segment / filename-stem words per label (stem = text before the first ".")
_SEGMENT_WORDS = {
    "phpmyadmin": {"phpmyadmin"},
    "backup":     {"backup", "backups"},
    "config":     {"config", "configuration", "wp-config"},
    "admin":      {"admin", "administrator", "admincp", "adminpanel"},
    "login":      {"login", "signin", "sign-in", "logon", "log-in"},
    "payroll":    {"payroll"},
    "staff":      {"staff"},
}

# Report order: secrets / data first, then admin surfaces, then documents.
PATTERN_RISK_ORDER = [".env", ".git", ".sql", ".bak", "backup", "phpmyadmin", ".zip",
                      "config", "wp-admin", "admin", "login", "document", "payroll", "staff"]
MAX_REPORT_ROWS = 15


def pattern_rank(label: str) -> int:
    try:
        return PATTERN_RISK_ORDER.index(label)
    except ValueError:
        return len(PATTERN_RISK_ORDER)

_bootstrap_cache = {"services": None}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _in_scope(name: str, domain: str) -> bool:
    return name == domain or name.endswith("." + domain)


def _get_json(url: str, timeout: int, attempts: int = 2, backoff: float = 1.0):
    """
    GET a fixed third-party URL. Never follows redirects. Retries on network
    error, 429 or 5xx with exponential backoff. Returns
    (status, data, error, location) where status is "ok" | "no_data" |
    "redirect" | "error"; location is set only for "redirect".
    """
    last_err = None
    for attempt in range(attempts):
        try:
            resp = requests.get(
                url, timeout=timeout, allow_redirects=False,
                headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
            )
            code = resp.status_code
            if code == 200:
                try:
                    return "ok", resp.json(), None, None
                except ValueError:
                    if not (getattr(resp, "text", "") or "").strip():
                        return "ok", [], None, None
                    return "error", None, "invalid JSON", None
            if code == 404:
                return "no_data", None, None, None
            if 300 <= code < 400:
                loc = (getattr(resp, "headers", None) or {}).get("Location")
                return "redirect", None, f"HTTP {code} redirect", loc
            last_err = f"HTTP {code}"
            if code != 429 and code < 500:
                return "error", None, last_err, None
        except requests.Timeout:
            last_err = "timed out"
        except requests.RequestException as e:
            last_err = f"connection failed ({type(e).__name__})"
        if attempt < attempts - 1:
            time.sleep(backoff * (2 ** attempt))
    return "error", None, last_err, None


# ── RDAP ──────────────────────────────────────────────────────

def _bootstrap_bases(domain: str, timeout: int):
    """
    Registry RDAP base URLs for the domain's TLD from the IANA bootstrap
    file (longest matching suffix). Returns a list, [] if the TLD has no
    RDAP service, or None if the bootstrap could not be loaded.
    """
    if _bootstrap_cache["services"] is None:
        status, data, _err, _loc = _get_json(IANA_BOOTSTRAP_URL, timeout)
        if status != "ok" or not isinstance(data, dict):
            return None
        _bootstrap_cache["services"] = data.get("services") or []
    labels = domain.split(".")
    best, best_len = [], 0
    for entry in _bootstrap_cache["services"]:
        if not isinstance(entry, list) or len(entry) < 2:
            continue
        for tld in entry[0] or []:
            tld = str(tld).lower().strip(".")
            n = len(tld.split("."))
            if n > best_len and ".".join(labels[-n:]) == tld:
                best = [str(u) for u in entry[1] or [] if str(u).startswith("https://")]
                best_len = n
    return best


def _allowed_redirect(location: str, bases: list) -> bool:
    try:
        parts = urlsplit(location)
    except ValueError:
        return False
    if parts.scheme != "https" or parts.username or parts.password:
        return False
    for base in bases:
        b = base if base.endswith("/") else base + "/"
        if location.startswith(b):
            return True
    return False


def _vcard(entity: dict) -> dict:
    """vCard properties by name -> value (first occurrence)."""
    out = {}
    arr = entity.get("vcardArray")
    if isinstance(arr, list) and len(arr) > 1 and isinstance(arr[1], list):
        for prop in arr[1]:
            if isinstance(prop, list) and len(prop) >= 4:
                out.setdefault(str(prop[0]).lower(), prop[3])
    return out


def _vcard_text(value) -> str:
    if isinstance(value, list):
        value = " ".join(str(v) for v in value if v)
    return str(value or "").strip()[:120]


def _parse_rdap(data: dict) -> dict:
    """Allowlisted fields only. Contact names/emails/phones/addresses are never read."""
    events = {}
    for ev in data.get("events") or []:
        action = str(ev.get("eventAction", "")).lower()
        if action in ("registration", "last changed", "expiration") and action not in events:
            events[action] = str(ev.get("eventDate", ""))[:25]

    registrar, registrant_org = "", ""
    for ent in data.get("entities") or []:
        if not isinstance(ent, dict):
            continue
        roles = [str(r).lower() for r in ent.get("roles") or []]
        if "registrar" in roles and not registrar:
            registrar = _vcard_text(_vcard(ent).get("fn"))
        if "registrant" in roles and not registrant_org:
            org = _vcard_text(_vcard(ent).get("org"))
            if org and not any(k in org.lower() for k in _REDACTED_ORG):
                registrant_org = org

    return {
        "registrar":      registrar,
        "registrant_org": registrant_org,
        "created":        events.get("registration", ""),
        "updated":        events.get("last changed", ""),
        "expires":        events.get("expiration", ""),
        "nameservers":    sorted({str(ns.get("ldhName", "")).lower().rstrip(".")
                                  for ns in data.get("nameservers") or []
                                  if isinstance(ns, dict) and ns.get("ldhName")}),
        "status_flags":   [str(s) for s in data.get("status") or []][:20],
    }


def _parse_date(value: str):
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (ValueError, AttributeError):
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def expiry_flag(days, scored_days: int = EXPIRY_SCORED_DAYS,
                info_days: int = EXPIRY_INFO_DAYS):
    """'scored' within scored_days (or already past), 'info' within info_days."""
    if days is None:
        return None
    if days <= scored_days:
        return "scored"
    if days <= info_days:
        return "info"
    return None


def run_rdap(domain: str, timeout: int = 15, scored_days: int = EXPIRY_SCORED_DAYS,
             info_days: int = EXPIRY_INFO_DAYS) -> dict:
    result = {
        "module": "rdap", "target": domain,
        "registrar": "", "registrant_org": "", "created": "", "updated": "",
        "expires": "", "nameservers": [], "status_flags": [],
        "days_to_expiry": None, "expiry_flag": None, "rdap_server": "",
        "note": "", "source": SRC_RDAP, "retrieved_at": None,
        "sources": [SRC_RDAP], "started_at": _now(), "status": "ok", "error": None,
    }
    try:
        url, bases, hops = RDAP_URL.format(domain=domain), None, 0
        while True:
            status, data, err, loc = _get_json(url, timeout)
            if status != "redirect":
                break
            if hops >= RDAP_MAX_HOPS or not loc:
                status, err = "error", "redirect not followed"
                break
            loc = urljoin(url, loc)
            if bases is None:
                bases = _bootstrap_bases(domain, timeout)
            if not bases or not _allowed_redirect(loc, bases):
                status, err = "error", "redirect not followed (not a bootstrap RDAP host)"
                break
            url, hops = loc, hops + 1

        result["retrieved_at"] = _now()
        if status == "no_data" and hops == 0:
            result["status"] = "unsupported"
            result["note"] = "Not checked: no RDAP service for this TLD"
        elif status == "no_data":
            result["status"] = "not_found"
            result["note"] = "The registry RDAP service has no record for this domain"
        elif status == "ok" and isinstance(data, dict):
            result.update(_parse_rdap(data))
            result["rdap_server"] = urlsplit(url).hostname or ""
            exp = _parse_date(result["expires"])
            if exp is not None:
                result["days_to_expiry"] = (exp - datetime.now(timezone.utc)).days
                result["expiry_flag"] = expiry_flag(result["days_to_expiry"],
                                                    scored_days, info_days)
        elif status == "ok":
            result["status"], result["error"] = "error", "invalid JSON"
        else:
            result["status"], result["error"] = "error", err
    except Exception as e:  # never fail the scan
        log.error(f"[History] RDAP unexpected error: {e}")
        result["status"], result["error"] = "error", str(e)[:200]

    log.info(f"[History] RDAP: {result['status']}"
             + (f" | expires {result['expires'][:10]} ({result['days_to_expiry']}d)"
                if result["expires"] else ""))
    return result


# ── crt.sh ────────────────────────────────────────────────────

def _clean_names(raw: str, domain: str) -> list:
    out = []
    for name in str(raw or "").split("\n"):
        n = name.strip().lower().rstrip(".")
        if not n or "*" in n or "@" in n or " " in n:
            continue
        if not _HOSTNAME_RE.match(n) or not _in_scope(n, domain):
            continue
        out.append(n)
    return out


def _issuer_org(issuer: str) -> str:
    m = re.search(r'(?:^|,\s*)O=("([^"]*)"|[^,]+)', issuer or "")
    if m:
        return (m.group(2) if m.group(2) is not None else m.group(1)).strip()[:80]
    m = re.search(r"(?:^|,\s*)CN=([^,]+)", issuer or "")
    return m.group(1).strip()[:80] if m else "Unknown"


def run_crtsh(domain: str, timeout: int = 20) -> dict:
    result = {
        "module": "crtsh", "target": domain,
        "names": [], "records": [], "issued_12m": 0, "issuers_12m": {},
        "stats": {"rows": 0, "certificates": 0, "names": 0},
        "source": SRC_CRTSH, "retrieved_at": None,
        "sources": [SRC_CRTSH], "started_at": _now(), "status": "ok", "error": None,
    }
    try:
        status, data, err, _loc = _get_json(CRTSH_URL.format(domain=domain), timeout,
                                            attempts=3, backoff=2.0)
        result["retrieved_at"] = _now()
        if status == "redirect":
            status, err = "error", "redirect not followed"
        # crt.sh answers 200 with an empty body / [] / an HTML error page when it
        # is overloaded. For any public domain that is not a real "zero
        # certificates" answer, so it must not be reported as OK.
        if ((status == "error" and err == "invalid JSON")
                or (status == "ok" and (not isinstance(data, list) or not data))):
            status, err = "error", CRTSH_EMPTY_REASON
        if status == "error":
            result["status"], result["error"] = "error", err
        elif isinstance(data, list) or status == "no_data":
            rows = data if isinstance(data, list) else []
            cutoff = datetime.now(timezone.utc) - timedelta(days=365)
            names, certs = set(), {}
            for row in rows:
                if not isinstance(row, dict):
                    continue
                names.update(_clean_names(row.get("name_value"), domain))
                cid = row.get("id")
                if cid is not None and cid not in certs:
                    certs[cid] = row
            issuers = {}
            for row in certs.values():
                nb = _parse_date(str(row.get("not_before", "")))
                if nb is not None and nb >= cutoff:
                    result["issued_12m"] += 1
                    org = _issuer_org(str(row.get("issuer_name", "")))
                    issuers[org] = issuers.get(org, 0) + 1
            result["names"] = sorted(names)
            result["records"] = [{"name": n, "source": SRC_CRTSH,
                                  "retrieved_at": result["retrieved_at"]}
                                 for n in result["names"]]
            result["issuers_12m"] = dict(sorted(issuers.items(), key=lambda kv: -kv[1]))
            result["stats"] = {"rows": len(rows), "certificates": len(certs),
                               "names": len(names)}
        else:
            result["status"], result["error"] = "error", "invalid JSON"
    except Exception as e:  # never fail the scan
        log.error(f"[History] crt.sh unexpected error: {e}")
        result["status"], result["error"] = "error", str(e)[:200]

    log.info(f"[History] crt.sh: {result['status']} | names: {len(result['names'])} | "
             f"certs issued (12m): {result['issued_12m']}")
    return result


def _public_ca_cert(cert: dict, domain: str) -> bool:
    """Valid, unexpired, CA-issued (not self-signed) cert on an in-scope host."""
    host = str(cert.get("hostname") or "").lower()
    return bool(
        _in_scope(host, domain)
        and cert.get("has_ssl")
        and not cert.get("error")
        and not cert.get("is_expired")
        and not cert.get("is_self_signed")
        and (cert.get("issuer_org") or cert.get("issuer"))
    )


def reconcile_crtsh_with_ssl(crtsh: dict, ssl: dict, domain: str) -> dict:
    """
    Every publicly-trusted certificate is logged in CT. If crt.sh returned zero
    certificates while the SSL module saw a valid public-CA certificate on an
    in-scope host, the crt.sh answer is wrong: mark it Failed.
    """
    if not crtsh or crtsh.get("status") != "ok":
        return crtsh
    if int((crtsh.get("stats") or {}).get("certificates", 0) or 0) > 0:
        return crtsh
    domain = (domain or "").lower()
    if any(_public_ca_cert(c, domain) for c in (ssl or {}).get("certificates", []) or []):
        crtsh["status"], crtsh["error"] = "error", CRTSH_INCONSISTENT_REASON
        log.warning("[History] crt.sh returned 0 certificates but a public-CA "
                    "certificate was observed — marking crt.sh Failed")
    return crtsh


def new_crt_subdomains(crtsh: dict, existing) -> list:
    """crt.sh names not already known from other sources (apex excluded)."""
    target = (crtsh or {}).get("target", "")
    known = set(existing or [])
    return [n for n in (crtsh or {}).get("names", []) or []
            if n not in known and n != target]


def contact_list(subdomains: list, crt_new: list, cap: int = CRTSH_CONTACT_CAP):
    """
    Hosts the SSL/network modules may contact: all existing subdomains plus
    at most `cap` new crt.sh names. Returns (hosts, contacted_crt, not_contacted).
    """
    cap = max(int(cap), 0)
    contacted = list(crt_new or [])[:cap]
    hosts = list(dict.fromkeys(list(subdomains or []) + contacted))
    return hosts, contacted, max(len(crt_new or []) - cap, 0)


# ── Wayback CDX ───────────────────────────────────────────────

_HEX_OR_UUID = re.compile(r"^[0-9a-fA-F]{16,}$|"
                          r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-")
_PARAM_NAME = re.compile(r"^[A-Za-z0-9_.\-\[\]]{1,30}$")


def _token_like(seg: str) -> bool:
    """Hex ids, UUIDs, or long dot-free segments with 4+ digits (tokens, hashes)."""
    if _HEX_OR_UUID.match(seg):
        return True
    return len(seg) >= 20 and "." not in seg and sum(c.isdigit() for c in seg) >= 4


def sanitize_url(original: str):
    """
    (host, sanitized path) for a historical URL. Drops scheme, userinfo,
    port and fragment; keeps query parameter NAMES only (values removed);
    redacts token-like or email-like path segments; truncates to 100 chars.
    Returns (None, None) if the URL cannot be parsed.
    """
    raw = str(original or "").strip()
    if "://" not in raw:
        raw = "http://" + raw
    try:
        parts = urlsplit(raw)
        host = (parts.hostname or "").lower().rstrip(".")
    except ValueError:
        return None, None
    if not host:
        return None, None
    segs = []
    for seg in (parts.path or "/").split("/"):
        if "@" in seg or "%40" in seg.lower() or _token_like(seg):
            segs.append("{redacted}")
        else:
            segs.append(seg)
    path = "/".join(segs) or "/"
    if parts.query:
        names = []
        for k, _v in parse_qsl(parts.query, keep_blank_values=True):
            if _PARAM_NAME.match(k) and k not in names:
                names.append(k)
        if names:
            path += "?" + "&".join(f"{k}=" for k in names[:5])
    if len(path) > 100:
        path = path[:99] + "…"
    return host, path


def match_pattern(path: str):
    """
    Sensitive-pattern label for a URL path, or None. Static assets and
    /.well-known/ are excluded; matching is per segment / filename.
    """
    p = (path or "").lower()
    if "/.well-known/" in p + "/":
        return None
    segs = [x for x in p.split("/") if x]
    if not segs:
        return None
    filename = segs[-1] if not p.endswith("/") else ""
    if filename.endswith(STATIC_EXTS):
        return None
    stems = [x.split(".")[0] if not x.startswith(".") else x for x in segs]

    if any(x == ".env" or x.startswith(".env.") for x in segs):
        return ".env"
    if ".git" in segs:
        return ".git"
    if filename.endswith((".sql", ".sql.gz", ".sql.zip")):
        return ".sql"
    if filename.endswith(".bak"):
        return ".bak"
    if filename.endswith(".zip"):
        return ".zip"
    if "wp-admin" in segs or filename == "wp-login.php":
        return "wp-admin"
    for label in ("phpmyadmin", "backup", "config", "admin", "login", "payroll", "staff"):
        if any(st in _SEGMENT_WORDS[label] for st in stems):
            return label
    if filename == "web.config":
        return "config"
    # document: only document / data files inside an upload(s) directory
    if (filename and filename.endswith(DOC_EXTS)
            and any(x in ("upload", "uploads") for x in segs[:-1])):
        return "document"
    return None


def run_wayback(domain: str, timeout: int = 30) -> dict:
    result = {
        "module": "wayback", "target": domain, "records": [],
        "stats": {"urls_indexed": 0, "matched": 0, "by_pattern": {}},
        "source": SRC_WAYBACK, "retrieved_at": None,
        "sources": [SRC_WAYBACK], "started_at": _now(), "status": "ok", "error": None,
    }
    try:
        status, data, err, _loc = _get_json(WAYBACK_URL.format(domain=domain), timeout)
        result["retrieved_at"] = _now()
        if status == "redirect":
            status, err = "error", "redirect not followed"
        if status == "error":
            result["status"], result["error"] = "error", err
        elif status == "no_data" or isinstance(data, list):
            rows = data if isinstance(data, list) else []
            if rows and isinstance(rows[0], list) and rows[0][:1] == ["original"]:
                rows = rows[1:]
            seen, by_pattern = {}, {}
            for row in rows:
                if not isinstance(row, list) or len(row) < 2:
                    continue
                result["stats"]["urls_indexed"] += 1
                original = str(row[0])
                try:
                    path_only = urlsplit(original if "://" in original
                                         else "http://" + original).path
                except ValueError:
                    continue
                label = match_pattern(path_only)
                if not label:
                    continue
                host, path = sanitize_url(original)
                if not host or not _in_scope(host, domain):
                    continue
                year = str(row[1])[:4] if str(row[1])[:4].isdigit() else ""
                # Dedupe per (pattern, host, normalised path), keeping the latest year
                norm = path.split("?")[0].lower().rstrip("/") or "/"
                key = (label, host, norm)
                prev = seen.get(key)
                if prev is not None and prev["year"] >= year:
                    continue
                seen[key] = {
                    "pattern": label, "host": host, "path": path, "year": year,
                    "statuscode": str(row[2])[:3] if len(row) > 2 else "",
                    "source": SRC_WAYBACK, "retrieved_at": result["retrieved_at"],
                }
            records = sorted(seen.values(),
                             key=lambda r: (pattern_rank(r["pattern"]),
                                            -int(r["year"] or 0), r["host"], r["path"]))
            for r in records:
                by_pattern[r["pattern"]] = by_pattern.get(r["pattern"], 0) + 1
            result["records"] = records[:MAX_WAYBACK_RECORDS]
            result["stats"]["matched"] = len(records)
            result["stats"]["by_pattern"] = dict(sorted(by_pattern.items(),
                                                        key=lambda kv: pattern_rank(kv[0])))
        else:
            result["status"], result["error"] = "error", "invalid JSON"
    except Exception as e:  # never fail the scan
        log.error(f"[History] Wayback unexpected error: {e}")
        result["status"], result["error"] = "error", str(e)[:200]

    log.info(f"[History] Wayback CDX: {result['status']} | indexed URLs: "
             f"{result['stats']['urls_indexed']} | sensitive-pattern matches: "
             f"{result['stats']['matched']} (informational)")
    return result
