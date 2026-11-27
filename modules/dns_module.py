"""
SankofaEye — DNS Security Module
AfriWealth Cyber Intelligence

Passive DNS analysis — checks SPF, DMARC, DKIM, MX, NS records
and identifies email security misconfigurations.
No API keys required — pure DNS lookups only.
"""

import time

import dns.resolver
import dns.exception
from utils.logger import SankofaLogger

log = SankofaLogger("dns")

# Common DKIM selectors to probe
DKIM_SELECTORS = [
    "default", "google", "mail", "email", "dkim",
    "selector1", "selector2", "k1", "s1", "s2",
    "mailjet", "sendgrid", "smtp", "mta",
]

# Lookup outcomes
FOUND, NO_RECORD, FAILED = "found", "none", "failed"

LOOKUP_LIFETIME  = 3                    # seconds per attempt
RETRY_BACKOFF    = (0.5, 1.0)           # two retries on the default resolver
FALLBACK_SERVERS = ("1.1.1.1", "8.8.8.8")
NOT_CHECKED_NOTE = "Not checked: DNS lookup failed"
RESOLVER_DOWN    = "DNS lookup failed (resolver unreachable)"


def _resolve_once(name: str, rtype: str, nameserver: str = None):
    if nameserver:
        r = dns.resolver.Resolver(configure=False)
        r.nameservers = [nameserver]
        return r.resolve(name, rtype, lifetime=LOOKUP_LIFETIME)
    return dns.resolver.resolve(name, rtype, lifetime=LOOKUP_LIFETIME)


def lookup(name: str, rtype: str) -> tuple:
    """
    Resolve with three distinct outcomes:
      (FOUND, [records])   — answer received
      (NO_RECORD, [])      — authoritative "no record" (NXDOMAIN / NoAnswer)
      (FAILED, [])         — timeout / SERVFAIL / NoNameservers / other error,
                             after 2 retries (backoff) and 2 fallback resolvers
    """
    attempts = [None, None, None] + list(FALLBACK_SERVERS)
    for i, ns in enumerate(attempts):
        try:
            return FOUND, [str(r) for r in _resolve_once(name, rtype, ns)]
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            return NO_RECORD, []
        except Exception as e:   # Timeout, NoNameservers (SERVFAIL), network errors
            log.debug(f"[DNS] {rtype} {name} attempt {i + 1} via "
                      f"{ns or 'system resolver'} failed: {type(e).__name__}")
            if i < len(RETRY_BACKOFF):
                time.sleep(RETRY_BACKOFF[i])
    log.warning(f"[DNS] {rtype} lookup for {name} failed on all resolvers")
    return FAILED, []


def query_dns(domain: str, record_type: str) -> list:
    """Backward-compatible wrapper: record strings, [] for no-record OR failure."""
    return lookup(domain, record_type)[1]


def dns_check_known(check: dict) -> bool:
    """True when a check (spf/dmarc/dkim/mx) actually ran and got an answer."""
    return bool(check) and check.get("status", "ok") != "unknown"


def _unknown(base: dict) -> dict:
    """Check result for a failed lookup: neither present nor missing."""
    base.update({"status": "unknown", "note": NOT_CHECKED_NOTE})
    return base


def check_spf(domain: str) -> dict:
    """Check SPF record existence and configuration."""
    result = {
        "record":   None,
        "present":  False,
        "valid":    False,
        "issues":   [],
        "strength": "none",
        "status":   "ok",
    }

    outcome, txt_records = lookup(domain, "TXT")
    if outcome == FAILED:
        result["strength"] = "unknown"
        return _unknown(result)
    spf_records = [r for r in txt_records if "v=spf1" in r.lower()]

    if not spf_records:
        result["issues"].append("No SPF record found — domain can be used to spoof emails")
        return result

    if len(spf_records) > 1:
        result["issues"].append("Multiple SPF records found — only one is allowed, may cause delivery failures")

    spf = spf_records[0].strip('"')
    result["record"]  = spf
    result["present"] = True

    if spf.endswith("-all"):
        result["valid"]    = True
        result["strength"] = "strong"
    elif spf.endswith("~all"):
        result["valid"]    = True
        result["strength"] = "weak"
        result["issues"].append("SPF uses ~all (softfail) instead of -all (hardfail) — spoofed emails may still be delivered")
    elif spf.endswith("?all") or spf.endswith("+all"):
        result["valid"]    = False
        result["strength"] = "none"
        result["issues"].append("SPF uses ?all or +all — provides no protection, spoofing is permitted")
    else:
        result["valid"]    = True
        result["strength"] = "unknown"

    if "+all" in spf:
        result["issues"].append("CRITICAL: SPF contains +all — allows any server to send as this domain")

    return result


def check_dmarc(domain: str) -> dict:
    """Check DMARC record existence and policy strength."""
    result = {
        "record":  None,
        "present": False,
        "policy":  "none",
        "pct":     100,
        "rua":     None,
        "issues":  [],
        "status":  "ok",
    }

    outcome, records = lookup(f"_dmarc.{domain}", "TXT")
    if outcome == FAILED:
        result["policy"] = "unknown"
        return _unknown(result)
    dmarc_records = [r for r in records if "v=dmarc1" in r.lower()]

    if not dmarc_records:
        result["issues"].append("No DMARC record found — phishing emails spoofing this domain will not be rejected")
        return result

    dmarc = dmarc_records[0].strip('"')
    result["record"]  = dmarc
    result["present"] = True

    # Parse policy
    for tag in dmarc.split(";"):
        tag = tag.strip()
        if tag.lower().startswith("p="):
            result["policy"] = tag.split("=")[1].strip().lower()
        elif tag.lower().startswith("pct="):
            try:
                result["pct"] = int(tag.split("=")[1].strip())
            except ValueError:
                pass
        elif tag.lower().startswith("rua="):
            result["rua"] = tag.split("=")[1].strip()

    if result["policy"] == "none":
        result["issues"].append("DMARC policy is 'none' — monitoring only, no enforcement. Spoofed emails are not blocked.")
    elif result["policy"] == "quarantine":
        result["issues"].append("DMARC policy is 'quarantine' — spoofed emails go to spam but are not rejected outright.")
    elif result["policy"] == "reject":
        pass  # Best practice — no issue

    if result["pct"] < 100 and result["policy"] != "none":
        result["issues"].append(f"DMARC pct={result['pct']}% — policy only applies to {result['pct']}% of emails, remainder unprotected.")

    if not result["rua"]:
        result["issues"].append("No DMARC reporting address (rua) configured — blind to spoofing attempts.")

    return result


def check_dkim(domain: str) -> dict:
    """Probe common DKIM selectors."""
    result = {
        "found_selectors": [],
        "present":         False,
        "issues":          [],
        "status":          "ok",
    }

    failed = 0
    for selector in DKIM_SELECTORS:
        outcome, records = lookup(f"{selector}._domainkey.{domain}", "TXT")
        if outcome == FAILED:
            failed += 1
            if failed >= 2 and not result["present"]:
                break   # resolver is struggling; result will be "unknown" anyway
        if records:
            for r in records:
                if "v=dkim1" in r.lower() or "p=" in r.lower():
                    result["found_selectors"].append({
                        "selector": selector,
                        "record":   r[:120],
                    })
                    result["present"] = True
                    break

    # Can't call DKIM "not detected" if some selector lookups never got an answer
    if not result["present"] and failed:
        result["selector_lookups_failed"] = failed
        return _unknown(result)

    if not result["present"]:
        result["issues"].append(
            "DKIM not detected on common selectors — custom selectors were not tested, "
            "so DKIM may still be configured."
        )

    return result


# Hosted mailbox providers: mail is not run on the target's own servers.
HOSTED_MAIL_PROVIDERS = {
    "Google Workspace", "Microsoft 365", "Zoho Mail", "Fastmail", "Proton Mail",
    "Rackspace Email", "GoDaddy Email (secureserver)", "Yandex 360",
    "iCloud Mail", "Titan Email",
}
# Inbound filtering gateways: the mailbox behind them may still be self-hosted.
MAIL_GATEWAYS = {"Mimecast", "Proofpoint"}


def is_hosted_mail(mx: dict) -> bool:
    """True when MX points at a hosted mailbox provider (works on old JSON too)."""
    mx = mx or {}
    if "hosted_provider" in mx:
        return bool(mx["hosted_provider"])
    return mx.get("provider") in HOSTED_MAIL_PROVIDERS


def check_mx(domain: str) -> dict:
    """Check MX records and mail provider."""
    result = {
        "records":      [],
        "provider":     "unknown",
        "self_hosted":  False,
        "hosted_provider": False,
        "gateway":      False,
        "issues":       [],
        "status":       "ok",
    }

    outcome, mx_records = lookup(domain, "MX")
    if outcome == FAILED:
        return _unknown(result)
    if not mx_records:
        result["issues"].append("No MX records found — domain may not receive email.")
        return result

    result["records"] = mx_records

    # Detect provider
    mx_str = " ".join(mx_records).lower()
    if "google" in mx_str or "googlemail" in mx_str or "aspmx" in mx_str:
        result["provider"] = "Google Workspace"
    elif "outlook" in mx_str or "protection.outlook" in mx_str or "mail.protection" in mx_str:
        result["provider"] = "Microsoft 365"
    elif "zoho." in mx_str:
        result["provider"] = "Zoho Mail"
    elif "messagingengine" in mx_str:
        result["provider"] = "Fastmail"
    elif "protonmail" in mx_str or "proton.me" in mx_str:
        result["provider"] = "Proton Mail"
    elif "emailsrvr" in mx_str:
        result["provider"] = "Rackspace Email"
    elif "secureserver" in mx_str:
        result["provider"] = "GoDaddy Email (secureserver)"
    elif "yandex" in mx_str:
        result["provider"] = "Yandex 360"
    elif "icloud" in mx_str or "mail.me.com" in mx_str:
        result["provider"] = "iCloud Mail"
    elif "titan.email" in mx_str:
        result["provider"] = "Titan Email"
    elif "mimecast" in mx_str:
        result["provider"] = "Mimecast"
    elif "proofpoint" in mx_str:
        result["provider"] = "Proofpoint"
    elif "mailgun" in mx_str:
        result["provider"] = "Mailgun"
    elif "sendgrid" in mx_str:
        result["provider"] = "SendGrid"
    elif "amazonses" in mx_str or "amazonaws" in mx_str:
        result["provider"] = "Amazon SES"
    else:
        result["provider"]    = "Self-hosted / Unknown"
        result["self_hosted"] = True
        result["issues"].append(
            "MX records point to a self-hosted or unknown mail server — "
            "self-hosted servers require careful security hardening."
        )

    result["hosted_provider"] = result["provider"] in HOSTED_MAIL_PROVIDERS
    result["gateway"]         = result["provider"] in MAIL_GATEWAYS
    return result


def check_ns(domain: str) -> dict:
    """Check nameservers and identify DNS provider."""
    result = {
        "records":  [],
        "provider": "unknown",
        "issues":   [],
        "status":   "ok",
    }

    outcome, ns_records = lookup(domain, "NS")
    if outcome == FAILED:
        return _unknown(result)
    if not ns_records:
        result["issues"].append("No NS records resolved — DNS may be misconfigured.")
        return result

    result["records"] = ns_records
    ns_str = " ".join(ns_records).lower()

    if "cloudflare" in ns_str:
        result["provider"] = "Cloudflare"
    elif "amazonaws" in ns_str or "awsdns" in ns_str:
        result["provider"] = "AWS Route53"
    elif "azure" in ns_str or "microsoftdns" in ns_str:
        result["provider"] = "Azure DNS"
    elif "google" in ns_str:
        result["provider"] = "Google Cloud DNS"
    elif "godaddy" in ns_str:
        result["provider"] = "GoDaddy"
    else:
        result["provider"] = "Custom / ISP"

    return result


def run(domain: str, timeout: int = 30) -> dict:
    """
    Run full passive DNS security assessment.
    Returns structured findings for SPF, DMARC, DKIM, MX, NS.
    """
    result = {
        "module":  "dns",
        "target":  domain,
        "spf":     {},
        "dmarc":   {},
        "dkim":    {},
        "mx":      {},
        "ns":      {},
        "issues":  [],
        "status":  "ok",
        "error":   None,
    }

    log.info(f"[DNS] Running passive DNS security checks for {domain}...")

    # Probe: if neither SOA nor NS gets ANY answer (found or authoritative
    # no-record), every lookup is failing. Mark the whole module Failed and
    # skip all checks so nothing is reported as "missing".
    soa_outcome, _ = lookup(domain, "SOA")
    if soa_outcome == FAILED and lookup(domain, "NS")[0] == FAILED:
        result["status"] = "error"
        result["error"]  = RESOLVER_DOWN
        log.error(f"[DNS] {RESOLVER_DOWN} — skipping SPF/DMARC/DKIM/MX/NS checks")
        return result

    try:
        result["spf"]   = check_spf(domain)
        result["dmarc"] = check_dmarc(domain)
        result["dkim"]  = check_dkim(domain)
        result["mx"]    = check_mx(domain)
        result["ns"]    = check_ns(domain)

        # Collect all issues into top-level list
        all_issues = (
            result["spf"]["issues"]   +
            result["dmarc"]["issues"] +
            result["dkim"]["issues"]  +
            result["mx"]["issues"]    +
            result["ns"]["issues"]
        )
        result["issues"] = all_issues
        result["unknown_checks"] = [k for k in ("spf", "dmarc", "dkim", "mx", "ns")
                                    if result[k].get("status") == "unknown"]
        if result["unknown_checks"]:
            log.warning(f"[DNS] Lookup failed (not checked): "
                        f"{', '.join(result['unknown_checks'])}")

        log.info(
            f"[DNS] SPF: {result['spf'].get('strength','none')} | "
            f"DMARC policy: {result['dmarc'].get('policy','none')} | "
            f"DKIM selectors: {len(result['dkim'].get('found_selectors',[]))} | "
            f"MX provider: {result['mx'].get('provider','unknown')} | "
            f"Issues: {len(all_issues)}"
        )

    except Exception as e:
        result["status"] = "error"
        result["error"]  = str(e)
        log.error(f"[DNS] {e}")

    return result