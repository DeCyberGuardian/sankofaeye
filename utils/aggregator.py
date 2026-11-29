"""
SankofaEye — Data Aggregator
AfriWealth Cyber Intelligence

Normalises and merges raw output from all recon modules
into a single structured findings object.
"""

from utils.logger import SankofaLogger
from utils.tech_fingerprint import fingerprint as tech_fingerprint
from utils.compliance_mapper import map_compliance
from modules.momo_module import analyze_momo_exposure
from modules.network_module import merge_exposed_services, exposed_host_stats
from utils.coverage import build_coverage
try:
    from intel.wa_threatdb_module import cross_reference as wa_cross_reference
except ImportError:
    wa_cross_reference = None

log = SankofaLogger("aggregator")


def aggregate(
    subfinder,
    harvester,
    shodan,
    hibp,
    vt_urlscan,
    darkweb,
    hudsonrock,
    dns,
    ssl,
    target,
    network=None,
    rdap=None,
    crtsh=None,
    wayback=None,
    otx=None,
    urlhaus=None,
    threatfox=None,
    ransomware=None,
    hunter=None,
    github=None,
    securitytrails=None,
) -> dict:
    """
    Merge all module results into a unified findings dict.
    Cross-references findings where possible.
    """
    log.info("[Aggregator] Normalising and merging findings...")

    # ── Subdomains (merged from subfinder + harvester) ────────
    subfinder_subs  = set(subfinder.get("subdomains", []))
    harvester_hosts = set(harvester.get("hosts", []))

    # crt.sh names new to this scan count (list/count, used by scoring and
    # every later step) only if the network module saw them resolve now.
    # Non-resolving ones are historical; unchecked ones (cap / lookup
    # failure / network disabled) are listed but never counted.
    crt_new = [n for n in (crtsh or {}).get("names", []) or []
               if n not in subfinder_subs | harvester_hosts and n != target]
    resolution = (network or {}).get("name_resolution", {}) or {}
    crt_resolving     = sorted(n for n in crt_new if resolution.get(n) is True)
    crt_not_resolving = sorted(n for n in crt_new if resolution.get(n) is False)
    crt_unchecked     = sorted(n for n in crt_new if resolution.get(n) is None)
    all_subdomains  = sorted(subfinder_subs | harvester_hosts | set(crt_resolving))

    # ── Emails ────────────────────────────────────────────────
    all_emails = sorted(set(harvester.get("emails", [])))

    # ── IPs ───────────────────────────────────────────────────
    all_ips = sorted(set(harvester.get("ips", [])))

    # ── Exposed services (Censys) ─────────────────────────────
    shodan_hosts    = shodan.get("hosts", [])
    high_risk_ports = shodan.get("high_risk_ports", [])
    cves            = shodan.get("cves", [])
    open_ports      = shodan.get("open_ports", [])

    # ── Credential leaks (HIBP) ───────────────────────────────
    breached_accounts = hibp.get("breached_accounts", [])
    breach_names      = hibp.get("breach_summary", [])

    # ── Reputation (VirusTotal + URLScan) ─────────────────────
    vt_data      = vt_urlscan.get("virustotal", {})
    urlscan_data = vt_urlscan.get("urlscan", {})

    # ── Technology fingerprinting ──────────────────────────────
    tech_data = tech_fingerprint(urlscan_data, vt_data)

    # ── Mobile Money exposure analysis ────────────────────────
    all_subs = list(subfinder_subs | harvester_hosts)
    momo_data = analyze_momo_exposure(target, all_subs)

    # ── West Africa threat intelligence ───────────────────────
    wa_intel = {"relevant_actors": [], "relevant_incidents": [], "ioc_matches": [], "risk_context": "", "sector": [], "status": "skipped"}
    if wa_cross_reference:
        try:
            wa_intel = wa_cross_reference(target, {"subdomains": {"list": list(subfinder_subs | harvester_hosts), "count": len(subfinder_subs | harvester_hosts)}})
        except Exception as _e:
            pass

    malicious_votes  = vt_data.get("malicious_votes", 0)
    suspicious_votes = vt_data.get("suspicious_votes", 0)
    flagged_vendors  = vt_data.get("flagged_vendors", [])
    categories       = vt_data.get("categories", [])

    # ── Dark web ──────────────────────────────────────────────
    dw_mentions  = darkweb.get("mentions", [])
    dw_high_risk = darkweb.get("high_risk_mentions", 0)

    # ── Infostealer exposure (HudsonRock) ─────────────────────
    compromised_employees = hudsonrock.get("compromised_employees", [])
    compromised_users     = hudsonrock.get("compromised_users", [])
    stealer_families      = hudsonrock.get("stealer_families", [])

    # ── DNS security ──────────────────────────────────────────
    dns_issues = dns.get("issues", [])
    spf_data   = dns.get("spf", {})
    dmarc_data = dns.get("dmarc", {})
    dkim_data  = dns.get("dkim", {})
    mx_data    = dns.get("mx", {})
    ns_data    = dns.get("ns", {})

    # ── SSL/TLS certificates ──────────────────────────────────
    ssl_expired       = ssl.get("expired", [])
    ssl_expiring      = ssl.get("expiring_soon", [])
    ssl_self_signed   = ssl.get("self_signed", [])
    ssl_weak_protocol = ssl.get("weak_protocol", [])
    ssl_total_issues  = ssl.get("total_issues", 0)

    # ── Module status summary ─────────────────────────────────
    module_statuses = {
        "subfinder":    subfinder.get("status",  "unknown"),
        "theharvester": harvester.get("status",  "unknown"),
        "censys":       shodan.get("status",     "unknown"),
        "hibp":         hibp.get("status",       "unknown"),
        "vt_urlscan":   vt_urlscan.get("status", "unknown"),
        "darkweb":      darkweb.get("status",    "unknown"),
        "hudsonrock":   hudsonrock.get("status", "unknown"),
        "dns":          dns.get("status",        "unknown"),
        "ssl":          ssl.get("status",        "unknown"),
        "network":      (network or {}).get("status", "skipped"),
        "rdap":         (rdap or {}).get("status", "skipped"),
        "crtsh":        (crtsh or {}).get("status", "skipped"),
        "wayback":      (wayback or {}).get("status", "skipped"),
        "otx":          (otx or {}).get("status", "skipped"),
        "urlhaus":      (urlhaus or {}).get("status", "skipped"),
        "threatfox":    (threatfox or {}).get("status", "skipped"),
        "ransomware":   (ransomware or {}).get("status", "skipped"),
        "hunter":       (hunter or {}).get("status", "skipped"),
        "github":       (github or {}).get("status", "skipped"),
        "securitytrails": (securitytrails or {}).get("status", "skipped"),
    }

    findings = {
        "target":          target,
        "module_statuses": module_statuses,
        "subdomains": {
            "list":  all_subdomains,          # verified names: scored
            "count": len(all_subdomains),
            "display_list": sorted(set(all_subdomains) | set(crt_new)),
            "sources": {"crt.sh": crt_new},   # names first seen via crt.sh
            "crtsh": {
                "resolving":     crt_resolving,      # counted
                "not_resolving": crt_not_resolving,  # historical, unscored
                "unchecked":     crt_unchecked,      # not verified, unscored
            },
        },
        "emails": {
            "list":  all_emails,
            "count": len(all_emails),
        },
        "ips": {
            "list":  all_ips,
            "count": len(all_ips),
        },
        "exposed_services": {
            "hosts":           shodan_hosts,
            "open_ports":      open_ports,
            "high_risk_ports": high_risk_ports,
            "cves":            cves,
            # unique IPs / ip:port services, excluding web ports 80/443
            "total_hosts":     exposed_host_stats({"hosts": shodan_hosts})[0],
            "total_services":  exposed_host_stats({"hosts": shodan_hosts})[1],
        },
        "credential_exposure": {
            "breached_accounts": breached_accounts,
            "breach_names":      breach_names,
            "total_breached":    len(breached_accounts),
        },
        "reputation": {
            "malicious_votes":  malicious_votes,
            "suspicious_votes": suspicious_votes,
            "flagged_vendors":  flagged_vendors,
            "categories":       categories,
            "urlscan_scans":    urlscan_data.get("scans", []),
            "screenshot_url":   urlscan_data.get("screenshot_url", ""),
        },
        "dark_web": {
            "mentions":           dw_mentions,
            "total_mentions":     len(dw_mentions),
            "high_risk_mentions": dw_high_risk,
        },
        "infostealer_exposure": {
            "compromised_employees": compromised_employees,
            "compromised_users":     compromised_users,
            "stealer_families":      stealer_families,
            "total_employees":       len(compromised_employees),
            "total_users":           len(compromised_users),
        },
        "tech_fingerprint": tech_data,
        "wa_intel": wa_intel,
        "momo_exposure": momo_data,
        "compliance": {},  # populated after scoring in sankofaeye.py
        "attack_path": {},          # populated by Phase 5E in sankofaeye.py
        "persona_monitoring": {},   # populated by Phase 5F in sankofaeye.py
        "supplier_risk": {},        # populated by Phase 5G in sankofaeye.py
        "dns_security": {
            "spf":         spf_data,
            "dmarc":       dmarc_data,
            "dkim":        dkim_data,
            "mx":          mx_data,
            "ns":          ns_data,
            "issues":      dns_issues,
            "issue_count": len(dns_issues),
        },
        "ssl_certificates": {
            "certificates":      ssl.get("certificates", []),
            "expired":           ssl_expired,
            "expiring_soon":     ssl_expiring,
            "self_signed":       ssl_self_signed,
            "weak_protocol":     ssl_weak_protocol,
            "total_checked":     ssl.get("total_checked", 0),
            "total_issues":      ssl_total_issues,
            "expiring_autorenew": ssl.get("expiring_autorenew", []),
        },
    }

    # ── Data coverage (report-safe statuses per source) ──────
    findings["data_coverage"] = build_coverage({
        "subfinder":  subfinder,
        "harvester":  harvester,
        "censys":     shodan,
        "network":    network,
        "hibp":       hibp,
        "virustotal": vt_urlscan.get("virustotal") or (
            {"status": "skipped"} if vt_urlscan.get("status") != "error" else vt_urlscan),
        "urlscan":    vt_urlscan.get("urlscan") or (
            {"status": "skipped"} if vt_urlscan.get("status") != "error" else vt_urlscan),
        "darkweb":    darkweb,
        "hudsonrock": hudsonrock,
        "dns":        dns,
        "ssl":        ssl,
        "rdap":       rdap,
        "crtsh":      crtsh,
        "wayback":    wayback,
        "otx":        otx,
        "urlhaus":    urlhaus,
        "threatfox":  threatfox,
        "ransomware": ransomware,
        "hunter":     hunter,
        "github":     github,
        "securitytrails": securitytrails,
    })

    # ── Threat context (allowlisted fields only) ─────────────
    def _pick(r, keys):
        r = r or {}
        out = {k: r.get(k) for k in keys}
        out["status"] = r.get("status", "skipped")
        return out
    findings["threat_context"] = {
        "otx":        _pick(otx, ("pulse_count", "pulses", "passive_dns_count",
                                  "url_count", "source", "retrieved_at")),
        "urlhaus":    _pick(urlhaus, ("online", "historical", "hosts_checked",
                                      "source", "retrieved_at")),
        "threatfox":  _pick(threatfox, ("iocs", "source", "retrieved_at")),
        "ransomware": _pick(ransomware, ("matches", "attribution", "source",
                                         "retrieved_at")),
    }

    # ── Optional keyed OSINT (allowlisted fields only) ───────
    # Hunter: pattern + counts only (no personal addresses). GitHub: repo/path/
    # secret type only (never code or secret values). SecurityTrails: counts +
    # A-record history.
    findings["external_osint"] = {
        "hunter":  _pick(hunter, ("pattern", "total", "personal_count", "generic_count",
                                  "departments", "role_counts", "source", "retrieved_at")),
        "github":  _pick(github, ("total_count", "matches", "secret_matches",
                                  "incomplete_results", "source", "retrieved_at")),
        "securitytrails": _pick(securitytrails, ("subdomain_count", "dns_history_a",
                                                 "history_pages", "source",
                                                 "retrieved_at")),
    }

    # ── Domain history (RDAP / crt.sh / Wayback CDX) ─────────
    _rd, _ct, _wb = rdap or {}, crtsh or {}, wayback or {}
    findings["domain_history"] = {
        "rdap": {k: _rd.get(k) for k in (
            "registrar", "registrant_org", "created", "updated", "expires",
            "nameservers", "status_flags", "days_to_expiry", "expiry_flag",
            "rdap_server", "note", "source", "retrieved_at")}
            | {"status": _rd.get("status", "skipped")},
        "crtsh": {
            "names":        _ct.get("names", []) or [],
            "new_names":    crt_new,
            "issued_12m":   _ct.get("issued_12m", 0),
            "issuers_12m":  _ct.get("issuers_12m", {}) or {},
            "contact_cap":  _ct.get("contact_cap"),
            "contacted":    _ct.get("contacted", []) or [],
            "stats":        _ct.get("stats", {}) or {},
            "source":       _ct.get("source", "crt.sh"),
            "retrieved_at": _ct.get("retrieved_at"),
            "status":       _ct.get("status", "skipped"),
        },
        "wayback": {
            "records":      _wb.get("records", []) or [],
            "stats":        _wb.get("stats", {}) or {},
            "source":       _wb.get("source", "wayback_cdx"),
            "retrieved_at": _wb.get("retrieved_at"),
            "status":       _wb.get("status", "skipped"),
        },
    }

    # ── Network view (InternetDB / RIPEstat) ─────────────────
    # Merged into exposed_services so the scorer's port/CVE checks fire;
    # contributed records are tagged source="network".
    if network and network.get("records"):
        findings["exposed_services"] = merge_exposed_services(
            findings["exposed_services"], network
        )
    findings["network"] = {
        "records":     (network or {}).get("records", []),
        "skipped_ips": (network or {}).get("skipped_ips", []),
        "stats":       (network or {}).get("stats", {}),
        "sources":     (network or {}).get("sources", []),
        "started_at":  (network or {}).get("started_at", ""),
        "status":      (network or {}).get("status", "skipped"),
    }

    log.info(
        f"[Aggregator] Subdomains: {len(all_subdomains)} | "
        f"Emails: {len(all_emails)} | "
        f"Exposed hosts: {len(shodan_hosts)} | "
        f"Breached accounts: {len(breached_accounts)} | "
        f"Infostealer hits: {len(compromised_employees)} employees | "
        f"Dark web mentions: {len(dw_mentions)} | "
        f"DNS issues: {len(dns_issues)} | SSL issues: {ssl_total_issues}"
    )

    return findings