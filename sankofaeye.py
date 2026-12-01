#!/usr/bin/env python3
"""
SankofaEye — Main Orchestrator
AfriWealth Cyber Intelligence

Passive Reconnaissance & Exposure Scanning Platform
Usage: python sankofaeye.py --domain example.com [--output ./output]
"""

import argparse
import json
import os
import sys
import yaml
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from dotenv import load_dotenv

# Load .env before anything else
load_dotenv()

from utils.logger import SankofaLogger
from utils.validator import validate_domain
from utils.aggregator import aggregate
from utils.risk_scorer import score
from utils.completeness import assess as assess_completeness
from utils.network_preflight import preflight as network_preflight, NetworkPreflightError
from utils.attack_path import build_attack_path
from utils.supplier_risk import assess_suppliers, apply_bog_supplier_hook

import modules.subfinder_module  as subfinder_mod
import modules.harvester_module  as harvester_mod
import modules.censys_module     as censys_mod
import modules.hibp_module       as hibp_mod
import modules.vt_urlscan_module as vt_urlscan_mod
import modules.darkweb_module    as darkweb_mod
import modules.hudsonrock_module as hudsonrock_mod
import modules.dns_module        as dns_mod
import modules.ssl_module        as ssl_mod
import modules.network_module    as network_mod
import modules.history_module    as history_mod
import modules.threatintel_module as threatintel_mod
import modules.hunter_module     as hunter_mod
import modules.github_module     as github_mod
import modules.securitytrails_module as securitytrails_mod
from reports.pdf_generator import generate as generate_pdf
from utils.compliance_mapper import map_compliance
from utils.sector import detect_sector, get_sector_profile, apply_sector_framing
from utils.benchmarking import contribute_scan, get_benchmark
from utils.remediation_tracker import RemediationTracker
from monitoring.phishing_detector import detect_phishing_infrastructure
from monitoring.persona_monitor import monitor_personas
from alerts.alert_engine import dispatch_alert
from utils.billing_flag import scan_alert_targets
from utils import source_budget
from reports.executive_onepager import generate as generate_exec_onepager


def load_config(path: str = "config.yaml") -> dict:
    with open(path, "r") as f:
        return yaml.safe_load(f)


def report_only(json_path: str, config: dict, output_dir: str) -> None:
    """
    Regenerate PDF reports from an existing JSON findings file.
    No rescan is performed — useful for analyst edits and report re-runs.

    Usage:
        python sankofaeye.py --report-only output/SankofaEye_ghipss.com_20260527.json
    """
    log = SankofaLogger("sankofaeye")

    if not os.path.exists(json_path):
        log.error(f"[report-only] JSON file not found: {json_path}")
        sys.exit(1)

    log.info(f"[report-only] Loading findings from {json_path}")

    with open(json_path, "r") as f:
        data = json.load(f)

    findings = data.get("findings")
    scoring  = data.get("scoring")

    if not findings or not scoring:
        log.error("[report-only] JSON missing 'findings' or 'scoring' keys")
        sys.exit(1)

    target = findings.get("target", "unknown")
    scoring.update(assess_completeness(findings, config))
    log.info(f"[report-only] Target: {target} | Score: {scoring['score']}/100 {scoring['rating'].upper()}")

    os.makedirs(output_dir, exist_ok=True)

    pdf_path = generate_pdf(findings, scoring, config, output_dir)
    log.info(f"[report-only] Full report:       {pdf_path}")

    try:
        exec_path = generate_exec_onepager(findings, scoring, config, output_dir)
        log.info(f"[report-only] Executive summary: {exec_path}")
    except Exception as e:
        log.warning(f"[report-only] Executive one-pager skipped: {e}")

    log.info("[report-only] Done.")



def apply_source_budgets(module_map, results, log):
    """Drop sources whose daily budget is reached (config source_budgets). They are
    reported as "Not checked: daily budget reached", never as clean. Scheduled
    scans only use what manual scans leave (utils/source_budget.py)."""
    for key in list(module_map):
        if not source_budget.try_consume(key):
            module_map.pop(key)
            results[key] = source_budget.skipped_result(key, results.get(key))
            log.warning(f"[Budget] {key}: daily budget reached — not checked")


def lookalike_check(domain, findings, scoring, config, log):
    """Phase 5A. Skipped when the scan owner's plan lacks lookalike_domains: then
    recorded as 'Not checked: available on <Plan>' (never as clean, no alert)."""
    from utils.coverage import entry as _cov_entry, plan_skipped as _cov_plan_skipped
    from utils.plans import plan_skip_reason
    skip = plan_skip_reason("lookalike_domains")
    if skip:
        log.info(f"[Phase5A] Lookalike/phishing detection not run: {skip}")
        findings["phishing_intel"] = {"status": "skipped", "reason": skip}
        findings.setdefault("data_coverage", []).append(_cov_plan_skipped("lookalike", skip))
        return
    log.info("[Phase5A] Running phishing infrastructure detection...")
    try:
        phishing_intel = detect_phishing_infrastructure(domain, days_back=7)
        findings["phishing_intel"] = phishing_intel
        findings.setdefault("data_coverage", []).append(_cov_entry("lookalike", "ok"))
        if phishing_intel.get("total_threats", 0) > 0:
            log.warning(
                f"[Phase5A] 🚨 {phishing_intel['total_threats']} phishing threat(s) detected "
                f"targeting {domain}"
            )
            # Dispatch phishing alert (owner only for user scans; config.alerts for admin/CLI)
            alert_email, alert_phone = scan_alert_targets(config)
            if alert_email or alert_phone:
                dispatch_alert(
                    alert_type="PHISHING_ALERT",
                    domain=domain,
                    detail=phishing_intel.get("summary", ""),
                    score=scoring.get("score"),
                    email=alert_email,
                    phone=alert_phone,
                )
    except Exception as e:
        log.warning(f"[Phase5A] Phishing detection error: {e}")
        findings["phishing_intel"] = {}
        findings.setdefault("data_coverage", []).append(
            _cov_entry("lookalike", "error", str(e)))


def run_scan(domain: str, config: dict, output_dir: str, sector: str = None,
             strict_network: bool = False) -> str:
    """
    Full scan pipeline. Returns path to generated PDF.

    Args:
        domain:     target domain
        config:     SankofaEye config dict
        output_dir: where reports + JSON are written
        sector:     optional sector key (government/financial/telecom/
                    healthcare/education/commercial). Auto-detected from the
                    domain when not supplied; controls which compliance
                    frameworks apply and how findings are framed.
    """
    log = SankofaLogger(
        "sankofaeye",
        log_dir=config["output"]["log_directory"],
        level=config["output"]["log_level"],
    )
    log.banner(domain, config["brand"]["version"])

    # ── Network preflight: can this network resolve TXT records? ──
    # Fails → loud warning and continue; strict_network → abort before any module.
    preflight_res = network_preflight(strict=strict_network, log=log)

    modules_cfg  = config.get("modules", {})
    timeouts_cfg = config.get("timeouts", {})

    # ── Default results ───────────────────────────────────────
    results = {
        "subfinder": {
            "module": "subfinder", "subdomains": [], "count": 0,
            "status": "skipped", "error": None,
        },
        "harvester": {
            "module": "theharvester", "emails": [], "hosts": [], "ips": [],
            "status": "skipped", "error": None,
        },
        "shodan": {
            "module": "censys", "hosts": [], "open_ports": [],
            "high_risk_ports": [], "cves": [],
            "status": "skipped", "error": None,
        },
        "hibp": {
            "module": "hibp", "breached_accounts": [], "breach_summary": [],
            "total_breaches": 0, "status": "skipped", "error": None,
        },
        "vt_urlscan": {
            "module": "vt_urlscan", "virustotal": {}, "urlscan": {},
            "status": "skipped", "error": None,
        },
        "darkweb": {
            "module": "darkweb", "mentions": [], "total_mentions": 0,
            "high_risk_mentions": 0, "status": "skipped", "error": None,
        },
        "hudsonrock": {
            "module": "hudsonrock", "compromised_employees": [],
            "compromised_users": [], "stealer_families": [],
            "total_employees": 0, "total_users": 0,
            "status": "skipped", "error": None,
        },
        "dns": {
            "module": "dns", "spf": {}, "dmarc": {}, "dkim": {},
            "mx": {}, "ns": {}, "issues": [],
            "status": "skipped", "error": None,
        },
        "ssl": {
            "module": "ssl", "certificates": [], "expired": [],
            "expiring_soon": [], "self_signed": [], "weak_protocol": [],
            "unreachable_https": [], "total_checked": 0,
            "total_issues": 0, "status": "skipped", "error": None,
        },
        "network": {
            "module": "network", "records": [], "skipped_ips": [],
            "ports": [], "vulns": [], "stats": {},
            "status": "skipped", "error": None,
        },
        "rdap":    {"module": "rdap",    "status": "skipped", "error": None},
        "crtsh":   {"module": "crtsh",   "names": [], "status": "skipped", "error": None},
        "wayback": {"module": "wayback", "records": [], "stats": {},
                    "status": "skipped", "error": None},
        "otx":        {"module": "otx", "status": "skipped", "error": None},
        "urlhaus":    {"module": "urlhaus", "status": "skipped", "error": None},
        "threatfox":  {"module": "threatfox", "status": "skipped", "error": None},
        "hunter":     {"module": "hunter", "status": "skipped", "error": None},
        "github":     {"module": "github", "status": "skipped", "error": None},
        "securitytrails": {"module": "securitytrails", "status": "skipped", "error": None},
        "ransomware": {"module": "ransomware", "error": None,
                       "status": ("skipped" if modules_cfg.get("ransomware_live", False)
                                  else "disabled_licence")},
    }
    history_cfg = config.get("history", {}) or {}

    # ── Build parallel module map ─────────────────────────────
    module_map = {}

    if modules_cfg.get("subfinder", True):
        module_map["subfinder"] = (
            subfinder_mod.run, (domain,),
            {"timeout": timeouts_cfg.get("subfinder", 60)},
        )
    if modules_cfg.get("theharvester", True):
        module_map["harvester"] = (
            harvester_mod.run, (domain,),
            {"timeout": timeouts_cfg.get("theharvester", 120)},
        )
    # Censys (result key "shodan" for the aggregator). Off by default: the module
    # targets the legacy v2 API — see the note at the top of censys_module.py.
    if modules_cfg.get("censys", False):
        module_map["shodan"] = (
            censys_mod.run, (domain,),
            {"timeout": timeouts_cfg.get("shodan", 30)},
        )
    if modules_cfg.get("hibp", False):
        module_map["hibp"] = (
            hibp_mod.run, (domain,),
            {"timeout": timeouts_cfg.get("hibp", 20)},
        )
    if modules_cfg.get("virustotal", True) or modules_cfg.get("urlscan", True):
        module_map["vt_urlscan"] = (
            vt_urlscan_mod.run, (domain,),
            {"timeout": timeouts_cfg.get("virustotal", 30)},
        )
    if modules_cfg.get("darkweb", True):
        module_map["darkweb"] = (
            darkweb_mod.run, (domain,),
            {"timeout": timeouts_cfg.get("darkweb", 45)},
        )
    if modules_cfg.get("hudsonrock", True):
        module_map["hudsonrock"] = (
            hudsonrock_mod.run, (domain,),
            {"timeout": timeouts_cfg.get("hudsonrock", 30)},
        )
    if modules_cfg.get("dns", True):
        module_map["dns"] = (
            dns_mod.run, (domain,),
            {"timeout": timeouts_cfg.get("dns", 30)},
        )
    # Domain history (passive, third-party only)
    if modules_cfg.get("rdap", True):
        module_map["rdap"] = (
            history_mod.run_rdap, (domain,),
            {"timeout": timeouts_cfg.get("rdap", 15),
             "scored_days": history_cfg.get("domain_expiry_scored_days", 60),
             "info_days": history_cfg.get("domain_expiry_info_days", 90)},
        )
    if modules_cfg.get("crtsh", True):
        module_map["crtsh"] = (
            history_mod.run_crtsh, (domain,),
            {"timeout": timeouts_cfg.get("crtsh", 20)},
        )
    if modules_cfg.get("wayback", True):
        module_map["wayback"] = (
            history_mod.run_wayback, (domain,),
            {"timeout": timeouts_cfg.get("wayback", 30)},
        )
    # Threat context (third-party only). URLhaus runs after the parallel
    # block so it can use the discovered subdomains.
    if modules_cfg.get("otx", True):
        module_map["otx"] = (
            threatintel_mod.run_otx, (domain,),
            {"timeout": timeouts_cfg.get("otx", 15)},
        )
    if modules_cfg.get("threatfox", True):
        module_map["threatfox"] = (
            threatintel_mod.run_threatfox, (domain,),
            {"timeout": timeouts_cfg.get("threatfox", 15)},
        )
    if modules_cfg.get("ransomware_live", False):
        module_map["ransomware"] = (
            threatintel_mod.run_ransomware, (domain,),
            {"timeout": timeouts_cfg.get("ransomware_live", 20)},
        )

    # Optional keyed OSINT: each skips cleanly ("key not configured") without its key
    ext_cfg = config.get("external_osint", {}) or {}
    if modules_cfg.get("hunter", True):
        module_map["hunter"] = (
            hunter_mod.run, (domain,),
            {"timeout": timeouts_cfg.get("hunter", 15),
             "max_role_results": ext_cfg.get("hunter_max_role_results",
                                             hunter_mod.MAX_ROLE_RESULTS)},
        )
    if modules_cfg.get("github", True):
        module_map["github"] = (
            github_mod.run, (domain,),
            {"timeout": timeouts_cfg.get("github", 20),
             "max_results": ext_cfg.get("github_max_results", github_mod.MAX_RESULTS)},
        )
    if modules_cfg.get("securitytrails", True):
        module_map["securitytrails"] = (
            securitytrails_mod.run, (domain,),
            {"timeout": timeouts_cfg.get("securitytrails", 15),
             "max_history": ext_cfg.get("securitytrails_max_history",
                                        securitytrails_mod.MAX_HISTORY)},
        )

    # ── Per-source daily budgets (manual scans first) ─────────
    apply_source_budgets(module_map, results, log)

    # ── Run parallel modules ──────────────────────────────────
    log.info(f"Running {len(module_map)} module(s) in parallel...")

    with ThreadPoolExecutor(max_workers=14) as executor:
        future_to_key = {
            executor.submit(fn, *args, **kwargs): key
            for key, (fn, args, kwargs) in module_map.items()
        }
        for future in as_completed(future_to_key):
            key = future_to_key[future]
            try:
                results[key] = future.result()
            except Exception as e:
                log.error(f"Module [{key}] raised an exception: {e}")

    # ── HIBP re-run with harvested emails ─────────────────────
    if (modules_cfg.get("hibp", False) and results["harvester"].get("emails")
            and results["hibp"].get("status") != source_budget.STATUS):
        results["hibp"] = hibp_mod.run(
            domain,
            emails=results["harvester"]["emails"],
            timeout=timeouts_cfg.get("hibp", 20),
        )

    # ── URLhaus host lookups (third-party only), post-parallel ──
    if modules_cfg.get("urlhaus", True) and not source_budget.try_consume("urlhaus"):
        log.warning("[Budget] urlhaus: daily budget reached — not checked")
        results["urlhaus"] = source_budget.skipped_result("urlhaus", results["urlhaus"])
    elif modules_cfg.get("urlhaus", True):
        try:
            results["urlhaus"] = threatintel_mod.run_urlhaus(
                domain,
                hosts=(list(results["subfinder"].get("subdomains", []))
                       + list(results["harvester"].get("hosts", []))),
                timeout=timeouts_cfg.get("urlhaus", 15),
                max_hosts=(config.get("threatintel", {}) or {}).get(
                    "urlhaus_max_hosts", threatintel_mod.URLHAUS_MAX_HOSTS),
            )
        except Exception as e:
            log.error(f"Module [urlhaus] raised an exception: {e}")

    # ── crt.sh names: merge NEW ones (capped) into the contact list ──
    known_subs = (list(results["subfinder"].get("subdomains", []))
                  + list(results["harvester"].get("hosts", [])))
    crt_new = history_mod.new_crt_subdomains(results["crtsh"], known_subs)
    crt_cap = history_cfg.get("crtsh_contact_cap", history_mod.CRTSH_CONTACT_CAP)
    contact_subs, crt_contacted, crt_not_contacted = history_mod.contact_list(
        results["subfinder"].get("subdomains", []), crt_new, crt_cap)
    if crt_new:
        log.info(f"[History] crt.sh: {len(crt_new)} new name(s); "
                 f"{len(crt_contacted)} passed to SSL/network (cap {crt_cap}), "
                 f"{crt_not_contacted} not contacted (cap)")
    results["crtsh"]["contact_cap"] = crt_cap
    results["crtsh"]["contacted"] = crt_contacted

    # ── SSL runs after parallel so subfinder results exist ────
    if modules_cfg.get("ssl", True):
        log.info("[SSL] Running certificate checks...")
        results["ssl"] = ssl_mod.run(
            domain,
            subdomains=contact_subs,
            timeout=timeouts_cfg.get("ssl", 45),
        )
    # crt.sh "0 certificates" contradicted by an observed public-CA cert → Failed
    history_mod.reconcile_crtsh_with_ssl(results["crtsh"], results["ssl"], domain)

    # ── Network view (DNS + InternetDB + RIPEstat), post-parallel ──
    if modules_cfg.get("network", True):
        log.info("[Network] Running network/hosting enrichment...")
        try:
            results["network"] = network_mod.run(
                domain,
                subdomains=contact_subs,
                timeout=timeouts_cfg.get("network", 8),
                resolve_names=crt_contacted,
            )
        except Exception as e:
            log.error(f"Module [network] raised an exception: {e}")

    # ── Aggregate ─────────────────────────────────────────────
    findings = aggregate(
        subfinder=results["subfinder"],
        harvester=results["harvester"],
        shodan=results["shodan"],
        hibp=results["hibp"],
        vt_urlscan=results["vt_urlscan"],
        darkweb=results["darkweb"],
        hudsonrock=results["hudsonrock"],
        dns=results["dns"],
        ssl=results["ssl"],
        target=domain,
        network=results["network"],
        rdap=results["rdap"],
        crtsh=results["crtsh"],
        wayback=results["wayback"],
        otx=results["otx"],
        urlhaus=results["urlhaus"],
        threatfox=results["threatfox"],
        ransomware=results["ransomware"],
        hunter=results["hunter"],
        github=results["github"],
        securitytrails=results["securitytrails"],
    )
    findings["network_preflight"] = preflight_res     # web result page reads this

    # ── Score ─────────────────────────────────────────────────
    risk_weights = config.get("risk_weights", {})
    scoring = score(findings, risk_weights)
    # Provisional when a core check failed / was not run (config.core_checks)
    scoring.update(assess_completeness(findings, config))
    if scoring["provisional"]:
        log.warning("Score is provisional — core check(s) not completed: "
                    + ", ".join(scoring["core_checks_failed"]))

    # ── Sector resolution + framing ───────────────────────────
    # Use the supplied sector, else auto-detect from the domain.
    sector = sector or detect_sector(domain)
    sector_profile = get_sector_profile(sector)
    findings["sector"] = {
        "key":          sector_profile["key"],
        "label":        sector_profile["label"],
        "is_regulated": sector_profile["is_regulated"],
        "framing":      sector_profile["framing"],
        "frameworks":   sector_profile["frameworks"],
    }
    # Rewrite public-sector phrasing to commercial for non-regulated targets.
    scoring = apply_sector_framing(scoring, sector)
    # Re-run WA threat-intel cross-reference now that the sector is resolved,
    # so the actor lineup and narrative reflect the real sector (the aggregator
    # runs it earlier without sector context). Falls back gracefully.
    try:
        from intel.wa_threatdb_module import cross_reference as _wa_xref
        _wa = _wa_xref(domain, findings, sector_key=sector)
        if isinstance(_wa, dict) and _wa.get("status") == "ok":
            findings["wa_intel"] = _wa
    except Exception as e:
        log.warning(f"[Sector] WA re-cross-reference skipped: {e}")
        # If re-run failed, at least reframe the existing narrative.
        if sector_profile["framing"] == "commercial":
            from utils.sector import _reframe_text
            wa = findings.get("wa_intel", {})
            if isinstance(wa, dict) and wa.get("risk_context"):
                wa["risk_context"] = _reframe_text(wa["risk_context"])
    log.info(f"[Sector] {domain} classified as '{sector}' "
             f"({sector_profile['label']}, "
             f"{'regulated' if sector_profile['is_regulated'] else 'non-regulated'})")

    # ── Compliance mapping (runs after scoring, gated by sector) ─
    findings['compliance'] = map_compliance(findings, scoring, sector=sector)

    # ── HTTP Security Headers (NON-INTRUSIVE ACTIVE — one GET) ──
    # Disabled by default unless modules.security_headers is true, because
    # this is the one module that makes a direct request to the target.
    if config.get("modules", {}).get("security_headers", False):
        log.info("[Headers] Non-intrusive active security-headers check...")
        try:
            from utils.headers_scorer import score_security_headers
            hdr_timeout = config.get("timeouts", {}).get("security_headers", 15)
            card = score_security_headers(domain, timeout=hdr_timeout)
            findings["security_headers"] = {
                "reachable":  card.reachable,
                "final_url":  card.final_url,
                "grade":      card.grade,
                "score":      card.score,
                "max_score":  card.max_score,
                "rating":     card.rating,
                "colour_hex": card.colour_hex,
                "present":    card.present,
                "missing":    card.missing,
                "note":       card.note,
                "module_type": "non-intrusive active",
            }
            # Merge header findings into the scored findings list, applying
            # the same sector framing so language stays consistent.
            if card.findings:
                framed = apply_sector_framing({"findings": card.findings}, sector)
                scoring.setdefault("findings", []).extend(framed["findings"])
                scoring["finding_count"] = len(scoring["findings"])
            log.info(f"[Headers] Grade {card.grade} ({card.score}/100), "
                     f"{len(card.missing)} missing")
        except Exception as e:
            log.warning(f"[Headers] Module error: {e}")
            findings["security_headers"] = {}
    else:
        findings["security_headers"] = {}

    # ── Phase 5A: Phishing Infrastructure Detection ─────────────
    lookalike_check(domain, findings, scoring, config, log)

    # ── Phase 5B: New finding alerts ─────────────────────────────
    try:
        new_critical_high = [
            f for f in scoring.get("findings", [])
            if f.get("severity") in ("critical", "high")
        ]
        alert_email, alert_phone = scan_alert_targets(config)
        if new_critical_high and (alert_email or alert_phone):
            detail = (
                f"{len(new_critical_high)} critical/high finding(s): "
                + "; ".join(f['finding'][:60] for f in new_critical_high[:3])
            )
            dispatch_alert(
                alert_type="NEW_FINDING",
                domain=domain,
                detail=detail,
                score=scoring.get("score"),
                email=alert_email,
                phone=alert_phone,
            )
    except Exception as e:
        log.warning(f"[Phase5B] Alert dispatch error: {e}")

    # ── Phase 5C: Peer Benchmarking ───────────────────────────────
    log.info("[Phase5C] Computing peer benchmarking...")
    benchmark = {}
    try:
        contribute_scan(domain, findings, scoring, findings.get("compliance", {}))
        benchmark = get_benchmark(domain, findings, scoring, findings.get("compliance", {}))
        findings["benchmark"] = benchmark
    except Exception as e:
        log.warning(f"[Phase5C] Benchmarking error: {e}")
        findings["benchmark"] = {}

    # ── Phase 5D: Remediation Tracker ────────────────────────────
    log.info("[Phase5D] Updating remediation tracker...")
    try:
        tracker = RemediationTracker(domain, storage_path=os.path.join(
            output_dir, f"remediation_{domain.replace('.','_')}.json"
        ))
        tracker_summary = tracker.ingest_scan(
            scoring.get("findings", []),
            scan_date=datetime.utcnow().isoformat()
        )
        findings["remediation"] = tracker.get_summary()
        log.info(
            f"[Phase5D] Tracker: +{tracker_summary['new_count']} new | "
            f"{tracker_summary['reopened_count']} reopened | "
            f"{tracker_summary['verified_count']} verified"
        )
    except Exception as e:
        log.warning(f"[Phase5D] Remediation tracker error: {e}")
        findings["remediation"] = {}

    # ── Phase 5E: Inferred Attack Path ───────────────────────────
    log.info("[Phase5E] Reconstructing inferred attack path...")
    try:
        findings["attack_path"] = build_attack_path(findings, scoring)
        ap = findings["attack_path"]
        if ap.get("has_path"):
            log.info(
                f"[Phase5E] Attack path: {ap['stage_count']} stage(s) — "
                f"{ap['entry_point']}"
            )
    except Exception as e:
        log.warning(f"[Phase5E] Attack path error: {e}")
        findings["attack_path"] = {}

    # ── Phase 5F: Dark Web Persona Monitoring ────────────────────
    log.info("[Phase5F] Running dark web persona monitoring...")
    try:
        persona = monitor_personas(config, target=domain)
        findings["persona_monitoring"] = persona
        from utils.coverage import entry as _cov_entry
        findings.setdefault("data_coverage", []).append(
            _cov_entry("persona", persona.get("status", "skipped"), persona.get("error")))
        if persona.get("total", 0) > 0:
            log.warning(
                f"[Phase5F] 🎭 {persona['total']} persona/brand hit(s) detected"
            )
            alert_email, alert_phone = scan_alert_targets(config)
            if alert_email or alert_phone:
                ex =", ".join(persona.get("executives_found", [])) or "—"
                br = ", ".join(persona.get("brand_hits", [])) or "—"
                dispatch_alert(
                    alert_type="PERSONA_ALERT",
                    domain=domain,
                    detail=(
                        f"{persona['total']} dark-web hit(s). "
                        f"Executives: {ex}. Brand terms: {br}."
                    ),
                    score=scoring.get("score"),
                    email=alert_email,
                    phone=alert_phone,
                )
    except Exception as e:
        log.warning(f"[Phase5F] Persona monitoring error: {e}")
        findings["persona_monitoring"] = {}

    # ── Phase 5G: Supplier / Third-Party Risk Scoring ────────────
    # Only relevant for sectors whose profile includes a supplier section
    # (financial). Skipped for commercial/government/etc. so reports don't
    # carry a banking-style supplier block that doesn't fit the target.
    if "supplier" in sector_profile.get("sections", []):
        log.info("[Phase5G] Assessing supplier / third-party risk...")
        try:
            supplier_risk = assess_suppliers(config)
            findings["supplier_risk"] = supplier_risk
            if supplier_risk.get("high_risk_count", 0) > 0:
                wl = supplier_risk.get("weakest_link", {})
                log.warning(
                    f"[Phase5G] ⚠️ {supplier_risk['high_risk_count']} high-risk "
                    f"vendor(s). Weakest: {wl.get('name')} ({wl.get('risk_score')}/100)"
                )
                # BoG CISD Section 6 compliance hook
                findings["compliance"] = apply_bog_supplier_hook(
                    findings.get("compliance", {}), supplier_risk
                )
        except Exception as e:
            log.warning(f"[Phase5G] Supplier risk error: {e}")
            findings["supplier_risk"] = {}
    else:
        log.info(f"[Phase5G] Supplier risk skipped — not applicable to "
                 f"'{sector}' sector")
        findings["supplier_risk"] = {}

    # Re-assess completeness now that late coverage rows (lookalike, persona) exist,
    # so a check skipped by plan counts like any other not-checked source.
    scoring.update(assess_completeness(findings, config))

    # ── Save JSON dump (after all enrichment) ─────────────────
    # Persisted late so compliance, benchmark, remediation, attack_path
    # and persona_monitoring are all captured for the web dashboard.
    if config["output"].get("json_dump", True):
        os.makedirs(output_dir, exist_ok=True)
        ts        = datetime.now().strftime("%Y%m%d_%H%M%S")
        json_path = os.path.join(output_dir, f"SankofaEye_{domain}_{ts}.json")
        with open(json_path, "w") as jf:
            json.dump({"findings": findings, "scoring": scoring}, jf, indent=2)
        log.info(f"Raw findings saved → {json_path}")

    # ── Generate PDF ──────────────────────────────────────────
    pdf_path = None
    if config["output"].get("pdf_report", True):
        pdf_path = generate_pdf(findings, scoring, config, output_dir)

    # ── Generate Executive One-Pager ──────────────────────────
    # Auto-generated alongside every scan. Single-page plain-English
    # summary for CISO, board, and non-technical decision-makers.
    exec_path = None
    try:
        exec_path = generate_exec_onepager(findings, scoring, config, output_dir)
    except Exception as _e:
        log.warning(f"Executive one-pager skipped: {_e}")

    log.info("=" * 60)
    log.info(f"Scan complete. Risk: {scoring['rating'].upper()} ({scoring['score']}/100)")
    log.info(f"Findings: {scoring['finding_count']}")
    if pdf_path:
        log.info(f"Full report:        {pdf_path}")
    if exec_path:
        log.info(f"Executive summary:  {exec_path}")
    log.info("=" * 60)

    return pdf_path


def main():
    parser = argparse.ArgumentParser(
        description="SankofaEye — AfriWealth Passive Exposure Scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python sankofaeye.py --domain gcb.com.gh
  python sankofaeye.py --domain mtn.com.gh bog.gov.gh --output ./reports
  python sankofaeye.py --domain example.com --config config.yaml
        """
    )
    parser.add_argument(
        "--domain", required=False, nargs="+",
        help="Target domain(s) to scan",
    )
    parser.add_argument(
        "--output", default="output",
        help="Output directory for reports",
    )
    parser.add_argument(
        "--config", default="config.yaml",
        help="Path to config file",
    )
    parser.add_argument(
        "--report-only", dest="report_only", default=None, metavar="JSON_PATH",
        help="Regenerate PDF reports from an existing JSON findings file — no rescan",
    )
    parser.add_argument(
        "--strict-network", dest="strict_network", action="store_true",
        help="Abort (exit 2) if this network cannot resolve DNS TXT records, "
             "instead of warning and continuing with a provisional score",
    )
    args = parser.parse_args()

    if not os.path.exists(args.config):
        print(f"[ERROR] Config file not found: {args.config}")
        sys.exit(1)

    config = load_config(args.config)

    # ── --report-only mode ────────────────────────────────────
    if args.report_only:
        report_only(args.report_only, config, args.output)
        return

    # ── Normal scan mode ──────────────────────────────────────
    if not args.domain:
        print("[ERROR] --domain is required unless --report-only is used")
        sys.exit(1)

    for raw_domain in args.domain:
        valid, domain = validate_domain(raw_domain)
        if not valid:
            print(f"[ERROR] Invalid domain: {raw_domain} — skipping")
            continue
        from utils.scan_audit import log_cli_scan  # audit trail (source "cli")
        if not log_cli_scan(domain):  # blocked list, subdomains included
            print(f"[BLOCKED] {domain} — scanning is not available for this domain; skipping")
            continue
        try:
            run_scan(domain, config, args.output, strict_network=args.strict_network)
        except NetworkPreflightError:
            print("[ABORTED] --strict-network: DNS TXT preflight failed; no scan was run.")
            sys.exit(2)


if __name__ == "__main__":
    main()