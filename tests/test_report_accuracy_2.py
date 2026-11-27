"""
Report-accuracy tests, part 2: mail finding gated on MX provider, exposed
host counting, and threat-actor sourcing/relevance. No real network.

    venv/bin/python -m pytest tests/test_report_accuracy_2.py
"""

import copy
import json
from unittest import mock

import pytest
import yaml

import intel.wa_threatdb_module as wa
from modules.network_module import exposed_host_stats
from utils.aggregator import aggregate
from utils.risk_scorer import score
from utils.text import truncate_words
from test_report_accuracy import _pdf_text

SUBS = ["webmail.example.gh", "mail.example.gh", "imap.example.gh", "www.example.gh"]


def _findings(mx, hosts=None, subs=SUBS, dmarc=None):
    with mock.patch("utils.aggregator.wa_cross_reference", None):
        f = aggregate(
            subfinder={"status": "ok", "subdomains": subs}, harvester={},
            shodan={"status": "ok", "hosts": hosts or [], "open_ports":
                    sorted({h["port"] for h in hosts or []}), "cves": []},
            hibp={}, vt_urlscan={}, darkweb={}, hudsonrock={},
            dns={"status": "ok", "mx": mx,
                 "dmarc": dmarc or {"present": True, "policy": "reject", "pct": 100}},
            ssl={}, target="example.gh")
    return f


M365 = {"records": ["0 example-gh.mail.protection.outlook.com."],
        "provider": "Microsoft 365", "self_hosted": False, "hosted_provider": True}
SELF = {"records": ["10 mail.example.gh."], "provider": "Self-hosted / Unknown",
        "self_hosted": True, "hosted_provider": False}
GATEWAY = {"records": ["10 eu-smtp-inbound-1.mimecast.com."], "provider": "Mimecast",
           "hosted_provider": False, "gateway": True}


# ── 1. Mail finding ────────────────────────────────────────────

def test_hosted_mx_gives_unscored_note():
    hosted = score(_findings(M365), {})
    selfh  = score(_findings(SELF), {})
    titles = [f["finding"] for f in hosted["findings"]]
    assert not any("mail infrastructure" in t.lower() for t in titles)
    assert any("MX is Microsoft 365" in n["detail"] for n in hosted["notes"])
    assert all("attack_scenario" not in n for n in hosted["notes"])
    assert hosted["score"] < selfh["score"]


def test_self_hosted_mx_raises_scored_finding():
    s = score(_findings(SELF), {})
    f = next(f for f in s["findings"] if f["finding"] == "Self-hosted mail infrastructure exposed")
    assert f["attack_scenario"]["scenario"]
    assert not s["notes"]


def test_gateway_mx_uses_gateway_title():
    s = score(_findings(GATEWAY), {})
    titles = [f["finding"] for f in s["findings"]]
    assert "Mail infrastructure may be self-hosted behind a filtering gateway" in titles
    assert "Self-hosted mail infrastructure exposed" not in titles


def test_zoho_and_old_json_hosted_detection():
    from modules.dns_module import is_hosted_mail
    assert is_hosted_mail({"provider": "Zoho Mail"})          # old JSON: no flag
    assert is_hosted_mail({"provider": "Google Workspace"})
    assert not is_hosted_mail({"provider": "Mimecast"})
    with mock.patch("modules.dns_module.lookup", return_value=("found", ["10 mx.zoho.eu."])):
        from modules.dns_module import check_mx
        mx = check_mx("example.gh")
    assert mx["provider"] == "Zoho Mail" and mx["hosted_provider"] is True


def test_dkim_wording():
    f = _findings(M365)
    f["dns_security"]["dkim"] = {"present": False, "found_selectors": []}
    titles = [x["finding"] for x in score(f, {})["findings"]]
    assert "DKIM not detected on common selectors" in titles
    assert not any("DKIM not configured" in t for t in titles)


# ── 2. Exposed hosts ───────────────────────────────────────────

def test_web_ports_only_is_zero_hosts():
    hosts = [{"ip": "1.1.1.1", "port": 80}, {"ip": "1.1.1.1", "port": 443},
             {"ip": "2.2.2.2", "port": 443}]
    assert exposed_host_stats({"hosts": hosts}) == (0, 0)


def test_unique_ips_not_ip_port_pairs():
    hosts = [{"ip": "1.1.1.1", "port": 22}, {"ip": "1.1.1.1", "port": 3389},
             {"ip": "2.2.2.2", "port": 22}, {"ip": "2.2.2.2", "port": 443},
             {"ip": "2.2.2.2", "port": 22}]
    assert exposed_host_stats({"hosts": hosts}) == (2, 3)
    f = _findings(M365, hosts=hosts)
    assert f["exposed_services"]["total_hosts"] == 2
    assert f["exposed_services"]["total_services"] == 3


def test_pdf_and_onepager_use_unique_ip_count(tmp_path):
    from reports.pdf_generator import generate
    from reports.executive_onepager import generate as gen_one
    hosts = [{"ip": "1.1.1.1", "port": 80}, {"ip": "1.1.1.1", "port": 443},
             {"ip": "3.3.3.3", "port": 22}, {"ip": "3.3.3.3", "port": 21}]
    f = _findings(M365, hosts=hosts)
    f["exposed_services"]["total_hosts"] = 4      # simulate old JSON ip:port count
    s = score(f, {})
    cfg = yaml.safe_load(open("config.yaml"))
    text = _pdf_text(generate(f, s, cfg, str(tmp_path)))
    assert "1 internet-facing host(s) with non-web services exposed" in text
    assert "Mail-related subdomains present" in text
    one = _pdf_text(gen_one(f, s, cfg, str(tmp_path)))
    assert "Exposed Hosts (non-web)" in one


# ── 4. Threat actors ───────────────────────────────────────────

def _db(**overrides):
    actor = {
        "id": "TA-T-1", "name": "Test eBanking Crew", "motivation": "Financial",
        "sophistication": "advanced", "primary_ttps": ["T1566"],
        "target_sectors": ["Banking"], "target_countries": ["Ghana"],
        "ghana_relevance": "CRITICAL", "ghana_notes": "Targets e-banking portals.",
        "indicators": {}, "relevance_signals": ["swift_ebanking_subdomain"],
        "source_url": "https://example.org/report", "source_date": "2025-03-01",
        "confidence": "medium", "source_verified": True,
    }
    actor.update(overrides)
    return {"threat_actors": [actor], "incident_history": [],
            "ioc_patterns": {"domain_patterns": []}}


def _xref(db, subs):
    f = {"subdomains": {"list": subs, "count": len(subs)}}
    with mock.patch.object(wa, "_load_db", return_value=db):
        return wa.cross_reference("bank.example.gh", f, sector_key="financial")


@pytest.mark.parametrize("override,reason", [
    ({"source_date": ""}, "missing source_date"),
    ({"source_url": ""}, "missing source_url"),
    ({"source_verified": False}, "unverified"),
])
def test_actor_without_verified_source_is_omitted(override, reason):
    with mock.patch.object(wa.log, "info") as log_info:
        res = _xref(_db(**override), ["ebanking.bank.example.gh"])
    assert res["relevant_actors"] == []
    assert res["omitted_actors"] == [{"id": "TA-T-1", "name": "Test eBanking Crew",
                                      "reason": reason}]
    assert any("Omitted 1 actor" in c.args[0] and reason in c.args[0]
               for c in log_info.call_args_list)


def test_actor_needs_finding_evidence_not_just_sector():
    assert _xref(_db(), ["www.bank.example.gh"])["relevant_actors"] == []
    res = _xref(_db(), ["ebanking.bank.example.gh"])
    card = res["relevant_actors"][0]
    assert "ebanking.bank.example.gh" in card["evidence"][0]
    assert card["source_date"] == "2025-03-01"


def test_unsourced_actor_absent_from_pdf_sourced_shown(tmp_path):
    from reports.pdf_generator import generate
    cfg = yaml.safe_load(open("config.yaml"))
    f = _findings(M365, subs=["ebanking.bank.example.gh"])
    f["wa_intel"] = _xref(_db(source_verified=False), ["ebanking.bank.example.gh"])
    f["wa_intel"]["relevant_incidents"] = [{"id": "x"}]   # keep section rendered
    text = _pdf_text(generate(f, score(f, {}), cfg, str(tmp_path / "a")))
    assert "Test eBanking Crew" not in text

    f["wa_intel"] = _xref(_db(), ["ebanking.bank.example.gh"])
    text = _pdf_text(generate(f, score(f, {}), cfg, str(tmp_path / "b")))
    assert "Test eBanking Crew" in text and "2025-03-01" in text and "example.org" in text


def test_real_db_has_fields_and_no_brand_domains():
    db = json.load(open("intel/wa_threatdb.json"))
    for a in db["threat_actors"]:
        for k in ("source_url", "source_date", "confidence", "source_verified"):
            assert k in a
        assert a["source_verified"] is False and a["source_date"] == ""
    blob = json.dumps(db["threat_actors"])
    for dom in ("gcb-bank-gh.com", "ecobank-gh-login.com", "mtn-momo-gh.net"):
        assert dom not in blob
    assert "<bank>-<country>-login.<tld>" in blob


# ── 5. Truncation ──────────────────────────────────────────────

@pytest.mark.parametrize("limit", [20, 37, 60, 90, 130])
def test_truncate_never_mid_word(limit):
    text = ("Immediately restrict RDP behind VPN or Zero Trust gateway. Enable NLA "
            "and MFA. Implement account lockout after 3 failed attempts.")
    out = truncate_words(text, limit)
    assert len(out) <= limit + 1 and out.strip("…")
    words = set(text.replace(".", " ").split())
    for w in out.rstrip("…").replace(".", " ").split():
        assert w in words
