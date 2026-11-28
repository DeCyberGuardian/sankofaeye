"""
Rebrand (brand strings from config.yaml) and accuracy fixes:
crt.sh empty/inconsistent results, DMARC/DKIM attack scenarios, attack-path
header severity. No real network.

    venv/bin/python -m pytest tests/test_rebrand_and_accuracy.py
"""

import copy
from unittest import mock

import pytest
import yaml

import modules.history_module as hm
from utils.aggregator import aggregate
from utils.attack_path import build_attack_path
from utils.brand import brand, logo_path
from utils.coverage import lookup
from utils.risk_scorer import score
from tests.test_report_accuracy import _pdf_text

TARGET = "example.com.gh"


# ── helpers ───────────────────────────────────────────────────

class _Resp:
    def __init__(self, status, data=None, text=None):
        self.status_code = status
        self._data = data
        self.headers = {}
        self.text = text if text is not None else ("x" if data is not None else "")

    def json(self):
        if self._data is None:
            raise ValueError("no json")
        return self._data


@pytest.fixture(autouse=True)
def _no_sleep():
    with mock.patch.object(hm.time, "sleep"):
        yield


def _http(handler):
    return mock.patch.object(hm.requests, "get", side_effect=handler)


def _cfg(**brand_over):
    cfg = yaml.safe_load(open("config.yaml"))
    cfg["brand"].update(brand_over)
    return cfg


def _dns(spf_strength="strong", dmarc_present=False, dmarc_policy=None, dkim=False):
    spf = ({"status": "ok", "present": False, "strength": "none"} if spf_strength == "missing"
           else {"status": "ok", "present": True, "strength": spf_strength,
                 "record": "v=spf1 include:_spf.example.net -all"})
    dmarc = {"status": "ok", "present": dmarc_present}
    if dmarc_present:
        dmarc.update({"policy": dmarc_policy, "pct": 100})
    return {"status": "ok", "spf": spf, "dmarc": dmarc,
            "dkim": {"status": "ok", "present": dkim,
                     "found_selectors": ["google"] if dkim else []},
            "mx": {"status": "ok", "records": []}, "ns": {"status": "ok"}, "issues": []}


def _agg(**kw):
    base = dict(subfinder={"status": "ok", "subdomains": [f"www.{TARGET}"]}, harvester={},
                shodan={"status": "skipped"}, hibp={}, vt_urlscan={}, darkweb={},
                hudsonrock={}, dns=_dns(), ssl={}, target=TARGET)
    base.update(kw)
    with mock.patch("utils.aggregator.wa_cross_reference", None):
        return aggregate(**base)


def _finding(s, needle):
    return next(f for f in s["findings"] if needle in f["finding"])


def _reports(tmp_path, cfg, sub):
    from reports.pdf_generator import generate as gen_full
    from reports.executive_onepager import generate as gen_one
    f = _agg()
    s = score(f, {})
    out = tmp_path / sub
    return (_pdf_text(gen_full(copy.deepcopy(f), s, cfg, str(out))),
            _pdf_text(gen_one(copy.deepcopy(f), s, cfg, str(out))))


# ── A7. Rebrand ───────────────────────────────────────────────

def test_config_brand_settings():
    b = brand(yaml.safe_load(open("config.yaml")))
    assert b["name"] == "EITBS Limited" and b["prepared_by"] == "EITBS Limited"
    assert b["tool"] == "SankofaEye"
    assert b["website"] == "" and b["logo"] == ""


def test_reports_have_no_afriwealth_and_follow_brand_name(tmp_path):
    full, one = _reports(tmp_path, _cfg(), "eitbs")
    for text in (full, one):
        low = text.lower()
        assert "afriwealth" not in low
        assert "EITBS Limited" in text
        assert "SankofaEye" in text and "CONFIDENTIAL" in text
        assert "Prepared by" in text
        assert "Need help" not in text
    assert "Page 1" in full

    # Switching brand.name back changes the output
    full2, one2 = _reports(tmp_path, _cfg(name="AfriWealth Cyber Intelligence",
                                          prepared_by="AfriWealth Cyber Intelligence"),
                           "old")
    for text in (full2, one2):
        assert "AfriWealth Cyber Intelligence" in text
        assert "EITBS Limited" not in text


def test_no_logo_drawn_when_logo_empty_or_missing(tmp_path):
    from reportlab.pdfgen.canvas import Canvas
    for logo in ("", "assets/does_not_exist.png"):
        cfg = _cfg(logo=logo)
        assert logo_path(cfg) is None
        with mock.patch.object(Canvas, "drawImage") as draw, \
             mock.patch("reports.pdf_generator.RLImage") as img1, \
             mock.patch("reports.executive_onepager.RLImage") as img2:
            _reports(tmp_path, cfg, f"nologo{len(logo)}")
        assert not draw.called and not img1.called and not img2.called


def test_logo_used_only_when_file_exists(tmp_path):
    p = tmp_path / "logo.png"
    p.write_bytes(b"\x89PNG")
    assert logo_path(_cfg(logo=str(p))) == str(p)


def test_website_line_omitted_when_empty_shown_when_set(tmp_path):
    _full, one = _reports(tmp_path, _cfg(website=""), "noweb")
    assert "http" not in one
    _full, one = _reports(tmp_path, _cfg(website="https://eitbs.example"), "web")
    assert "https://eitbs.example" in one


def test_threat_actor_text_uses_sankofaeye_database():
    import intel.wa_threatdb_module as wa
    # Real DB has no verified-source actors, so the "no actor" sentence is used
    r = wa.cross_reference(TARGET, {"subdomains": {"list": [], "count": 0}})
    assert "the SankofaEye West Africa database" in r["risk_context"]
    assert "AfriWealth" not in r["risk_context"]


def test_dashboard_base_template_uses_brand():
    import os
    from jinja2 import Environment, FileSystemLoader
    env = Environment(loader=FileSystemLoader(os.path.join("sankofaeye_web", "templates")))
    src = env.loader.get_source(env, "base.html")[0]
    assert "afriwealth" not in src.lower()
    assert "{{ brand.name }}" in src


def test_ai_system_prompt_uses_brand():
    import sys, os
    sys.path.insert(0, os.path.join(os.getcwd(), "sankofaeye_web"))
    from routes.intelligence import _system_prompt
    p = _system_prompt()
    assert "AfriWealth" not in p
    assert "EITBS Limited" in p and "SankofaEye" in p


# ── B1. crt.sh ────────────────────────────────────────────────

@pytest.mark.parametrize("resp", [
    _Resp(200, []),                                           # empty list
    _Resp(200, None, text=""),                                # empty body
    _Resp(200, None, text="<html><body>Bad gateway</body></html>"),   # HTML
    _Resp(200, {"unexpected": "object"}),                     # JSON but not a list
])
def test_crtsh_empty_or_invalid_is_failed(resp):
    with _http(lambda url, **kw: resp):
        r = hm.run_crtsh(TARGET)
    assert r["status"] == "error"
    assert r["error"] == "empty or invalid response"
    c = lookup(_agg(crtsh=r)["data_coverage"], "crtsh")
    assert c["state"] == "Failed" and c["reason"] == "empty or invalid response"


def test_crtsh_non_empty_list_still_ok():
    rows = [{"id": 1, "not_before": "2026-01-01T00:00:00", "name_value": f"www.{TARGET}",
             "issuer_name": "C=US, O=Let's Encrypt, CN=R3"}]
    with _http(lambda url, **kw: _Resp(200, rows)):
        r = hm.run_crtsh(TARGET)
    assert r["status"] == "ok" and r["stats"]["certificates"] == 1


def _ssl_cert(host=TARGET, **over):
    c = {"hostname": host, "has_ssl": True, "reachable": True, "error": None,
         "is_expired": False, "is_self_signed": False,
         "issuer": "R10", "issuer_org": "Let's Encrypt"}
    c.update(over)
    return c


def _crt_zero():
    return {"module": "crtsh", "status": "ok", "error": None, "names": [],
            "stats": {"rows": 0, "certificates": 0, "names": 0}}


def test_crtsh_zero_with_public_ca_cert_marked_inconsistent():
    r = hm.reconcile_crtsh_with_ssl(_crt_zero(), {"certificates": [_ssl_cert()]}, TARGET)
    assert r["status"] == "error"
    assert r["error"] == "result inconsistent with observed certificates"
    c = lookup(_agg(crtsh=r)["data_coverage"], "crtsh")
    assert c["state"] == "Failed"
    assert c["reason"] == "result inconsistent with observed certificates"


@pytest.mark.parametrize("cert", [
    _ssl_cert(is_self_signed=True),
    _ssl_cert(is_expired=True),
    _ssl_cert(has_ssl=False),
    _ssl_cert(issuer="", issuer_org=""),
    _ssl_cert(host="other.com"),
    _ssl_cert(host="notexample.com.gh"),
])
def test_crtsh_zero_not_flagged_without_valid_in_scope_cert(cert):
    r = hm.reconcile_crtsh_with_ssl(_crt_zero(), {"certificates": [cert]}, TARGET)
    assert r["status"] == "ok"


def test_crtsh_with_certificates_not_flagged():
    crt = _crt_zero()
    crt["stats"]["certificates"] = 3
    r = hm.reconcile_crtsh_with_ssl(crt, {"certificates": [_ssl_cert()]}, TARGET)
    assert r["status"] == "ok"


# ── B2. Attack scenarios ──────────────────────────────────────

DMARC_STRONG_SPF_TEXT = (
    "Attackers can send mail with a spoofed From: header that recipient servers are "
    "not told to reject. SPF -all blocks direct envelope spoofing, so success depends "
    "on the receiving provider's filtering.")


@pytest.mark.parametrize("dmarc", [dict(dmarc_present=False),
                                   dict(dmarc_present=True, dmarc_policy="none")])
def test_dmarc_scenario_moderated_with_spf_all(dmarc):
    s = score(_agg(dns=_dns("strong", **dmarc)), {})
    sc = _finding(s, "DMARC")["attack_scenario"]
    assert sc["scenario"] == DMARC_STRONG_SPF_TEXT
    assert sc["likelihood"].startswith("MEDIUM-HIGH")
    assert "five-minute" not in sc["scenario"] and "zero technical" not in sc["scenario"]


@pytest.mark.parametrize("spf", ["missing", "weak"])
def test_dmarc_scenario_strong_when_spf_missing_or_weak(spf):
    s = score(_agg(dns=_dns(spf)), {})
    sc = _finding(s, "DMARC")["attack_scenario"]
    assert "zero technical barrier" in sc["scenario"]
    assert sc["likelihood"].startswith("CRITICAL")


def test_dkim_scenario_wording():
    s = score(_agg(dns=_dns("strong", dmarc_present=True, dmarc_policy="reject")), {})
    sc = _finding(s, "DKIM")["attack_scenario"]
    assert sc["scenario"] == (
        "Without verifiable DKIM signatures, receiving servers have less evidence that "
        "mail genuinely comes from your domain, and DMARC alignment cannot rely on DKIM.")
    assert sc["impact"] == (
        "Weaker email authentication; legitimate mail may be filtered and spoofed mail "
        "is harder to reject once DMARC is introduced.")
    assert sc["likelihood"] == "MEDIUM"
    blob = " ".join(sc.values()).lower()
    assert "in transit" not in blob and "prerequisite" not in blob


def test_onepager_email_lines_match_scenarios():
    from reports.executive_onepager import _plain_english
    s = score(_agg(dns=_dns("strong", dmarc_present=True, dmarc_policy="none")), {})
    f = _finding(s, "DMARC")
    line = _plain_english(f["finding"], f["detail"], f["attack_scenario"]["likelihood"])
    assert "Anyone on the internet" not in line and "SPF" in line

    s = score(_agg(dns=_dns("missing")), {})
    f = _finding(s, "DMARC")
    line = _plain_english(f["finding"], f["detail"], f["attack_scenario"]["likelihood"])
    assert "Anyone on the internet" in line

    f = _finding(s, "DKIM")
    line = _plain_english(f["finding"], f["detail"], f["attack_scenario"]["likelihood"])
    assert "less evidence" in line and "cannot be verified" not in line


# ── B3. Attack path header ────────────────────────────────────

def _path_findings():
    # Recon (medium: >20 subdomains) + Credential Access (critical: infostealer)
    return {"target": TARGET,
            "subdomains": {"count": 30},
            "infostealer_exposure": {"total_employees": 2}}


def test_attack_path_low_rating_has_no_severity_adjective():
    ap = build_attack_path(_path_findings(),
                           {"rating": "low", "findings": [{"severity": "low"}]})
    assert ap["summary"].startswith("A path spanning")
    assert "-severity" not in ap["summary"]


def test_attack_path_never_exceeds_highest_scored_finding():
    ap = build_attack_path(_path_findings(),
                           {"rating": "medium",
                            "findings": [{"severity": "medium"}, {"severity": "low"}]})
    assert any(s["severity"] == "critical" for s in ap["stages"])
    assert ap["summary"].startswith("A MEDIUM-severity attack path spanning")


def test_attack_path_keeps_severity_when_findings_support_it():
    ap = build_attack_path(_path_findings(),
                           {"rating": "critical", "findings": [{"severity": "critical"}]})
    assert ap["summary"].startswith("A CRITICAL-severity attack path")
