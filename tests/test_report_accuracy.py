"""
Report-accuracy tests: SSL protocol/expiry handling, source-unavailable
coverage in the PDF, and persona domain scoping. No real network.

    venv/bin/python -m pytest tests/test_report_accuracy.py
"""

import base64
import re
import zlib
from unittest import mock

import pytest
import yaml

import modules.ssl_module as ssl_mod
import modules.hibp_module as hibp_mod
import monitoring.persona_monitor as pm
from utils.aggregator import aggregate
from utils.coverage import build_coverage, lookup
from utils.risk_scorer import score


# ── 1. SSL ──────────────────────────────────────────────────────

@pytest.mark.parametrize("proto", ["TLSv1.3", "TLSv1.2"])
def test_modern_tls_not_weak(proto):
    assert ssl_mod.is_weak_protocol(proto) is False


@pytest.mark.parametrize("proto", ["TLSv1", "TLSv1.1", "SSLv3"])
def test_legacy_tls_weak(proto):
    assert ssl_mod.is_weak_protocol(proto) is True


def _cert(host, days, org="", proto="TLSv1.3"):
    return {"hostname": host, "reachable": True, "has_ssl": True,
            "issuer": "R10" if org else "Other CA", "issuer_org": org,
            "days_remaining": days, "expiry_date": "2026-12-20",
            "is_expired": days < 0, "is_self_signed": False,
            "protocol": proto, "weak_protocol": ssl_mod.is_weak_protocol(proto),
            "issues": []}


def test_ssl_run_lets_encrypt_window_and_protocols():
    certs = {
        "a.example.gh": _cert("a.example.gh", 20, "Let's Encrypt"),            # info
        "b.example.gh": _cert("b.example.gh", 10, "Let's Encrypt"),            # scored
        "c.example.gh": _cert("c.example.gh", 20, "DigiCert Inc"),             # scored
        "example.gh":   _cert("example.gh", 200, proto="TLSv1.2"),             # fine
    }
    with mock.patch.object(ssl_mod, "get_certificate",
                           side_effect=lambda h, *a, **k: certs[h]):
        res = ssl_mod.run("example.gh", subdomains=["a.example.gh", "b.example.gh",
                                                    "c.example.gh"])
    soon = sorted(e["hostname"] for e in res["expiring_soon"])
    assert soon == ["b.example.gh", "c.example.gh"]
    assert [e["hostname"] for e in res["expiring_autorenew"]] == ["a.example.gh"]
    assert res["weak_protocol"] == []
    assert res["total_issues"] == 2


# ── 2. Source-unavailable coverage ──────────────────────────────

def _pdf_text(path) -> str:
    raw = open(path, "rb").read()
    out = b""
    for m in re.finditer(rb"stream\r?\n(.*?)endstream", raw, re.S):
        s = m.group(1).strip()
        try:
            s = base64.a85decode(s, adobe=True)
        except Exception:
            pass
        try:
            out += zlib.decompress(s)
        except Exception:
            pass
    # join the text-show operators so wrapped lines read as one string
    parts = re.findall(rb"\(((?:\\.|[^\\)])*)\) Tj", out)
    text = " ".join(t.decode("latin-1") for t in parts)
    return re.sub(r"\\([()\\])", r"\1", text)


def _findings_with_failures():
    secret_err = "HTTPSConnectionPool(host='x', url=/api?key=SECRET123) Max retries"
    hibp = {"status": "error", "error": secret_err, "breached_accounts": []}
    censys = {"status": "error", "error": "Censys HTTP 500: <html>boom</html>",
              "hosts": [], "open_ports": [], "high_risk_ports": [], "cves": []}
    dns = {"status": "ok", "issues": []}
    with mock.patch("utils.aggregator.wa_cross_reference", None):
        return aggregate(subfinder={"status": "ok", "subdomains": ["www.example.gh"]},
                         harvester={"status": "skipped",
                                    "error": "theHarvester not found. Install: pip install theHarvester"},
                         shodan=censys, hibp=hibp, vt_urlscan={},
                         darkweb={"status": "ok"}, hudsonrock={}, dns=dns,
                         ssl={"status": "ok"}, target="example.gh")


def test_coverage_lists_failed_sources_with_safe_reasons():
    f = _findings_with_failures()
    cov = f["data_coverage"]
    assert lookup(cov, "hibp")["state"] == "Failed"
    assert lookup(cov, "censys")["state"] == "Failed"
    assert lookup(cov, "censys")["reason"] == "HTTP 500"
    assert lookup(cov, "harvester") == {"key": "harvester", "label": "theHarvester",
                                         "state": "Skipped", "reason": "tool not installed"}
    assert lookup(cov, "darkweb")["state"] == "OK"
    for c in cov:   # fixed vocabulary only — never raw error text
        assert "SECRET" not in c["reason"] and "://" not in c["reason"]
        assert "<" not in c["reason"] and "Pool" not in c["reason"]


def test_pdf_shows_not_checked_and_coverage_box(tmp_path):
    from reports.pdf_generator import generate
    from reports.executive_onepager import generate as gen_onepager
    f = _findings_with_failures()
    s = score(f, {})
    cfg = yaml.safe_load(open("config.yaml"))
    text = _pdf_text(generate(f, s, cfg, str(tmp_path)))

    assert "Data coverage" in text
    assert "Not checked: Have I Been Pwned unavailable" in text
    assert "Not checked: Censys unavailable (HTTP 500)" in text
    assert "SECRET123" not in text and "HTTPSConnectionPool" not in text
    assert "boom" not in text
    assert "n/a breached account" in text
    assert "n/a" in text

    one = _pdf_text(gen_onepager(f, s, cfg, str(tmp_path)))
    assert "n/a" in one and "SECRET123" not in one


def test_hibp_all_lookups_failed_is_error(monkeypatch):
    monkeypatch.setenv("HIBP_API_KEY", "test-key")
    monkeypatch.setattr(hibp_mod.time, "sleep", lambda *_: None)
    import requests
    with mock.patch.object(hibp_mod.requests, "get",
                           side_effect=requests.ConnectionError("down")):
        res = hibp_mod.run("example.gh", emails=["a@example.gh", "b@example.gh"])
    assert res["status"] == "error"
    assert lookup(build_coverage({"hibp": res}), "hibp")["state"] == "Failed"


def test_darkweb_http_error_is_error():
    import modules.darkweb_module as dw
    with mock.patch.object(dw.requests, "get", return_value=mock.Mock(status_code=503)):
        res = dw.run("example.gh")
    assert res["status"] == "error"


# ── 3. Persona scoping ─────────────────────────────────────────

_PCFG = {"personas": {
    "executives": [{"name": "Ama Owner", "domain": "owner.gh"},
                   {"name": "No Domain Person"}],
    "brand_terms": [{"term": "ownerbrand", "domain": "owner.gh"}, "unscoped"],
}}


def test_persona_other_domain_skipped():
    with mock.patch.object(pm, "_ahmia_query") as q:
        res = pm.monitor_personas(_PCFG, target="scholarships.gov.gh")
    q.assert_not_called()
    assert res["status"] == "skipped" and res["total"] == 0


def test_persona_matching_domain_only():
    with mock.patch.object(pm, "_ahmia_query", return_value=[]) as q, \
         mock.patch.object(pm.time, "sleep"):
        res = pm.monitor_personas(_PCFG, target="www.Owner.gh")
    queries = " ".join(c.args[0] for c in q.call_args_list)
    assert "Ama Owner" in queries and "ownerbrand" in queries
    assert "No Domain Person" not in queries and "unscoped" not in queries
    assert res["target"] == "owner.gh"


def test_pdf_drops_persona_from_other_domain(tmp_path):
    from reports.pdf_generator import generate
    f = _findings_with_failures()
    f["persona_monitoring"] = {"target": "other.gh", "total": 1,
                               "executives_found": ["Leaky Name"], "brand_hits": [],
                               "hits": [{"subject": "Leaky Name", "type": "executive",
                                         "source": "x", "snippet": "y", "severity": "critical"}]}
    text = _pdf_text(generate(f, score(f, {}), yaml.safe_load(open("config.yaml")),
                              str(tmp_path)))
    assert "Leaky Name" not in text
