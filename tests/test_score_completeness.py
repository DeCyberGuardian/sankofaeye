"""
Score completeness: a scan whose core checks failed is "provisional" and
never prints reassurance text. No real network.

    venv/bin/python -m pytest tests/test_score_completeness.py
"""

import copy
import json
from unittest import mock

import yaml

from utils.aggregator import aggregate
from utils.completeness import assess, from_json_file, provisional_line
from utils.risk_scorer import score
from tests.test_report_accuracy import _pdf_text

TARGET = "example.com.gh"
REASSURANCE = ("maintains reasonable controls", "low overall exposure")
INCOMPLETE = "re-run the scan before relying on this score"


def _cfg():
    return yaml.safe_load(open("config.yaml"))


def _dns_ok():
    return {"status": "ok",
            "spf": {"status": "ok", "present": True, "strength": "strong",
                    "record": "v=spf1 include:_spf.example.net -all"},
            "dmarc": {"status": "ok", "present": True, "policy": "reject", "pct": 100},
            "dkim": {"status": "ok", "present": True, "found_selectors": ["google"]},
            "mx": {"status": "ok", "records": []}, "ns": {"status": "ok"}, "issues": []}


def _ssl_ok():
    return {"module": "ssl", "status": "ok", "certificates": [], "expired": [],
            "expiring_soon": [], "expiring_autorenew": [], "self_signed": [],
            "weak_protocol": [], "unreachable_https": [], "total_checked": 1,
            "total_issues": 0}


def _network_ok():
    return {"module": "network", "status": "ok", "records": [],
            "stats": {"public_ips": 1, "internetdb_ok": 1, "internetdb_errors": 0,
                      "ripe_errors": 0}}


def _run(**over):
    mods = dict(subfinder={"status": "ok", "subdomains": [f"www.{TARGET}"]},
                harvester={}, shodan={"status": "skipped"}, hibp={}, vt_urlscan={},
                darkweb={}, hudsonrock={}, dns=_dns_ok(), ssl=_ssl_ok(),
                network=_network_ok(), target=TARGET)
    mods.update(over)
    with mock.patch("utils.aggregator.wa_cross_reference", None):
        f = aggregate(**mods)
    s = score(f, {})
    s.update(assess(f, _cfg()))          # same call as sankofaeye.run_scan
    return f, s


def _texts(tmp_path, f, s, sub):
    from reports.pdf_generator import generate as gen_full
    from reports.executive_onepager import generate as gen_one
    out = str(tmp_path / sub)
    return (_pdf_text(gen_full(copy.deepcopy(f), s, _cfg(), out)),
            _pdf_text(gen_one(copy.deepcopy(f), s, _cfg(), out)))


DNS_FAIL = {"status": "error", "error": "DNS lookup failed (resolver unreachable)"}


def test_core_checks_in_config():
    assert _cfg()["core_checks"] == ["dns_spf", "dns_dmarc", "dns_dkim", "ssl",
                                     "subdomains", "network"]


def test_dns_failure_is_provisional_without_reassurance(tmp_path):
    f, s = _run(dns=DNS_FAIL)
    assert s["provisional"] is True
    assert s["core_checks_failed"] == ["DNS SPF", "DNS DMARC", "DNS DKIM"]
    assert s["rating"] == "low"            # a low score that used to be "reassuring"

    full, one = _texts(tmp_path, f, s, "dnsfail")
    for text in (full, one):
        low = text.lower()
        for phrase in REASSURANCE:
            assert phrase not in low, phrase
        assert INCOMPLETE in text
        assert f"{s['score']}/100 (provisional)" in text
        assert "Provisional: 3 core checks could not be completed" in text
        assert "Provisional" in text
    assert provisional_line(s) == (
        "Provisional: 3 core checks could not be completed (DNS SPF, DNS DMARC, "
        "DNS DKIM). The score may rise when they are re-run.")


def test_full_successful_run_is_not_provisional(tmp_path):
    f, s = _run()
    assert s["provisional"] is False and s["core_checks_failed"] == []

    full, one = _texts(tmp_path, f, s, "ok")
    for text in (full, one):
        assert "(provisional)" not in text and "Provisional" not in text
        assert INCOMPLETE not in text
    assert "low overall exposure" in one     # reassurance allowed on a complete scan


def test_exec_summary_remediation_line_only_with_critical_or_high(tmp_path):
    f, s = _run()
    assert not any(x["severity"] in ("critical", "high") for x in s["findings"])
    full, _one = _texts(tmp_path, f, s, "nohigh")
    assert "No Critical or High findings were identified in the checks" in full
    assert "Immediate remediation is recommended" not in full

    # SPF missing → high finding → the remediation sentence appears
    dns = _dns_ok()
    dns["spf"] = {"status": "ok", "present": False, "strength": "none"}
    f, s = _run(dns=dns)
    full, _one = _texts(tmp_path, f, s, "high")
    assert "Immediate remediation is recommended for all Critical and High" in full
    assert "No Critical or High findings" not in full


def test_other_core_checks_mark_provisional():
    _f, s = _run(ssl={"status": "error", "error": "timed out"})
    assert s["core_checks_failed"] == ["SSL/TLS certificates"]
    _f, s = _run(subfinder={"status": "skipped", "error": "binary not found"})
    assert s["core_checks_failed"] == ["subdomain enumeration"]
    net = _network_ok()
    net["stats"]["internetdb_errors"] = 1          # every InternetDB lookup failed
    _f, s = _run(network=net)
    assert s["core_checks_failed"] == ["network/InternetDB"]


def test_core_checks_configurable():
    f, _s = _run(dns=DNS_FAIL)
    assert assess(f, {"core_checks": ["ssl"]})["provisional"] is False


def _job(db, models, user, path, score_=6):
    job = models.ScanJob(user_id=user.id, domain=TARGET, status="complete",
                         risk_score=score_, risk_rating="low", json_path=str(path))
    db.session.add(job)
    db.session.commit()
    return job


def test_dashboard_shows_provisional_next_to_score(tmp_path, db, models, make_user,
                                                    client_for):
    user = make_user("prov@test.local")
    prov = tmp_path / "prov.json"
    prov.write_text(json.dumps({"scoring": {"score": 6, "rating": "low",
                                            "provisional": True,
                                            "core_checks_failed": ["DNS SPF"]}}))
    job = _job(db, models, user, prov)
    c = client_for(user)
    for url in ("/dashboard", "/reports", f"/scan/status/{job.id}"):
        r = c.get(url)
        assert r.status_code == 200, url
        body = r.get_data(as_text=True)
        if "/status/" in url:
            assert r.get_json()["provisional"] is True
        else:
            assert "6/100 LOW" in body and ">Provisional</span>" in body


def test_dashboard_no_provisional_for_complete_scan(tmp_path, db, models, make_user,
                                                     client_for):
    user = make_user("full@test.local")
    full = tmp_path / "full.json"
    full.write_text(json.dumps({"scoring": {"score": 6, "rating": "low",
                                            "provisional": False,
                                            "core_checks_failed": []}}))
    _job(db, models, user, full)
    body = client_for(user).get("/dashboard").get_data(as_text=True)
    assert "6/100 LOW" in body and ">Provisional</span>" not in body


def test_json_carries_flags_and_dashboard_reader(tmp_path):
    f, s = _run(dns=DNS_FAIL)
    p = tmp_path / "scan.json"
    p.write_text(json.dumps({"findings": f, "scoring": s}))
    data = json.loads(p.read_text())
    assert data["scoring"]["provisional"] is True
    assert data["scoring"]["core_checks_failed"] == ["DNS SPF", "DNS DMARC", "DNS DKIM"]
    assert from_json_file(str(p))["provisional"] is True
    assert from_json_file(str(tmp_path / "missing.json"))["provisional"] is False
