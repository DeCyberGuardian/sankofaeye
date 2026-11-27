"""
Tests for modules/threatintel_module.py — all HTTP is mocked; API keys are
set via monkeypatch only.

    venv/bin/python -m pytest tests/test_threatintel_module.py
"""

from unittest import mock

import pytest
import yaml

import modules.threatintel_module as ti
from utils.aggregator import aggregate
from utils.coverage import lookup, coverage_note
from utils.risk_scorer import score
from tests.test_report_accuracy import _pdf_text

T = "example.com.gh"
LEAK_FIELDS = {
    "description": "LEAKED-DESCRIPTION-TEXT payroll of 500 staff",
    "infostealer": {"employees": 12, "users": "LEAKED-INFOSTEALER"},
    "claim_url": "http://leakxyzabc.onion/LEAKED-CLAIM",
    "data_size": "LEAKED-SIZE-300GB",
    "screenshot": "https://images.example/LEAKED-SCREENSHOT.png",
    "press": ["https://news.example/LEAKED-PRESS"],
    "ransom": "LEAKED-RANSOM-5BTC",
}


class _Resp:
    def __init__(self, status, data=None):
        self.status_code = status
        self._data = data

    def json(self):
        if self._data is None:
            raise ValueError("no json")
        return self._data


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    for k in ("OTX_API_KEY", "ABUSECH_AUTH_KEY", "RANSOMWARE_LIVE_API_KEY"):
        monkeypatch.delenv(k, raising=False)
    with mock.patch.object(ti.time, "sleep"):
        yield


def _http(handler):
    return mock.patch.object(ti.requests, "request", side_effect=handler)


def _agg(**kw):
    base = dict(subfinder={"status": "ok", "subdomains": []}, harvester={},
                shodan={"status": "skipped"}, hibp={}, vt_urlscan={}, darkweb={},
                hudsonrock={}, dns={}, ssl={}, target=kw.pop("target", T))
    base.update(kw)
    with mock.patch("utils.aggregator.wa_cross_reference", None):
        return aggregate(**base)


def _cfg():
    return yaml.safe_load(open("config.yaml"))


# ── OTX ───────────────────────────────────────────────────────

def _otx_handler(method, url, **kw):
    assert kw["allow_redirects"] is False
    if url.endswith("/general"):
        return _Resp(200, {"pulse_info": {"count": 3, "pulses": [
            {"name": "Phishing kit roundup", "tags": ["phishing", "ghana"],
             "created": "2026-01-02T00:00:00", "modified": "2026-02-03T00:00:00",
             "description": "should not be stored"}]}})
    if url.endswith("/passive_dns"):
        return _Resp(200, {"passive_dns": [{"address": "1.2.3.4"}, {"address": "5.6.7.8"}]})
    return _Resp(200, {"url_list": [{"url": "https://example.com.gh/"}], "has_next": False})


def test_otx_pulse_only_gives_no_score():
    with _http(_otx_handler):
        otx = ti.run_otx(T)
    assert otx["status"] == "ok" and otx["pulse_count"] == 3
    assert otx["passive_dns_count"] == 2 and otx["url_count"] == 1
    assert "description" not in otx["pulses"][0]
    base = score(_agg(), {})
    s = score(_agg(otx=otx), {})
    assert s["score"] == base["score"]
    assert len(s["findings"]) == len(base["findings"])
    note = next(n for n in s["notes"] if n["finding"] == "Threat-intelligence mentions")
    assert "3 AlienVault OTX pulse(s)" in note["detail"] and "not scored" in note["detail"]


def test_otx_without_key_when_required_is_not_checked():
    with _http(lambda m, u, **kw: _Resp(403)):
        otx = ti.run_otx(T)
    assert otx["status"] == "no_key"
    c = lookup(_agg(otx=otx)["data_coverage"], "otx")
    assert coverage_note(c) == "Not checked: key not configured"


# ── URLhaus / ThreatFox ───────────────────────────────────────

def _urlhaus(status_by_url):
    def handler(method, url, **kw):
        assert method == "POST" and url == ti.URLHAUS_URL
        assert kw["headers"]["Auth-Key"] == "test-key"
        assert kw["allow_redirects"] is False
        host = kw["data"]["host"]
        urls = [{"url": u, "url_status": st, "date_added": "2026-10-01 10:00:00 UTC",
                 "threat": "malware_download", "tags": ["exe"]}
                for u, st in status_by_url.items() if ti._host_of(u) == host]
        return _Resp(200, {"query_status": "ok" if urls else "no_results", "urls": urls})
    return handler


def test_urlhaus_online_gives_high(monkeypatch):
    monkeypatch.setenv("ABUSECH_AUTH_KEY", "test-key")
    with _http(_urlhaus({"http://cdn.example.com.gh/x/payload.exe?id=99": "online",
                         "http://evil.com/a.exe": "online"})):
        uh = ti.run_urlhaus(T, hosts=["cdn.example.com.gh", "evil.com"])
    assert "evil.com" not in uh["hosts_checked"]               # out of scope not queried
    assert [o["url_host"] for o in uh["online"]] == ["cdn.example.com.gh"]
    assert uh["online"][0]["url_path"] == "/x/payload.exe?id="  # query value stripped
    s = score(_agg(urlhaus=uh), {})
    f = next(x for x in s["findings"] if x["finding"] == "Malware currently hosted on your infrastructure")
    assert f["severity"] == "high" and "2026-10-01" in f["detail"]


def test_urlhaus_offline_is_informational_with_dates(monkeypatch):
    monkeypatch.setenv("ABUSECH_AUTH_KEY", "test-key")
    with _http(_urlhaus({"http://example.com.gh/old.exe": "offline"})):
        uh = ti.run_urlhaus(T)
    assert uh["online"] == [] and len(uh["historical"]) == 1
    base = score(_agg(), {})
    s = score(_agg(urlhaus=uh), {})
    assert s["score"] == base["score"]
    assert not any("Malware currently hosted" in x["finding"] for x in s["findings"])
    note = next(n for n in s["notes"] if n["finding"] == "Threat-intelligence mentions")
    assert "1 offline/historical URLhaus listing(s) (added 2026-10-01" in note["detail"]


def test_urlhaus_host_cap(monkeypatch):
    monkeypatch.setenv("ABUSECH_AUTH_KEY", "test-key")
    subs = [f"h{i}.example.com.gh" for i in range(20)]
    with _http(_urlhaus({})) as req:
        uh = ti.run_urlhaus(T, hosts=subs, max_hosts=10)
    assert req.call_count == 10 and uh["hosts_checked"][:2] == [T, f"www.{T}"]


def test_missing_abusech_key_not_checked():
    with _http(mock.Mock(side_effect=AssertionError("no HTTP without a key"))):
        uh = ti.run_urlhaus(T, hosts=["a.example.com.gh"])
        tf = ti.run_threatfox(T)
    assert uh["status"] == tf["status"] == "no_key"
    cov = _agg(urlhaus=uh, threatfox=tf)["data_coverage"]
    for key in ("urlhaus", "threatfox"):
        c = lookup(cov, key)
        assert c["state"] == "Skipped"
        assert coverage_note(c) == "Not checked: key not configured"


def test_threatfox_in_scope_only_informational(monkeypatch):
    monkeypatch.setenv("ABUSECH_AUTH_KEY", "test-key")

    def handler(method, url, **kw):
        assert kw["json"] == {"query": "search_ioc", "search_term": T}
        return _Resp(200, {"query_status": "ok", "data": [
            {"ioc": "c2.example.com.gh:443", "ioc_type": "domain", "threat_type": "botnet_cc",
             "malware_printable": "AsyncRAT", "first_seen": "2026-09-01 00:00:00 UTC",
             "last_seen": "2026-09-05 00:00:00 UTC", "confidence_level": 75},
            {"ioc": "notexample.com.gh", "ioc_type": "domain"}]})
    with _http(handler):
        tf = ti.run_threatfox(T)
    assert [i["ioc_host"] for i in tf["iocs"]] == ["c2.example.com.gh"]
    base = score(_agg(), {})
    assert score(_agg(threatfox=tf), {})["score"] == base["score"]


# ── ransomware.live ───────────────────────────────────────────

def test_ransomware_disabled_by_default_coverage_note():
    cfg = _cfg()
    assert cfg["modules"]["ransomware_live"] is False
    f = _agg(ransomware={"module": "ransomware", "status": "disabled_licence"})
    c = lookup(f["data_coverage"], "ransomware")
    assert c["state"] == "Skipped"
    assert coverage_note(c) == "Not checked: disabled (licence approval pending)"


def _rw(rows):
    def handler(method, url, **kw):
        assert method == "GET" and url.startswith("https://api-pro.ransomware.live/victims/search?q=")
        assert kw["headers"]["X-API-KEY"] == "rw-key"
        assert kw["allow_redirects"] is False
        return _Resp(200, rows)
    return handler


def _victim(**kw):
    rec = {"victim": "Example Holdings Ltd", "group": "akira",
           "attackdate": "2026-08-14 00:00:00", "discovered": "2026-08-20 00:00:00"}
    rec.update(LEAK_FIELDS)
    rec.update(kw)
    return rec


def test_ransomware_name_only_is_not_a_match(monkeypatch):
    monkeypatch.setenv("RANSOMWARE_LIVE_API_KEY", "rw-key")
    rows = [_victim(victim="Example Com Gh Ltd", website="example-holdings.com"),
            _victim(victim="example.com.gh", website="")]
    with _http(_rw(rows)):
        rw = ti.run_ransomware(T)
    assert rw["status"] == "ok" and rw["matches"] == [] and rw["records_seen"] == 2
    s = score(_agg(ransomware=rw), {})
    assert not any("ransomware" in x["finding"].lower() for x in s["findings"])


def test_ransomware_exact_domain_careful_wording(monkeypatch, tmp_path):
    from reports.pdf_generator import generate
    monkeypatch.setenv("RANSOMWARE_LIVE_API_KEY", "rw-key")
    with _http(_rw([_victim(website="https://www.example.com.gh/")])):
        rw = ti.run_ransomware(T)
    assert rw["matches"][0]["match"] == "exact"
    expected = ("example.com.gh appears as a claimed victim of akira on 2026-08-14 per "
                "ransomware.live. Leak-site claims are made by criminal groups and have not "
                "been independently verified.")
    f = _agg(ransomware=rw)
    s = score(f, {})
    fd = next(x for x in s["findings"] if x["finding"] == "Claimed ransomware victim on a leak site")
    assert fd["detail"] == expected and fd["severity"] == "high"
    text = _pdf_text(generate(f, s, _cfg(), str(tmp_path)))
    assert "Threat Context" in text
    assert "appears as a claimed victim of akira on 2026-08-14" in text
    assert "Source: Ransomware.live" in text


def test_ransomware_v2_domain_field(monkeypatch):
    monkeypatch.setenv("RANSOMWARE_LIVE_API_KEY", "rw-key")
    with _http(_rw([_victim(domain="example.com.gh")])):
        rw = ti.run_ransomware(T)
    assert len(rw["matches"]) == 1 and rw["matches"][0]["match"] == "exact"


def test_ransomware_registered_domain_wording(monkeypatch):
    monkeypatch.setenv("RANSOMWARE_LIVE_API_KEY", "rw-key")
    target = "portal.example.com.gh"
    with _http(_rw([_victim(website="example.com.gh")])) as req:
        rw = ti.run_ransomware(target)
    assert req.call_args.args[1].endswith("q=example.com.gh")   # searched by registered domain
    m = rw["matches"][0]
    assert m["match"] == "registered" and m["registered_domain"] == "example.com.gh"
    s = score(_agg(target=target, ransomware=rw), {})
    fd = next(x for x in s["findings"] if x["finding"] == "Claimed ransomware victim on a leak site")
    assert fd["detail"] == (
        "example.com.gh (the registered domain of portal.example.com.gh) appears as a "
        "claimed victim of akira on 2026-08-14 per ransomware.live. Leak-site claims are "
        "made by criminal groups and have not been independently verified.")


def test_no_leaked_content_rendered(monkeypatch, tmp_path):
    from reports.pdf_generator import generate
    monkeypatch.setenv("RANSOMWARE_LIVE_API_KEY", "rw-key")
    with _http(_rw([_victim(website="example.com.gh")])):
        rw = ti.run_ransomware(T)
    f = _agg(ransomware=rw)
    s = score(f, {})
    text = _pdf_text(generate(f, s, _cfg(), str(tmp_path)))
    blob = repr(rw) + repr(f) + repr(s)
    for marker in ("LEAKED", ".onion", "500 staff", "5BTC", "300GB"):
        assert marker not in blob, marker
        assert marker not in text, marker
    for field in LEAK_FIELDS:
        assert field not in rw["matches"][0]


# ── Safety / wiring ───────────────────────────────────────────

def test_redirects_never_followed(monkeypatch):
    monkeypatch.setenv("RANSOMWARE_LIVE_API_KEY", "rw-key")
    calls = []

    def handler(method, url, **kw):
        calls.append(kw["allow_redirects"])
        return _Resp(302)
    with _http(handler):
        rw = ti.run_ransomware(T)
        otx = ti.run_otx(T)
    assert rw["status"] == "error" and otx["status"] == "error"
    assert calls and all(c is False for c in calls)


def test_observed_evidence_without_new_actor(monkeypatch):
    from intel.wa_threatdb_module import cross_reference, _load_db
    monkeypatch.setenv("RANSOMWARE_LIVE_API_KEY", "rw-key")
    with _http(_rw([_victim(website="example.com.gh")])):
        rw = ti.run_ransomware(T)
    f = _agg(ransomware=rw)
    wa = cross_reference(T, f, sector_key="commercial")
    assert any("appears as a claimed victim of akira" in e for e in wa["observed_evidence"])
    known = {a["name"] for a in _load_db().get("threat_actors", [])}
    assert {a["name"] for a in wa["relevant_actors"]} <= known
    assert not any(a["name"].lower() == "akira" for a in wa["relevant_actors"])


def test_tldextract_uses_bundled_list_only():
    assert tuple(ti._REG.suffix_list_urls) == ()
    assert ti.registered_domain("a.b.example.com.gh") == "example.com.gh"
