"""
Tests for modules/history_module.py — all HTTP and DNS is mocked.

    venv/bin/python -m pytest tests/test_history_module.py
"""

from datetime import datetime, timedelta, timezone
from unittest import mock

import pytest
import requests
import yaml

import modules.history_module as hm
import modules.network_module as nm
from utils.aggregator import aggregate
from utils.coverage import lookup, coverage_note
from utils.risk_scorer import score
from tests.test_report_accuracy import _pdf_text


class _Resp:
    def __init__(self, status, data=None, headers=None, text=None):
        self.status_code = status
        self._data = data
        self.headers = headers or {}
        self.text = text if text is not None else ("x" if data is not None else "")

    def json(self):
        if self._data is None:
            raise ValueError("no json")
        return self._data


@pytest.fixture(autouse=True)
def _no_sleep():
    hm._bootstrap_cache["services"] = None
    with mock.patch.object(hm.time, "sleep"):
        yield


def _http(handler):
    return mock.patch.object(hm.requests, "get", side_effect=handler)


def _iso(days):
    return (datetime.now(timezone.utc) + timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")


BOOTSTRAP = {"services": [[["com.gh", "gh"], ["https://rdap.nic.gh/"]],
                          [["example"], ["https://rdap.example-registry.net/rdap/"]]]}


def _rdap_doc(expires_days=400, registrant_org="Example Ltd"):
    return {
        "events": [{"eventAction": "registration", "eventDate": "2010-01-01T00:00:00Z"},
                   {"eventAction": "last changed", "eventDate": "2025-06-01T00:00:00Z"},
                   {"eventAction": "expiration", "eventDate": _iso(expires_days)}],
        "nameservers": [{"ldhName": "NS1.EXAMPLE.COM.GH"}, {"ldhName": "ns2.example.com.gh"}],
        "status": ["client transfer prohibited"],
        "entities": [
            {"roles": ["registrar"],
             "vcardArray": ["vcard", [["fn", {}, "text", "Good Registrar Ltd"]]]},
            {"roles": ["registrant"],
             "vcardArray": ["vcard", [
                 ["fn", {}, "text", "Jane Doe"],
                 ["org", {}, "text", registrant_org],
                 ["email", {}, "text", "jane.doe@example.com.gh"],
                 ["tel", {}, "uri", "tel:+233201234567"],
                 ["adr", {}, "text", ["", "", "12 Secret Street", "Accra", "", "", "GH"]],
             ]]},
            {"roles": ["technical"],
             "vcardArray": ["vcard", [["fn", {}, "text", "Kwame Tech"],
                                      ["email", {}, "text", "kwame@example.com.gh"]]]},
        ],
    }


def _rdap_handler(doc):
    def handler(url, **kw):
        assert kw["allow_redirects"] is False
        if url.startswith("https://rdap.org/"):
            return _Resp(302, headers={"Location": "https://rdap.nic.gh/domain/example.com.gh"})
        if url == hm.IANA_BOOTSTRAP_URL:
            return _Resp(200, BOOTSTRAP)
        if url == "https://rdap.nic.gh/domain/example.com.gh":
            return _Resp(200, doc)
        raise AssertionError(f"unexpected URL {url}")
    return handler


def _agg(**kw):
    base = dict(subfinder={}, harvester={}, shodan={"status": "skipped"}, hibp={},
                vt_urlscan={}, darkweb={}, hudsonrock={}, dns={}, ssl={},
                target=kw.pop("target", "example.com.gh"))
    base.update(kw)
    with mock.patch("utils.aggregator.wa_cross_reference", None):
        return aggregate(**base)


def _cfg():
    return yaml.safe_load(open("config.yaml"))


# ── RDAP ──────────────────────────────────────────────────────

def test_rdap_unsupported_tld_not_checked():
    with _http(lambda url, **kw: _Resp(404)) as get:
        r = hm.run_rdap("example.gov.gh")
    assert get.call_count == 1
    assert r["status"] == "unsupported" and r["error"] is None
    f = _agg(target="example.gov.gh", rdap=r)
    c = lookup(f["data_coverage"], "rdap")
    assert c["state"] == "Skipped"
    assert coverage_note(c) == "Not checked: no RDAP service for this TLD"
    s = score(f, {})
    assert not any("expir" in x["finding"].lower() for x in s["findings"])


def test_rdap_unsupported_shown_in_pdf(tmp_path):
    with _http(lambda url, **kw: _Resp(404)):
        r = hm.run_rdap("example.gov.gh")
    f = _agg(target="example.gov.gh", rdap=r)
    text = _pdf_text(__import__("reports.pdf_generator", fromlist=["generate"])
                     .generate(f, score(f, {}), _cfg(), str(tmp_path)))
    assert "Domain History" in text
    assert "Not checked: no RDAP service for this TLD" in text


def test_rdap_redirect_only_to_bootstrap_host():
    with _http(_rdap_handler(_rdap_doc())):
        r = hm.run_rdap("example.com.gh")
    assert r["status"] == "ok" and r["rdap_server"] == "rdap.nic.gh"
    assert r["registrar"] == "Good Registrar Ltd"
    assert r["nameservers"] == ["ns1.example.com.gh", "ns2.example.com.gh"]

    calls = []

    def evil(url, **kw):
        calls.append(url)
        if url.startswith("https://rdap.org/"):
            return _Resp(302, headers={"Location": "https://evil.example/domain/x"})
        if url == hm.IANA_BOOTSTRAP_URL:
            return _Resp(200, BOOTSTRAP)
        raise AssertionError(f"followed a non-bootstrap redirect: {url}")

    hm._bootstrap_cache["services"] = None
    with _http(evil):
        r = hm.run_rdap("example.com.gh")
    assert r["status"] == "error"
    assert not any("evil.example" in u for u in calls)


def test_rdap_personal_fields_never_rendered(tmp_path):
    from reports.pdf_generator import generate
    with _http(_rdap_handler(_rdap_doc())):
        r = hm.run_rdap("example.com.gh")
    f = _agg(rdap=r)
    blob = repr(r) + repr(f)
    text = _pdf_text(generate(f, score(f, {}), _cfg(), str(tmp_path)))
    for pii in ("Jane Doe", "jane.doe@", "233201234567", "Secret Street",
                "Kwame Tech", "kwame@"):
        assert pii not in blob, pii
        assert pii not in text, pii
    assert "Good Registrar Ltd" in text
    assert "Example Ltd" in text


def test_rdap_redacted_org_dropped():
    with _http(_rdap_handler(_rdap_doc(registrant_org="REDACTED FOR PRIVACY"))):
        r = hm.run_rdap("example.com.gh")
    assert r["registrant_org"] == ""


def test_rdap_expiry_flags():
    with _http(_rdap_handler(_rdap_doc(expires_days=45))):
        r45 = hm.run_rdap("example.com.gh")
    assert r45["expiry_flag"] == "scored"
    s = score(_agg(rdap=r45), {})
    assert any("expires in" in x["finding"] for x in s["findings"])

    hm._bootstrap_cache["services"] = None
    with _http(_rdap_handler(_rdap_doc(expires_days=75))):
        r75 = hm.run_rdap("example.com.gh")
    assert r75["expiry_flag"] == "info"
    s = score(_agg(rdap=r75), {})
    assert not any("expir" in x["finding"].lower() for x in s["findings"])
    assert any("expiry approaching" in n["finding"] for n in s["notes"])


def test_rdap_expiry_passed_wording():
    with _http(_rdap_handler(_rdap_doc(expires_days=-3))):
        r = hm.run_rdap("example.com.gh")
    s = score(_agg(rdap=r), {})
    f = next(x for x in s["findings"] if "expiry date has passed" in x["finding"])
    assert "verify with the registrar" in f["detail"]
    assert r["expires"][:10] in f["detail"]


# ── crt.sh ────────────────────────────────────────────────────

def test_crtsh_502_retries_then_failed():
    with _http(lambda url, **kw: _Resp(502)) as get:
        r = hm.run_crtsh("example.com.gh")
    assert get.call_count == 3                     # 1 + 2 retries
    assert r["status"] == "error" and r["names"] == []
    f = _agg(crtsh=r)
    c = lookup(f["data_coverage"], "crtsh")
    assert c["state"] == "Failed" and c["reason"] == "HTTP 502"
    score(f, {})                                   # scan continues


def test_crtsh_timeout_retries_then_failed():
    with _http(mock.Mock(side_effect=requests.Timeout("slow"))) as get:
        r = hm.run_crtsh("example.com.gh")
    assert get.call_count == 3
    assert lookup(_agg(crtsh=r)["data_coverage"], "crtsh")["state"] == "Failed"


def test_crtsh_drops_wildcards_out_of_scope_and_emails():
    rows = [{"id": 1, "not_before": _iso(-10), "issuer_name": "C=US, O=Let's Encrypt, CN=R3",
             "name_value": "*.example.com.gh\nwww.example.com.gh\nWWW.example.com.gh"},
            {"id": 2, "not_before": _iso(-20), "issuer_name": "C=US, O=Let's Encrypt, CN=R3",
             "name_value": "evil.com\nnotexample.com.gh\nadmin@example.com.gh\nmail.example.com.gh"},
            {"id": 2, "not_before": _iso(-20), "issuer_name": "C=US, O=Let's Encrypt, CN=R3",
             "name_value": "bad name.example.com.gh\nexample.com.gh"}]
    with _http(lambda url, **kw: _Resp(200, rows)):
        r = hm.run_crtsh("example.com.gh")
    assert r["names"] == ["example.com.gh", "mail.example.com.gh", "www.example.com.gh"]
    assert all(rec["source"] == "crt.sh" and rec["retrieved_at"] for rec in r["records"])


def test_crtsh_issuance_12m_and_cas():
    rows = [{"id": 1, "not_before": _iso(-10), "name_value": "a.example.com.gh",
             "issuer_name": "C=US, O=Let's Encrypt, CN=R3"},
            {"id": 2, "not_before": _iso(-100), "name_value": "b.example.com.gh",
             "issuer_name": 'C=US, O="DigiCert, Inc.", CN=DigiCert TLS'},
            {"id": 3, "not_before": _iso(-800), "name_value": "c.example.com.gh",
             "issuer_name": "C=US, O=Old CA, CN=X"}]
    with _http(lambda url, **kw: _Resp(200, rows)):
        r = hm.run_crtsh("example.com.gh")
    assert r["issued_12m"] == 2
    assert r["issuers_12m"] == {"Let's Encrypt": 1, "DigiCert, Inc.": 1}


def test_crt_cap_limits_contacted_names():
    crt_new = [f"h{i}.example.com.gh" for i in range(45)]
    hosts, contacted, skipped = hm.contact_list(["www.example.com.gh"], crt_new, 30)
    assert len(contacted) == 30 and skipped == 15
    assert hosts[0] == "www.example.com.gh" and len(hosts) == 31


def test_crt_names_scored_only_when_resolving(tmp_path):
    from reports.pdf_generator import generate
    crt = {"status": "ok", "target": "example.com.gh",
           "names": ["live.example.com.gh", "dead.example.com.gh", "ftp.example.com.gh",
                     "www.example.com.gh"]}
    network = {"status": "ok", "records": [], "name_resolution": {
        "live.example.com.gh": True, "dead.example.com.gh": False, "ftp.example.com.gh": False}}
    f = _agg(subfinder={"status": "ok", "subdomains": ["www.example.com.gh"]},
             crtsh=crt, network=network)
    subs = f["subdomains"]
    assert subs["list"] == ["live.example.com.gh", "www.example.com.gh"]
    assert subs["count"] == 2
    assert subs["crtsh"]["not_resolving"] == ["dead.example.com.gh", "ftp.example.com.gh"]
    assert set(subs["sources"]["crt.sh"]) == {"live.example.com.gh", "dead.example.com.gh",
                                             "ftp.example.com.gh"}
    assert "dead.example.com.gh" in subs["display_list"]
    s = score(f, {})
    names = [x["finding"] for x in s["findings"]]
    assert not any("FTP" in n for n in names)      # ftp.* no longer resolves
    sub_f = next(x for x in s["findings"] if x["finding"].startswith("External subdomain"))
    assert sub_f["detail"].startswith("2 subdomains")
    text = _pdf_text(generate(f, s, _cfg(), str(tmp_path)))
    assert "Historical (no longer resolving), not scored" in text
    assert "dead.example.com.gh" in text


def test_network_reports_name_resolution():
    def resolve(host, rtype, lifetime=None):
        if host == "example.com.gh" and rtype == "A":
            return [mock.Mock(to_text=mock.Mock(return_value="10.0.0.1"))]
        if host == "v6.example.com.gh" and rtype == "AAAA":
            return [mock.Mock()]
        if host == "alias.example.com.gh" and rtype == "CNAME":
            return [mock.Mock()]
        if host == "gone.example.com.gh":
            raise nm.dns.resolver.NXDOMAIN()
        raise nm.dns.resolver.NoAnswer()

    names = ["v6.example.com.gh", "alias.example.com.gh", "gone.example.com.gh"]
    with mock.patch.object(nm.dns.resolver, "resolve", side_effect=resolve), \
         mock.patch.object(nm.requests, "get") as get, \
         mock.patch.object(nm.time, "sleep"):
        res = nm.run("example.com.gh", subdomains=[], resolve_names=names)
    assert res["name_resolution"] == {"v6.example.com.gh": True,
                                      "alias.example.com.gh": True,
                                      "gone.example.com.gh": False}
    get.assert_not_called()


# ── Wayback CDX ───────────────────────────────────────────────

CDX = [["original", "timestamp", "statuscode"],
       ["http://example.com.gh:80/login.php?user=bob&token=abc123", "20190304101010", "200"],
       ["https://www.example.com.gh/wp-admin/", "20200101000000", "302"],
       ["https://www.example.com.gh/reset/a1b2c3d4e5f6a7b8c9d0e1f2/admin", "20210101000000", "200"],
       ["https://user:pw@example.com.gh/backup/db_2019.sql", "20180101000000", "200"],
       ["https://other.com/admin", "20200101000000", "200"],
       ["https://example.com.gh/about", "20200101000000", "200"]]


def test_wayback_strips_query_values(tmp_path):
    from reports.pdf_generator import generate
    with _http(lambda url, **kw: _Resp(200, CDX)):
        r = hm.run_wayback("example.com.gh")
    paths = {rec["path"] for rec in r["records"]}
    assert "/login.php?user=&token=" in paths
    assert "/reset/{redacted}/admin" in paths
    assert "/backup/db_2019.sql" in paths
    assert {rec["year"] for rec in r["records"]} == {"2018", "2019", "2020", "2021"}
    assert all(rec["host"].endswith("example.com.gh") for rec in r["records"])
    blob = repr(r)
    for secret in ("bob", "abc123", "a1b2c3d4e5f6a7b8c9d0e1f2", "pw@", "user:"):
        assert secret not in blob, secret
    f = _agg(wayback=r)
    text = _pdf_text(generate(f, score(f, {}), _cfg(), str(tmp_path)))
    assert "bob" not in text and "abc123" not in text
    assert "Historical paths of interest (Wayback Machine)" in text


def test_wayback_never_fetches_archived_urls():
    with _http(lambda url, **kw: _Resp(200, CDX)) as get:
        hm.run_wayback("example.com.gh")
    assert get.call_count == 1
    assert get.call_args.args[0].startswith("https://web.archive.org/cdx/search/cdx?")
    assert get.call_args.kwargs["allow_redirects"] is False


def test_historical_paths_not_scored():
    with _http(lambda url, **kw: _Resp(200, CDX)):
        r = hm.run_wayback("example.com.gh")
    base = score(_agg(), {})
    s = score(_agg(wayback=r), {})
    assert s["score"] == base["score"]
    assert len(s["findings"]) == len(base["findings"])
    assert any(n["finding"] == "Historical sensitive paths" for n in s["notes"])


def test_historical_path_matching_current_urlscan_still_not_scored():
    with _http(lambda url, **kw: _Resp(200, CDX)):
        r = hm.run_wayback("example.com.gh")
    vt = {"status": "ok", "virustotal": {}, "urlscan": {
        "status": "ok", "scans": [{"url": "https://www.example.com.gh/wp-admin/"}]}}
    base = score(_agg(vt_urlscan=vt), {})
    s = score(_agg(vt_urlscan=vt, wayback=r), {})
    assert s["score"] == base["score"]
    assert len(s["findings"]) == len(base["findings"])


def test_wayback_failure_never_raises():
    with _http(mock.Mock(side_effect=requests.ConnectionError("down"))):
        r = hm.run_wayback("example.com.gh")
    assert r["status"] == "error"
    assert lookup(_agg(wayback=r)["data_coverage"], "wayback")["state"] == "Failed"
