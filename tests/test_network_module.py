"""
Tests for modules/network_module.py — all DNS and HTTP is mocked.

    venv/bin/python -m pytest tests/test_network_module.py
"""

import copy
from unittest import mock

import pytest
import requests

import modules.network_module as nm


class _Resp:
    def __init__(self, status, data=None):
        self.status_code = status
        self._data = data

    def json(self):
        if self._data is None:
            raise ValueError("no json")
        return self._data


def _ripe(prefix, asn=36907, holder="TEST-NET-HOLDER"):
    return _Resp(200, {"data": {"resource": prefix,
                                "asns": [{"asn": asn, "holder": holder}]}})


def _resolver(mapping):
    def _resolve(host, rtype, lifetime=None):
        if host not in mapping:
            raise nm.dns.resolver.NXDOMAIN()
        return [mock.Mock(to_text=mock.Mock(return_value=a)) for a in mapping[host]]
    return _resolve


@pytest.fixture(autouse=True)
def _no_sleep():
    with mock.patch.object(nm.time, "sleep"):
        yield


def _run(dns_map, http, **kw):
    with mock.patch.object(nm.dns.resolver, "resolve", side_effect=_resolver(dns_map)), \
         mock.patch.object(nm.requests, "get", side_effect=http) as get:
        res = nm.run("example.gh", subdomains=kw.pop("subs", []), timeout=8, **kw)
    return res, get


def test_private_ips_skipped():
    dns_map = {"example.gh": ["10.0.0.5", "127.0.0.1", "169.254.1.1", "8.8.8.8"],
               "int.example.gh": ["192.168.1.10"]}

    def http(url, **kw):
        if "internetdb" in url:
            return _Resp(200, {"ports": [443], "vulns": [], "tags": [], "hostnames": []})
        return _ripe("8.8.8.0/24")

    res, get = _run(dns_map, http, subs=["int.example.gh"])
    assert res["status"] == "ok"
    assert [r["ip"] for r in res["records"]] == ["8.8.8.8"]
    reasons = {s["ip"]: s["reason"] for s in res["skipped_ips"]}
    assert reasons == {"10.0.0.5": "private", "127.0.0.1": "loopback",
                       "169.254.1.1": "link-local", "192.168.1.10": "private"}
    called = [c.args[0] for c in get.call_args_list]
    assert called and all("8.8.8.8" in u for u in called)
    for c in get.call_args_list:
        assert c.kwargs["allow_redirects"] is False


def test_partial_failure_still_ok():
    dns_map = {"example.gh": ["1.1.1.1", "9.9.9.9"]}

    def http(url, **kw):
        if "internetdb" in url and "1.1.1.1" in url:
            raise requests.ConnectionError("boom")
        if "internetdb" in url:
            return _Resp(200, {"ports": [22], "vulns": ["CVE-2024-0001"],
                               "tags": [], "hostnames": []})
        raise requests.Timeout("ripe down")

    res, get = _run(dns_map, http)
    assert res["status"] == "ok"
    assert res["error"] is None
    by_ip = {r["ip"]: r for r in res["records"]}
    assert by_ip["1.1.1.1"]["internetdb"]["status"] == "error"
    assert by_ip["9.9.9.9"]["internetdb"]["ports"] == [22]
    assert res["ports"] == [22] and res["vulns"] == ["CVE-2024-0001"]
    assert res["stats"]["internetdb_errors"] == 1
    assert res["stats"]["ripe_errors"] == 2
    # 1 retry each: 2 InternetDB + 2 RIPE failures x 2 attempts + 1 success
    assert get.call_count == 7
    for r in res["records"]:
        assert r["internetdb"]["source"] == nm.SRC_INTERNETDB
        assert r["internetdb"]["retrieved_at"]
        assert r["asn"]["source"] == nm.SRC_RIPESTAT


def test_internetdb_404_is_no_data():
    dns_map = {"example.gh": ["8.8.4.4"]}

    def http(url, **kw):
        return _Resp(404) if "internetdb" in url else _ripe("8.8.4.0/24")

    res, get = _run(dns_map, http)
    rec = res["records"][0]
    assert rec["internetdb"]["status"] == "no_data"
    assert rec["internetdb"]["error"] is None
    assert rec["internetdb"]["ports"] == []
    assert res["stats"]["internetdb_no_data"] == 1
    assert res["stats"]["internetdb_errors"] == 0
    assert get.call_count == 2  # 404 is not retried


def test_redirect_not_followed():
    dns_map = {"example.gh": ["8.8.4.4"]}

    def http(url, **kw):
        return _Resp(302) if "internetdb" in url else _ripe("8.8.4.0/24")

    res, get = _run(dns_map, http)
    assert res["records"][0]["internetdb"]["status"] == "error"
    assert get.call_count == 2


def test_prefix_cache_single_ripe_call():
    dns_map = {"example.gh": ["41.0.0.1"], "www.example.gh": ["41.0.0.2"]}

    def http(url, **kw):
        if "internetdb" in url:
            return _Resp(404)
        return _ripe("41.0.0.0/16")

    res, get = _run(dns_map, http, subs=["www.example.gh"])
    ripe_calls = [c for c in get.call_args_list if "stat.ripe.net" in c.args[0]]
    assert len(ripe_calls) == 1
    assert res["stats"]["ripe_cached"] == 1
    assert all(r["asn"]["prefix"] == "41.0.0.0/16" for r in res["records"])


def test_merge_exposed_services_dedupes_and_tags():
    censys = {
        "hosts": [{"ip": "1.2.3.4", "port": 22, "transport": "TCP", "product": "ssh",
                   "version": "8.9", "org": "X", "country": "GH"}],
        "open_ports": [22],
        "high_risk_ports": [{"ip": "1.2.3.4", "port": 22, "reason": "SSH"}],
        "cves": ["CVE-1"],
        "total_hosts": 1,
    }
    original = copy.deepcopy(censys)
    network = {"records": [{
        "ip": "1.2.3.4",
        "internetdb": {"ports": [22, 3389], "vulns": ["CVE-1", "CVE-2"]},
        "asn": {"holder": "HOLDER"},
    }]}

    merged = nm.merge_exposed_services(censys, network)

    assert censys == original                       # input not mutated
    assert merged["hosts"][0] == original["hosts"][0]  # Censys format untouched
    assert [(h["ip"], h["port"]) for h in merged["hosts"]] == [("1.2.3.4", 22), ("1.2.3.4", 3389)]
    assert merged["hosts"][1]["source"] == "network"
    assert merged["open_ports"] == [22, 3389]
    assert merged["cves"] == ["CVE-1", "CVE-2"]
    assert [(r["ip"], r["port"]) for r in merged["high_risk_ports"]] == [("1.2.3.4", 22), ("1.2.3.4", 3389)]
    assert merged["high_risk_ports"][1]["source"] == "network"
    assert "source" not in merged["high_risk_ports"][0]
    assert merged["total_hosts"] == 1        # unique IPs (non-web ports)
    assert merged["total_services"] == 2     # 22 and 3389 on 1.2.3.4
    assert merged["network_contributed"] == {"source": "network", "cves": ["CVE-2"],
                                             "open_ports": [3389]}

    # Idempotent: merging again adds nothing
    again = nm.merge_exposed_services(merged, network)
    assert len(again["hosts"]) == 2 and again["cves"] == ["CVE-1", "CVE-2"]


def test_merged_ports_reach_scorer():
    from utils.aggregator import aggregate
    from utils.risk_scorer import score
    empty = {"status": "skipped"}
    network = {"status": "ok", "records": [{
        "ip": "8.8.8.8", "hostnames": ["example.gh"],
        "internetdb": {"ports": [3389], "vulns": ["CVE-2019-0708"], "tags": [], "hostnames": []},
        "asn": {"holder": "H", "asn": 1, "prefix": "8.8.8.0/24"}, "hosting": "dedicated",
    }]}
    with mock.patch("utils.aggregator.wa_cross_reference", None):
        findings = aggregate(subfinder={}, harvester={}, shodan=empty, hibp={},
                             vt_urlscan={}, darkweb={}, hudsonrock={}, dns={}, ssl={},
                             target="example.gh", network=network)
    assert findings["exposed_services"]["open_ports"] == [3389]
    assert findings["network"]["records"][0]["ip"] == "8.8.8.8"
    names = [f["finding"] for f in score(findings, {})["findings"]]
    assert "RDP exposed to internet" in names
    assert any("CVE" in n for n in names)
