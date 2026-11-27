"""
DNS timeout handling: found vs authoritative no-record vs lookup failed.
dnspython's resolver is mocked; the real retry/fallback logic runs.

    venv/bin/python -m pytest tests/test_dns_timeouts.py
"""

from unittest import mock

import dns.exception
import dns.resolver
import pytest
import yaml

import modules.dns_module as dm
from utils.aggregator import aggregate
from utils.coverage import lookup as cov_lookup
from utils.risk_scorer import score
from test_report_accuracy import _pdf_text


class _Ans(list):
    pass


def _answer(*records):
    return _Ans(mock.Mock(__str__=mock.Mock(return_value=r)) for r in records)


@pytest.fixture(autouse=True)
def _no_sleep():
    with mock.patch.object(dm.time, "sleep") as s:
        yield s


def _run_with(router):
    calls = []

    def route(name, rtype, ns):
        calls.append((name, rtype, ns))
        return router(name, rtype, ns)

    with mock.patch.object(dns.resolver, "resolve",
                           side_effect=lambda n, t, lifetime=None: route(n, t, None)), \
         mock.patch.object(dns.resolver.Resolver, "resolve",
                           lambda self, n, t, lifetime=None: route(n, t, self.nameservers[0])):
        result = dm.run("example.gh")
    return result, calls


def _timeout(*_):
    raise dns.exception.Timeout()


# ── lookup() outcomes ──────────────────────────────────────────

def test_lookup_retries_then_falls_back(_no_sleep):
    seen = []

    lifetimes = []

    def router(name, rtype, ns, lifetime):
        seen.append(ns)
        lifetimes.append(lifetime)
        if ns == "8.8.8.8":
            return _answer('"v=spf1 -all"')
        raise dns.exception.Timeout()

    with mock.patch.object(dns.resolver, "resolve",
                           side_effect=lambda n, t, lifetime=None: router(n, t, None, lifetime)), \
         mock.patch.object(dns.resolver.Resolver, "resolve",
                           lambda self, n, t, lifetime=None:
                               router(n, t, self.nameservers[0], lifetime)):
        outcome, recs = dm.lookup("example.gh", "TXT")
    assert outcome == dm.FOUND and recs == ['"v=spf1 -all"']
    assert seen == [None, None, None, "1.1.1.1", "8.8.8.8"]   # 2 retries, 2 fallbacks
    assert lifetimes == [3] * 5                               # 3 s per attempt
    assert [c.args[0] for c in _no_sleep.call_args_list] == [0.5, 1.0]   # backoff


@pytest.mark.parametrize("exc", [dns.resolver.NXDOMAIN, dns.resolver.NoAnswer])
def test_authoritative_no_record_not_retried(exc):
    with mock.patch.object(dns.resolver, "resolve", side_effect=exc()) as r:
        assert dm.lookup("example.gh", "TXT") == (dm.NO_RECORD, [])
    assert r.call_count == 1


@pytest.mark.parametrize("exc", [dns.exception.Timeout, dns.resolver.NoNameservers])
def test_timeout_and_servfail_are_failed(exc):
    with mock.patch.object(dns.resolver, "resolve", side_effect=exc()), \
         mock.patch.object(dns.resolver.Resolver, "resolve", side_effect=exc()):
        assert dm.lookup("example.gh", "TXT") == (dm.FAILED, [])


# ── check-level and scoring behaviour ─────────────────────────

def _findings_from_dns(dns_result):
    with mock.patch("utils.aggregator.wa_cross_reference", None):
        return aggregate(subfinder={"status": "ok", "subdomains": []}, harvester={},
                         shodan={}, hibp={}, vt_urlscan={}, darkweb={}, hudsonrock={},
                         dns=dns_result, ssl={}, target="example.gh")


def _router(spf="timeout", dmarc="timeout"):
    def router(name, rtype, ns):
        if rtype in ("SOA", "NS"):
            return _answer("ns1.example.gh.")
        if name == "example.gh" and rtype == "TXT":
            if spf == "timeout":
                raise dns.exception.Timeout()
            raise dns.resolver.NoAnswer()
        if name == "_dmarc.example.gh":
            if dmarc == "timeout":
                raise dns.exception.Timeout()
            raise dns.resolver.NoAnswer()
        raise dns.resolver.NXDOMAIN()          # DKIM selectors, MX
    return router


def test_timeout_never_produces_missing_spf_or_dmarc():
    res, _ = _run_with(_router(spf="timeout", dmarc="timeout"))
    assert res["status"] == "ok"
    assert res["spf"]["status"] == "unknown" and res["dmarc"]["status"] == "unknown"
    assert not any("No SPF" in i or "No DMARC" in i for i in res["issues"])
    s = score(_findings_from_dns(res), {})
    titles = [f["finding"] for f in s["findings"]]
    assert not any("SPF" in t or "DMARC" in t for t in titles)
    details = [n["detail"] for n in s["notes"]]
    assert "SPF: Not checked: DNS lookup failed. Not scored." in details
    assert "DMARC: Not checked: DNS lookup failed. Not scored." in details


def test_real_noanswer_produces_missing_findings():
    res, _ = _run_with(_router(spf="noanswer", dmarc="noanswer"))
    s = score(_findings_from_dns(res), {})
    titles = [f["finding"] for f in s["findings"]]
    assert "SPF record missing" in titles
    assert "DMARC not fully enforced — domain spoofing risk" in titles
    assert not any("Not checked" in n["detail"] for n in s["notes"])


def test_partial_failure_coverage_rows():
    res, _ = _run_with(_router(spf="timeout", dmarc="noanswer"))
    f = _findings_from_dns(res)
    cov = f["data_coverage"]
    dns_row = cov_lookup(cov, "dns")
    assert dns_row["state"] == "OK" and dns_row["failed"] == 1
    assert cov_lookup(cov, "dns_spf") == {"key": "dns_spf", "label": "DNS: SPF",
                                          "state": "Failed", "reason": "DNS lookup failed"}
    assert not any(c["key"] == "dns_dmarc" for c in cov)       # DMARC answered (NoAnswer)


# ── whole-module failure: resolver times out for every query ──

def test_resolver_down_fails_module_and_skips_everything(tmp_path):
    res, calls = _run_with(_timeout)
    assert res["status"] == "error"
    assert res["error"] == "DNS lookup failed (resolver unreachable)"
    assert {c[1] for c in calls} == {"SOA", "NS"}          # probe only, no check lookups
    assert res["spf"] == {} and res["dmarc"] == {} and res["mx"] == {}

    f = _findings_from_dns(res)
    s = score(f, {})
    titles = " ".join(x["finding"] for x in s["findings"])
    for word in ("SPF", "DMARC", "DKIM", "mail infrastructure"):
        assert word not in titles
    assert any("resolver unreachable" in n["detail"] for n in s["notes"])

    dns_row = cov_lookup(f["data_coverage"], "dns")
    assert dns_row["state"] == "Failed"
    assert dns_row["reason"] == "DNS lookup failed (resolver unreachable)"

    cfg = yaml.safe_load(open("config.yaml"))
    from reports.executive_onepager import generate as gen_one
    from reports.pdf_generator import generate
    one = _pdf_text(gen_one(f, s, cfg, str(tmp_path)))
    assert "Email security grade: n/a" in one
    assert "resolver unreachable" in one
    assert "EMAIL" not in one        # compact scorecard graphic not drawn
    full = _pdf_text(generate(f, s, cfg, str(tmp_path)))
    assert "Not checked: DNS records unavailable (DNS lookup failed (resolver unreachable))" in full


def test_compliance_ignores_unknown_dns():
    from utils.compliance_mapper import _extract_check_flags
    flags = _extract_check_flags({"dns_security": {"spf": {"status": "unknown"},
                                                   "dmarc": {"status": "unknown"},
                                                   "dkim": {}}}, {"findings": []})
    assert not {"spf_missing", "dmarc_missing", "dkim_missing"} & set(flags)
