"""
Phase C: optional keyed sources — Hunter.io, GitHub code search, SecurityTrails.
All HTTP is mocked.

    venv/bin/python -m pytest tests/test_keyed_sources.py
"""

import json
from unittest import mock

import pytest
import requests
import yaml

import modules.github_module as gh
import modules.hunter_module as hu
import modules.keyed_http as kh
import modules.securitytrails_module as st
from utils.aggregator import aggregate
from utils.coverage import coverage_note, lookup
from utils.risk_scorer import score
from tests.test_report_accuracy import _pdf_text

TARGET = "example.com.gh"
AWS_KEY = "AKIAIOSFODNN7EXAMPLE"
PASSWORD = "Sup3rS3cretPassw0rd"


class _Resp:
    def __init__(self, code, data=None):
        self.status_code = code
        self._data = data
        self.headers = {}
        self.text = json.dumps(data) if data is not None else ""

    def json(self):
        if self._data is None:
            raise ValueError("no json")
        return self._data


@pytest.fixture(autouse=True)
def _no_sleep():
    with mock.patch.object(kh.time, "sleep"), mock.patch.object(st.time, "sleep"):
        yield


def _http(handler):
    return mock.patch.object(kh.requests, "get", side_effect=handler)


def _agg(**kw):
    base = dict(subfinder={}, harvester={}, shodan={"status": "skipped"}, hibp={},
                vt_urlscan={}, darkweb={}, hudsonrock={}, dns={}, ssl={}, target=TARGET)
    base.update(kw)
    with mock.patch("utils.aggregator.wa_cross_reference", None):
        return aggregate(**base)


def _pdf(tmp_path, f, sub="r"):
    from reports.pdf_generator import generate
    return _pdf_text(generate(f, score(f, {}), yaml.safe_load(open("config.yaml")),
                              str(tmp_path / sub)))


# ── no key → skipped cleanly, no HTTP ─────────────────────────

@pytest.mark.parametrize("mod,env", [(hu, "HUNTER_API_KEY"), (gh, "GITHUB_TOKEN"),
                                     (st, "SECURITYTRAILS_API_KEY")])
def test_no_key_skips_without_http(mod, env, monkeypatch):
    monkeypatch.delenv(env, raising=False)
    with _http(lambda *a, **k: pytest.fail("HTTP without a key")):
        r = mod.run(TARGET)
    assert r["status"] == "no_key" and r["error"] is None


def test_no_keys_coverage_and_pdf_say_key_not_configured(tmp_path, monkeypatch):
    for env in ("HUNTER_API_KEY", "GITHUB_TOKEN", "SECURITYTRAILS_API_KEY"):
        monkeypatch.delenv(env, raising=False)
    f = _agg(hunter=hu.run(TARGET), github=gh.run(TARGET), securitytrails=st.run(TARGET))
    for key in ("hunter", "github", "securitytrails"):
        row = lookup(f["data_coverage"], key)
        assert row["state"] == "Skipped"
        assert coverage_note(row) == "Not checked: key not configured"
    text = _pdf(tmp_path, f)
    assert "Additional OSINT Sources" in text
    assert text.count("Not checked: key not configured") >= 3


# ── Hunter.io ─────────────────────────────────────────────────

def _hunter_ok(url, **kw):
    if url == hu.COUNT_URL:
        return _Resp(200, {"data": {"total": 42, "personal_emails": 35, "generic_emails": 7,
                                    "department": {"finance": 3, "it": 0, "sales": 2}}})
    if url == hu.SEARCH_URL:
        return _Resp(200, {"data": {"pattern": "{first}.{last}", "emails": [
            {"value": f"info@{TARGET}", "type": "generic"},
            {"value": f"finance@{TARGET}", "type": "generic"},
            {"value": f"Finance@mail.{TARGET}", "type": "generic"},
            {"value": f"kwame.mensah@{TARGET}", "type": "personal"},
            {"value": "info@other.com", "type": "generic"},
        ]}, "meta": {"results": 5}})
    raise AssertionError(url)


def test_hunter_pattern_and_counts_no_personal_addresses(monkeypatch, tmp_path):
    monkeypatch.setenv("HUNTER_API_KEY", "hk-SECRET")
    with _http(_hunter_ok) as get:
        r = hu.run(TARGET)
    assert r["status"] == "ok"
    assert r["pattern"] == "{first}.{last}"
    assert (r["total"], r["personal_count"], r["generic_count"]) == (42, 35, 7)
    assert r["departments"] == {"finance": 3, "sales": 2}
    assert r["role_counts"] == {"finance": 2, "info": 1}
    blob = json.dumps(r)
    assert "kwame" not in blob and "mensah" not in blob and "other.com" not in blob
    # key in header only, generic-only search, no redirects
    for call in get.call_args_list:
        assert call.kwargs["headers"]["X-API-KEY"] == "hk-SECRET"
        assert "hk-SECRET" not in call.args[0]
        assert "hk-SECRET" not in json.dumps(call.kwargs.get("params") or {})
        assert call.kwargs["allow_redirects"] is False
    search = [c for c in get.call_args_list if c.args[0] == hu.SEARCH_URL][0]
    assert search.kwargs["params"]["type"] == "generic"
    assert search.kwargs["params"]["limit"] == 10

    f = _agg(hunter=r)
    text = _pdf(tmp_path, f)
    assert "{first}.{last}" in text and "info@" in text and "kwame" not in text


@pytest.mark.parametrize("code,state,reason", [
    (401, "Failed", "authentication failed"),
    (403, "Failed", "rate limited"),
    (429, "Failed", "rate limited"),
])
def test_hunter_error_mapping(code, state, reason, monkeypatch):
    monkeypatch.setenv("HUNTER_API_KEY", "hk")
    with _http(lambda *a, **k: _Resp(code)) as get:
        r = hu.run(TARGET)
    assert get.call_count == 1                       # 4xx are not retried
    row = lookup(_agg(hunter=r)["data_coverage"], "hunter")
    assert row["state"] == state and row["reason"] == reason


def test_hunter_redirect_not_followed_and_5xx_retried(monkeypatch):
    monkeypatch.setenv("HUNTER_API_KEY", "hk")
    with _http(lambda *a, **k: _Resp(302)):
        r = hu.run(TARGET)
    assert r["status"] == "error" and "redirect not followed" in r["error"]
    with _http(lambda *a, **k: _Resp(503)) as get:
        r = hu.run(TARGET)
    assert get.call_count == 2 and r["status"] == "error"


# ── GitHub code search ────────────────────────────────────────

def _gh_items():
    return {"total_count": 3, "incomplete_results": False, "items": [
        {"path": "config/settings.py", "html_url": "https://github.com/acme/app/blob/main/config/settings.py",
         "repository": {"full_name": "acme/app", "html_url": "https://github.com/acme/app"},
         "text_matches": [{"fragment": f'SMTP_HOST = "mail.{TARGET}"\nAWS_KEY = "{AWS_KEY}"'}]},
        {"path": ".env.example", "html_url": "https://github.com/acme/app/blob/main/.env.example",
         "repository": {"full_name": "acme/app", "html_url": "https://github.com/acme/app"},
         "text_matches": [{"fragment": f'DB_HOST={TARGET}\npassword = "{PASSWORD}"'}]},
        {"path": "README.md", "html_url": "https://evil.example/README.md",
         "repository": {"full_name": "someone/docs", "html_url": "https://github.com/someone/docs"},
         "text_matches": [{"fragment": f"Contact us at {TARGET}"}]},
    ]}


def test_github_secret_type_only_never_value(monkeypatch, tmp_path):
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_" + "T" * 36)
    with _http(lambda *a, **k: _Resp(200, _gh_items())) as get:
        r = gh.run(TARGET)
    call = get.call_args
    assert call.args[0] == "https://api.github.com/search/code"
    assert call.kwargs["params"]["q"] == f'"{TARGET}"'
    assert call.kwargs["headers"]["Authorization"].startswith("Bearer ")
    assert "text-match" in call.kwargs["headers"]["Accept"]
    assert call.kwargs["allow_redirects"] is False

    assert r["status"] == "ok" and r["total_count"] == 3 and r["secret_matches"] == 2
    types = {m["path"]: m["secret_type"] for m in r["matches"]}
    assert types == {"config/settings.py": "AWS access key",
                     ".env.example": "Password or secret assignment",
                     "README.md": None}
    assert [m["file_url"] for m in r["matches"]][2] == ""          # non-GitHub URL dropped
    blob = json.dumps(r)
    assert AWS_KEY not in blob and PASSWORD not in blob and "fragment" not in blob

    f = _agg(github=r)
    assert AWS_KEY not in json.dumps(f) and PASSWORD not in json.dumps(f)
    s = score(f, {})
    fd = next(x for x in s["findings"] if x["finding"].startswith("Possible credential"))
    assert fd["severity"] == "high" and "Value redacted" in fd["detail"]
    assert AWS_KEY not in json.dumps(s) and PASSWORD not in json.dumps(s)
    text = _pdf(tmp_path, f)
    assert "AWS access key" in text and "value redacted" in text
    assert AWS_KEY not in text and PASSWORD not in text


def test_github_mentions_without_secret_are_informational(monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", "tok")
    data = _gh_items()
    data["items"] = data["items"][2:]
    with _http(lambda *a, **k: _Resp(200, data)):
        r = gh.run(TARGET)
    s = score(_agg(github=r), {})
    assert not any(x["finding"].startswith("Possible credential") for x in s["findings"])
    note = next(n for n in s["notes"] if n["finding"] == "Public code mentions the domain")
    assert note["severity"] == "informational"


@pytest.mark.parametrize("text,kind", [
    ("-----BEGIN RSA PRIVATE KEY-----\nMIIE", "Private key"),
    (f"aws_access_key_id={AWS_KEY}", "AWS access key"),
    ("token: ghp_" + "a" * 36, "GitHub token"),
    ("postgres://admin:hunter22@db.example.com.gh/prod", "Connection string with password"),
    ("api_key = 'abcd1234efgh'", "Password or secret assignment"),
    ("password = ''", None),
    ("see https://example.com.gh/login for the password reset page", None),
    ("Contact admin@example.com.gh", None),
])
def test_detect_secret_type(text, kind):
    assert gh.detect_secret_type(text) == kind


@pytest.mark.parametrize("code,reason", [(401, "authentication failed"),
                                         (403, "rate limited"), (422, "HTTP 422")])
def test_github_error_mapping(code, reason, monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", "tok")
    with _http(lambda *a, **k: _Resp(code)):
        r = gh.run(TARGET)
    row = lookup(_agg(github=r)["data_coverage"], "github")
    assert row["state"] == "Failed" and row["reason"] == reason


# ── SecurityTrails ────────────────────────────────────────────

def _st_ok(url, **kw):
    if url.endswith("/subdomains"):
        return _Resp(200, {"subdomains": ["www", "mail", "secret-staging"]})
    if url.endswith("/dns/a"):
        return _Resp(200, {"pages": 2, "type": "a/ipv4", "records": [
            {"values": [{"ip": "1.2.3.4", "ip_count": 1}], "organizations": ["Example Hosting"],
             "first_seen": "2019-01-01", "last_seen": "2024-06-30"}]})
    raise AssertionError(url)


def test_securitytrails_counts_and_history(monkeypatch, tmp_path):
    monkeypatch.setenv("SECURITYTRAILS_API_KEY", "st-SECRET")
    with _http(_st_ok) as get:
        r = st.run(TARGET)
    assert r["status"] == "ok" and r["subdomain_count"] == 3
    assert r["dns_history_a"][0]["ips"] == ["1.2.3.4"] and r["history_pages"] == 2
    assert "secret-staging" not in json.dumps(r)                 # labels not stored
    urls = [c.args[0] for c in get.call_args_list]
    assert urls == [f"https://api.securitytrails.com/v1/domain/{TARGET}/subdomains",
                    f"https://api.securitytrails.com/v1/history/{TARGET}/dns/a"]
    for c in get.call_args_list:
        assert c.kwargs["headers"]["APIKEY"] == "st-SECRET"
        assert "apikey" not in json.dumps(c.kwargs.get("params") or {}).lower()
        assert c.kwargs["allow_redirects"] is False
    text = _pdf(tmp_path, _agg(securitytrails=r))
    assert "Subdomains known to SecurityTrails" in text and "1.2.3.4" in text
    assert "Example Hosting" in text


def test_securitytrails_401_and_429(monkeypatch):
    monkeypatch.setenv("SECURITYTRAILS_API_KEY", "k")
    with _http(lambda *a, **k: _Resp(401)) as get:
        r = st.run(TARGET)
    assert get.call_count == 1
    assert lookup(_agg(securitytrails=r)["data_coverage"],
                  "securitytrails")["reason"] == "authentication failed"
    with _http(lambda *a, **k: _Resp(429)) as get:
        r = st.run(TARGET)
    assert get.call_count == 2                        # retried once
    assert lookup(_agg(securitytrails=r)["data_coverage"],
                  "securitytrails")["reason"] == "rate limited"


def test_timeout_is_failed_not_crash(monkeypatch):
    monkeypatch.setenv("SECURITYTRAILS_API_KEY", "k")
    with _http(mock.Mock(side_effect=requests.Timeout("slow"))):
        r = st.run(TARGET)
    assert lookup(_agg(securitytrails=r)["data_coverage"],
                  "securitytrails")["reason"] == "timed out"


# ── config + docs ─────────────────────────────────────────────

def test_config_toggles_timeouts_and_docs():
    cfg = yaml.safe_load(open("config.yaml"))
    for k in ("hunter", "github", "securitytrails"):
        assert k in cfg["modules"] and k in cfg["timeouts"]
    assert cfg["external_osint"]["hunter_max_role_results"] == 10
    doc = open("docs/DATA_SOURCES.md").read()
    for name in ("Hunter.io", "GitHub code search", "SecurityTrails"):
        assert name in doc
    section = doc[doc.index("# Data Sources: Optional keyed OSINT"):]
    assert "verify terms" in section.lower()
