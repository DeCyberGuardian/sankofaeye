"""
Phase A: network preflight, disabled-in-config coverage (HIBP off), Censys
401/403 mapping in the setup check, check_setup never printing a key value,
and theHarvester 5.x compatibility. No real network.

    venv/bin/python -m pytest tests/test_phase_a_setup.py
"""

import importlib.util
import json
import os
import subprocess
import sys
from unittest import mock

import dns.exception
import pytest
import yaml

import modules.harvester_module as harv
import utils.network_preflight as npf
from utils.coverage import coverage_note, lookup

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TARGET = "example.com.gh"


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# conftest replaces sys.modules["sankofaeye"] with a stub for the web tests,
# so load the real CLI module under another name.
cli = _load("sankofaeye_cli_real", os.path.join(REPO, "sankofaeye.py"))
check_setup = _load("check_setup_real", os.path.join(REPO, "scripts", "check_setup.py"))


class _Resp:
    def __init__(self, code, body=""):
        self.status_code = code
        self.text = body
        self.headers = {}

    def json(self):
        return json.loads(self.text or "{}")


# ── 4. Network preflight ──────────────────────────────────────

def _txt_fails():
    return mock.patch.object(npf.dns.resolver, "resolve",
                             side_effect=dns.exception.Timeout())


def test_preflight_ok_prints_nothing(capsys):
    with mock.patch.object(npf.dns.resolver, "resolve", return_value=["v=spf1 -all"]):
        res = npf.preflight()
    assert res["ok"] is True and res["warning"] == ""
    assert capsys.readouterr().out == ""


def test_preflight_failure_warns_loudly_and_continues(capsys):
    with _txt_fails():
        res = npf.preflight(strict=False)
    out = capsys.readouterr().out
    assert res["ok"] is False and res["reason"] == "timed out"
    assert ("This network cannot resolve DNS TXT records; results will be provisional. "
            "Use a different network.") in out
    assert "WARNING" in out and "!!!!" in out
    assert res["warning"] == npf.WARNING


def test_preflight_strict_raises():
    with _txt_fails(), pytest.raises(npf.NetworkPreflightError):
        npf.preflight(strict=True)


def _all_off_config(tmp_path):
    cfg = yaml.safe_load(open(os.path.join(REPO, "config.yaml")))
    cfg["modules"] = {k: False for k in cfg["modules"]}
    cfg["output"]["log_directory"] = str(tmp_path / "logs")
    cfg["suppliers"] = []
    cfg["personas"] = {}
    return cfg


def _quiet_pipeline():
    """Patch everything run_scan does besides the modules (all disabled)."""
    def _no_http(*a, **k):
        raise AssertionError("unexpected HTTP request")
    return [
        mock.patch.object(cli, "monitor_personas", return_value={"status": "skipped"}),
        mock.patch.object(cli, "contribute_scan"),
        mock.patch.object(cli, "get_benchmark", return_value={}),
        mock.patch.object(cli, "RemediationTracker", side_effect=RuntimeError("off")),
        mock.patch.object(cli, "detect_phishing_infrastructure", return_value={}),
        mock.patch.object(cli, "dispatch_alert"),
        mock.patch.object(cli, "assess_suppliers", return_value={}),
        mock.patch("requests.get", side_effect=_no_http),
        mock.patch("requests.post", side_effect=_no_http),
        mock.patch("requests.Session.request", side_effect=_no_http),
    ]


def _run_scan(tmp_path, **kw):
    cfg = _all_off_config(tmp_path)
    out = tmp_path / "out"
    patches = _quiet_pipeline()
    for p in patches:
        p.start()
    try:
        with mock.patch.object(cli.hibp_mod, "run") as hibp_run:
            cli.run_scan(TARGET, cfg, str(out), **kw)
    finally:
        for p in reversed(patches):
            p.stop()
    js = sorted(out.glob("SankofaEye_*.json"))
    data = json.loads(js[-1].read_text()) if js else None
    return data, hibp_run, out


def test_run_scan_stores_preflight_warning_and_continues(tmp_path):
    with _txt_fails():
        data, _hibp, _out = _run_scan(tmp_path)
    pf = data["findings"]["network_preflight"]
    assert pf["ok"] is False and pf["warning"] == npf.WARNING


def test_run_scan_strict_network_aborts_before_modules(tmp_path):
    with _txt_fails(), pytest.raises(npf.NetworkPreflightError):
        _run_scan(tmp_path, strict_network=True)
    assert not list((tmp_path / "out").glob("*.json")) if (tmp_path / "out").exists() else True


def test_cli_strict_network_exits_2(capsys):
    argv = ["sankofaeye.py", "--domain", TARGET, "--strict-network"]
    with mock.patch.object(sys, "argv", argv), \
         mock.patch("utils.scan_audit.log_cli_scan", return_value=True), \
         mock.patch.object(cli, "run_scan",
                           side_effect=npf.NetworkPreflightError("x")) as rs, \
         pytest.raises(SystemExit) as ex:
        cli.main()
    assert ex.value.code == 2
    assert rs.call_args.kwargs["strict_network"] is True
    assert "[ABORTED] --strict-network" in capsys.readouterr().out


def test_web_status_and_findings_show_preflight_warning(tmp_path, db, models, make_user,
                                                         client_for):
    user = make_user("net@test.local")
    p = tmp_path / "scan.json"
    from utils.aggregator import aggregate
    from utils.risk_scorer import score
    with mock.patch("utils.aggregator.wa_cross_reference", None):
        f = aggregate(subfinder={}, harvester={}, shodan={"status": "skipped"}, hibp={},
                      vt_urlscan={}, darkweb={}, hudsonrock={}, dns={}, ssl={},
                      target=TARGET)
    f["network_preflight"] = {"ok": False, "warning": npf.WARNING}
    p.write_text(json.dumps({"findings": f, "scoring": score(f, {})}))
    job = models.ScanJob(user_id=user.id, domain=TARGET, status="complete",
                         risk_score=6, risk_rating="low", json_path=str(p))
    db.session.add(job)
    db.session.commit()
    c = client_for(user)
    assert c.get(f"/scan/status/{job.id}").get_json()["warning"] == npf.WARNING
    page = c.get(f"/reports/{job.id}/findings").get_data(as_text=True)
    assert "This network cannot resolve DNS TXT records" in page


# ── 3. HIBP off → "Not checked: disabled in config" ───────────

def test_hibp_off_by_default_skipped_with_no_requests(tmp_path):
    assert yaml.safe_load(open(os.path.join(REPO, "config.yaml")))["modules"]["hibp"] is False
    with mock.patch.object(npf.dns.resolver, "resolve", return_value=["ok"]):
        data, hibp_run, out = _run_scan(tmp_path)
    assert not hibp_run.called
    row = lookup(data["findings"]["data_coverage"], "hibp")
    assert row["state"] == "Skipped" and row["reason"] == "disabled in config"
    assert coverage_note(row) == "Not checked: disabled in config"

    from tests.test_report_accuracy import _pdf_text
    pdf = sorted(p for p in out.glob("SankofaEye_*.pdf") if "executive" not in p.name)[-1]
    assert "Not checked: disabled in config" in _pdf_text(str(pdf))


# ── 2b. Censys 401 / 403 mapping ──────────────────────────────

@pytest.mark.parametrize("code,outcome", [
    (200, "OK"), (401, "auth failed"), (403, "no API access on this plan"),
    (422, "auth failed"), (404, "auth failed"),
    (429, "unreachable"), (503, "unreachable"), (None, "unreachable"),
])
def test_censys_outcome_mapping(code, outcome):
    assert check_setup.censys_outcome(code) == outcome


@pytest.mark.parametrize("code,expected", [
    (401, "[FAILED ] Censys API                   auth failed"),
    (403, "[FAILED ] Censys API                   no API access on this plan"),
    (200, "[OK     ] Censys API                   OK"),
])
def test_check_censys_prints_fixed_outcome(code, expected, capsys, monkeypatch):
    monkeypatch.setenv("CENSYS_API_TOKEN", "tok-SECRET-123")
    monkeypatch.delenv("CENSYS_ORG_ID", raising=False)
    with mock.patch("requests.get", return_value=_Resp(code, '{"echo":"tok-SECRET-123"}')) as g:
        check_setup.check_censys()
    out = capsys.readouterr().out
    assert out.startswith(expected)
    assert "tok-SECRET-123" not in out
    url = g.call_args.args[0]
    assert url == "https://api.platform.censys.io/v3/global/asset/host/8.8.8.8"
    assert g.call_args.kwargs["allow_redirects"] is False
    assert g.call_args.kwargs["headers"]["Authorization"] == "Bearer tok-SECRET-123"


def test_check_censys_with_org_uses_free_credits_endpoint(capsys, monkeypatch):
    monkeypatch.setenv("CENSYS_API_TOKEN", "tok")
    monkeypatch.setenv("CENSYS_ORG_ID", "org-uuid-SECRET")
    with mock.patch("requests.get", return_value=_Resp(200)) as g:
        check_setup.check_censys()
    assert g.call_args.args[0].endswith("/v3/accounts/organizations/org-uuid-SECRET/credits")
    assert "org-uuid-SECRET" not in capsys.readouterr().out


def test_check_censys_unreachable_on_exception(capsys, monkeypatch):
    import requests
    monkeypatch.setenv("CENSYS_API_TOKEN", "tok")
    monkeypatch.delenv("CENSYS_ORG_ID", raising=False)
    with mock.patch("requests.get", side_effect=requests.ConnectionError("https://x?k=tok")):
        check_setup.check_censys()
    out = capsys.readouterr().out
    assert "unreachable" in out and "k=tok" not in out


# ── 1. check_setup never prints a key value ───────────────────

def test_check_setup_never_prints_key_values(capsys, monkeypatch):
    secrets = {}
    for i, (key, _fix) in enumerate(check_setup.ENV_KEYS):
        secrets[key] = f"SENTINEL{i}value{key}"
        monkeypatch.setenv(key, secrets[key])
    echo = json.dumps(secrets)                       # a body echoing every secret
    with mock.patch("requests.get", return_value=_Resp(200, echo)), \
         mock.patch.object(check_setup, "_resolve", return_value=True), \
         mock.patch.object(check_setup.shutil, "which", return_value="/bin/subfinder"), \
         mock.patch.object(check_setup, "_run", return_value=(0, "v2.14.0 " + echo)), \
         mock.patch("modules.harvester_module.find_binary", return_value="/bin/theHarvester"):
        rc = check_setup.main(["--env", "/nonexistent/.env"])
    out = capsys.readouterr()
    blob = out.out + out.err
    for value in secrets.values():
        assert value not in blob
    assert "SENTINEL" not in blob
    for key in secrets:
        assert f"{key}" in blob
    assert blob.count("] ") >= len(secrets)
    assert rc in (0, 1)


def test_check_setup_reports_missing_keys(capsys, monkeypatch):
    for key, _fix in check_setup.ENV_KEYS:
        monkeypatch.delenv(key, raising=False)
    check_setup.check_env()
    out = capsys.readouterr().out
    assert out.count("[MISSING]") == len(check_setup.ENV_KEYS)
    assert "next:" in out


def test_check_setup_dns_txt_failure_line(capsys):
    with mock.patch.object(check_setup, "_resolve",
                           side_effect=lambda rtype, ns=None: rtype == "A"):
        check_setup.check_dns()
    out = capsys.readouterr().out
    assert out.count("[OK     ] DNS A") == 2
    assert out.count("[FAILED ] DNS TXT") == 2


# ── 1. theHarvester 5.x ───────────────────────────────────────

def test_harvester_sources_valid_for_v5():
    assert "bing" not in harv.SOURCES.split(",")


def _fake_harvester(returncode=0, payload=None, text=""):
    def _run(cmd, **kw):
        base = cmd[cmd.index("-f") + 1]
        if payload is not None:
            with open(base + ".json", "w") as f:
                json.dump(payload, f)
        return subprocess.CompletedProcess(cmd, returncode, stdout=text, stderr="")
    return _run


def test_harvester_v5_json_parsed_and_scoped():
    payload = {"cmd": "-d example.com.gh", "hosts": ["www.example.com.gh",
                                                      "mail.example.com.gh:1.2.3.4",
                                                      "evil.com", "notexample.com.gh"],
               "emails": ["info@example.com.gh", "cmartorella@edge-security.com"],
               "ips": ["1.2.3.4", "not-an-ip"], "shodan": []}
    banner = "* cmartorella@edge-security.com *"
    with mock.patch.object(harv, "find_binary", return_value="/bin/theHarvester"), \
         mock.patch.object(harv.subprocess, "run",
                           side_effect=_fake_harvester(0, payload, banner)) as run:
        r = harv.run(TARGET)
    assert r["status"] == "ok"
    assert r["hosts"] == ["mail.example.com.gh", "www.example.com.gh"]
    assert r["emails"] == ["info@example.com.gh"]
    assert r["ips"] == ["1.2.3.4"]
    cmd = run.call_args.args[0]
    assert cmd[cmd.index("-b") + 1] == harv.SOURCES and "-q" in cmd


def test_harvester_invalid_source_is_failed_not_ok():
    with mock.patch.object(harv, "find_binary", return_value="/bin/theHarvester"), \
         mock.patch.object(harv.subprocess, "run", side_effect=_fake_harvester(
             1, None, "The following engines are not supported: {'bing'}\n[!] Invalid source.")):
        r = harv.run(TARGET)
    assert r["status"] == "error"
    assert r["error"] == "theHarvester rejected the source list (version mismatch)"


# ── 2d. Censys disabled by default ────────────────────────────

def test_censys_off_by_default_no_requests_disabled_text(tmp_path):
    real = yaml.safe_load(open(os.path.join(REPO, "config.yaml")))
    assert real["modules"]["censys"] is False
    assert "shodan" not in real["modules"]          # old misnamed toggle removed

    cfg = _all_off_config(tmp_path)
    cfg["modules"].pop("censys", None)               # absent key → still off
    patches = _quiet_pipeline()
    for p in patches:
        p.start()
    try:
        with mock.patch.object(npf.dns.resolver, "resolve", return_value=["ok"]), \
             mock.patch.object(cli.censys_mod, "run") as censys_run:
            cli.run_scan(TARGET, cfg, str(tmp_path / "out"))
    finally:
        for p in reversed(patches):
            p.stop()
    assert not censys_run.called
    data = json.loads(sorted((tmp_path / "out").glob("SankofaEye_*.json"))[-1].read_text())
    row = lookup(data["findings"]["data_coverage"], "censys")
    assert row["state"] == "Skipped" and row["reason"] == "disabled in config"
    assert coverage_note(row) == "Not checked: disabled in config"


def test_censys_runs_only_when_enabled(tmp_path):
    cfg = _all_off_config(tmp_path)
    cfg["modules"]["censys"] = True
    patches = _quiet_pipeline()
    for p in patches:
        p.start()
    try:
        with mock.patch.object(npf.dns.resolver, "resolve", return_value=["ok"]), \
             mock.patch.object(cli.censys_mod, "run",
                               return_value={"module": "censys", "status": "skipped",
                                             "error": "CENSYS_API_TOKEN not set",
                                             "hosts": [], "open_ports": [],
                                             "high_risk_ports": [], "cves": []}) as censys_run:
            cli.run_scan(TARGET, cfg, str(tmp_path / "out"))
    finally:
        for p in reversed(patches):
            p.stop()
    assert censys_run.called


def test_censys_module_carries_legacy_note():
    import modules.censys_module as cm
    doc = cm.__doc__
    assert "LEGACY Censys Search API v2" in doc and "Platform API v3" in doc
    assert "Starter plan or" in doc
