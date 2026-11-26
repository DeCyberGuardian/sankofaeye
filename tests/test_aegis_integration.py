"""Aegis-INT integration is env-only and skips cleanly when not configured."""

import json
import sys
import urllib.request

import pytest

import aegis_integration.aegis_push as push
import aegis_integration.sankofaeye_bridge as bridge

VARS = ("AEGIS_INT_URL", "AEGIS_INT_TOKEN")
SECRETISH_URL = "http://secret-host.internal"
SECRETISH_TOKEN = "tok-should-never-print"


@pytest.fixture
def findings_json(tmp_path):
    """Minimal SankofaEye JSON that yields events in both integrations."""
    p = tmp_path / "SankofaEye_example.com_20260101.json"
    p.write_text(json.dumps({
        "findings": {"target": "example.com",
                     "subdomains": {"list": [f"s{i}.example.com" for i in range(8)]},
                     "dns_security": {"spf": "missing", "dmarc": "missing", "dkim": "missing"}},
        "scoring": {"score": 55, "rating": "MEDIUM"},
    }))
    return str(p)


@pytest.fixture
def no_network(monkeypatch):
    def _boom(*a, **k):
        raise AssertionError("Aegis-INT must not be contacted when unconfigured")
    monkeypatch.setattr(urllib.request, "urlopen", _boom)


@pytest.fixture
def unset_env(monkeypatch):
    for v in VARS:
        monkeypatch.delenv(v, raising=False)


def test_no_hardcoded_fallbacks(unset_env):
    cfg = push.AegisPushConfig()
    assert cfg.url == "" and cfg.token == ""
    assert cfg.missing() == ["AEGIS_INT_URL", "AEGIS_INT_TOKEN"]


def test_push_skips_cleanly_when_unset(unset_env, no_network, findings_json, capsys):
    assert push.push_to_aegis(findings_json) is None
    out = capsys.readouterr().out.strip().splitlines()
    assert out == ["[Aegis-INT] Push skipped — AEGIS_INT_URL and AEGIS_INT_TOKEN not set"]


@pytest.mark.parametrize("present, value, missing", [
    ("AEGIS_INT_URL", SECRETISH_URL, "AEGIS_INT_TOKEN"),
    ("AEGIS_INT_TOKEN", SECRETISH_TOKEN, "AEGIS_INT_URL"),
])
def test_push_names_only_the_missing_var_and_never_prints_values(
        unset_env, no_network, findings_json, capsys, monkeypatch, present, value, missing):
    monkeypatch.setenv(present, value)
    assert push.push_to_aegis(findings_json) is None
    out = capsys.readouterr().out
    assert f"Push skipped — {missing} not set" in out
    assert value not in out and present not in out


def test_push_cli_skips_cleanly_when_unset(unset_env, no_network, findings_json, capsys, monkeypatch):
    monkeypatch.setattr(sys, "argv", ["aegis_push.py", "--json", findings_json])
    push._cli()                                   # returns, no SystemExit / crash
    out = capsys.readouterr().out
    assert "[Aegis-INT] Push skipped — AEGIS_INT_URL and AEGIS_INT_TOKEN not set" in out


def test_bridge_skips_cleanly_when_unset(unset_env, no_network, findings_json, capsys, monkeypatch):
    monkeypatch.setattr(sys, "argv", ["sankofaeye_bridge.py", "--json", findings_json])
    bridge.main()                                 # returns, no SystemExit / crash
    out = capsys.readouterr().out
    assert "Events generated: 0" not in out       # the skip path, not the "no events" exit
    assert "Aegis-INT submit skipped — AEGIS_INT_URL and AEGIS_INT_TOKEN not set" in out


def test_bridge_never_prints_a_set_token(unset_env, no_network, findings_json, capsys, monkeypatch):
    monkeypatch.setenv("AEGIS_INT_TOKEN", SECRETISH_TOKEN)
    monkeypatch.setattr(sys, "argv", ["sankofaeye_bridge.py", "--json", findings_json])
    bridge.main()
    out = capsys.readouterr().out
    assert "Aegis-INT submit skipped — AEGIS_INT_URL not set" in out
    assert SECRETISH_TOKEN not in out


def test_cli_flags_for_url_and_token_are_gone(findings_json, monkeypatch):
    for mod, entry in ((push, push._cli), (bridge, bridge.main)):
        monkeypatch.setattr(sys, "argv", ["x", "--json", findings_json, "--token", "t"])
        with pytest.raises(SystemExit):           # argparse: unrecognised argument
            entry()
