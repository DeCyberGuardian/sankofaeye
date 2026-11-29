"""
Phase B: "Analyst pivots" PDF appendix — links and search strings only.
Checks the appendix renders with clickable links, text is escaped, and no
HTTP / network call is made while building it.

    venv/bin/python -m pytest tests/test_analyst_pivots.py
"""

import re
import socket
import urllib.request
from contextlib import ExitStack
from unittest import mock

import yaml
from reportlab.lib.pagesizes import A4
from reportlab.platypus import SimpleDocTemplate

from utils.aggregator import aggregate
from utils.pivots import build_pivots
from utils.risk_scorer import score
from tests.test_report_accuracy import _pdf_text

TARGET = "example.com.gh"

EXPECTED_LINKS = {
    "crt.sh":             "https://crt.sh/?q=%25.example.com.gh",
    "urlscan.io":         "https://urlscan.io/search/#domain%3Aexample.com.gh",
    "Wayback Machine":    "https://web.archive.org/web/*/example.com.gh/*",
    "VirusTotal":         "https://www.virustotal.com/gui/domain/example.com.gh",
    "AlienVault OTX":     "https://otx.alienvault.com/indicator/domain/example.com.gh",
    "Shodan":             "https://www.shodan.io/search?query=hostname%3Aexample.com.gh",
    "Censys":             "https://platform.censys.io/search?q=%22example.com.gh%22",
    "Hunter.io":          "https://hunter.io/search/example.com.gh",
    "GitHub code search": "https://github.com/search?q=%22example.com.gh%22&type=code",
    "Intelligence X":     "https://intelx.io/?s=example.com.gh",
}
EXPECTED_DORKS = [
    "site:example.com.gh filetype:pdf",
    "site:example.com.gh inurl:admin",
    'site:example.com.gh intitle:"index of"',
    "site:example.com.gh ext:sql | ext:bak | ext:env",
]


def _no_network():
    """Fail loudly on any HTTP or socket use."""
    def boom(*a, **k):
        raise AssertionError("network call made while building the pivots appendix")
    stack = ExitStack()
    for target in ("requests.get", "requests.post", "requests.head",
                   "requests.Session.request"):
        stack.enter_context(mock.patch(target, side_effect=boom))
    stack.enter_context(mock.patch.object(urllib.request, "urlopen", side_effect=boom))
    stack.enter_context(mock.patch.object(socket, "create_connection", side_effect=boom))
    stack.enter_context(mock.patch.object(socket, "getaddrinfo", side_effect=boom))
    stack.enter_context(mock.patch("dns.resolver.resolve", side_effect=boom))
    return stack


def _findings():
    with mock.patch("utils.aggregator.wa_cross_reference", None):
        return aggregate(subfinder={}, harvester={}, shodan={"status": "skipped"}, hibp={},
                         vt_urlscan={}, darkweb={}, hudsonrock={}, dns={}, ssl={},
                         target=TARGET)


def test_build_pivots_links_and_dorks():
    pv = build_pivots(TARGET)
    assert {p["label"]: p["url"] for p in pv["links"]} == EXPECTED_LINKS
    assert [d["query"] for d in pv["dorks"]] == EXPECTED_DORKS


def test_pivot_urls_encode_the_domain():
    pv = build_pivots('a b&c"<x>.com')
    for p in pv["links"]:
        assert " " not in p["url"] and '"' not in p["url"] and "<" not in p["url"]
        assert "a%20b%26c%22%3Cx%3E.com" in p["url"]


def test_full_report_renders_appendix_without_network(tmp_path):
    from reports.pdf_generator import generate
    f = _findings()
    s = score(f, {})
    cfg = yaml.safe_load(open("config.yaml"))
    with _no_network():
        path = generate(f, s, cfg, str(tmp_path))

    text = _pdf_text(path)
    assert "Appendix: Analyst pivots" in text
    assert "SankofaEye did not open these links or run these searches" in text
    for label in EXPECTED_LINKS:
        assert label in text
    for dork in EXPECTED_DORKS:
        assert dork.replace('"', "") in text.replace('"', "")

    # Each pivot is a real clickable link annotation (URI action)
    raw = open(path, "rb").read().decode("latin-1")
    uris = set(re.findall(r"/URI \(([^)]*)\)", raw))
    for url in EXPECTED_LINKS.values():
        assert url in uris, url
    # The appendix is the last page
    assert text.rfind("Appendix: Analyst pivots") > text.rfind("Data coverage")


def test_appendix_escapes_hostile_text(tmp_path):
    """A target containing markup characters must not break or inject PDF markup."""
    from reports.pdf_generator import analyst_pivots_section, build_styles
    nasty = 'x.com"><a href="https://evil.example/">pwn</a>&amp;<b>'
    with _no_network():
        story = analyst_pivots_section(nasty, build_styles())
        out = tmp_path / "nasty.pdf"
        SimpleDocTemplate(str(out), pagesize=A4).build(story)
    raw = out.read_bytes().decode("latin-1")
    uris = set(re.findall(r"/URI \(([^)]*)\)", raw))
    # Exactly the 10 pivot links: the injected <a href> created no extra link
    assert len(uris) == len(EXPECTED_LINKS)
    prefixes = tuple(v.split("example.com.gh")[0] for v in EXPECTED_LINKS.values())
    assert all(u.startswith(prefixes) for u in uris)
    assert not any(u.startswith("https://evil.example") for u in uris)
    assert all("evil.example/" not in u for u in uris)     # only ever URL-encoded
    text = _pdf_text(str(out))
    assert "site:x.com" in text                     # dork text kept, escaped not parsed
