"""
Every table with a dark header bar must have white header text.

TableStyle TEXTCOLOR does not apply to Paragraph cells; their colour comes from
the paragraph style. This records every Table built while generating the full
report and the one-pager, and checks row 0 of each dark-header table.

    venv/bin/python -m pytest tests/test_table_headers.py
"""

from unittest import mock

import yaml
from reportlab.lib import colors
from reportlab.platypus import Paragraph, Table

import reports.executive_onepager as onepager
import reports.pdf_generator as pdfgen
from utils.aggregator import aggregate
from utils.risk_scorer import score

TARGET = "example.com.gh"


def _lum(c) -> float:
    c = colors.toColor(c)
    return 0.2126 * c.red + 0.7152 * c.green + 0.0722 * c.blue


class _Recorder:
    """Table subclass factory that remembers every table and its style commands."""

    def __init__(self):
        self.tables = []
        rec = self

        class RecTable(Table):
            def __init__(self, data, *a, **k):
                super().__init__(data, *a, **k)
                self._rec_data = data
                self._rec_cmds = []
                rec.tables.append(self)

            def setStyle(self, tblstyle):
                cmds = tblstyle.getCommands() if hasattr(tblstyle, "getCommands") else tblstyle
                self._rec_cmds.extend(list(cmds))
                return super().setStyle(tblstyle)

        self.cls = RecTable

    def dark_header_tables(self):
        out = []
        for t in self.tables:
            for cmd in t._rec_cmds:
                if (cmd[0] == "BACKGROUND" and cmd[1][1] == 0 and cmd[2][1] == 0
                        and _lum(cmd[3]) < 0.35):
                    out.append(t)
                    break
        return out


def _rich_findings():
    """Findings that switch on as many dark-header table sections as practical."""
    dns = {"status": "ok",
           "spf": {"status": "ok", "present": False, "strength": "none"},
           "dmarc": {"status": "ok", "present": False},
           "dkim": {"status": "ok", "present": False, "found_selectors": []},
           "mx": {"status": "ok", "records": []}, "ns": {"status": "ok"}, "issues": []}
    with mock.patch("utils.aggregator.wa_cross_reference", None):
        f = aggregate(
            subfinder={"status": "ok", "subdomains": [f"s{i}.{TARGET}" for i in range(25)]},
            harvester={}, shodan={"status": "skipped"}, hibp={}, vt_urlscan={},
            darkweb={}, hudsonrock={"status": "ok", "total_employees": 2,
                                    "compromised_employees": [{"email": f"a@{TARGET}"}]},
            dns=dns, ssl={"status": "ok", "self_signed": [f"dev.{TARGET}"],
                          "certificates": [], "total_checked": 1},
            target=TARGET,
            rdap={"module": "rdap", "status": "ok", "registrar": "Good Registrar Ltd",
                  "created": "2010-01-01", "updated": "2025-06-01", "expires": "2030-01-01",
                  "nameservers": [f"ns1.{TARGET}"], "status_flags": ["active"],
                  "source": "rdap", "retrieved_at": "2026-11-29"},
            wayback={"module": "wayback", "status": "ok", "stats": {"matched": 1},
                     "records": [{"pattern": "admin", "host": TARGET, "path": "/admin",
                                  "year": "2020"}]},
            network={"module": "network", "status": "ok",
                     "records": [{"ip": "1.2.3.4", "asn": {"asn": 64500, "holder": "Example Net"},
                                  "internetdb": {"ports": [443], "tags": []},
                                  "hosting": "cloud"}],
                     "stats": {"public_ips": 1}},
        )
    f["momo_exposure"] = {"operator": "MTN", "exposed_services": [
        {"subdomain": f"momo.{TARGET}", "service_type": "API", "severity": "HIGH",
         "mitre": "T1190"}]}
    f["security_headers"] = {"reachable": True, "grade": "C", "score": 50,
                             "colour_hex": "#FBC02D", "present": {}}
    f["persona_monitoring"] = {"target": TARGET, "total": 1, "executives_found": ["A"],
                               "brand_hits": [], "hits": [
                                   {"subject": "A", "type": "executive", "source": "forum",
                                    "snippet": "mention"}]}
    f["supplier_risk"] = {"total_vendors": 1, "high_risk_count": 0,
                          "weakest_link": {"name": "Vendor", "severity": "low",
                                           "risk_score": 10},
                          "vendors": [{"name": "Vendor", "domain": "vendor.example",
                                       "criticality": "high", "risk_score": 10,
                                       "severity": "low", "issues": ["no DMARC"]}]}
    return f


def _check(rec, min_tables):
    dark = rec.dark_header_tables()
    assert len(dark) >= min_tables, f"only {len(dark)} dark-header tables rendered"
    bad = []
    for t in dark:
        for cell in t._rec_data[0]:
            if isinstance(cell, Paragraph) and _lum(cell.style.textColor) < 0.9:
                bad.append(cell.getPlainText()[:40])
    assert not bad, f"dark header text on dark bar: {bad}"
    return dark


def test_full_report_dark_headers_are_white(tmp_path):
    from utils.compliance_mapper import map_compliance
    f = _rich_findings()
    s = score(f, {})
    try:
        f["compliance"] = map_compliance(f, s)
    except Exception:
        pass                                   # compliance table optional for this test
    cfg = yaml.safe_load(open("config.yaml"))
    rec = _Recorder()
    with mock.patch.object(pdfgen, "Table", rec.cls):
        pdfgen.generate(f, s, cfg, str(tmp_path))
    dark = _check(rec, min_tables=8)
    heads = {c.getPlainText() for t in dark for c in t._rec_data[0] if isinstance(c, Paragraph)}
    # Domain History + network + appendix headers are among those checked
    for h in ("Field", "Pattern", "Holder", "Source", "Looks for"):
        assert h in heads, h


def test_onepager_dark_headers_are_white(tmp_path):
    f = _rich_findings()
    s = score(f, {})
    assert len(s["findings"]) > 3                 # "Additional Findings" table renders
    cfg = yaml.safe_load(open("config.yaml"))
    rec = _Recorder()
    with mock.patch.object(onepager, "Table", rec.cls):
        onepager.generate(f, s, cfg, str(tmp_path))
    dark = _check(rec, min_tables=1)
    heads = {c.getPlainText() for t in dark for c in t._rec_data[0] if isinstance(c, Paragraph)}
    assert "What it means" in heads


def test_light_header_tables_keep_dark_text():
    S = pdfgen.build_styles()
    box = pdfgen.build_coverage_box([{"key": "dns", "label": "DNS records", "state": "OK",
                                      "reason": ""}], S)
    assert all(_lum(c.style.textColor) < 0.5 for c in box._cellvalues[0])


def test_header_style_matches_body_bold_except_colour():
    S = pdfgen.build_styles()
    th, bb = S["Table_Head"], S["Body_Bold"]
    assert (th.fontName, th.fontSize, th.leading) == (bb.fontName, bb.fontSize, bb.leading)
    assert _lum(th.textColor) > 0.99


def _threat_findings():
    """Threat-intel + Phase C data: OTX, URLhaus, ThreatFox, WA actors / IOCs,
    Hunter.io, GitHub and SecurityTrails tables."""
    with mock.patch("utils.aggregator.wa_cross_reference", None):
        f = aggregate(
            subfinder={"status": "ok", "subdomains": [f"www.{TARGET}"]},
            harvester={}, shodan={"status": "skipped"}, hibp={}, vt_urlscan={},
            darkweb={}, hudsonrock={}, dns={}, ssl={}, target=TARGET,
            otx={"module": "otx", "status": "ok", "pulse_count": 1,
                 "pulses": [{"name": "Phishing kit", "tags": ["phishing"],
                             "created": "2026-01-01", "modified": "2026-02-01"}],
                 "passive_dns_count": 3, "url_count": 2},
            urlhaus={"module": "urlhaus", "status": "ok", "hosts_checked": [TARGET],
                     "online": [{"url_status": "online", "url_host": TARGET,
                                 "url_path": "/x.exe", "date_added": "2026-11-01"}],
                     "historical": []},
            threatfox={"module": "threatfox", "status": "ok",
                       "iocs": [{"ioc_host": f"cdn.{TARGET}", "ioc_type": "domain",
                                 "threat_type": "botnet_cc", "malware": "Example",
                                 "first_seen": "2026-10-01", "last_seen": "2026-11-01"}]},
            hunter={"module": "hunter", "status": "ok", "pattern": "{first}",
                    "total": 5, "personal_count": 3, "generic_count": 2,
                    "departments": {}, "role_counts": {"info": 1, "finance": 1}},
            github={"module": "github", "status": "ok", "total_count": 1,
                    "secret_matches": 0, "incomplete_results": False,
                    "matches": [{"repo": "acme/app", "repo_url": "https://github.com/acme/app",
                                 "path": "README.md", "file_url": "", "secret_type": None}]},
            securitytrails={"module": "securitytrails", "status": "ok", "subdomain_count": 4,
                            "history_pages": 1,
                            "dns_history_a": [{"ips": ["1.2.3.4"], "organizations": ["Org"],
                                               "first_seen": "2020-01-01",
                                               "last_seen": "2024-01-01"}]},
        )
    f["wa_intel"] = {
        "status": "ok", "sector": ["financial"], "relevant_incidents": [],
        "risk_context": "Context sentence.",
        "relevant_actors": [{"name": "Example Group", "relevance": "HIGH",
                             "source_url": "https://example.org/report",
                             "source_date": "2025-01-01", "confidence": "medium",
                             "evidence": ["Observed in this scan: online URLhaus listing"],
                             "ghana_notes": "Regional note."}],
        "ioc_matches": [{"pattern": "<bank>-<country>-login.<tld>", "type": "lookalike",
                         "note": "Illustrative pattern."}],
    }
    return f


def test_threat_intel_and_osint_tables_have_white_headers(tmp_path):
    f = _threat_findings()
    s = score(f, {})
    cfg = yaml.safe_load(open("config.yaml"))
    rec = _Recorder()
    with mock.patch.object(pdfgen, "Table", rec.cls):
        pdfgen.generate(f, s, cfg, str(tmp_path))
    dark = _check(rec, min_tables=8)
    heads = {c.getPlainText() for t in dark for c in t._rec_data[0] if isinstance(c, Paragraph)}
    for h in ("Pulse",                                 # OTX
              "Date added",                            # URLhaus
              "Malware",                               # ThreatFox
              "Actor", "Why listed",                   # WA threat actors
              "Illustrative lookalike pattern",        # IOC
              "Role address",                          # Hunter.io
              "Repository", "Secret type",             # GitHub
              "IP address(es)"):                       # SecurityTrails
        assert h in heads, h
