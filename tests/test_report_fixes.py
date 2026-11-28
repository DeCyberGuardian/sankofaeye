"""
Tests for three report fixes: Wayback path matching, compliance labels,
and email-security wording. No network.

    venv/bin/python -m pytest tests/test_report_fixes.py
"""

import json
import os
from unittest import mock

import pytest
import yaml

import modules.history_module as hm
from utils.aggregator import aggregate
from utils.compliance_mapper import (
    map_compliance, NO_GAPS_LABEL, GAPS_LABEL, PASSIVE_FOOTNOTE, compliance_footnotes,
)
from utils.email_scorer import (
    score_email_security, INCOMPLETE_SENTENCE, posture_sentence,
)
from utils.risk_scorer import score
from tests.test_report_accuracy import _pdf_text


def _cfg():
    return yaml.safe_load(open("config.yaml"))


def _dns(spf_strength="strong", dmarc_present=False, dmarc_policy=None, dkim=False):
    spf = ({"status": "ok", "present": False, "strength": "none"} if spf_strength == "missing"
           else {"status": "ok", "present": True, "strength": spf_strength,
                 "record": "v=spf1 include:_spf.example.net -all"})
    dmarc = {"status": "ok", "present": dmarc_present}
    if dmarc_present:
        dmarc.update({"policy": dmarc_policy, "pct": 100})
    return {"status": "ok", "spf": spf, "dmarc": dmarc,
            "dkim": {"status": "ok", "present": dkim,
                     "found_selectors": ["google"] if dkim else []},
            "mx": {"status": "ok", "records": []}, "ns": {"status": "ok"}, "issues": []}


def _agg(**kw):
    base = dict(subfinder={"status": "ok", "subdomains": []}, harvester={},
                shodan={"status": "skipped"}, hibp={}, vt_urlscan={}, darkweb={},
                hudsonrock={}, dns={}, ssl={}, target="example.com.gh")
    base.update(kw)
    with mock.patch("utils.aggregator.wa_cross_reference", None):
        return aggregate(**base)


# ── 1. Wayback sensitive paths ───────────────────────────────

@pytest.mark.parametrize("path,label", [
    ("/wp-content/plugins/jnews-social-login/assets/x", None),   # substring only
    ("/my-admin-tools/page", None),
    ("/badminton/club", None),
    ("/login", "login"),
    ("/user/login.php", "login"),
    ("/admin/", "admin"),
    ("/administrator/index.php", "admin"),
    ("/wp-admin/", "wp-admin"),
    ("/.env", ".env"),
    ("/.git/config", ".git"),
    ("/db/site_2019.sql", ".sql"),
    ("/old/index.php.bak", ".bak"),
    ("/backup/", "backup"),
    ("/phpmyadmin/index.php", "phpmyadmin"),
    ("/wp-config.php", "config"),
])
def test_wayback_matches_whole_segments(path, label):
    assert hm.match_pattern(path) == label


@pytest.mark.parametrize("path", [
    "/admin/logo.png", "/login/app.js", "/staff/photo.JPG", "/admin/theme.css",
    "/backup/font.woff2", "/admin/app.js.map", "/.well-known/security.txt",
    "/.well-known/admin", "/admin/favicon.ico",
])
def test_wayback_excludes_static_assets_and_well_known(path):
    assert hm.match_pattern(path) is None


@pytest.mark.parametrize("path,label", [
    ("/wp-content/uploads/2020/05/annual-report.pdf", "document"),
    ("/uploads/staff-list.xlsx", "document"),
    ("/upload/data.csv", "document"),
    ("/uploads/archive.tar.gz", "document"),
    ("/uploads/page.html", None),
    ("/uploads/", None),
    ("/wp-content/uploads/2020/05/banner.jpg", None),
])
def test_wayback_upload_needs_document_extension(path, label):
    assert hm.match_pattern(path) == label


def _cdx(rows):
    return [["original", "timestamp", "statuscode"]] + rows


def _run_wayback(rows):
    resp = mock.Mock(status_code=200, json=mock.Mock(return_value=_cdx(rows)), text="x")
    with mock.patch.object(hm.requests, "get", return_value=resp), \
         mock.patch.object(hm.time, "sleep"):
        return hm.run_wayback("example.com.gh")


def test_wayback_dedupe_keeps_latest_year_and_risk_order():
    rows = [
        ["https://example.com.gh/admin/", "20150101000000", "200"],
        ["https://example.com.gh/Admin", "20210101000000", "200"],
        ["https://example.com.gh/admin/?next=/x", "20180101000000", "200"],
        ["https://example.com.gh/uploads/cv.pdf", "20200101000000", "200"],
        ["https://example.com.gh/.env", "20190101000000", "200"],
        ["https://example.com.gh/jnews-social-login/assets/a", "20200101000000", "200"],
        ["https://example.com.gh/admin/logo.png", "20200101000000", "200"],
    ]
    r = _run_wayback(rows)
    admin = [x for x in r["records"] if x["pattern"] == "admin"]
    assert len(admin) == 1 and admin[0]["year"] == "2021"
    assert [x["pattern"] for x in r["records"]] == [".env", "admin", "document"]
    assert r["stats"]["matched"] == 3


def test_wayback_pdf_shows_15_rows_plus_more_and_note_uses_filtered_count(tmp_path):
    from reports.pdf_generator import generate
    rows = [[f"https://example.com.gh/uploads/doc{i}.pdf", "20200101000000", "200"]
            for i in range(20)]
    rows += [["https://example.com.gh/.env", "20190101000000", "200"],
             ["https://example.com.gh/style/main.css", "20190101000000", "200"],
             ["https://example.com.gh/x-login-widget/y", "20190101000000", "200"]]
    r = _run_wayback(rows)
    assert r["stats"]["matched"] == 21
    f = _agg(wayback=r)
    s = score(f, {})
    note = next(n for n in s["notes"] if n["finding"] == "Historical sensitive paths")
    assert note["detail"].startswith("21 archived URL(s)")
    text = _pdf_text(generate(f, s, _cfg(), str(tmp_path)))
    assert "+6 more" in text
    assert text.index("/.env") < text.index("/uploads/doc")       # risk order
    shown = sum(1 for i in range(20) if f"/uploads/doc{i}.pdf" in text)
    assert shown == 14                                            # 15 rows incl. .env


# ── 2. Compliance labels ─────────────────────────────────────

def test_compliance_never_says_compliant():
    clean = map_compliance(_agg(dns=_dns(dmarc_present=True, dmarc_policy="reject",
                                         dkim=True)), {"findings": []})
    for fw in clean.values():
        assert fw["label"] == NO_GAPS_LABEL and fw["score"] == 100
        assert "compliant" not in fw["status"]

    gaps = map_compliance(_agg(dns=_dns()), {"findings": []})
    bog = gaps["bog"]
    assert bog["label"] == GAPS_LABEL and "compliant" not in bog["status"]


def test_missing_dmarc_maps_where_covered_and_footnotes_dpc():
    comp = map_compliance(_agg(dns=_dns()), {"findings": []})
    bog_gap = next(g for g in comp["bog"]["gaps"] if g["id"] == "BOG-01")
    assert "dmarc_missing" in bog_gap["triggered_by"]
    # DPC has no email-security control: no invented gap, footnote instead
    assert not any("dmarc_missing" in g["triggered_by"] for g in comp["dpc"]["gaps"])
    assert "missing DMARC" in comp["dpc"]["unmapped_email_findings"]
    notes = compliance_footnotes(comp)
    assert notes[0] == PASSIVE_FOOTNOTE
    assert any(n.startswith("DPC / Act 843: no control") and "missing DMARC" in n
               for n in notes)


def test_supplier_hook_never_sets_compliant():
    from utils.supplier_risk import apply_bog_supplier_hook
    comp = map_compliance(_agg(dns=_dns(dmarc_present=True, dmarc_policy="reject",
                                        dkim=True)), {"findings": []})
    out = apply_bog_supplier_hook(comp, {"high_risk_count": 1, "weakest_link": {
        "name": "V", "domain": "v.example", "risk_score": 80}, "vendors": []})
    assert "compliant" not in out["bog"]["status"]
    assert out["bog"]["label"] == GAPS_LABEL


def test_pdf_compliance_labels_and_footnote(tmp_path):
    from reports.pdf_generator import generate
    f = _agg(dns=_dns())
    s = score(f, {})
    f["compliance"] = map_compliance(f, s)
    text = _pdf_text(generate(f, s, _cfg(), str(tmp_path)))
    assert "COMPLIANT" not in text
    assert "Gaps detected" in text
    assert "A passive external scan cannot establish regulatory" in text
    assert "no control in this framework mapping covers email" in text


def test_dashboard_labels_and_footnote(app, make_user, client_for, db, models, tmp_path):
    user = make_user("dash@test.local")
    f = _agg(dns=_dns())
    comp = map_compliance(f, {"findings": []})
    comp["nca"].update({"status": "compliant", "score": 100, "gaps": []})  # old JSON
    comp["nca"].pop("label", None)
    path = os.path.join(str(tmp_path), "scan.json")
    with open(path, "w") as fh:
        json.dump({"findings": {"target": "example.com.gh", "compliance": comp},
                   "scoring": {}}, fh)
    db.session.add(models.ScanJob(user_id=user.id, domain="example.com.gh",
                                  status="complete", json_path=path))
    db.session.commit()
    html = client_for(user).get("/dashboard").get_data(as_text=True)
    assert "COMPLIANT" not in html and "NON COMPLIANT" not in html
    assert "compliant" not in html.lower().replace("compliance", "")
    assert "Gaps detected" in html
    assert NO_GAPS_LABEL in html
    assert PASSIVE_FOOTNOTE in html


# ── 3. Email wording ─────────────────────────────────────────

def test_dmarc_detail_with_strong_spf():
    s = score(_agg(dns=_dns(spf_strength="strong")), {})
    f = next(x for x in s["findings"] if x["finding"].startswith("DMARC"))
    assert f["detail"] == ("No DMARC record. SPF -all limits envelope spoofing, but spoofed "
                           "From: headers are not rejected or reported without DMARC.")
    assert "unrestricted" not in f["detail"]


@pytest.mark.parametrize("strength", ["missing", "weak", "none"])
def test_dmarc_detail_unrestricted_only_when_spf_weak_or_missing(strength):
    s = score(_agg(dns=_dns(spf_strength=strength)), {})
    f = next(x for x in s["findings"] if x["finding"].startswith("DMARC"))
    assert "completely unrestricted" in f["detail"]


def test_dkim_not_detected_scores_half():
    sc = score_email_security(_dns(dmarc_present=True, dmarc_policy="reject"))
    assert sc.dkim_score == 12 and sc.dkim_max == 25
    assert sc.dkim_label == "DKIM: not detected (common selectors)"
    found = score_email_security(_dns(dmarc_present=True, dmarc_policy="reject", dkim=True))
    assert found.dkim_score == 25


def test_scorecard_sentence_strong_spf_grade_d_or_f():
    sc = score_email_security(_dns(spf_strength="strong"))      # 25 + 0 + 12 = 37 → D
    assert sc.grade in ("D", "F")
    assert sc.summary == INCOMPLETE_SENTENCE
    assert posture_sentence(sc) == INCOMPLETE_SENTENCE
    assert "impersonat" not in sc.summary.lower()


def test_impersonation_reserved_for_weak_spf_and_no_dmarc():
    bad = score_email_security(_dns(spf_strength="missing"))
    assert bad.grade == "F"
    assert "impersonat" in bad.summary.lower()
    assert "impersonated by anyone" in posture_sentence(bad)

    # Weak SPF but DMARC present (p=none): F grade, yet not "impersonated by anyone"
    mid = score_email_security(_dns(spf_strength="weak", dmarc_present=True,
                                    dmarc_policy="none"))
    assert mid.grade in ("D", "F")
    assert "impersonat" not in mid.summary.lower()
    assert posture_sentence(mid) == INCOMPLETE_SENTENCE


def test_onepager_email_wording(tmp_path):
    from reports.executive_onepager import generate as gen_one
    f = _agg(dns=_dns(spf_strength="strong"))
    s = score(f, {})
    text = _pdf_text(gen_one(f, s, _cfg(), str(tmp_path)))
    assert "Email authentication is incomplete" in text
    assert "impersonated by anyone" not in text
    assert "Anyone on the internet can send emails" not in text

    f2 = _agg(dns=_dns(spf_strength="missing"))
    text2 = _pdf_text(gen_one(f2, score(f2, {}), _cfg(), str(tmp_path / "b")))
    assert "impersonated by anyone" in text2
