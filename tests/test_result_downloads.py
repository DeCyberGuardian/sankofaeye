"""
Downloadable reports: results PDFs (email check + executive check), "Email me the PDF",
and the company group-summary PDF/CSV. Generated in memory; sources mocked.

    venv/bin/python -m pytest tests/test_result_downloads.py
"""

import base64
import os
import re
import tempfile
import zlib

import pytest

import exec_service as svc
from tests.test_exec_invitations import (m, outbox, _enterprise_plan, _csrf, text,  # noqa: F401
                                         EXECS)
from tests.test_exec_checks import (cfg, sources, HR_INFECTED, XON_FOUND, LINK_RE,  # noqa: F401
                                    FORBIDDEN_VALUES, XON_FORBIDDEN, FIVE, HR_CLEAN, HR_OLD,
                                    _setup_confirmed, _invite_tokens, _decide, _results_link,
                                    _run_people, _eng)
from tests.test_self_check import (_plans_from_defaults, _request, _link, _post,  # noqa: F401
                                   _ec_csrf, USER, OTHER)

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def pdf_text(data: bytes) -> str:
    out = b""
    for mt in re.finditer(rb"stream\r?\n(.*?)endstream", data, re.S):
        s = mt.group(1).strip()
        try:
            s = base64.a85decode(s, adobe=True)
        except Exception:
            pass
        try:
            out += zlib.decompress(s)
        except Exception:
            pass
    parts = re.findall(rb"\(((?:\\.|[^\\)])*)\) Tj", out)
    t = " ".join(p.decode("latin-1") for p in parts)
    return re.sub(r"\s+", " ", re.sub(r"\\([()\\])", r"\1", t))


def pdf_metadata(data: bytes) -> str:
    """The uncompressed parts of the file (Info dict, XMP): never the address."""
    return " ".join(m.group(0).decode("latin-1") for m in
                    re.finditer(rb"/(Title|Author|Subject|Keywords|Creator|Producer) \((?:\\.|[^\\)])*\)", data))


def _snapshot():
    files = set()
    for base in (REPO, tempfile.gettempdir()):
        for root, dirs, names in os.walk(base):
            dirs[:] = [d for d in dirs if d not in ("venv", ".git", "__pycache__", "logs")]
            files.update(os.path.join(root, n) for n in names
                         if n.lower().endswith((".pdf", ".csv")))
            if base == tempfile.gettempdir():
                break                                                  # top level only
    return files


def _self_done(m, outbox, make_user, client_for, sources, address=OTHER):
    sources["hr"][address] = HR_INFECTED
    sources["xon"][address] = XON_FOUND
    _request(client_for(make_user(USER)), address)
    tok = _link(outbox, address)
    _post(client_for, tok)
    assert m.SelfCheck.query.one().status == "done"
    return tok


# ── email-check PDF ───────────────────────────────────────────

def test_email_check_pdf_sections_and_safe_metadata(m, outbox, make_user, client_for, cfg,
                                                     sources):
    tok = _self_done(m, outbox, make_user, client_for, sources)
    before = _snapshot()
    r = client_for(None).get(f"/email-check/c/{tok}/pdf")
    assert r.status_code == 200 and r.mimetype == "application/pdf"
    data = r.data
    assert data.startswith(b"%PDF")
    cd = r.headers["Content-Disposition"]
    assert re.fullmatch(r'attachment; filename="SankofaEye-email-check-\d{4}-\d{2}-\d{2}\.pdf"', cd)
    assert OTHER not in cd and "someone" not in cd
    assert r.headers["Cache-Control"] == "no-store" and r.headers["Referrer-Policy"] == "no-referrer"
    t = pdf_text(data)
    for expected in ("Email exposure check", OTHER, "Risk level", "High",
                     "Based only on the sources that could be checked",
                     "Infostealer records (Hudson Rock)", "infostealer infection(s) recorded",
                     "Data breaches (XposedOrNot)", "LinkedIn", "Not checked:", "HIBP not enabled",
                     "What this means:", "What to do now", "multi-factor authentication",
                     "Breach data: XposedOrNot", "Privacy notice version " + svc.SELF_NOTICE_VERSION,
                     "Confidential", "personal security information", "Prepared by:"):
        assert expected in t, expected
    assert "Have I Been Pwned (haveibeenpwned.com)" not in t        # HIBP attribution only when used
    for leak in FORBIDDEN_VALUES + XON_FORBIDDEN:
        assert leak not in t, leak
    # metadata never carries the address (and the body is compressed, so it's nowhere raw)
    meta = pdf_metadata(data)
    assert "/Title" in meta and "/Author" in meta and "/Subject" in meta
    assert OTHER not in meta and OTHER.encode() not in data
    assert _snapshot() == before                                     # nothing written


def test_budget_and_hibp_not_checked_lines_in_pdf(m, outbox, make_user, client_for, cfg,
                                                   sources, monkeypatch, tmp_path):
    from utils import source_budget
    monkeypatch.setenv("SOURCE_BUDGET_DB", str(tmp_path / "b.db"))
    monkeypatch.setattr(source_budget, "settings", lambda: {
        "daily": {"xposedornot": 0}, "scheduled_max_fraction": 0.5})
    _request(client_for(make_user(USER)))
    tok = _link(outbox)
    _post(client_for, tok)
    t = pdf_text(client_for(None).get(f"/email-check/c/{tok}/pdf").data)
    assert "daily budget reached" in t and "HIBP not enabled" in t
    assert "No breaches found in XposedOrNot" not in t               # never clean
    assert "Breach data: XposedOrNot" not in t                       # not used → no attribution


def test_no_pdf_without_a_valid_token(m, outbox, make_user, client_for, cfg, sources):
    c = client_for(make_user(USER))
    _request(c, OTHER)
    tok = _link(outbox, OTHER)
    anon = client_for(None)
    assert anon.get(f"/email-check/c/{tok}/pdf").status_code == 404           # pending
    assert anon.get("/email-check/c/not-a-token/pdf").status_code == 404
    _post(client_for, tok, "not_me")
    assert anon.get(f"/email-check/c/{tok}/pdf").status_code == 404           # cancelled
    # the requester's own logged-in session doesn't help either
    assert c.get(f"/email-check/c/{tok}/pdf").status_code == 404


def test_deleted_check_has_no_pdf(m, outbox, make_user, client_for, cfg, sources):
    tok = _self_done(m, outbox, make_user, client_for, sources)
    _post(client_for, tok, "delete")
    assert client_for(None).get(f"/email-check/c/{tok}/pdf").status_code == 404


# ── "Email me the PDF" ────────────────────────────────────────

def _email_pdf(client_for, path, extra=None):
    anon = client_for(None)
    data = {"csrf_token": _ec_csrf(anon) if path.startswith("/email-check") else _csrf(anon)}
    data.update(extra or {})
    return anon.post(path, data=data)


def test_pdf_emailed_only_to_checked_address_max_two(m, outbox, make_user, client_for, cfg,
                                                     sources):
    tok = _self_done(m, outbox, make_user, client_for, sources)
    path = f"/email-check/c/{tok}/email-pdf"
    assert client_for(None).post(path, data={}).status_code == 400            # CSRF
    for _ in range(2):
        r = _email_pdf(client_for, path, {"to": "attacker@evil.example", "address": USER})
        assert "e-mailed the PDF to the checked address" in r.get_data(as_text=True)
    sent = [x for x in outbox.msgs if x["Subject"] == svc.PDF_SUBJECT]
    assert len(sent) == 2 and {x["To"] for x in sent} == {OTHER}            # never USER/attacker
    att = list(sent[0].iter_attachments())
    assert len(att) == 1 and att[0].get_content_type() == "application/pdf"
    assert OTHER not in att[0].get_filename() and att[0].get_content().startswith(b"%PDF")
    body = sent[0].get_body(preferencelist=("plain",)).get_content()
    assert "personal security information" in body and "forward" in body
    r = _email_pdf(client_for, path)
    assert "already e-mailed this report 2 times" in r.get_data(as_text=True)
    assert len([x for x in outbox.msgs if x["Subject"] == svc.PDF_SUBJECT]) == 2
    rows = " ".join(f"{a.actor_ref} {a.detail}" for a in m.Audit.query.filter_by(
        event="results_pdf_emailed"))
    assert OTHER not in rows and USER not in rows and "selfcheck:" in rows
    log = m.EmailLog.query.filter_by(kind="results_pdf").all()
    assert log and all(x.recipient_hmac and "@" not in x.recipient_hmac for x in log)
    html = client_for(None).get(f"/email-check/c/{tok}").get_data(as_text=True)
    assert "Email me the PDF" not in html and "Download PDF" in html


# ── executive results PDF ─────────────────────────────────────

def test_executive_pdf_and_email_only_to_executive(m, outbox, make_user, client_for, cfg,
                                                   sources):
    sources["hr"][EXECS[0]] = HR_INFECTED
    adm, _ = _setup_confirmed(m, outbox, make_user, client_for)
    _decide(client_for, _invite_tokens(outbox)[EXECS[0]], "yes")
    tok = _results_link(outbox, EXECS[0])
    r = client_for(None).get(f"/exec/r/{tok}/pdf")
    assert r.status_code == 200 and r.headers["Cache-Control"] == "no-store"
    assert "executive-check" in r.headers["Content-Disposition"] and EXECS[0] not in r.headers["Content-Disposition"]
    t = pdf_text(r.data)
    for expected in ("Executive exposure check", EXECS[0], "High", "Not checked:",
                     "Confidential", "Privacy notice version"):
        assert expected in t, expected
    assert EXECS[0] not in pdf_metadata(r.data)
    _email_pdf(client_for, f"/exec/r/{tok}/email-pdf", {"to": "boss@bog.gov.gh"})
    [sent] = [x for x in outbox.msgs if x["Subject"] == svc.PDF_SUBJECT]
    assert sent["To"] == EXECS[0]
    # admin never gets individual files: no admin route, and an admin session alone can't
    assert adm.get("/exec/r/not-a-token/pdf").status_code == 404
    assert not [rule.rule for rule in svc.current_app.url_map.iter_rules()
                if rule.rule.startswith("/admin") and ("pdf" in rule.rule or "csv" in rule.rule)]
    page = adm.get("/admin/engagements").get_data(as_text=True)
    assert "/exec/r/" not in page and ".pdf" not in page
    # withdraw → gone
    anon = client_for(None)
    anon.post(f"/exec/r/{tok}/withdraw", data={"csrf_token": _csrf(anon)})
    assert client_for(None).get(f"/exec/r/{tok}/pdf").status_code == 404


# ── company group summary files ───────────────────────────────

def _status_token(outbox):
    return [t for x in outbox.msgs if "Progress link" in x["Subject"]
            for k, t in LINK_RE.findall(text(x)) if k == "s"][-1]


def test_company_summary_files_after_publish_only_and_no_personal_data(m, outbox, make_user,
                                                                       client_for, cfg, sources):
    sources["xon"][FIVE[1]] = XON_FOUND
    _run_people(m, outbox, make_user, client_for, sources,
                {FIVE[0]: HR_INFECTED, FIVE[1]: HR_CLEAN, FIVE[2]: HR_OLD, FIVE[3]: HR_CLEAN},
                share={FIVE[3]})
    stok = _status_token(outbox)
    anon = client_for(None)
    assert anon.get(f"/exec/s/{stok}/summary.pdf").status_code == 404         # not yet published
    assert anon.get(f"/exec/s/{stok}/summary.csv").status_code == 404
    assert "Download summary" not in anon.get(f"/exec/s/{stok}").get_data(as_text=True)
    svc.publish_summary(_eng(m).id, "admin", "admin@test.local")
    page = anon.get(f"/exec/s/{stok}").get_data(as_text=True)
    assert "Download summary (PDF)" in page and "Download summary (CSV)" in page
    before = _snapshot()
    pdf = anon.get(f"/exec/s/{stok}/summary.pdf")
    csv_r = anon.get(f"/exec/s/{stok}/summary.csv")
    assert _snapshot() == before
    assert pdf.headers["Cache-Control"] == "no-store" and csv_r.headers["Cache-Control"] == "no-store"
    t, c = pdf_text(pdf.data), csv_r.get_data(as_text=True)
    assert "Checks finished" in t and "Risk level: Low" in t and "Risk level: High" in t
    assert "field,value" in c and "Checks finished,4" in c and "Executives sharing their own level,1" in c
    for leak in FIVE + ["LinkedIn", "Adobe", "2026-06-01", "infection", "kofi.it", "Kofi"]:
        assert leak not in t and leak not in c, leak
    assert "@" not in c and "@" not in pdf_metadata(pdf.data)


def test_csv_cells_are_guarded():
    from reports.email_check_pdf import _csv_cell
    assert _csv_cell("=HYPERLINK(1)") == "'=HYPERLINK(1)" and _csv_cell("Low") == "Low"
