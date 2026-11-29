"""
SankofaEye — PDF Report Generator
Brand strings come from config.yaml (brand:)

Generates a branded Exposure Report in PDF format using ReportLab.
"""

from logging import config
import os
from datetime import datetime
from reportlab.lib.pagesizes import A4
from reportlab.lib import colors
from reportlab.lib.units import mm
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
    HRFlowable, PageBreak, KeepTogether,
)
from reportlab.graphics.shapes import Drawing, Wedge, Circle, String, Rect
from reportlab.graphics import renderPDF
from reportlab.lib.enums import TA_LEFT, TA_CENTER, TA_RIGHT
from utils.logger import SankofaLogger
from utils.email_scorer import score_email_security
from utils.coverage import (
    checked as cov_checked, not_checked_text, get_coverage, count_or_na,
    coverage_note, UNSUPPORTED_REASON, FULL_NOTE_REASONS,
)
from utils.text import truncate_words
from utils.brand import brand as brand_of, logo_path as brand_logo_path
from utils.pivots import build_pivots
from utils.completeness import (
    is_provisional, score_text, provisional_line, INCOMPLETE_TEXT,
)
from utils.compliance_mapper import status_label, compliance_footnotes
from modules.network_module import exposed_host_stats
from modules.history_module import pattern_rank, MAX_REPORT_ROWS
from xml.sax.saxutils import escape as xml_escape

# Correctly integrated modular attack path utils
from utils.attack_path import build_attack_path, get_killchain_flowable
from reportlab.platypus import Image as RLImage


log = SankofaLogger("pdf_generator")

# ── Brand colours ─────────────────────────────────────────────
C_DARK       = colors.HexColor("#005F5F")
C_PRIMARY    = colors.HexColor("#008080")
C_ACCENT     = colors.HexColor("#FFD700")
C_CRITICAL   = colors.HexColor("#D32F2F")
C_HIGH       = colors.HexColor("#F57C00")
C_MEDIUM     = colors.HexColor("#FBC02D")
C_LOW        = colors.HexColor("#388E3C")
C_INFO       = colors.HexColor("#1565C0")
C_BG_LIGHT   = colors.HexColor("#F5F5F5")
C_BORDER     = colors.HexColor("#E0E0E0")
C_WHITE      = colors.white
C_TEXT       = colors.HexColor("#212121")
C_MUTED      = colors.HexColor("#757575")

SEVERITY_COLOURS = {
    "critical": C_CRITICAL,
    "high":     C_HIGH,
    "medium":   C_MEDIUM,
    "low":      C_LOW,
    "informational": C_INFO,
}

PAGE_W, PAGE_H = A4
MARGIN = 20 * mm

COVERAGE_COLOURS = {"OK": "#388E3C", "Failed": "#D32F2F", "Skipped": "#757575"}


def build_coverage_box(coverage: list, S: dict) -> Table:
    """'Data coverage' box: each source as OK / Failed / Skipped + short reason."""
    rows = [[Paragraph("<b>Data coverage</b>", S["Body"]),
             Paragraph("<b>Status</b>", S["Body"]),
             Paragraph("<b>Note</b>", S["Body"])]]
    for c in coverage:
        col = COVERAGE_COLOURS.get(c["state"], "#757575")
        note = coverage_note(c)
        rows.append([Paragraph(c["label"], S["Small"]),
                     Paragraph(f"<font color='{col}'><b>{c['state']}</b></font>", S["Small"]),
                     Paragraph(note, S["Small"])])
    t = Table(rows, colWidths=[50*mm, 20*mm, PAGE_W - 2*MARGIN - 70*mm])
    t.setStyle(TableStyle([
        ("BACKGROUND",    (0, 0), (-1, 0), C_BG_LIGHT),
        ("BOX",           (0, 0), (-1, -1), 0.5, C_PRIMARY),
        ("INNERGRID",     (0, 0), (-1, -1), 0.25, C_BORDER),
        ("TOPPADDING",    (0, 0), (-1, -1), 3),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
        ("LEFTPADDING",   (0, 0), (-1, -1), 6),
        ("VALIGN",        (0, 0), (-1, -1), "MIDDLE"),
    ]))
    return t


def _hist_table(rows, widths):
    t = Table(rows, colWidths=widths)
    t.setStyle(TableStyle([
        ("BACKGROUND",    (0, 0), (-1,  0), C_DARK),
        ("TEXTCOLOR",     (0, 0), (-1,  0), C_WHITE),
        ("GRID",          (0, 0), (-1, -1), 0.25, C_BORDER),
        ("ROWBACKGROUNDS",(0, 1), (-1, -1), [C_WHITE, C_BG_LIGHT]),
        ("TOPPADDING",    (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ("LEFTPADDING",   (0, 0), (-1, -1), 5),
        ("VALIGN",        (0, 0), (-1, -1), "MIDDLE"),
    ]))
    return t


def _attr(value: str) -> str:
    """Escape for a ReportLab markup attribute value (href)."""
    return xml_escape(str(value or ""), {'"': "&quot;", "'": "&apos;"})


def analyst_pivots_section(target: str, S: dict) -> list:
    """
    Final appendix: clickable third-party links and Google dork strings for
    the analyst to open by hand. Strings only — nothing is fetched or searched.
    All text is escaped; the domain is URL-encoded inside links.
    """
    pv = build_pivots(target)
    full_w = PAGE_W - 2 * MARGIN
    link_col = C_PRIMARY.hexval()[2:]
    # URLs have no spaces: let them break anywhere instead of overflowing the cell
    url_style = ParagraphStyle("PivotURL", parent=S["Code"], fontSize=7, leading=9,
                               wordWrap="CJK")
    out = [Paragraph("Appendix: Analyst pivots", S["Section_H"]),
           HRFlowable(width="100%", thickness=1, color=C_PRIMARY, spaceAfter=6),
           Paragraph(
               "Links and search strings for continuing the investigation by hand. "
               "SankofaEye did not open these links or run these searches. Some sites "
               "require an account, and opening a link tells that site you are "
               "researching this domain.", S["Small"]),
           Spacer(1, 3*mm)]

    rows = [[Paragraph(h, S["Table_Head"]) for h in ("Source", "Shows", "Link")]]
    for p in pv["links"]:
        rows.append([
            Paragraph(xml_escape(p["label"]), S["Body"]),
            Paragraph(xml_escape(p["purpose"]), S["Small"]),
            Paragraph(f'<a href="{_attr(p["url"])}" color="#{link_col}">'
                      f'<u>{xml_escape(p["url"])}</u></a>', url_style),
        ])
    out.append(_hist_table(rows, [32*mm, 48*mm, full_w - 80*mm]))
    out.append(Spacer(1, 5*mm))

    out.append(Paragraph("<b>Google search strings (copy into a search engine)</b>", S["Body"]))
    out.append(Spacer(1, 2*mm))
    rows = [[Paragraph(h, S["Table_Head"]) for h in ("Looks for", "Search string")]]
    for d in pv["dorks"]:
        rows.append([Paragraph(xml_escape(d["purpose"]), S["Small"]),
                     Paragraph(xml_escape(d["query"]), S["Code"])])
    out.append(_hist_table(rows, [60*mm, full_w - 60*mm]))
    return out


def _domain_history_section(findings: dict, hist: dict, cov: dict, S: dict) -> list:
    """
    'Domain History' section. Only allowlisted RDAP fields are rendered
    (never contact names, emails, phones or addresses); Wayback paths are
    already sanitized by the module and are escaped again here.
    """
    esc = lambda v: xml_escape(str(v or ""))
    out = [Paragraph("Domain History", S["Section_H"]),
           HRFlowable(width="100%", thickness=1, color=C_PRIMARY, spaceAfter=6),
           Paragraph("Passive third-party data only: no requests were sent to the "
                     "target's servers by this section's sources.", S["Small"]),
           Spacer(1, 2*mm)]
    full_w = PAGE_W - 2*MARGIN

    def _not_ok(key):
        c = cov.get(key)
        return c is not None and c["state"] != "OK"

    # Registration (RDAP)
    out.append(Paragraph("<b>Registration (RDAP)</b>", S["Body"]))
    rd = hist.get("rdap", {}) or {}
    if _not_ok("rdap"):
        out.append(Paragraph(esc(coverage_note(cov["rdap"])) + ".", S["Body"]))
    else:
        days = rd.get("days_to_expiry")
        exp = esc(str(rd.get("expires") or "")[:10]) or "—"
        if days is not None:
            if days < 0:
                exp += (" <b>(RDAP reports this date has passed; verify with the "
                        "registrar)</b>")
            elif rd.get("expiry_flag") == "scored":
                exp += f" <b>({days} days — within 60 days)</b>"
            elif rd.get("expiry_flag") == "info":
                exp += f" ({days} days — within 90 days)"
            else:
                exp += f" ({days} days)"
        rows = [[Paragraph("Field", S["Table_Head"]), Paragraph("Value", S["Table_Head"])],
                ["Registrar", esc(rd.get("registrar")) or "Not published"]]
        if rd.get("registrant_org"):
            rows.append(["Registrant organisation", esc(rd["registrant_org"])])
        rows += [["Created", esc(str(rd.get("created") or "")[:10]) or "—"],
                 ["Updated", esc(str(rd.get("updated") or "")[:10]) or "—"],
                 ["Expiry", exp],
                 ["Nameservers", esc(", ".join((rd.get("nameservers") or [])[:8])) or "—"],
                 ["Status flags", esc(", ".join((rd.get("status_flags") or [])[:8])) or "—"]]
        rows = [rows[0]] + [[Paragraph(a, S["Body"]), Paragraph(b, S["Body"])]
                            for a, b in rows[1:]]
        out.append(_hist_table(rows, [45*mm, full_w - 45*mm]))
        if rd.get("note"):
            out.append(Paragraph(esc(rd["note"]) + ".", S["Small"]))
    out.append(Spacer(1, 3*mm))

    # Certificate transparency (crt.sh)
    out.append(Paragraph("<b>Certificate transparency (crt.sh)</b>", S["Body"]))
    ct = hist.get("crtsh", {}) or {}
    if _not_ok("crtsh"):
        out.append(Paragraph(esc(coverage_note(cov["crtsh"])) + ".", S["Body"]))
    else:
        subs = findings.get("subdomains", {}) or {}
        crt_sub = subs.get("crtsh", {}) or {}
        issuers = ", ".join(f"{esc(k)} ({v})" for k, v in
                            list((ct.get("issuers_12m") or {}).items())[:8]) or "—"
        out.append(Paragraph(
            f"<b>Names in certificates:</b> {len(ct.get('names', []))}  |  "
            f"<b>New (not seen by other sources):</b> {len(ct.get('new_names', []))}  |  "
            f"<b>Certificates issued, last 12 months:</b> {ct.get('issued_12m', 0)}",
            S["Body"]))
        out.append(Paragraph(f"<b>Issuing CAs (12 months):</b> {issuers}", S["Body"]))
        res = crt_sub.get("resolving", []) or []
        dead = crt_sub.get("not_resolving", []) or []
        unk = crt_sub.get("unchecked", []) or []
        if res:
            out.append(Paragraph(
                f"<b>Resolving now (counted as subdomains):</b> "
                f"{esc(', '.join(res[:20]))}{' …' if len(res) > 20 else ''}", S["Body"]))
        if dead:
            out.append(Paragraph(
                f"<b>Historical (no longer resolving), not scored:</b> "
                f"{esc(', '.join(dead[:20]))}{' …' if len(dead) > 20 else ''}", S["Body"]))
        if unk:
            out.append(Paragraph(
                f"<b>Not verified (resolution not checked), not scored:</b> {len(unk)} name(s).",
                S["Body"]))
        if ct.get("contact_cap") is not None and ct.get("new_names"):
            out.append(Paragraph(
                f"At most {ct['contact_cap']} new names are passed to the SSL and network "
                "checks per scan.", S["Small"]))
    out.append(Spacer(1, 3*mm))

    # Historical sensitive paths (Wayback CDX)
    out.append(Paragraph("<b>Historical paths of interest (Wayback Machine)</b>", S["Body"]))
    wb = hist.get("wayback", {}) or {}
    if _not_ok("wayback"):
        out.append(Paragraph(esc(coverage_note(cov["wayback"])) + ".", S["Body"]))
    else:
        recs = wb.get("records", []) or []
        matched = (wb.get("stats", {}) or {}).get("matched", len(recs))
        if not recs:
            out.append(Paragraph("No archived URLs matched the sensitive path patterns.",
                                 S["Body"]))
        else:
            rows = [[Paragraph(h, S["Table_Head"]) for h in ("Pattern", "Host and path", "Year")]]
            # Older saved JSON used "upload" for what is now "document"
            def _label(r):
                p = r.get("pattern", "")
                return "document" if p == "upload" else p
            recs = sorted(recs, key=lambda r: (pattern_rank(_label(r)),
                                               -int(r.get("year") or 0)))
            for r in recs[:MAX_REPORT_ROWS]:
                rows.append([Paragraph(esc(_label(r)), S["Body"]),
                             Paragraph(esc(f"{r.get('host', '')}{r.get('path', '')}"), S["Code"]),
                             Paragraph(esc(r.get("year")), S["Body"])])
            out.append(_hist_table(rows, [25*mm, full_w - 45*mm, 20*mm]))
            if matched > MAX_REPORT_ROWS:
                out.append(Paragraph(f"+{matched - MAX_REPORT_ROWS} more", S["Small"]))
        out.append(Paragraph(
            "Listed from the Wayback Machine index only; archived pages and live URLs "
            "were not fetched. Query-string values are removed. Informational, not scored.",
            S["Small"]))

    dates = [str(x.get("retrieved_at") or "")[:10] for x in
             (hist.get("rdap", {}), hist.get("crtsh", {}), hist.get("wayback", {}))
             if x and x.get("retrieved_at")]
    out.append(Spacer(1, 2*mm))
    out.append(Paragraph(
        "Data: RDAP (rdap.org / registry), crt.sh, Internet Archive Wayback CDX."
        + (f" Retrieved {max(dates)}." if dates else ""), S["Body"]))
    out.append(Spacer(1, 4*mm))
    out.append(PageBreak())
    return out


def _external_osint_section(findings: dict, ext: dict, cov: dict, S: dict) -> list:
    """
    'Additional OSINT sources' (Hunter.io / GitHub / SecurityTrails). Hunter shows
    the pattern and counts only; GitHub shows repo, file and secret TYPE only
    (values are never stored); SecurityTrails shows counts and A-record history.
    """
    esc = lambda v: xml_escape(str(v if v is not None else ""))
    full_w = PAGE_W - 2*MARGIN
    out = [Paragraph("Additional OSINT Sources", S["Section_H"]),
           HRFlowable(width="100%", thickness=1, color=C_PRIMARY, spaceAfter=6),
           Paragraph("Optional keyed third-party sources; no requests were sent to the "
                     "target.", S["Small"]),
           Spacer(1, 2*mm)]

    def _not_ok(key):
        c = cov.get(key)
        return c is None or c["state"] != "OK"

    def _note(key):
        c = cov.get(key)
        return esc(coverage_note(c) if c else "Not checked: not run") + "."

    # Hunter.io
    out.append(Paragraph("<b>Hunter.io (e-mail pattern and counts)</b>", S["Body"]))
    hu = ext.get("hunter", {}) or {}
    if _not_ok("hunter"):
        out.append(Paragraph(_note("hunter"), S["Body"]))
    else:
        out.append(Paragraph(
            f"<b>Address pattern:</b> {esc(hu.get('pattern')) or '—'}  |  "
            f"<b>Addresses indexed:</b> {esc(hu.get('total')) or '—'} "
            f"(personal {esc(hu.get('personal_count')) or '—'}, "
            f"role {esc(hu.get('generic_count')) or '—'})", S["Body"]))
        roles = hu.get("role_counts") or {}
        if roles:
            rows = [[Paragraph(h, S["Table_Head"]) for h in ("Role address", "Count")]]
            for local, n in list(roles.items())[:15]:
                rows.append([Paragraph(esc(f"{local}@"), S["Code"]),
                             Paragraph(esc(n), S["Body"])])
            out.append(_hist_table(rows, [full_w - 30*mm, 30*mm]))
        out.append(Paragraph("Counts and role addresses only; personal addresses are not "
                             "collected or listed. Informational, not scored.", S["Small"]))
    out.append(Spacer(1, 3*mm))

    # GitHub
    out.append(Paragraph("<b>GitHub code search</b>", S["Body"]))
    gh = ext.get("github", {}) or {}
    if _not_ok("github"):
        out.append(Paragraph(_note("github"), S["Body"]))
    else:
        matches = gh.get("matches") or []
        out.append(Paragraph(f"<b>Public files naming the domain:</b> {esc(gh.get('total_count') or 0)}"
                             f"  |  <b>Possible credentials:</b> {esc(gh.get('secret_matches') or 0)}",
                             S["Body"]))
        if matches:
            rows = [[Paragraph(h, S["Table_Head"]) for h in ("Repository", "File", "Secret type")]]
            for m in matches[:15]:
                file_txt = esc(m.get("path"))
                if m.get("file_url"):
                    file_txt = (f'<a href="{_attr(m["file_url"])}" '
                                f'color="#{C_PRIMARY.hexval()[2:]}">{file_txt}</a>')
                st = m.get("secret_type")
                rows.append([Paragraph(esc(m.get("repo")), S["Small"]),
                             Paragraph(file_txt, S["Small"]),
                             Paragraph(f"<b>{esc(st)}</b> (value redacted)" if st else "—",
                                       S["Small"])])
            out.append(_hist_table(rows, [55*mm, full_w - 105*mm, 50*mm]))
        out.append(Paragraph("Default branches of public repositories only. Secret values are "
                             "never stored or shown; a detected credential pattern is scored "
                             "HIGH, other mentions are informational.", S["Small"]))
    out.append(Spacer(1, 3*mm))

    # SecurityTrails
    out.append(Paragraph("<b>SecurityTrails</b>", S["Body"]))
    st = ext.get("securitytrails", {}) or {}
    if _not_ok("securitytrails"):
        out.append(Paragraph(_note("securitytrails"), S["Body"]))
    else:
        out.append(Paragraph(f"<b>Subdomains known to SecurityTrails:</b> "
                             f"{esc(st.get('subdomain_count')) or '—'}", S["Body"]))
        hist = st.get("dns_history_a") or []
        if hist:
            rows = [[Paragraph(h, S["Table_Head"]) for h in
                     ("IP address(es)", "Organisation", "First seen", "Last seen")]]
            for h in hist[:20]:
                rows.append([Paragraph(esc(", ".join(h.get("ips") or [])) or "—", S["Code"]),
                             Paragraph(esc(", ".join(h.get("organizations") or [])) or "—",
                                       S["Small"]),
                             Paragraph(esc(h.get("first_seen")) or "—", S["Small"]),
                             Paragraph(esc(h.get("last_seen")) or "—", S["Small"])])
            out.append(_hist_table(rows, [45*mm, full_w - 105*mm, 30*mm, 30*mm]))
        out.append(Paragraph("Historical DNS A records (first page). Informational, not "
                             "scored.", S["Small"]))
    out.append(Spacer(1, 4*mm))
    out.append(PageBreak())
    return out


def _threat_context_section(findings: dict, tc: dict, cov: dict, S: dict) -> list:
    """
    'Threat Context' section. Leak-site matches show group + date only, in
    the careful wording; no leaked-content fields exist in the data.
    """
    from modules.threatintel_module import ransomware_claim_text
    esc = lambda v: xml_escape(str(v or ""))
    target = findings.get("target", "")
    full_w = PAGE_W - 2*MARGIN
    out = [Paragraph("Threat Context", S["Section_H"]),
           HRFlowable(width="100%", thickness=1, color=C_PRIMARY, spaceAfter=6),
           Paragraph("Third-party threat-intelligence lookups only; no requests were "
                     "sent to the target.", S["Small"]),
           Spacer(1, 2*mm)]

    def _not_ok(key):
        c = cov.get(key)
        return c is None or c["state"] != "OK"

    def _note(key):
        c = cov.get(key)
        return esc(coverage_note(c) if c else "Not checked: not run") + "."

    # AlienVault OTX
    out.append(Paragraph("<b>AlienVault OTX</b>", S["Body"]))
    otx = tc.get("otx", {}) or {}
    if _not_ok("otx"):
        out.append(Paragraph(_note("otx"), S["Body"]))
    else:
        extra = []
        if otx.get("passive_dns_count") is not None:
            extra.append(f"passive DNS records: {otx['passive_dns_count']}")
        if otx.get("url_count") is not None:
            extra.append(f"URLs indexed: {otx['url_count']}")
        out.append(Paragraph(f"<b>Pulses referencing the domain:</b> {otx.get('pulse_count') or 0}"
                             + (" | " + esc(", ".join(extra)) if extra else ""), S["Body"]))
        pulses = otx.get("pulses") or []
        if pulses:
            rows = [[Paragraph(h, S["Table_Head"]) for h in ("Pulse", "Tags", "Modified")]]
            for p in pulses[:10]:
                rows.append([Paragraph(esc(p.get("name")), S["Body"]),
                             Paragraph(esc(", ".join(p.get("tags") or [])) or "—", S["Small"]),
                             Paragraph(esc(p.get("modified")) or "—", S["Body"])])
            out.append(_hist_table(rows, [80*mm, full_w - 105*mm, 25*mm]))
        out.append(Paragraph("Pulse mentions are informational; legitimate domains often "
                             "appear in pulses. Not scored.", S["Small"]))
    out.append(Spacer(1, 3*mm))

    # abuse.ch
    out.append(Paragraph("<b>abuse.ch URLhaus and ThreatFox</b>", S["Body"]))
    uh = tc.get("urlhaus", {}) or {}
    if _not_ok("urlhaus"):
        out.append(Paragraph("URLhaus: " + _note("urlhaus"), S["Body"]))
    else:
        recs = (uh.get("online") or []) + (uh.get("historical") or [])
        if not recs:
            out.append(Paragraph(f"URLhaus: no listings for "
                                 f"{len(uh.get('hosts_checked') or [])} host(s) checked.", S["Body"]))
        else:
            rows = [[Paragraph(h, S["Table_Head"]) for h in ("Status", "Host and path", "Date added")]]
            for r in recs[:15]:
                st = esc(r.get("url_status"))
                rows.append([Paragraph(f"<b>{st.upper()}</b>" if r.get("url_status") == "online"
                                       else st, S["Body"]),
                             Paragraph(esc(f"{r.get('url_host', '')}{r.get('url_path', '')}"), S["Code"]),
                             Paragraph(esc(r.get("date_added")) or "—", S["Body"])])
            out.append(_hist_table(rows, [22*mm, full_w - 50*mm, 28*mm]))
            out.append(Paragraph("Online listings are scored (malware currently hosted); "
                                 "offline/historical listings are informational.", S["Small"]))
    tf = tc.get("threatfox", {}) or {}
    if _not_ok("threatfox"):
        out.append(Paragraph("ThreatFox: " + _note("threatfox"), S["Body"]))
    else:
        iocs = tf.get("iocs") or []
        if not iocs:
            out.append(Paragraph("ThreatFox: no in-scope IOCs (last 6 months).", S["Body"]))
        else:
            rows = [[Paragraph(h, S["Table_Head"]) for h in ("Host", "Type", "Malware", "First / last seen")]]
            for i in iocs[:15]:
                rows.append([Paragraph(esc(i.get("ioc_host")), S["Code"]),
                             Paragraph(esc(i.get("threat_type") or i.get("ioc_type")), S["Small"]),
                             Paragraph(esc(i.get("malware")) or "—", S["Small"]),
                             Paragraph(esc(f"{i.get('first_seen') or '—'} / {i.get('last_seen') or '—'}"),
                                       S["Small"])])
            out.append(_hist_table(rows, [50*mm, 35*mm, full_w - 120*mm, 35*mm]))
            out.append(Paragraph("ThreatFox IOCs are informational, not scored.", S["Small"]))
    out.append(Spacer(1, 3*mm))

    # Ransomware leak sites
    out.append(Paragraph("<b>Ransomware leak sites</b>", S["Body"]))
    rw = tc.get("ransomware", {}) or {}
    if _not_ok("ransomware"):
        out.append(Paragraph(_note("ransomware"), S["Body"]))
    else:
        matches = rw.get("matches") or []
        if not matches:
            out.append(Paragraph("No claimed-victim listing matched this domain's website.",
                                 S["Body"]))
        for m in matches[:10]:
            out.append(Paragraph(esc(ransomware_claim_text(m, target)), S["Body"]))
        out.append(Paragraph("Matched on the victim website field only, never on "
                             "organisation name.", S["Small"]))
        out.append(Paragraph(esc(rw.get("attribution") or
                                 "Source: Ransomware.live (https://www.ransomware.live)"),
                             S["Small"]))
    out.append(Spacer(1, 4*mm))
    out.append(PageBreak())
    return out


def build_styles():
    styles = getSampleStyleSheet()
    custom = {
        "Cover_Title": ParagraphStyle("Cover_Title", fontName="Helvetica-Bold",
            fontSize=28, textColor=C_WHITE, leading=34, alignment=TA_LEFT),
        "Cover_Sub": ParagraphStyle("Cover_Sub", fontName="Helvetica",
            fontSize=13, textColor=C_ACCENT, leading=18, alignment=TA_LEFT),
        "Cover_Meta": ParagraphStyle("Cover_Meta", fontName="Helvetica",
            fontSize=10, textColor=colors.HexColor("#CCCCCC"), leading=14, alignment=TA_LEFT),
        "Section_H": ParagraphStyle("Section_H", fontName="Helvetica-Bold",
            fontSize=14, textColor=C_PRIMARY, leading=20, spaceBefore=12, spaceAfter=6),
        "Body": ParagraphStyle("Body", fontName="Helvetica",
            fontSize=9, textColor=C_TEXT, leading=13, spaceAfter=4),
        "Body_Bold": ParagraphStyle("Body_Bold", fontName="Helvetica-Bold",
            fontSize=9, textColor=C_TEXT, leading=13),
        "Small": ParagraphStyle("Small", fontName="Helvetica",
            fontSize=8, textColor=C_MUTED, leading=11),
        "Finding_Title": ParagraphStyle("Finding_Title", fontName="Helvetica-Bold",
            fontSize=10, textColor=C_TEXT, leading=14),
        "Code": ParagraphStyle("Code", fontName="Courier",
            fontSize=8, textColor=C_TEXT, leading=11, backColor=C_BG_LIGHT),
        "Footer": ParagraphStyle("Footer", fontName="Helvetica",
            fontSize=7, textColor=C_MUTED, alignment=TA_CENTER),
        "Right": ParagraphStyle("Right", fontName="Helvetica",
            fontSize=9, textColor=C_TEXT, alignment=TA_RIGHT),
        "Mitre": ParagraphStyle("Mitre", fontName="Courier",
            fontSize=8, textColor=C_INFO, leading=11),
        # Header cells on a dark table bar. TableStyle TEXTCOLOR does not apply
        # to Paragraph cells, so the colour must come from the paragraph style.
        "Table_Head": ParagraphStyle("Table_Head", fontName="Helvetica-Bold",
            fontSize=9, textColor=C_WHITE, leading=13),
        # Executive-summary stat numbers on the dark bar (Section_H, white)
        "Stat_Head": ParagraphStyle("Stat_Head", fontName="Helvetica-Bold",
            fontSize=14, textColor=C_WHITE, leading=20, spaceBefore=12, spaceAfter=6),
    }
    return custom


def severity_badge(severity: str) -> str:
    labels = {
        "critical": "● CRITICAL",
        "high":     "● HIGH",
        "medium":   "● MEDIUM",
        "low":      "● LOW",
        "informational": "● INFO",
    }
    return labels.get(severity.lower(), severity.upper())


def draw_risk_gauge(score: int, rating: str, provisional: bool = False) -> Drawing:
    d = Drawing(160, 160)
    colour_map = {
        "critical": C_CRITICAL, "high": C_HIGH,
        "medium": C_MEDIUM, "low": C_LOW,
    }
    ring_colour = colour_map.get(rating, C_INFO)
    bg_colour   = colors.HexColor("#E8E8E8")
    d.add(Wedge(80, 80, 60, 0, 360, fillColor=bg_colour, strokeColor=None))
    d.add(Wedge(80, 80, 45, 0, 360, fillColor=C_WHITE, strokeColor=None))
    angle = max(score * 3.6, 0.01)
    d.add(Wedge(80, 80, 60, 90, 90 + angle, fillColor=ring_colour, strokeColor=None))
    d.add(Wedge(80, 80, 45, 0, 360, fillColor=C_WHITE, strokeColor=None))
    d.add(String(80, 78, str(score), fontSize=22, fontName="Helvetica-Bold",
                 fillColor=ring_colour, textAnchor="middle"))
    d.add(String(80, 60, "/100", fontSize=9, fontName="Helvetica",
                 fillColor=C_MUTED, textAnchor="middle"))
    d.add(String(80, 44, rating.upper(), fontSize=9, fontName="Helvetica-Bold",
                 fillColor=ring_colour, textAnchor="middle"))
    if provisional:
        d.add(String(80, 7, "Provisional", fontSize=9, fontName="Helvetica-Bold",
                     fillColor=C_MUTED, textAnchor="middle"))
    return d


def draw_email_scorecard(scorecard) -> Drawing:
    """
    Full-width email security scorecard visual.
    Shows A-F grade badge + SPF/DMARC/DKIM component bars.
    """
    W, H = 480, 110
    d = Drawing(W, H)

    gc      = colors.HexColor(scorecard.colour_hex)
    muted   = colors.HexColor("#757575")
    dark    = colors.HexColor("#212121")
    bg      = colors.HexColor("#F5F5F5")
    gold    = colors.HexColor("#FFD700")
    teal    = colors.HexColor("#008080")

    d.add(Rect(0, 0, W, H, fillColor=bg,
               strokeColor=colors.HexColor("#E0E0E0"), strokeWidth=0.5))

    d.add(Rect(0, 0, 110, H, fillColor=gc, strokeColor=None))
    d.add(String(55, 54, scorecard.grade, fontSize=46, fontName="Helvetica-Bold",
                 fillColor=colors.white, textAnchor="middle"))
    d.add(String(55, 36, scorecard.rating.upper(), fontSize=9,
                 fontName="Helvetica-Bold", fillColor=colors.white,
                 textAnchor="middle"))
    d.add(String(55, 20, f"{scorecard.score}/100", fontSize=9,
                 fontName="Helvetica", fillColor=colors.HexColor("#EEEEEE"),
                 textAnchor="middle"))
    d.add(String(55, H - 16, "EMAIL SECURITY", fontSize=7,
                 fontName="Helvetica-Bold",
                 fillColor=colors.HexColor("#EEEEEE"), textAnchor="middle"))

    bar_x     = 125
    bar_w_max = 290
    bar_h     = 14
    score_x   = bar_x + bar_w_max + 8
    components = [
        ("SPF",   scorecard.spf_score,   scorecard.spf_max,   scorecard.spf_label),
        ("DMARC", scorecard.dmarc_score, scorecard.dmarc_max, scorecard.dmarc_label),
        ("DKIM",  scorecard.dkim_score,  scorecard.dkim_max,  scorecard.dkim_label),
    ]
    row_y_start = H - 28
    row_gap     = 24

    for i, (name, pts, max_pts, label) in enumerate(components):
        y = row_y_start - i * row_gap
        d.add(String(bar_x - 5, y - 4, name, fontSize=8,
                     fontName="Helvetica-Bold", fillColor=dark, textAnchor="end"))
        d.add(Rect(bar_x, y - bar_h + 2, bar_w_max, bar_h,
                   fillColor=colors.HexColor("#E0E0E0"), strokeColor=None))
        fill_w = int((pts / max_pts) * bar_w_max) if max_pts > 0 else 0
        bar_fill = gc if pts >= max_pts else (
            teal if pts > 0 else colors.HexColor("#D32F2F")
        )
        if fill_w > 0:
            d.add(Rect(bar_x, y - bar_h + 2, fill_w, bar_h,
                       fillColor=bar_fill, strokeColor=None))
        d.add(String(score_x, y - 4, f"{pts}/{max_pts}", fontSize=8,
                     fontName="Helvetica", fillColor=muted, textAnchor="start"))
        short = label if len(label) <= 40 else label[:38] + "..."
        txt_c = colors.white if fill_w > 70 else dark
        d.add(String(bar_x + 4, y - 4, short, fontSize=7,
                     fontName="Helvetica", fillColor=txt_c, textAnchor="start"))

    summary_y = row_y_start - 3 * row_gap + 4
    summary   = scorecard.summary[:92] + ("..." if len(scorecard.summary) > 92 else "")
    d.add(String(bar_x, summary_y, summary, fontSize=7,
                 fontName="Helvetica", fillColor=muted, textAnchor="start"))

    d.add(Rect(0, H - 3, W, 3, fillColor=gold, strokeColor=None))
    return d


def header_footer(canvas, doc, config: dict, target: str):
    """Draw header and footer on every page."""
    canvas.saveState()
    w, h = A4

    canvas.setFillColor(C_DARK)
    canvas.rect(0, h - 18*mm, w, 18*mm, fill=1, stroke=0)
    canvas.setFillColor(C_ACCENT)
    canvas.rect(0, h - 18*mm, 3*mm, 18*mm, fill=1, stroke=0)
    canvas.setFont("Helvetica-Bold", 9)
    canvas.setFillColor(C_WHITE)
    b = brand_of(config)
    logo_path = brand_logo_path(config)
    if logo_path:
        canvas.drawImage(logo_path, MARGIN, h - 16*mm, width=28*mm, height=10*mm,
                         preserveAspectRatio=True, mask="auto")
    else:
        canvas.drawString(MARGIN, h - 11*mm, b["tool"])
    canvas.setFont("Helvetica", 8)
    canvas.setFillColor(colors.HexColor("#AAAAAA"))
    canvas.drawString(MARGIN + 70, h - 11*mm, f"| {b['name']}")
    canvas.setFont("Helvetica", 8)
    canvas.drawRightString(w - MARGIN, h - 11*mm, f"Target: {target}")

    canvas.setFillColor(C_BG_LIGHT)
    canvas.rect(0, 0, w, 12*mm, fill=1, stroke=0)
    canvas.setFillColor(C_BORDER)
    canvas.rect(0, 12*mm, w, 0.3*mm, fill=1, stroke=0)
    canvas.setFont("Helvetica", 7)
    canvas.setFillColor(C_MUTED)
    canvas.drawString(MARGIN, 5*mm,
        f"{b['name']} — {b['tool']} "
        f"v{b['version']} — "
        f"CONFIDENTIAL — Passive reconnaissance only — Not for public distribution"
    )
    canvas.drawRightString(w - MARGIN, 5*mm, f"Page {doc.page}")
    canvas.restoreState()


def generate(findings: dict, scoring: dict, config: dict, output_dir: str) -> str:
    """
    Main entry point. Generates the branded PDF report.
    Returns the output file path.
    """
    os.makedirs(output_dir, exist_ok=True)
    target    = findings["target"]
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename  = f"SankofaEye_{target}_{timestamp}.pdf"
    filepath  = os.path.join(output_dir, filename)

    log.info(f"[PDF] Generating report → {filepath}")

    # Process and build attack path structures locally
    attack_path = build_attack_path(findings, scoring) if findings else None

    doc = SimpleDocTemplate(
        filepath,
        pagesize=A4,
        leftMargin=MARGIN, rightMargin=MARGIN,
        topMargin=22*mm, bottomMargin=16*mm,
    )

    S = build_styles()
    story = []

    # ── COVER PAGE ────────────────────────────────────────────
    story.append(Spacer(1, 30*mm))

    b = brand_of(config)
    logo_path = brand_logo_path(config)
    logo_cell = (RLImage(logo_path, width=60*mm, height=20*mm)
                 if logo_path else Spacer(1, 0))

    cover_header = Table(
        [[logo_cell],
         [Spacer(1, 3*mm)],
         [Paragraph(b["tool"], S["Cover_Title"])],
         [Paragraph("Passive Exposure Intelligence Report", S["Cover_Sub"])],
         [Spacer(1, 4*mm)],
         [Paragraph(f"<b>Target:</b>  {target}", S["Cover_Meta"])],
         [Paragraph(f"<b>Date:</b>    {datetime.now().strftime('%d %B %Y, %H:%M UTC')}",
                    S["Cover_Meta"])],
         [Paragraph(f"<b>Analyst:</b> {b['analyst'] or 'DeCyberGuardian'}",
                    S["Cover_Meta"])],
         [Paragraph(f"<b>Prepared by:</b> {xml_escape(b['prepared_by'])}", S["Cover_Meta"])],
        ],
        colWidths=[PAGE_W - 2*MARGIN],
    )
    cover_header.setStyle(TableStyle([
        ("BACKGROUND",    (0, 0), (-1, -1), C_DARK),
        ("TEXTCOLOR",     (0, 0), (-1, -1), C_WHITE),
        ("TOPPADDING",    (0, 0), (-1, -1), 8),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
        ("LEFTPADDING",   (0, 0), (-1, -1), 12),
        ("RIGHTPADDING",  (0, 0), (-1, -1), 12),
        ("LINEABOVE",     (0, 0), (-1,  0), 3, C_ACCENT),
    ]))
    story.append(cover_header)
    story.append(Spacer(1, 8*mm))

    provisional = is_provisional(scoring)
    gauge = draw_risk_gauge(scoring["score"], scoring["rating"], provisional)
    cover_score_table = Table(
        [[gauge, Table(
            [[Paragraph("Overall Risk Score", S["Section_H"])],
             [Paragraph(
                f"<b>{score_text(scoring)}</b> — "
                f"<font color='#{scoring['colour'][1:]}'>"
                f"{scoring['rating'].upper()}</font>",
                S["Body"])]]
            + ([[Paragraph(xml_escape(provisional_line(scoring)), S["Small"])]]
               if provisional else [])
            + [
             [Spacer(1, 2*mm)],
             [Paragraph(f"Total findings: <b>{scoring['finding_count']}</b>",
                        S["Body"])],
             [Paragraph(
                f"MITRE techniques: <b>{len(scoring.get('mitre_techniques', []))}</b>",
                S["Body"])],
            ],
            colWidths=[PAGE_W - 2*MARGIN - 175],
        )]],
        colWidths=[175, PAGE_W - 2*MARGIN - 175],
    )
    cover_score_table.setStyle(TableStyle([
        ("VALIGN",       (0, 0), (-1, -1), "MIDDLE"),
        ("BACKGROUND",   (0, 0), (-1, -1), C_BG_LIGHT),
        ("BOX",          (0, 0), (-1, -1), 0.5, C_BORDER),
        ("LEFTPADDING",  (0, 0), (-1, -1), 8),
        ("RIGHTPADDING", (0, 0), (-1, -1), 8),
    ]))
    story.append(cover_score_table)
    story.append(Spacer(1, 6*mm))

    disclaimer = Table(
        [[Paragraph(
            "⚠ CONFIDENTIAL — This report contains sensitive security information. "
            "Distribute only to authorised personnel. Passive reconnaissance only — "
            "no active exploitation was performed.",
            ParagraphStyle("disc", fontName="Helvetica", fontSize=8,
                           textColor=colors.HexColor("#7B3F00"), leading=11)
        )]],
        colWidths=[PAGE_W - 2*MARGIN],
    )
    disclaimer.setStyle(TableStyle([
        ("BACKGROUND",    (0, 0), (-1, -1), colors.HexColor("#FFF8E1")),
        ("BOX",           (0, 0), (-1, -1), 0.5, C_MEDIUM),
        ("LEFTPADDING",   (0, 0), (-1, -1), 10),
        ("RIGHTPADDING",  (0, 0), (-1, -1), 10),
        ("TOPPADDING",    (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
    ]))
    story.append(disclaimer)
    story.append(PageBreak())

    # ── EXECUTIVE SUMMARY ─────────────────────────────────────
    story.append(Paragraph("Executive Summary", S["Section_H"]))
    story.append(HRFlowable(width="100%", thickness=1, color=C_PRIMARY, spaceAfter=6))

    sub_count    = findings["subdomains"]["count"]
    email_count  = findings["emails"]["count"]
    breach_count = findings["credential_exposure"]["total_breached"]
    # Unique public IPs with non-web (not 80/443) services; recomputed so
    # older JSON (ip:port counts) is reported correctly too.
    host_count   = exposed_host_stats(findings["exposed_services"])[0]
    dw_count     = findings["dark_web"]["total_mentions"]
    cve_count    = len(findings["exposed_services"]["cves"])

    # A 0 from a source that failed/was skipped is shown as "n/a", not clean.
    coverage = get_coverage(findings)
    sub_txt    = count_or_na(sub_count,    coverage, "subfinder", "harvester")
    email_txt  = count_or_na(email_count,  coverage, "harvester")
    host_txt   = count_or_na(host_count,   coverage, "censys", "network")
    breach_txt = count_or_na(breach_count, coverage, "hibp")
    dw_txt     = count_or_na(dw_count,     coverage, "darkweb")
    cve_txt    = count_or_na(cve_count,    coverage, "censys", "network")

    ok_sources = [c["label"] for c in coverage if c["state"] == "OK"]
    sources_txt = ", ".join(ok_sources) if ok_sources else "none"

    dw_line = (f"Dark web monitoring returned <b>{dw_count} mention(s)</b> of the target domain."
               if cov_checked(coverage, "darkweb") or dw_count
               else f"Dark web monitoring: {not_checked_text(coverage, 'darkweb')}.")
    na_notes = [t for t in (
        not_checked_text(coverage, "hibp") if breach_txt == "n/a" else "",
        not_checked_text(coverage, "censys", "network") if host_txt == "n/a" else "",
    ) if t]

    for line in [
        f"SankofaEye conducted a passive reconnaissance assessment of <b>{target}</b> on "
        f"{datetime.now().strftime('%d %B %Y')}. Open-source intelligence (OSINT) sources "
        f"that returned data for this scan: {sources_txt}. "
        f"No active exploitation was performed. See <b>Data coverage</b> below for "
        f"sources that could not be checked.",
        "",
        f"The assessment identified <b>{sub_txt} subdomains</b>, "
        f"<b>{email_txt} email addresses</b>, "
        f"<b>{host_txt} internet-facing host(s) with non-web services exposed</b>, and "
        f"<b>{breach_txt} breached account(s)</b>. " + dw_line,
        " ".join(n + "." for n in na_notes),
        "",
        f"The overall exposure risk is rated "
        f"<b>{scoring['rating'].upper()} — {score_text(scoring)}</b>. "
        + (f"{provisional_line(scoring)} {INCOMPLETE_TEXT} " if provisional else "")
        + ("Immediate remediation is recommended for all Critical and High severity "
           "findings listed in this report."
           if any(str(f.get("severity", "")).lower() in ("critical", "high")
                  for f in scoring.get("findings", []) or [])
           else "No Critical or High findings were identified in the checks "
                "that completed."),
    ]:
        story.append(Paragraph(line, S["Body"]))
    story.append(Spacer(1, 4*mm))

    stats_data = [
        [Paragraph(f"<b>{sub_txt}</b>", S["Stat_Head"]),
         Paragraph(f"<b>{host_txt}</b>", S["Stat_Head"]),
         Paragraph(f"<b>{breach_txt}</b>", S["Stat_Head"]),
         Paragraph(f"<b>{dw_txt}</b>", S["Stat_Head"]),
         Paragraph(f"<b>{cve_txt}</b>", S["Stat_Head"])],
        [Paragraph("Subdomains",       S["Small"]),
         Paragraph("Exposed Hosts (non-web)", S["Small"]),
         Paragraph("Breached Accounts",S["Small"]),
         Paragraph("Dark Web Mentions",S["Small"]),
         Paragraph("CVEs Detected",    S["Small"])],
    ]
    col_w = (PAGE_W - 2*MARGIN) / 5
    stats_table = Table(stats_data, colWidths=[col_w]*5)
    stats_table.setStyle(TableStyle([
        ("ALIGN",         (0, 0), (-1, -1), "CENTER"),
        ("BACKGROUND",    (0, 0), (-1,  0), C_DARK),
        ("TEXTCOLOR",     (0, 0), (-1,  0), C_WHITE),
        ("BACKGROUND",    (0, 1), (-1, -1), C_BG_LIGHT),
        ("BOX",           (0, 0), (-1, -1), 0.5, C_BORDER),
        ("INNERGRID",     (0, 0), (-1, -1), 0.25, C_BORDER),
        ("TOPPADDING",    (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
    ]))
    story.append(stats_table)
    story.append(Spacer(1, 4*mm))
    if coverage:
        story.append(build_coverage_box(coverage, S))
    story.append(Spacer(1, 6*mm))

    # ── VISUAL ATTACK PATH INJECTION ──────────────────────────
    _has_kc = bool(attack_path) and (
        attack_path.get("has_path")
        or attack_path.get("stages")
        or attack_path.get("path")
    )
    if _has_kc:
        killchain_flowable = get_killchain_flowable(attack_path)
        if killchain_flowable:
            story.append(Paragraph("Visualized Threat Killchain Flow", S["Section_H"]))
            story.append(HRFlowable(width="100%", thickness=1, color=C_PRIMARY, spaceAfter=4))
            story.append(killchain_flowable)
            story.append(Spacer(1, 6*mm))

    # ── FINDINGS ──────────────────────────────────────────────
    story.append(Paragraph("Findings & Risk Analysis", S["Section_H"]))
    story.append(HRFlowable(width="100%", thickness=1, color=C_PRIMARY, spaceAfter=6))

    for i, finding in enumerate(scoring["findings"], 1):
        sev        = finding["severity"].lower()
        sev_colour = SEVERITY_COLOURS.get(sev, C_INFO)

        badge_style = ParagraphStyle(
            f"badge_{i}", fontName="Helvetica-Bold",
            fontSize=8, textColor=C_WHITE,
        )

        finding_table = Table(
            [[Paragraph(severity_badge(sev), badge_style),
              Paragraph(f"<b>{i}. {finding['finding']}</b>", S["Finding_Title"])]],
            colWidths=[22*mm, PAGE_W - 2*MARGIN - 22*mm],
        )
        finding_table.setStyle(TableStyle([
            ("BACKGROUND",    (0, 0), (0, 0), sev_colour),
            ("BACKGROUND",    (1, 0), (1, 0), colors.HexColor("#FAFAFA")),
            ("VALIGN",        (0, 0), (-1, -1), "MIDDLE"),
            ("ALIGN",         (0, 0), (0,  0), "CENTER"),
            ("TOPPADDING",    (0, 0), (-1, -1), 6),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ("LEFTPADDING",   (0, 0), (-1, -1), 8),
            ("BOX",           (0, 0), (-1, -1), 0.5, sev_colour),
        ]))

        detail_table = Table(
            [[Paragraph("Detail:", S["Body_Bold"]),
              Paragraph(finding["detail"], S["Body"])],
             [Paragraph("Recommendation:", S["Body_Bold"]),
              Paragraph(finding["recommendation"], S["Body"])],
             [Paragraph("MITRE ATT&CK:", S["Body_Bold"]),
              Paragraph(
                  f"{finding['mitre']['id']} — {finding['mitre']['name']}",
                  S["Mitre"])]],
            colWidths=[32*mm, PAGE_W - 2*MARGIN - 32*mm],
        )
        detail_table.setStyle(TableStyle([
            ("BACKGROUND",    (0, 0), (-1, -1), C_WHITE),
            ("GRID",          (0, 0), (-1, -1), 0.25, C_BORDER),
            ("TOPPADDING",    (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ("LEFTPADDING",   (0, 0), (-1, -1), 8),
            ("VALIGN",        (0, 0), (-1, -1), "TOP"),
        ]))

        atk = finding.get("attack_scenario", {})
        scenario_elements = []
        if atk:
            scenario_header = Table(
                [[Paragraph("⚠ Attack Scenario & Threat Impact",
                    ParagraphStyle("atk_hdr", fontName="Helvetica-Bold",
                                   fontSize=9, textColor=C_WHITE))]],
                colWidths=[PAGE_W - 2*MARGIN],
            )
            scenario_header.setStyle(TableStyle([
                ("BACKGROUND",    (0, 0), (-1, -1), colors.HexColor("#B71C1C")),
                ("TOPPADDING",    (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                ("LEFTPADDING",   (0, 0), (-1, -1), 8),
            ]))
            scenario_body = Table(
                [[Paragraph("How it would be exploited:", S["Body_Bold"]),
                  Paragraph(atk.get("scenario", ""), S["Body"])],
                 [Paragraph("Potential impact:", S["Body_Bold"]),
                  Paragraph(atk.get("impact", ""), S["Body"])],
                 [Paragraph("Likelihood:", S["Body_Bold"]),
                  Paragraph(atk.get("likelihood", ""), S["Body"])],
                 [Paragraph("Threat actors:", S["Body_Bold"]),
                  Paragraph(atk.get("threat_actors", ""), S["Body"])]],
                colWidths=[32*mm, PAGE_W - 2*MARGIN - 32*mm],
            )
            scenario_body.setStyle(TableStyle([
                ("BACKGROUND",    (0, 0), (-1, -1), colors.HexColor("#FFEBEE")),
                ("GRID",          (0, 0), (-1, -1), 0.25, colors.HexColor("#FFCDD2")),
                ("TOPPADDING",    (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                ("LEFTPADDING",   (0, 0), (-1, -1), 8),
                ("VALIGN",        (0, 0), (-1, -1), "TOP"),
            ]))
            scenario_elements = [scenario_header, scenario_body]

        story.append(KeepTogether(
            [finding_table, detail_table] + scenario_elements + [Spacer(1, 6*mm)]
        ))

    # ── Informational notes (unscored, no attack scenario) ────
    notes = scoring.get("notes") or []
    if notes:
        story.append(Paragraph("Informational Notes (not scored)", S["Body_Bold"]))
        story.append(Spacer(1, 2*mm))
        note_rows = [[Paragraph(severity_badge("informational"),
                                ParagraphStyle("nb", fontName="Helvetica-Bold",
                                               fontSize=8, textColor=C_WHITE)),
                      Paragraph(xml_escape(n.get("detail", "")), S["Body"])]
                     for n in notes]
        nt = Table(note_rows, colWidths=[22*mm, PAGE_W - 2*MARGIN - 22*mm])
        nt.setStyle(TableStyle([
            ("BACKGROUND",    (0, 0), (0, -1), C_INFO),
            ("BOX",           (0, 0), (-1, -1), 0.5, C_INFO),
            ("INNERGRID",     (0, 0), (-1, -1), 0.25, C_BORDER),
            ("VALIGN",        (0, 0), (-1, -1), "MIDDLE"),
            ("ALIGN",         (0, 0), (0, -1), "CENTER"),
            ("TOPPADDING",    (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ("LEFTPADDING",   (0, 0), (-1, -1), 8),
        ]))
        story.append(nt)

    story.append(PageBreak())

    # ── MOBILE MONEY EXPOSURE ────────────────────────────────
    momo = findings.get("momo_exposure", {})
    if momo.get("exposed_services"):
        story.append(Paragraph("Mobile Money Exposure Analysis", S["Section_H"]))
        story.append(HRFlowable(width="100%", thickness=1, color=C_PRIMARY, spaceAfter=6))

        operator = momo.get("operator", "Unknown")
        story.append(Paragraph(
            f"<b>Operator detected:</b> {operator}  |  "
            f"<b>Exposed MoMo services:</b> {momo.get('total_exposed', 0)}  |  "
            f"<b>Findings:</b> {len(momo.get('findings', []))}",
            S["Body"]
        ))
        story.append(Spacer(1, 3*mm))

        svc_data = [[
            Paragraph("Subdomain",    S["Table_Head"]),
            Paragraph("Service Type", S["Table_Head"]),
            Paragraph("Severity",     S["Table_Head"]),
            Paragraph("MITRE",        S["Table_Head"]),
        ]]
        sev_colours = {"CRITICAL": C_CRITICAL, "HIGH": C_HIGH,
                       "MEDIUM": C_MEDIUM, "LOW": C_LOW}
        for svc in momo.get("exposed_services", [])[:15]:
            sev = svc.get("severity", "LOW")
            svc_data.append([
                Paragraph(svc.get("subdomain", "")[:45], S["Code"]),
                Paragraph(svc.get("service_name", ""), S["Body"]),
                Paragraph(sev, ParagraphStyle("ms", fontName="Helvetica-Bold",
                                              fontSize=8,
                                              textColor=sev_colours.get(sev, C_MUTED))),
                Paragraph(svc.get("mitre", ""), S["Mitre"]),
            ])

        svc_table = Table(svc_data,
                          colWidths=[65*mm, 45*mm, 22*mm, 22*mm])
        svc_table.setStyle(TableStyle([
            ("BACKGROUND",    (0, 0), (-1,  0), C_DARK),
            ("TEXTCOLOR",     (0, 0), (-1,  0), C_WHITE),
            ("GRID",          (0, 0), (-1, -1), 0.25, C_BORDER),
            ("ROWBACKGROUNDS",(0, 1), (-1, -1), [C_WHITE, C_BG_LIGHT]),
            ("TOPPADDING",    (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ("LEFTPADDING",   (0, 0), (-1, -1), 6),
            ("VALIGN",        (0, 0), (-1, -1), "MIDDLE"),
        ]))
        story.append(svc_table)
        story.append(Spacer(1, 4*mm))
        story.append(PageBreak())

    # ── NETWORK & HOSTING (InternetDB + RIPEstat) ────────────
    net = findings.get("network", {}) or {}
    net_records = net.get("records", []) or []
    if net_records:
        story.append(Paragraph("Network & Hosting", S["Section_H"]))
        story.append(HRFlowable(width="100%", thickness=1, color=C_PRIMARY, spaceAfter=6))
        shared_n = sum(1 for r in net_records if r.get("hosting") == "shared")
        story.append(Paragraph(
            f"<b>Public IPs:</b> {len(net_records)}  |  "
            f"<b>On shared/budget hosting:</b> {shared_n}  |  "
            "This module made no connections to the target; "
            "the SSL module connects on port 443.",
            S["Body"]
        ))
        story.append(Spacer(1, 3*mm))

        host_labels = {"shared": "Shared/budget", "dedicated": "Dedicated",
                       "cloud": "Cloud", "cdn": "CDN/proxy", "unknown": "Unknown"}
        net_rows = [[Paragraph(h, S["Table_Head"]) for h in
                     ("IP", "ASN", "Holder", "Open ports", "Tags", "Hosting")]]
        shared_rows = []
        for i, rec in enumerate(net_records[:40], start=1):
            asn = rec.get("asn", {}) or {}
            idb = rec.get("internetdb", {}) or {}
            hosting = rec.get("hosting", "unknown")
            label = host_labels.get(hosting, hosting)
            if hosting == "shared":
                shared_rows.append(i)
                label = f"<b>{label}</b>"
            ports_txt = ", ".join(str(p) for p in idb.get("ports", [])[:12]) or (
                "no data" if idb.get("status") == "no_data" else "—")
            net_rows.append([
                Paragraph(rec.get("ip", ""), S["Code"]),
                Paragraph(f"AS{asn['asn']}" if asn.get("asn") else "—", S["Code"]),
                Paragraph(xml_escape(truncate_words(asn.get("holder") or "—", 40)),
                          S["Body"]),
                Paragraph(ports_txt, S["Code"]),
                Paragraph(", ".join(idb.get("tags", [])[:4]) or "—", S["Body"]),
                Paragraph(label, S["Body"]),
            ])

        net_style = [
            ("BACKGROUND",    (0, 0), (-1,  0), C_DARK),
            ("TEXTCOLOR",     (0, 0), (-1,  0), C_WHITE),
            ("GRID",          (0, 0), (-1, -1), 0.25, C_BORDER),
            ("ROWBACKGROUNDS",(0, 1), (-1, -1), [C_WHITE, C_BG_LIGHT]),
            ("TOPPADDING",    (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ("LEFTPADDING",   (0, 0), (-1, -1), 5),
            ("VALIGN",        (0, 0), (-1, -1), "MIDDLE"),
        ]
        for row in shared_rows:
            net_style.append(("BACKGROUND", (0, row), (-1, row),
                              colors.HexColor("#FFF3CD")))
        net_table = Table(net_rows, colWidths=[28*mm, 18*mm, 40*mm, 30*mm, 24*mm, 30*mm])
        net_table.setStyle(TableStyle(net_style))
        story.append(net_table)
        story.append(Spacer(1, 2*mm))

        retrieved = (net.get("started_at") or "")[:10] or datetime.now().strftime("%Y-%m-%d")
        story.append(Paragraph(
            "Highlighted rows sit on shared/budget hosting, where neighbouring "
            "tenants and the provider's security posture affect the target. "
            "The hosting class is a heuristic based on the network holder and "
            "co-hosted names.", S["Body"]))
        story.append(Paragraph(
            f"Data: Shodan InternetDB, RIPEstat. Retrieved {retrieved}.", S["Body"]))
        story.append(Spacer(1, 4*mm))
        story.append(PageBreak())

    # ── DOMAIN HISTORY (RDAP / crt.sh / Wayback CDX) ─────────
    hist = findings.get("domain_history", {}) or {}
    hist_cov = {k: next((c for c in coverage if c.get("key") == k), None)
                for k in ("rdap", "crtsh", "wayback")}
    if hist and any(c and (c["state"] != "Skipped" or c.get("reason") == UNSUPPORTED_REASON)
                    for c in hist_cov.values()):
        story.extend(_domain_history_section(findings, hist, hist_cov, S))

    # ── THREAT CONTEXT (OTX / abuse.ch / ransomware.live) ────
    tctx = findings.get("threat_context", {}) or {}
    tc_cov = {k: next((c for c in coverage if c.get("key") == k), None)
              for k in ("otx", "urlhaus", "threatfox", "ransomware")}
    if tctx and any(c and (c["state"] != "Skipped" or c.get("reason") in FULL_NOTE_REASONS)
                    for c in tc_cov.values()):
        story.extend(_threat_context_section(findings, tctx, tc_cov, S))

    # ── ADDITIONAL OSINT (Hunter.io / GitHub / SecurityTrails) ──
    ext = findings.get("external_osint", {}) or {}
    ext_cov = {k: next((c for c in coverage if c.get("key") == k), None)
               for k in ("hunter", "github", "securitytrails")}
    if ext and any(c and (c["state"] != "Skipped" or c.get("reason") in FULL_NOTE_REASONS)
                   for c in ext_cov.values()):
        story.extend(_external_osint_section(findings, ext, ext_cov, S))

    # ── SSL/TLS CERTIFICATE NOTES ─────────────────────────────
    ssl_c = findings.get("ssl_certificates", {}) or {}
    ssl_cov = [c for c in coverage if c.get("key") == "ssl"]
    if ssl_c.get("total_checked") or (ssl_cov and ssl_cov[0]["state"] != "OK"):
        story.append(Paragraph("SSL/TLS Certificates", S["Section_H"]))
        story.append(HRFlowable(width="100%", thickness=1, color=C_PRIMARY, spaceAfter=6))
        if cov_checked(coverage, "ssl"):
            story.append(Paragraph(
                f"<b>Hosts checked:</b> {ssl_c.get('total_checked', 0)}  |  "
                f"<b>Expired:</b> {len(ssl_c.get('expired', []))}  |  "
                f"<b>Expiring within 30 days:</b> {len(ssl_c.get('expiring_soon', []))}  |  "
                f"<b>Self-signed:</b> {len(ssl_c.get('self_signed', []))}", S["Body"]))
            autorenew = ssl_c.get("expiring_autorenew", []) or []
            if autorenew:
                names = ", ".join(f"{a['hostname']} ({a['days_remaining']}d)"
                                  for a in autorenew[:8])
                story.append(Paragraph(
                    f"<b>Informational (not scored):</b> {names}. These certificates are "
                    "issued by Let's Encrypt, which renews automatically at about 30 days "
                    "before expiry.", S["Body"]))
        else:
            story.append(Paragraph(not_checked_text(coverage, "ssl") + ".", S["Body"]))
        story.append(Spacer(1, 2*mm))
        story.append(Paragraph(
            "Protocol is recorded as negotiated by a modern client (TLS 1.2 minimum). "
            "Weak-protocol downgrade testing is not performed.", S["Small"]))
        story.append(Spacer(1, 6*mm))

    # ── REGULATORY COMPLIANCE ────────────────────────────────
    compliance = findings.get("compliance", {})
    if compliance:
        story.append(Paragraph("Regulatory Compliance Assessment", S["Section_H"]))
        story.append(HRFlowable(width="100%", thickness=1, color=C_PRIMARY, spaceAfter=6))
        sector_info = findings.get("sector", {})
        sector_line = ""
        if sector_info.get("label"):
            reg = "regulated" if sector_info.get("is_regulated") else "non-regulated"
            sector_line = (
                f" Target assessed as <b>{sector_info['label']}</b> ({reg}); "
                f"only frameworks applicable to this sector are shown."
            )
        story.append(Paragraph(
            "The following assessment maps passive scan findings to Ghana regulatory "
            "frameworks. This is intelligence-led guidance — not legal advice." + sector_line,
            S["Body"]
        ))
        story.append(Spacer(1, 4*mm))

        fw_summary = [[
            Paragraph("Framework", S["Table_Head"]),
            Paragraph("Score",     S["Table_Head"]),
            Paragraph("Status",    S["Table_Head"]),
            Paragraph("Controls Passing", S["Table_Head"]),
            Paragraph("Applies To", S["Table_Head"]),
        ]]
        for fw_key, fw in compliance.items():
            sc = fw["score"]
            col = colors.HexColor(fw["colour"])
            fw_summary.append([
                Paragraph(fw["short"], S["Body_Bold"]),
                Paragraph(f"{sc}%",
                    ParagraphStyle("fws", fontName="Helvetica-Bold",
                                   fontSize=10, textColor=col)),
                Paragraph(status_label(fw),
                    ParagraphStyle("fwst", fontName="Helvetica-Bold",
                                   fontSize=8, textColor=col)),
                Paragraph(f"{fw['passed']}/{fw['total']}", S["Body"]),
                Paragraph(truncate_words(fw["applies_to"], 60), S["Small"]),
            ])

        fw_table = Table(fw_summary,
                         colWidths=[38*mm, 18*mm, 32*mm, 28*mm,
                                    PAGE_W - 2*MARGIN - 116*mm])
        fw_table.setStyle(TableStyle([
            ("BACKGROUND",    (0, 0), (-1,  0), C_DARK),
            ("TEXTCOLOR",     (0, 0), (-1,  0), C_WHITE),
            ("GRID",          (0, 0), (-1, -1), 0.25, C_BORDER),
            ("ROWBACKGROUNDS",(0, 1), (-1, -1), [C_WHITE, C_BG_LIGHT]),
            ("TOPPADDING",    (0, 0), (-1, -1), 6),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ("LEFTPADDING",   (0, 0), (-1, -1), 8),
            ("VALIGN",        (0, 0), (-1, -1), "MIDDLE"),
        ]))
        story.append(fw_table)
        story.append(Spacer(1, 5*mm))

        for fw_key, fw in compliance.items():
            gaps = fw.get("gaps", [])
            if not gaps:
                continue

            story.append(Paragraph(
                f"{fw['short']} — Control Gaps ({len(gaps)} of {fw['total']} controls failing)",
                S["Body_Bold"]
            ))
            story.append(Spacer(1, 2*mm))

            gap_data = [[
                Paragraph("Control",     S["Body_Bold"]),
                Paragraph("Section",     S["Body_Bold"]),
                Paragraph("Severity",    S["Body_Bold"]),
                Paragraph("Remediation", S["Body_Bold"]),
            ]]
            sev_colours = {"critical": C_CRITICAL, "high": C_HIGH,
                           "medium": C_MEDIUM, "low": C_LOW}
            for gap in gaps:
                sev = gap.get("severity", "low")
                gap_data.append([
                    Paragraph(gap["id"], S["Code"]),
                    Paragraph(gap["section"][:45], S["Small"]),
                    Paragraph(sev.upper(),
                        ParagraphStyle("gs", fontName="Helvetica-Bold",
                                       fontSize=8,
                                       textColor=sev_colours.get(sev, C_MUTED))),
                    Paragraph(gap["remediation"][:140], S["Small"]),
                ])

            gap_table = Table(gap_data,
                              colWidths=[18*mm, 50*mm, 18*mm,
                                         PAGE_W - 2*MARGIN - 86*mm])
            gap_table.setStyle(TableStyle([
                ("BACKGROUND",    (0, 0), (-1,  0), colors.HexColor("#F0F0F0")),
                ("GRID",          (0, 0), (-1, -1), 0.25, C_BORDER),
                ("ROWBACKGROUNDS",(0, 1), (-1, -1), [C_WHITE, C_BG_LIGHT]),
                ("TOPPADDING",    (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ("LEFTPADDING",   (0, 0), (-1, -1), 6),
                ("VALIGN",        (0, 0), (-1, -1), "TOP"),
            ]))
            story.append(gap_table)
            story.append(Spacer(1, 4*mm))

        for line in compliance_footnotes(compliance):
            story.append(Paragraph(xml_escape(line), S["Small"]))
        story.append(PageBreak())

    # ── WEST AFRICA THREAT INTELLIGENCE ─────────────────────
    wa_intel = findings.get("wa_intel", {})
    actors   = wa_intel.get("relevant_actors", [])
    incidents= wa_intel.get("relevant_incidents", [])
    ioc_hits = wa_intel.get("ioc_matches", [])

    # ── HTTP Security Headers (non-intrusive active) ──────────
    sh = findings.get("security_headers", {})
    if sh and sh.get("reachable"):
        story.append(Paragraph("HTTP Security Headers", S["Section_H"]))
        story.append(HRFlowable(width="100%", thickness=1, color=C_PRIMARY, spaceAfter=6))
        story.append(Paragraph(
            "<b>Non-intrusive active check.</b> Unlike SankofaEye's passive OSINT "
            "modules, this grade comes from a single direct HTTP request to the "
            "target's web server, reading the security headers it returns to every "
            "visitor. No authentication, payloads, or vulnerability tests were "
            "performed.", S["Body"]))
        story.append(Spacer(1, 3*mm))

        grade_col = colors.HexColor(sh.get("colour_hex", "#D32F2F"))
        story.append(Paragraph(
            f"Grade: <b><font color='{sh.get('colour_hex', '#D32F2F')}'>"
            f"{sh.get('grade', 'F')}</font></b> "
            f"({sh.get('score', 0)}/{sh.get('max_score', 100)}) — "
            f"{sh.get('rating', 'critical').upper()}", S["Body"]))
        story.append(Spacer(1, 2*mm))

        _HDR_LABELS = {
            "strict-transport-security": "HSTS",
            "content-security-policy":   "Content-Security-Policy",
            "x-frame-options":           "X-Frame-Options",
            "x-content-type-options":    "X-Content-Type-Options",
            "referrer-policy":           "Referrer-Policy",
            "permissions-policy":        "Permissions-Policy",
        }
        rows = [[Paragraph("Header", S["Table_Head"]),
                 Paragraph("Status", S["Table_Head"])]]
        for key, label in _HDR_LABELS.items():
            present = sh.get("present", {}).get(key, False)
            mark = ("<font color='#388E3C'>Present</font>" if present
                    else "<font color='#D32F2F'>Missing</font>")
            rows.append([Paragraph(label, S["Body"]),
                         Paragraph(mark, S["Body"])])
        t = Table(rows, colWidths=[PAGE_W - 2*MARGIN - 40*mm, 40*mm])
        t.setStyle(TableStyle([
            ("BACKGROUND",     (0, 0), (-1, 0), C_DARK),
            ("TEXTCOLOR",      (0, 0), (-1, 0), C_WHITE),
            ("GRID",           (0, 0), (-1, -1), 0.25, C_BORDER),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [C_WHITE, C_BG_LIGHT]),
            ("VALIGN",         (0, 0), (-1, -1), "MIDDLE"),
            ("TOPPADDING",     (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING",  (0, 0), (-1, -1), 4),
            ("LEFTPADDING",    (0, 0), (-1, -1), 6),
        ]))
        story.append(t)
        story.append(Spacer(1, 6*mm))

    observed = wa_intel.get("observed_evidence") or []
    if actors or incidents or ioc_hits or observed:
        story.append(Paragraph("West Africa Threat Intelligence Context", S["Section_H"]))
        story.append(HRFlowable(width="100%", thickness=1, color=C_PRIMARY, spaceAfter=6))

        ctx = wa_intel.get("risk_context", "")
        if ctx:
            story.append(Paragraph(ctx, S["Body"]))
            story.append(Spacer(1, 4*mm))

        if observed:
            story.append(Paragraph("<b>Observed in this scan:</b>", S["Body"]))
            for ev in observed:
                story.append(Paragraph("• " + xml_escape(ev), S["Body"]))
            story.append(Spacer(1, 3*mm))

        if actors:
            story.append(Paragraph("Threat Actors Supported by This Scan's Findings:",
                                   S["Body_Bold"]))
            story.append(Spacer(1, 2*mm))

            rel_colours = {"CRITICAL": C_CRITICAL, "HIGH": C_HIGH,
                           "MEDIUM": C_MEDIUM, "LOW": C_LOW}
            # splitLongWords=0: wrap only at spaces, never inside a word
            cell =ParagraphStyle("actor_cell", parent=S["Small"], splitLongWords=0)
            actor_data = [[
                Paragraph("Actor",       S["Table_Head"]),
                Paragraph("Relevance",   S["Table_Head"]),
                Paragraph("Why listed",  S["Table_Head"]),
                Paragraph("Context",     S["Table_Head"]),
                Paragraph("Source",      S["Table_Head"]),
            ]]
            from urllib.parse import urlparse
            for actor in actors:
                rel  = actor.get("relevance", "LOW")
                rcol = rel_colours.get(rel, C_MUTED)
                url  = actor.get("source_url", "")
                host = urlparse(url).netloc.replace("www.", "") or url
                src  = (f"<link href='{xml_escape(url)}' color='#1565C0'>"
                        f"{xml_escape(host)}</link><br/>{xml_escape(actor.get('source_date', ''))}")
                if actor.get("confidence"):
                    src += f"<br/>Confidence: {xml_escape(actor['confidence'])}"
                evidence = "; ".join(actor.get("evidence", []))
                actor_data.append([
                    Paragraph(f"<b>{xml_escape(actor['name'])}</b>", cell),
                    Paragraph(rel, ParagraphStyle("ar", fontName="Helvetica-Bold",
                                                  fontSize=8, textColor=rcol)),
                    Paragraph(xml_escape(truncate_words(evidence, 140)), cell),
                    Paragraph(xml_escape(truncate_words(actor.get("ghana_notes", ""), 150)), cell),
                    Paragraph(src, cell),
                ])

            at = Table(actor_data,
                       colWidths=[32*mm, 20*mm, 42*mm,
                                  PAGE_W - 2*MARGIN - 128*mm, 34*mm])
            at.setStyle(TableStyle([
                ("BACKGROUND",    (0, 0), (-1,  0), C_DARK),
                ("TEXTCOLOR",     (0, 0), (-1,  0), C_WHITE),
                ("GRID",          (0, 0), (-1, -1), 0.25, C_BORDER),
                ("ROWBACKGROUNDS",(0, 1), (-1, -1), [C_WHITE, C_BG_LIGHT]),
                ("TOPPADDING",    (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                ("LEFTPADDING",   (0, 0), (-1, -1), 6),
                ("VALIGN",        (0, 0), (-1, -1), "TOP"),
            ]))
            story.append(at)
            story.append(Spacer(1, 6*mm))

        # Completed layout for IOC Matches & Observed Incidents
        if ioc_hits:
            story.append(Paragraph("Active IOC Indicators & Threat Matches:", S["Body_Bold"]))
            story.append(Spacer(1, 2*mm))
            
            ioc_data = [[
                Paragraph("Illustrative lookalike pattern", S["Table_Head"]),
                Paragraph("Type", S["Table_Head"]),
                Paragraph("Note", S["Table_Head"])
            ]]
            for ioc in ioc_hits:
                ioc_data.append([
                    Paragraph(xml_escape(ioc.get("pattern", "")), S["Code"]),
                    Paragraph(xml_escape(ioc.get("type", "")), S["Small"]),
                    Paragraph(xml_escape(truncate_words(ioc.get("note", ""), 200)), S["Body"])
                ])
                
            ioct = Table(ioc_data, colWidths=[60*mm, 30*mm, PAGE_W - 2*MARGIN - 90*mm])
            ioct.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#333333")),
                ("TEXTCOLOR", (0, 0), (-1, 0), C_WHITE),
                ("GRID", (0, 0), (-1, -1), 0.25, C_BORDER),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [C_WHITE, C_BG_LIGHT]),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ]))
            story.append(ioct)

    # ── Phase 5E: Inferred Attack Path (detailed breakdown) ───
    # Reuses the `attack_path` built earlier; falls back to findings if unset.
    if not attack_path:
        attack_path = findings.get("attack_path", {})
    if attack_path and attack_path.get("has_path"):
        story.append(PageBreak())
        story.append(Paragraph("Inferred Attack Path", S["Section_H"]))
        story.append(HRFlowable(width="100%", thickness=1, color=C_PRIMARY, spaceAfter=6))
        story.append(Paragraph(
            "Reconstructed adversary kill-chain mapped to MITRE ATT&CK tactics. "
            "Inferential only — derived from passive exposure signals surfaced above, "
            "not from active testing.", S["Small"]))
        story.append(Spacer(1, 3*mm))

        summary = attack_path.get("summary", "")
        if summary:
            story.append(Paragraph(summary, S["Body"]))
            story.append(Spacer(1, 2*mm))

        crown = attack_path.get("crown_jewel_risk", "")
        if crown:
            cj_col = (C_CRITICAL if crown.startswith("HIGH")
                      else C_HIGH if crown.startswith(("MEDIUM", "LOW–MEDIUM"))
                      else C_LOW)
            story.append(Paragraph(
                f"<b>Crown-Jewel Risk:</b> {crown}",
                ParagraphStyle("cj", parent=S["Body"], textColor=cj_col,
                               fontName="Helvetica-Bold", fontSize=9)))
            story.append(Spacer(1, 4*mm))

        ap_data = [[
            Paragraph("#",          S["Table_Head"]),
            Paragraph("Tactic",     S["Table_Head"]),
            Paragraph("Stage",      S["Table_Head"]),
            Paragraph("Sev",        S["Table_Head"]),
            Paragraph("Techniques & Evidence", S["Table_Head"]),
        ]]
        for st in attack_path.get("stages", []):
            sev = str(st.get("severity", "low")).lower()
            scol = SEVERITY_COLOURS.get(sev, C_MUTED)
            techs = "<br/>".join(
                f"{t['id']} · {t['name']}" for t in st.get("techniques", []))
            evid = "<br/>".join(f"• {e}" for e in st.get("evidence", []))
            cell = techs
            if evid:
                cell = f"{techs}<br/><br/>{evid}" if techs else evid
            ap_data.append([
                Paragraph(f"<b>{st.get('step','')}</b>", S["Body"]),
                Paragraph(f"<b>{st.get('tactic','')}</b><br/>"
                          f"<font size=7 color='#757575'>{st.get('mitre_tactic','')}</font>",
                          S["Small"]),
                Paragraph(st.get("title", ""), S["Body"]),
                Paragraph(sev.upper(), ParagraphStyle("aps", fontName="Helvetica-Bold",
                                                      fontSize=8, textColor=scol)),
                Paragraph(cell, S["Small"]),
            ])
        apt = Table(ap_data,
                    colWidths=[8*mm, 30*mm, 36*mm, 18*mm,
                               PAGE_W - 2*MARGIN - 92*mm])
        apt.setStyle(TableStyle([
            ("BACKGROUND",     (0, 0), (-1,  0), C_DARK),
            ("TEXTCOLOR",      (0, 0), (-1,  0), C_WHITE),
            ("GRID",           (0, 0), (-1, -1), 0.25, C_BORDER),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [C_WHITE, C_BG_LIGHT]),
            ("TOPPADDING",     (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING",  (0, 0), (-1, -1), 5),
            ("LEFTPADDING",    (0, 0), (-1, -1), 6),
            ("VALIGN",         (0, 0), (-1, -1), "TOP"),
        ]))
        story.append(apt)
        story.append(Spacer(1, 6*mm))

    # ── Phase 5F: Dark Web Persona Monitoring ─────────────────
    persona = findings.get("persona_monitoring", {})
    # Never include personas from a different domain's monitoring run.
    if persona and persona.get("target") != str(target).lower():
        persona = {}
    if persona and persona.get("total", 0) > 0:
        story.append(PageBreak())
        story.append(Paragraph("Dark Web Persona Monitoring", S["Section_H"]))
        story.append(HRFlowable(width="100%", thickness=1, color=C_PRIMARY, spaceAfter=6))
        story.append(Paragraph(
            "Targeted dark-web and fraud-forum monitoring for named executives and "
            "brand terms. Hits indicate the organisation or its leadership is being "
            "discussed in adversarial contexts — an early-warning signal for "
            "impersonation, BEC, or insider-recruitment activity.", S["Small"]))
        story.append(Spacer(1, 3*mm))

        execs_found = persona.get("executives_found", [])
        brand_hits  = persona.get("brand_hits", [])
        story.append(Paragraph(
            f"<b>{persona.get('total', 0)}</b> total hit(s) — "
            f"<b>{len(execs_found)}</b> executive match(es), "
            f"<b>{len(brand_hits)}</b> brand-term match(es).", S["Body"]))
        story.append(Spacer(1, 3*mm))

        hits = persona.get("hits", [])
        if hits:
            p_data = [[
                Paragraph("Subject",  S["Table_Head"]),
                Paragraph("Type",     S["Table_Head"]),
                Paragraph("Source / Context", S["Table_Head"]),
                Paragraph("Snippet",  S["Table_Head"]),
            ]]
            for h in hits[:25]:
                htype = str(h.get("type", "")).upper()
                tcol = C_CRITICAL if htype == "EXECUTIVE" else C_HIGH
                p_data.append([
                    Paragraph(f"<b>{h.get('subject','')}</b>", S["Body"]),
                    Paragraph(htype, ParagraphStyle("pt", fontName="Helvetica-Bold",
                                                    fontSize=8, textColor=tcol)),
                    Paragraph(h.get("source", "")[:60], S["Small"]),
                    Paragraph(h.get("snippet", "")[:140], S["Small"]),
                ])
            pt = Table(p_data,
                       colWidths=[34*mm, 22*mm, 40*mm,
                                  PAGE_W - 2*MARGIN - 96*mm])
            pt.setStyle(TableStyle([
                ("BACKGROUND",     (0, 0), (-1,  0), colors.HexColor("#333333")),
                ("TEXTCOLOR",      (0, 0), (-1,  0), C_WHITE),
                ("GRID",           (0, 0), (-1, -1), 0.25, C_BORDER),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [C_WHITE, C_BG_LIGHT]),
                ("TOPPADDING",     (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING",  (0, 0), (-1, -1), 4),
                ("LEFTPADDING",    (0, 0), (-1, -1), 6),
                ("VALIGN",         (0, 0), (-1, -1), "TOP"),
            ]))
            story.append(pt)
            story.append(Spacer(1, 6*mm))

    # ── Phase 5G: Supplier / Third-Party Risk ─────────────────
    supplier_risk = findings.get("supplier_risk", {})
    if supplier_risk and supplier_risk.get("total_vendors", 0) > 0:
        story.append(PageBreak())
        story.append(Paragraph("Supplier / Third-Party Risk", S["Section_H"]))
        story.append(HRFlowable(width="100%", thickness=1, color=C_PRIMARY, spaceAfter=6))
        story.append(Paragraph(
            "Lightweight passive posture assessment of configured vendors "
            "(DNS email-authentication, TLS, and external footprint only). "
            "A supply chain is only as strong as its weakest link — this maps "
            "to BoG CISD Section 6, Third-Party Risk Management.", S["Small"]))
        story.append(Spacer(1, 3*mm))

        weakest = supplier_risk.get("weakest_link", {})
        hr = supplier_risk.get("high_risk_count", 0)
        if weakest:
            wl_col = SEVERITY_COLOURS.get(weakest.get("severity", "low"), C_MUTED)
            story.append(Paragraph(
                f"<b>{supplier_risk.get('total_vendors', 0)}</b> vendor(s) assessed — "
                f"<b>{hr}</b> at high/critical risk. "
                f"Weakest link: <b>{weakest.get('name','')}</b> "
                f"(<font color='#{wl_col.hexval()[2:]}'>"
                f"{weakest.get('risk_score',0)}/100 {weakest.get('severity','').upper()}</font>).",
                S["Body"]))
            story.append(Spacer(1, 4*mm))

        v_data = [[
            Paragraph("Vendor",      S["Table_Head"]),
            Paragraph("Criticality", S["Table_Head"]),
            Paragraph("Risk",        S["Table_Head"]),
            Paragraph("Findings",    S["Table_Head"]),
        ]]
        for v in supplier_risk.get("vendors", []):
            vsev = str(v.get("severity", "low")).lower()
            vcol = SEVERITY_COLOURS.get(vsev, C_MUTED)
            issues = "<br/>".join(f"• {i}" for i in v.get("issues", []))
            v_data.append([
                Paragraph(f"<b>{v.get('name','')}</b><br/>"
                          f"<font size=7 color='#757575'>{v.get('domain','')}</font>",
                          S["Small"]),
                Paragraph(str(v.get("criticality", "")).upper(), S["Small"]),
                Paragraph(f"{v.get('risk_score',0)}/100<br/>{vsev.upper()}",
                          ParagraphStyle("vr", fontName="Helvetica-Bold",
                                         fontSize=8, textColor=vcol)),
                Paragraph(issues, S["Small"]),
            ])
        vt = Table(v_data,
                   colWidths=[42*mm, 24*mm, 22*mm,
                              PAGE_W - 2*MARGIN - 88*mm])
        vt.setStyle(TableStyle([
            ("BACKGROUND",     (0, 0), (-1,  0), C_DARK),
            ("TEXTCOLOR",      (0, 0), (-1,  0), C_WHITE),
            ("GRID",           (0, 0), (-1, -1), 0.25, C_BORDER),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [C_WHITE, C_BG_LIGHT]),
            ("TOPPADDING",     (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING",  (0, 0), (-1, -1), 5),
            ("LEFTPADDING",    (0, 0), (-1, -1), 6),
            ("VALIGN",         (0, 0), (-1, -1), "TOP"),
        ]))
        story.append(vt)
        story.append(Spacer(1, 6*mm))

    # ── Appendix: Analyst pivots (links / strings only, no requests) ──
    story.append(PageBreak())
    story.extend(analyst_pivots_section(target, S))

    # Build document canvas with custom callback structure
    doc.build(story, onFirstPage=lambda c, d: header_footer(c, d, config, target),
                     onLaterPages=lambda c, d: header_footer(c, d, config, target))
    
    return filepath