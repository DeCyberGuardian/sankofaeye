"""
SankofaEye — PDFs and CSV for e-mail checks (own-address and executive) and the
company group summary.

Generated on demand IN MEMORY (BytesIO → bytes) and never written to disk.
Same styles and brand as the main report (reports/pdf_generator.py, utils/brand.py),
with its own header/footer: the checked address appears only in the body — never in
the header, footer, filename or document metadata (title, subject, author, keywords).
"""

import csv
import io
from datetime import datetime
from xml.sax.saxutils import escape as xml_escape

from reportlab.lib.pagesizes import A4
from reportlab.lib.units import mm
from reportlab.lib import colors
from reportlab.platypus import (SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
                                Image as RLImage)

from reports.pdf_generator import (
    build_styles, C_DARK, C_PRIMARY, C_ACCENT, C_BG_LIGHT, C_BORDER, C_MUTED, C_WHITE,
    C_CRITICAL, PAGE_W, MARGIN,
)
from utils.brand import brand as brand_of, logo_path as brand_logo_path

CONFIDENTIAL = "Confidential — personal security information"
SOURCE_ORDER = ("hudsonrock", "xposedornot", "hibp_breaches", "hibp_pastes")
NONE_FOUND = {
    "hudsonrock": "No infostealer infections found in these records.",
    "xposedornot": "No breaches found in XposedOrNot. (This doesn't prove the address was "
                   "never in one.)",
    "hibp_breaches": "No breaches found in Have I Been Pwned. (This doesn't prove the "
                     "address was never in one.)",
    "hibp_pastes": "No public pastes found.",
}


def _esc(v) -> str:
    return xml_escape(str(v if v is not None else ""))


def _header_footer(label, footer_note):
    def draw(canvas, doc):
        b = brand_of(doc._sk_config)
        w, h = A4
        canvas.saveState()
        canvas.setFillColor(C_DARK)
        canvas.rect(0, h - 18 * mm, w, 18 * mm, fill=1, stroke=0)
        canvas.setFillColor(C_ACCENT)
        canvas.rect(0, h - 18 * mm, 3 * mm, 18 * mm, fill=1, stroke=0)
        logo = brand_logo_path(doc._sk_config)
        canvas.setFont("Helvetica-Bold", 9)
        canvas.setFillColor(C_WHITE)
        if logo:
            canvas.drawImage(logo, MARGIN, h - 16 * mm, width=28 * mm, height=10 * mm,
                             preserveAspectRatio=True, mask="auto")
        else:
            canvas.drawString(MARGIN, h - 11 * mm, b["tool"])
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(colors.HexColor("#AAAAAA"))
        canvas.drawString(MARGIN + 70, h - 11 * mm, f"| {b['name']}")
        canvas.drawRightString(w - MARGIN, h - 11 * mm, label)
        canvas.setFillColor(C_BG_LIGHT)
        canvas.rect(0, 0, w, 12 * mm, fill=1, stroke=0)
        canvas.setFillColor(C_BORDER)
        canvas.rect(0, 12 * mm, w, 0.3 * mm, fill=1, stroke=0)
        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(C_MUTED)
        canvas.drawString(MARGIN, 5 * mm, f"{b['name']} — {b['tool']} — {footer_note}")
        canvas.drawRightString(w - MARGIN, 5 * mm, f"Page {doc.page}")
        canvas.restoreState()
    return draw


def _doc(buf, config, title, subject):
    """Document with safe metadata (never the checked address)."""
    b = brand_of(config)
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=MARGIN, rightMargin=MARGIN,
                            topMargin=22 * mm, bottomMargin=16 * mm,
                            title=title, subject=subject,
                            author=b["prepared_by"] or b["name"] or b["tool"],
                            creator=b["tool"], producer=b["tool"], keywords="")
    doc._sk_config = config
    return doc


def _cover(S, config, title, rows):
    b = brand_of(config)
    logo = brand_logo_path(config)
    cells = [[RLImage(logo, width=60 * mm, height=20 * mm) if logo else Spacer(1, 0)],
             [Paragraph(_esc(b["tool"]), S["Cover_Title"])],
             [Paragraph(_esc(title), S["Cover_Sub"])]]
    cells += [[Paragraph(r, S["Cover_Meta"])] for r in rows]
    cells.append([Paragraph(f"<b>Prepared by:</b> {_esc(b['prepared_by'])}", S["Cover_Meta"])])
    t = Table(cells, colWidths=[PAGE_W - 2 * MARGIN])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), C_DARK),
        ("TOPPADDING", (0, 0), (-1, -1), 6), ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ("LEFTPADDING", (0, 0), (-1, -1), 12), ("RIGHTPADDING", (0, 0), (-1, -1), 12),
        ("LINEABOVE", (0, 0), (-1, 0), 3, C_ACCENT),
    ]))
    return t


def _table(S, head, rows, widths):
    data = [[Paragraph(h, S["Table_Head"]) for h in head]]
    data += [[Paragraph(_esc(c), S["Small"]) for c in r] for r in rows]
    t = Table(data, colWidths=widths, repeatRows=1)
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), C_PRIMARY),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [C_WHITE, C_BG_LIGHT]),
        ("GRID", (0, 0), (-1, -1), 0.25, C_BORDER),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
    ]))
    return t


def _confidential(S):
    return Paragraph(f"<font color='#{C_CRITICAL.hexval()[2:]}'><b>{CONFIDENTIAL}</b></font>"
                     " — do not forward or share.", S["Body"])


def _source_section(S, key, s, labels, meaning):
    out = [Paragraph(_esc(labels.get(key, key)), S["Section_H"])]
    if s.get("status") != "ok":
        out.append(Paragraph(f"<b>Not checked:</b> {_esc(s.get('reason') or 'not available')}",
                             S["Body"]))
        return out
    full = PAGE_W - 2 * MARGIN
    if key == "hudsonrock":
        if s.get("count"):
            dates = ", ".join(i.get("date") or "unknown" for i in s.get("infections") or [])
            out.append(Paragraph(f"{int(s['count'])} infostealer infection(s) recorded"
                                 f"{' (' + _esc(dates) + ')' if dates else ''}.", S["Body"]))
        else:
            out.append(Paragraph(NONE_FOUND[key], S["Body"]))
    elif key in ("xposedornot", "hibp_breaches"):
        rows = [(b.get("name"), b.get("date") or "", ", ".join(b.get("data_classes") or []))
                for b in s.get("breaches") or []]
        if rows:
            out.append(_table(S, ("Breach", "Date", "Data exposed"), rows,
                              [0.32 * full, 0.14 * full, 0.54 * full]))
        else:
            out.append(Paragraph(NONE_FOUND[key], S["Body"]))
        n = int(s.get("sensitive_count") or 0)
        if n:
            out.append(Paragraph(
                f"{n} further breach{'' if n == 1 else 'es'} from "
                f"{'a sensitive-category site' if n == 1 else 'sensitive-category sites'}. "
                "Change any password you reused there. (We don't name or keep the site.)",
                S["Body"]))
    elif key == "hibp_pastes":
        rows = [(p.get("source"), p.get("date") or "") for p in s.get("pastes") or []]
        if rows:
            out.append(_table(S, ("Paste site", "Date"), rows, [0.6 * full, 0.4 * full]))
        else:
            out.append(Paragraph(NONE_FOUND[key], S["Body"]))
    if meaning.get(key):
        out.append(Paragraph(f"<b>What this means:</b> {_esc(meaning[key])}", S["Small"]))
    return out


def build_results_pdf(*, kind, address, checked_at, tier_label, partial, sources, labels,
                      meaning, checklist, notice_version, config, detail_deleted=False) -> bytes:
    """Personal results PDF (bytes). `kind`: "email_check" | "executive_check"."""
    title = ("Executive exposure check" if kind == "executive_check"
             else "Email exposure check")
    buf = io.BytesIO()
    doc = _doc(buf, config, title=f"{brand_of(config)['tool']} {title} report",
               subject="Personal security report")
    S = build_styles()
    story = [Spacer(1, 4 * mm), _cover(S, config, title, [
        f"<b>Checked address:</b> {_esc(address)}",
        f"<b>Checked on:</b> {_esc(checked_at or 'unknown')}",
        f"<b>Generated:</b> {datetime.utcnow():%d %B %Y, %H:%M} UTC",
    ]), Spacer(1, 4 * mm), _confidential(S), Spacer(1, 3 * mm)]
    story.append(Paragraph("Risk level", S["Section_H"]))
    story.append(Paragraph(f"<b>{_esc(tier_label)}</b>", S["Body"]))
    if partial:
        story.append(Paragraph("Based only on the sources that could be checked (see below).",
                               S["Small"]))
    if detail_deleted:
        story.append(Paragraph("The detailed results were deleted 30 days after the check, "
                               "as promised. Only the risk level is kept.", S["Body"]))
    else:
        for key in SOURCE_ORDER:
            if sources.get(key):
                story += _source_section(S, key, sources[key], labels, meaning)
    story.append(Paragraph("What to do now", S["Section_H"]))
    for item in checklist:
        story.append(Paragraph(f"• {_esc(item)}", S["Body"]))
    attrib = []
    if (sources.get("xposedornot") or {}).get("status") == "ok" and not detail_deleted:
        attrib.append("Breach data: XposedOrNot (xposedornot.com).")
    if (sources.get("hibp_breaches") or {}).get("status") == "ok" and not detail_deleted:
        attrib.append("Breach and paste data: Have I Been Pwned (haveibeenpwned.com), "
                      "CC BY 4.0.")
    if attrib:
        story.append(Paragraph("Sources", S["Section_H"]))
        story += [Paragraph(a, S["Small"]) for a in attrib]
    story.append(Spacer(1, 4 * mm))
    story.append(Paragraph(f"Privacy notice version {_esc(notice_version)}.", S["Small"]))
    story.append(_confidential(S))
    hf = _header_footer("Personal security report", "CONFIDENTIAL — personal security "
                                                     "information — Do not forward")
    doc.build(story, onFirstPage=hf, onLaterPages=hf)
    return buf.getvalue()


# ── company group summary (aggregate only) ────────────────────

def summary_rows(view, eng) -> list:
    """[(field, value)] — counts and the frozen summary only; never people or breaches."""
    s = view.get("summary") or {}
    c = view.get("counts") or {}
    rows = [("Company", eng.company_name),
            ("Summary published", s["published_at"].strftime("%Y-%m-%d") if s else ""),
            ("Executives invited", c.get("invited", 0)),
            ("Checks finished", c.get("completed", 0)),
            ("Not completed", c.get("not_completed", 0)),
            ("Executives sharing their own level", len(view.get("shared") or [])),
            ("Minimum group size for a summary", view.get("aggregate_min", 3))]
    state = (s or {}).get("state")
    rows.append(("Group summary", {"shown": "shown", "suppressed":
                                   "hidden to protect individuals (everyone at the same level)",
                                   "too_few": "not enough executives finished"}.get(state, "")))
    if state == "shown":
        rows.append(("Executives in the summary", s.get("finished", 0)))
        rows += [(f"Risk level: {label}", n) for label, n in s.get("counts") or []]
        if s.get("partial"):
            rows.append(("Note", "some levels are based on fewer sources"))
    return rows


def _csv_cell(value):
    v = str(value if value is not None else "")
    return "'" + v if v[:1] in ("=", "+", "-", "@", "\t", "\r") else v


def summary_csv(view, eng) -> str:
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["field", "value"])
    for k, v in summary_rows(view, eng):
        w.writerow([_csv_cell(k), _csv_cell(v)])
    return out.getvalue()


def build_summary_pdf(view, eng, config) -> bytes:
    buf = io.BytesIO()
    doc = _doc(buf, config, title=f"{brand_of(config)['tool']} group summary",
               subject="Executive exposure check: group summary")
    S = build_styles()
    full = PAGE_W - 2 * MARGIN
    story = [Spacer(1, 4 * mm),
             _cover(S, config, "Executive exposure check: group summary",
                    [f"<b>Company:</b> {_esc(eng.company_name)}"]),
             Spacer(1, 4 * mm),
             Paragraph("Aggregate counts only. No names, addresses, individual results or "
                       "breach details are included.", S["Small"]),
             Spacer(1, 3 * mm),
             _table(S, ("Item", "Value"), summary_rows(view, eng), [0.6 * full, 0.4 * full]),
             Spacer(1, 4 * mm),
             Paragraph("Levels are a prompt to act on account security, not a judgement of "
                       "any individual.", S["Small"])]
    hf = _header_footer("Group summary", "CONFIDENTIAL — group summary (counts only)")
    doc.build(story, onFirstPage=hf, onLaterPages=hf)
    return buf.getvalue()
