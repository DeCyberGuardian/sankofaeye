"""
Own-address e-mail check ("Email check" tab on the dashboard).

Registered only when email_check_enabled (independent of exec_exposure_enabled).
Any address the user can receive mail at; a single-use link goes to that address and
nothing is sent to any source until its owner presses "Run the check" (proof of
control + consent). Results stay behind that private link. Anti-spam, per-plan
limits and the same-address window live in exec_service.
"""

import hmac
import secrets

from flask import (Blueprint, render_template, request, redirect, url_for, flash, abort,
                   session, current_app, Response)
from flask_login import login_required, current_user

import exec_service as svc
from utils import billing_flag
from utils import exec_crypto
from utils import exec_exposure as core
from utils import exec_sources

email_check_bp = Blueprint("email_check", __name__)

_TOKEN_ENDPOINTS = {"email_check.token_page", "email_check.privacy",
                    "email_check.results_pdf", "email_check.email_pdf"}


@email_check_bp.after_request
def _headers(resp):
    if request.endpoint in _TOKEN_ENDPOINTS:
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["X-Robots-Tag"] = "noindex, nofollow"
        resp.headers["Cache-Control"] = "no-store"
    return resp


def _csrf_token():
    tok = session.get("email_check_csrf")
    if not tok:
        tok = session["email_check_csrf"] = secrets.token_hex(16)
    return tok


def _check_csrf():
    sent = request.form.get("csrf_token", "")
    if not sent or not hmac.compare_digest(sent, session.get("email_check_csrf", "")):
        abort(400)


def panel(user) -> dict:
    """Context for the dashboard's "Email check" tab, including the outcome of the last
    click (shown once, inside the tab — never only at the top of the page)."""
    return {"latest": svc.self_check_latest(user), "quota": svc.self_check_quota(user),
            "csrf_token": _csrf_token(), "prefill": user.email,
            "notice_version": svc.SELF_NOTICE_VERSION,
            "outcome": session.pop("email_check_outcome", None)}


@email_check_bp.route("/email-check", methods=["GET", "POST"])
@login_required
def request_check():
    if request.method == "POST":
        _check_csrf()
        ok, code, msg = svc.request_self_check(current_user, request.form.get("address", ""))
        session["email_check_outcome"] = {"ok": ok, "code": code, "message": msg}
    return redirect(url_for("scan.dashboard", tab="email"))


def _invalid():
    return render_template("exec_token_done.html", title="Link not valid",
                           message="This link is not valid. It may have expired, been "
                                   "cancelled, or been replaced by a newer one."), 404


@email_check_bp.route("/email-check/c/<token>", methods=["GET", "POST"])
def token_page(token):
    """In the mailbox owner's hands. GET never changes anything. POST (CSRF):
    run / retry / delete / not_me ("I didn't request this")."""
    row = svc.self_check_for_token(token)
    if not row:
        return _invalid()
    if request.method == "POST":
        _check_csrf()
        action = request.form.get("action")
        if action == "not_me" and row.status == "pending":
            svc.cancel_self_check(row)
            return render_template("exec_token_done.html", title="Cancelled",
                                   message="Thank you. Nothing was checked and this link no "
                                           "longer works.")
        if action == "delete" and row.status != "pending":
            svc.delete_self_check(row)
            return render_template("exec_token_done.html", title="Deleted",
                                   message="Your check and its results have been deleted.")
        if action in ("run", "retry"):
            ok, msg = svc.confirm_self_check(row)
            if not ok:
                return render_template("exec_token_done.html", title="Not checked",
                                       message=msg)
        return redirect(url_for("email_check.token_page", token=token))
    from routes.exec_exposure import SOURCE_MEANING, HARDENING_CHECKLIST
    results = svc.decrypt_results(row) if row.status == "done" else {}
    return render_template(
        "self_check_token.html", row=row, op=billing_flag.operator_settings(),
        email=exec_crypto.decrypt(row.email_enc), requester=svc.self_check_requester(row),
        results=results, sources=(results.get("sources") or {}),
        labels=exec_sources.SOURCE_LABELS, meaning=SOURCE_MEANING,
        tier=core.TIER_LABELS.get(svc.tier_of(row), "Not assessed") if row.status == "done" else "",
        checklist=HARDENING_CHECKLIST, csrf_token=_csrf_token(),
        can_retry=(row.attempts or 0) < svc.SELF_MAX_ATTEMPTS,
        notice_version=svc.SELF_NOTICE_VERSION, token=token,
        pdf_sends_left=svc.PDF_MAX_SENDS - svc.pdf_send_count(f"selfcheck:{row.id}"))


@email_check_bp.route("/email-check/privacy")
def privacy():
    return render_template("self_check_privacy.html", op=billing_flag.operator_settings(),
                           version=svc.SELF_NOTICE_VERSION)



# ── Results PDF (generated in memory; same token gate as the page) ──

def _pdf_for(row) -> tuple:
    """(pdf bytes, filename) — the filename never contains the address."""
    from reports.email_check_pdf import build_results_pdf
    from routes.exec_exposure import SOURCE_MEANING, HARDENING_CHECKLIST
    results = svc.decrypt_results(row)
    checked = results.get("checked_at") or (row.finished_at.strftime("%Y-%m-%d")
                                            if row.finished_at else "")
    pdf = build_results_pdf(
        kind="email_check", address=exec_crypto.decrypt(row.email_enc), checked_at=checked,
        tier_label=core.TIER_LABELS.get(svc.tier_of(row), "Not assessed"), partial=row.partial,
        sources=results.get("sources") or {}, labels=exec_sources.SOURCE_LABELS,
        meaning=SOURCE_MEANING, checklist=HARDENING_CHECKLIST,
        notice_version=svc.SELF_NOTICE_VERSION, config=billing_flag._yaml())
    return pdf, f"SankofaEye-email-check-{checked or 'report'}.pdf"


def _done_row(token):
    row = svc.self_check_for_token(token)
    return row if row and row.status == "done" else None


@email_check_bp.route("/email-check/c/<token>/pdf")
def results_pdf(token):
    row = _done_row(token)
    if not row:
        return _invalid()
    pdf, filename = _pdf_for(row)
    svc.audit("results_pdf_downloaded", "user", f"selfcheck:{row.id}", None, "ok")
    svc._db().session.commit()
    return Response(pdf, mimetype="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="{filename}"'})


@email_check_bp.route("/email-check/c/<token>/email-pdf", methods=["POST"])
def email_pdf(token):
    """Only ever to the checked (verified) address stored on the row."""
    row = _done_row(token)
    if not row:
        return _invalid()
    _check_csrf()
    pdf, filename = _pdf_for(row)
    ok, msg = svc.email_results_pdf(
        recipient=exec_crypto.decrypt(row.email_enc), email_hmac=row.email_hmac, pdf=pdf,
        filename=filename, ref=f"selfcheck:{row.id}", eng_id=None,
        results_url=svc.exec_mailer.link(f"/email-check/c/{token}"))
    return render_template("exec_token_done.html", title="E-mailed" if ok else "Not sent",
                           message=msg)
