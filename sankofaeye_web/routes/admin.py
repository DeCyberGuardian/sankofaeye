"""
Admin-only pages: scan audit log (read-only, CSV export) and blocked domains.

Every route returns 403 for logged-in non-admins (anonymous users are sent to
login). Admins are the accounts listed in env ADMIN_EMAILS.
"""

import csv
import io
import hmac
import secrets
from functools import wraps

from flask import (Blueprint, render_template, request, redirect, url_for,
                   flash, abort, session, current_app, Response)
from flask_login import login_required, current_user

from utils.scan_audit import normalise_domain
from utils.validator import validate_domain

admin_bp = Blueprint("admin", __name__, url_prefix="/admin")

_PAGE_SIZE = 100
_CSV_MAX_ROWS = 100_000
_CSV_FIELDS = ["id", "created_at", "user_id", "user_email", "domain", "source",
               "outcome", "attestation_version", "ip", "user_agent", "scan_job_id"]


def admin_required(fn):
    @wraps(fn)
    @login_required
    def wrapper(*args, **kwargs):
        if not getattr(current_user, "is_admin", False):
            abort(403)
        return fn(*args, **kwargs)
    return wrapper


# ── CSRF for admin forms (the app has no global CSRF protection) ─────────────

def _csrf_token():
    tok = session.get("admin_csrf")
    if not tok:
        tok = session["admin_csrf"] = secrets.token_hex(16)
    return tok


def _check_csrf():
    sent = request.form.get("csrf_token", "")
    if not sent or not hmac.compare_digest(sent, session.get("admin_csrf", "")):
        abort(400)


# ── Audit log ────────────────────────────────────────────────────────────────

def _filtered_audit_query():
    ScanAudit = current_app.config["SCAN_AUDIT_MODEL"]
    db = current_app.config["DB"]
    q = ScanAudit.query
    domain = (request.args.get("domain") or "").strip()
    user = (request.args.get("user") or "").strip().lower()
    if domain:
        q = q.filter(ScanAudit.domain.contains(normalise_domain(domain) or domain.lower()))
    if user:
        q = q.filter(db.func.lower(ScanAudit.user_email).contains(user))
    return q.order_by(ScanAudit.created_at.desc(), ScanAudit.id.desc()), domain, user


def _csv_cell(value):
    """Neutralise spreadsheet formula injection (=, +, -, @, tab, CR)."""
    s = "" if value is None else str(value)
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s


@admin_bp.route("/audit")
@admin_required
def audit():
    q, domain, user = _filtered_audit_query()

    if request.args.get("format") == "csv":
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(_CSV_FIELDS)
        for r in q.limit(_CSV_MAX_ROWS).all():
            w.writerow([_csv_cell(r.created_at.isoformat() + "Z" if f == "created_at" and r.created_at
                                  else getattr(r, f)) for f in _CSV_FIELDS])
        return Response(buf.getvalue(), mimetype="text/csv",
                        headers={"Content-Disposition": "attachment; filename=scan_audit.csv"})

    try:
        page = max(1, int(request.args.get("page", 1)))
    except ValueError:
        page = 1
    total = q.count()
    rows = q.offset((page - 1) * _PAGE_SIZE).limit(_PAGE_SIZE).all()
    return render_template("admin_audit.html", rows=rows, total=total, page=page,
                           page_size=_PAGE_SIZE, f_domain=domain, f_user=user)


# ── Blocked domains (domain-owner opt-out) ───────────────────────────────────

@admin_bp.route("/blocked-domains", methods=["GET", "POST"])
@admin_required
def blocked_domains():
    BlockedDomain = current_app.config["BLOCKED_DOMAIN_MODEL"]
    db = current_app.config["DB"]

    if request.method == "POST":
        _check_csrf()
        raw = request.form.get("domain", "")
        valid, _ = validate_domain(raw)
        domain = normalise_domain(raw)
        reason = (request.form.get("reason", "") or "").strip()[:500]
        if not valid or not domain:
            flash("Enter a valid domain.", "error")
        elif BlockedDomain.query.filter_by(domain=domain).first():
            flash(f"{domain} is already blocked.", "warning")
        else:
            db.session.add(BlockedDomain(domain=domain, reason=reason or None,
                                         created_by=current_user.email))
            db.session.commit()
            flash(f"Blocked {domain}.", "success")
        return redirect(url_for("admin.blocked_domains"))

    entries = BlockedDomain.query.order_by(BlockedDomain.domain).all()
    return render_template("admin_blocked.html", entries=entries, csrf_token=_csrf_token())


@admin_bp.route("/blocked-domains/<int:entry_id>/delete", methods=["POST"])
@admin_required
def unblock_domain(entry_id):
    _check_csrf()
    BlockedDomain = current_app.config["BLOCKED_DOMAIN_MODEL"]
    db = current_app.config["DB"]
    entry = db.session.get(BlockedDomain, entry_id)
    if entry:
        db.session.delete(entry)
        db.session.commit()
        flash(f"Unblocked {entry.domain}.", "success")
    return redirect(url_for("admin.blocked_domains"))


# ── Users and plans (no payment: an admin assigns the plan) ──────────────────

@admin_bp.route("/users", methods=["GET"])
@admin_required
def users():
    from utils import plans as _plans
    User = current_app.config["USER_MODEL"]
    UserPlan = current_app.config["USER_PLAN_MODEL"]
    PlanChange = current_app.config["PLAN_CHANGE_MODEL"]
    rows_by_user = {r.user_id: r for r in UserPlan.query.all()}
    rows = []
    for u in User.query.order_by(User.email).all():
        r = rows_by_user.get(u.id)
        rows.append({"user": u, "row": r, "current": _plans.plan_for(u),
                     "expired": _plans.is_expired(r), "scans_today": u.scans_today()})
    changes = (PlanChange.query.order_by(PlanChange.created_at.desc(), PlanChange.id.desc())
               .limit(100).all())
    return render_template("admin_users.html", rows=rows, changes=changes,
                           plans=_plans.catalog(), csrf_token=_csrf_token(),
                           today=_plans._today())


@admin_bp.route("/users/<int:user_id>/plan", methods=["POST"])
@admin_required
def set_user_plan(user_id):
    """Set a user's plan and optional expiry date. Every change is audited."""
    _check_csrf()
    from datetime import date as _date
    from utils import plans as _plans
    db = current_app.config["DB"]
    user = db.session.get(current_app.config["USER_MODEL"], user_id)
    if not user:
        abort(404)
    plan = (request.form.get("plan") or "").strip().lower()
    raw_exp = (request.form.get("expires_on") or "").strip()
    if plan not in _plans.catalog():
        flash("Unknown plan.", "error")
        return redirect(url_for("admin.users"))
    expires_on = None
    if raw_exp:
        try:
            expires_on = _date.fromisoformat(raw_exp)
        except ValueError:
            flash("Enter the expiry date as YYYY-MM-DD.", "error")
            return redirect(url_for("admin.users"))
        if expires_on < _plans._today():
            flash("The expiry date can't be in the past.", "error")
            return redirect(url_for("admin.users"))
    if plan == "free":
        expires_on = None              # free never expires
    changed = _plans.set_plan(user, plan, expires_on, current_user.email)
    if changed:
        until = f" until {expires_on.isoformat()}" if expires_on else ""
        flash(f"{user.email} is now on {_plans.plan_name(plan)}{until}.", "success")
    else:
        flash(f"No change for {user.email}.", "info")
    return redirect(url_for("admin.users"))
