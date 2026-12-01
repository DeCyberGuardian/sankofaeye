"""
SankofaEye — Plans (no online payment).

Plans are defined in config.yaml `plans:` (no secrets). An admin assigns a plan
(and an optional expiry date) on /admin/users; there is no checkout. Every
feature gate goes through has_feature(user, name); admins bypass all gates.

Storage (new tables, see sankofaeye_web/app.py): user_plans (current plan per
user) and plan_changes (audit). A user with no row is on "free". The legacy
users.plan column is ignored here (it was written by the old billing code and
by scripts/create_admin.py).

Downgrades and expiry delete nothing: settings, schedules and reports stay
stored and simply become gated; they work again when the plan is restored.
"""

import logging
from datetime import datetime, date

from utils import billing_flag

_log = logging.getLogger("sankofaeye.plans")

# Feature key → plain-English label (pricing page, notes)
FEATURES = {
    "domain_scan":       "Passive domain exposure scans",
    "pdf_report":        "Full PDF report",
    "exec_onepager":     "Executive one-page summary (PDF)",
    "alerts":            "Alerts",
    "lookalike_domains": "Lookalike / phishing domain detection",
    "api":               "REST API access",
    "monitoring":        "Scheduled monitoring scans",
    "exec_email_check":  "Executive e-mail exposure check",
    "name_watch":        "Name watch",
    "siem_export":       "SIEM export (Splunk / Elastic)",
}

_FREE = ["domain_scan", "pdf_report"]
_BASIC = _FREE + ["exec_onepager", "alerts"]
_PRO = _BASIC + ["lookalike_domains", "api", "monitoring"]
_ENT = _PRO + ["exec_email_check", "name_watch", "siem_export"]

DEFAULT_PLANS = {
    "free":         {"name": "Free", "price_text": "", "daily_scan_limit": 3,
                     "features": _FREE, "api_rate_per_hour": 10,
                     "email_checks_per_period": 1, "email_check_period_days": 7},
    "basic":        {"name": "Basic", "price_text": "", "daily_scan_limit": 10,
                     "features": _BASIC, "api_rate_per_hour": 60,
                     "email_checks_per_period": 3, "email_check_period_days": 1},
    "professional": {"name": "Professional", "price_text": "", "daily_scan_limit": 25,
                     "features": _PRO, "api_rate_per_hour": 300,
                     "email_checks_per_period": 10, "email_check_period_days": 1},
    "enterprise":   {"name": "Enterprise", "price_text": "", "daily_scan_limit": 200,
                     "features": _ENT, "api_rate_per_hour": 3000,
                     "email_checks_per_period": 25, "email_check_period_days": 1},
}
DEFAULT_MONITORING_DAYS = 7

_warned = set()


def _raw_config():
    """The config.yaml `plans:` block (patched in tests)."""
    return billing_flag._yaml().get("plans")


def _warn_once(msg):
    if msg not in _warned:
        _warned.add(msg)
        _log.warning(msg)


def _int(v, default):
    try:
        return int(v)
    except (TypeError, ValueError):
        return default


def catalog() -> dict:
    """Ordered {key: plan dict}. Unknown features dropped; free always present."""
    raw = _raw_config()
    if not isinstance(raw, dict) or not raw:
        raw = DEFAULT_PLANS
    out = {}
    for key, p in raw.items():
        key = str(key).strip().lower()
        p = p if isinstance(p, dict) else {}
        d = DEFAULT_PLANS.get(key, {})
        feats = p.get("features", d.get("features", []))
        clean = []
        for f in feats or []:
            f = str(f).strip()
            if f in FEATURES:
                if f not in clean:
                    clean.append(f)
            else:
                _warn_once(f"plans.{key}: unknown feature '{f}' ignored")
        out[key] = {
            "key": key,
            "name": str(p.get("name") or d.get("name") or key.title()),
            "price_text": str(p.get("price_text") or "").strip(),
            "daily_scan_limit": _int(p.get("daily_scan_limit",
                                           d.get("daily_scan_limit", 3)), 3),
            "features": clean,
            "api_rate_per_hour": _int(p.get("api_rate_per_hour",
                                            d.get("api_rate_per_hour", 10)), 10),
            "email_checks_per_period": max(0, _int(p.get(
                "email_checks_per_period", d.get("email_checks_per_period", 1)), 1)),
            "email_check_period_days": max(1, _int(p.get(
                "email_check_period_days", d.get("email_check_period_days", 7)), 7)),
            "monitoring_interval_days": _int(p.get("monitoring_interval_days",
                                                   DEFAULT_MONITORING_DAYS),
                                             DEFAULT_MONITORING_DAYS),
        }
    if "free" not in out:
        _warn_once("plans: no 'free' plan in config; using the default free plan")
        f = dict(DEFAULT_PLANS["free"], key="free",
                 monitoring_interval_days=DEFAULT_MONITORING_DAYS)
        out = {"free": f, **out}
    return out


def plan_name(key) -> str:
    return catalog().get(key, {}).get("name", str(key or "").title())


def required_plan(feature) -> str:
    """Display name of the first plan (config order) that includes `feature`, or ""."""
    for p in catalog().values():
        if feature in p["features"]:
            return p["name"]
    return ""


def note(feature) -> str:
    """'Available on Basic' (or a neutral line if no plan includes it)."""
    rp = required_plan(feature)
    return f"Available on {rp}" if rp else "Not available on any current plan"


def sales_contact() -> str:
    return billing_flag.operator_settings().get("sales_contact", "")


# ── per-user resolution (needs the Flask app context) ─────────

def _today() -> date:
    return datetime.utcnow().date()


def _models():
    from flask import current_app
    return current_app.config["USER_PLAN_MODEL"], current_app.config["PLAN_CHANGE_MODEL"]


def plan_row(user):
    if user is None or getattr(user, "id", None) is None:
        return None
    UserPlan, _ = _models()
    return UserPlan.query.filter_by(user_id=user.id).first()


def is_expired(row, today=None) -> bool:
    return bool(row and row.expires_on and (today or _today()) > row.expires_on)


def plan_for(user) -> str:
    """Current plan key: the assigned plan, or 'free' (no row, unknown plan, expired).
    Valid through expires_on inclusive (UTC); free from 00:00 UTC the next day."""
    row = plan_row(user)
    if not row or row.plan not in catalog() or is_expired(row):
        return "free"
    return row.plan


def _is_admin(user) -> bool:
    return bool(getattr(user, "is_admin", False))


def has_feature(user, feature) -> bool:
    """The single feature gate. Admins bypass; anonymous users have nothing."""
    if user is None or not getattr(user, "is_authenticated", True):
        return False
    if _is_admin(user):
        return True
    return feature in catalog().get(plan_for(user), {}).get("features", [])


def features_for(user):
    """Set of features, or None = unrestricted (admins)."""
    if _is_admin(user):
        return None
    return set(catalog().get(plan_for(user), {}).get("features", []))


def daily_limit(user) -> int:
    if _is_admin(user):
        return -1
    return catalog().get(plan_for(user), catalog()["free"])["daily_scan_limit"]


def api_rate(user) -> int:
    cat = catalog()
    if _is_admin(user):
        return max(p["api_rate_per_hour"] for p in cat.values())
    return cat.get(plan_for(user), cat["free"])["api_rate_per_hour"]


def plan_info(user) -> dict:
    """Everything the dashboard / nav badge needs."""
    if user is None or not getattr(user, "is_authenticated", True):
        return {}
    row = plan_row(user)
    key = plan_for(user)
    used = user.scans_today()
    limit = daily_limit(user)
    return {
        "key": key, "name": plan_name(key), "is_admin": _is_admin(user),
        "badge": "Admin" if _is_admin(user) else plan_name(key),
        "expires_on": row.expires_on if (row and row.plan == key and key != "free") else None,
        "expired": is_expired(row) and row.plan != "free",
        "expired_plan": plan_name(row.plan) if is_expired(row) else "",
        "used": used, "limit": limit,
        "left": -1 if limit == -1 else max(0, limit - used),
    }


def set_plan(user, plan, expires_on, changed_by) -> bool:
    """Assign a plan (admin action). Writes user_plans + one plan_changes row.
    Returns False (and writes nothing) when nothing changed."""
    if plan not in catalog():
        raise ValueError("unknown plan")
    from flask import current_app
    db = current_app.config["DB"]
    UserPlan, PlanChange = _models()
    row = UserPlan.query.filter_by(user_id=user.id).first()
    old_plan = row.plan if row else "free"
    old_exp = row.expires_on if row else None
    if row is not None and old_plan == plan and old_exp == expires_on:
        return False
    if row is None and plan == "free" and expires_on is None:
        return False
    if row is None:
        row = UserPlan(user_id=user.id)
        db.session.add(row)
    row.plan, row.expires_on = plan, expires_on
    row.updated_at, row.updated_by = datetime.utcnow(), changed_by
    db.session.add(PlanChange(user_id=user.id, user_email=user.email,
                              old_plan=old_plan, new_plan=plan,
                              old_expires_on=old_exp, new_expires_on=expires_on,
                              changed_by=changed_by, created_at=datetime.utcnow()))
    db.session.commit()
    return True


def scheduled_users(users) -> list:
    """[(user, interval_days)] for users whose current plan includes monitoring.
    A downgraded user simply drops out; their history and domains stay stored."""
    out = []
    cat = catalog()
    for u in users:
        if has_feature(u, "monitoring"):
            key = plan_for(u)
            days = cat.get(key, {}).get("monitoring_interval_days", DEFAULT_MONITORING_DAYS)
            out.append((u, days))
    return out


# ── scan pipeline: checks skipped because of the owner's plan ─

def plan_skip_reason(feature) -> str:
    """'available on <Plan>' when the current scan's owner lacks `feature`, else ''.
    Owner-less (CLI) and admin scans are never skipped; billing-on mode never skips."""
    if billing_flag.billing_enabled() or billing_flag.current_scan_owner_allows(feature):
        return ""
    return f"available on {required_plan(feature) or 'a higher plan'}"


def email_check_limit(user) -> tuple:
    """(checks, period_days) for own-address e-mail checks; admins: (None, 1) = unlimited."""
    if _is_admin(user):
        return None, 1
    p = catalog().get(plan_for(user), catalog()["free"])
    return p["email_checks_per_period"], p["email_check_period_days"]
