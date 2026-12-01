"""
SankofaEye — Billing / beta feature flag (single source of truth).

Read by the web app, the scheduler and the alert engine so they can never
disagree. Values come from config.yaml with optional env overrides:

    billing_enabled            env BILLING_ENABLED   (true/false/1/0/yes/no)
    twilio_enabled             env TWILIO_ENABLED    (WhatsApp/SMS master switch)
    beta_daily_scan_limit      env BETA_DAILY_SCAN_LIMIT (retired: plans set the limit, utils/plans.py)
    beta_daily_ai_query_limit  env BETA_DAILY_AI_QUERY_LIMIT
    admin emails               env ADMIN_EMAILS only (comma-separated; unset = no admins)
    beta_invite_code           env BETA_INVITE_CODE  (empty = open registration)

Also tracks the "scan owner" of the scan running in the current thread, so the
alert engine can tell admin scans from non-admin scans without changing
run_scan()'s signature. No owner set (e.g. a CLI run) is treated as admin.
"""

import os
import logging
import contextvars
from contextlib import contextmanager
from functools import lru_cache

_BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_CONFIG_PATH = os.path.join(_BASE_DIR, "config.yaml")

_log = logging.getLogger("sankofaeye.billing_flag")
_warned_no_admins = False


@lru_cache(maxsize=1)
def _yaml() -> dict:
    try:
        import yaml
        with open(_CONFIG_PATH, "r") as f:
            return yaml.safe_load(f) or {}
    except Exception:
        return {}


def _env_bool(name: str):
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return None
    return raw.strip().lower() in ("1", "true", "yes", "on")


def _int(env_name: str, yaml_key: str, default: int) -> int:
    raw = os.getenv(env_name)
    if raw is None or raw.strip() == "":
        raw = _yaml().get(yaml_key, default)
    try:
        return int(raw)
    except (TypeError, ValueError):
        return default


def billing_enabled() -> bool:
    env = _env_bool("BILLING_ENABLED")
    if env is not None:
        return env
    return bool(_yaml().get("billing_enabled", False))


def twilio_enabled() -> bool:
    """Master switch for WhatsApp/SMS (Twilio). Default off; env TWILIO_ENABLED overrides."""
    env = _env_bool("TWILIO_ENABLED")
    if env is not None:
        return env
    return bool(_yaml().get("twilio_enabled", False))


def beta_daily_scan_limit() -> int:
    return _int("BETA_DAILY_SCAN_LIMIT", "beta_daily_scan_limit", 3)


def beta_daily_ai_query_limit() -> int:
    return _int("BETA_DAILY_AI_QUERY_LIMIT", "beta_daily_ai_query_limit", 5)


def exec_exposure_enabled() -> bool:
    """Executive exposure check master switch. Default off; env EXEC_EXPOSURE_ENABLED overrides."""
    env = _env_bool("EXEC_EXPOSURE_ENABLED")
    if env is not None:
        return env
    return bool(_yaml().get("exec_exposure_enabled", False))


def email_check_enabled() -> bool:
    """Own-address e-mail check switch (independent of exec_exposure_enabled).
    Default off; env EMAIL_CHECK_ENABLED overrides config email_check_enabled."""
    env = _env_bool("EMAIL_CHECK_ENABLED")
    if env is not None:
        return env
    return bool(_yaml().get("email_check_enabled", False))


def operator_settings() -> dict:
    """
    {"name", "privacy_contact", "sales_contact"}. Env OPERATOR_NAME /
    OPERATOR_PRIVACY_CONTACT / OPERATOR_SALES_CONTACT override config.yaml `operator:`
    (an empty env value falls back to config), so real or test values never need to go
    into config.yaml. The sales contact (plan upgrades) falls back to the privacy contact.
    """
    op = _yaml().get("operator") or {}
    def pick(env, key):
        v = (os.getenv(env) or "").strip()
        return v or str(op.get(key) or "").strip()
    privacy = pick("OPERATOR_PRIVACY_CONTACT", "privacy_contact")
    return {"name": pick("OPERATOR_NAME", "name"),
            "privacy_contact": privacy,
            "sales_contact": pick("OPERATOR_SALES_CONTACT", "sales_contact") or privacy}


def public_base_url() -> str:
    """Base for every e-mailed link (env PUBLIC_BASE_URL); never the request Host header."""
    return (os.getenv("PUBLIC_BASE_URL") or "").strip().rstrip("/")


def exec_settings() -> dict:
    """Non-secret tuning for the executive exposure check (config.yaml `exec_exposure:`)."""
    cfg = _yaml().get("exec_exposure") or {}
    def num(key, default):
        try:
            return int(cfg.get(key, default))
        except (TypeError, ValueError):
            return default
    return {"emails_per_minute": num("emails_per_minute", 20),
            "invite_days": num("invite_days", 7),
            "contact_days": num("contact_days", 7),
            "global_code_fail_limit": num("global_code_fail_limit", 50),
            "stuck_sending_minutes": num("stuck_sending_minutes", 10)}


def exec_check_settings() -> dict:
    """Phase D3 check settings (config.yaml `exec_exposure.checks:`; no secrets)."""
    cfg = (_yaml().get("exec_exposure") or {}).get("checks") or {}
    def num(key, default, lo=0):
        try:
            return max(lo, int(cfg.get(key, default)))
        except (TypeError, ValueError):
            return default
    def flag(key, default):
        v = cfg.get(key, default)
        return v if isinstance(v, bool) else str(v).strip().lower() in ("1", "true", "yes", "on")
    return {"hudsonrock_enabled": flag("hudsonrock_enabled", True),
            "hudsonrock_permission_confirmed": flag("hudsonrock_permission_confirmed", False),
            "hudsonrock_requests_per_minute": num("hudsonrock_requests_per_minute", 10, 1),
            "hibp_enabled": flag("hibp_enabled", False),
            "hibp_requests_per_minute": num("hibp_requests_per_minute", 10, 1),
            "xposedornot_enabled": flag("xposedornot_enabled", True),
            "xposedornot_license_confirmed": flag("xposedornot_license_confirmed", False),
            "xposedornot_requests_per_minute": min(60, num("xposedornot_requests_per_minute",
                                                           60, 1)),   # never above 1/second
            "aggregate_min": num("aggregate_min", 3, 3),           # never below 3
            "results_detail_days": num("results_detail_days", 30, 1),
            "stuck_check_minutes": num("stuck_check_minutes", 10, 1),
            "summary_view_days": num("summary_view_days", 30, 0)}


def domain_daily_scan_limit() -> int:
    return _int("DOMAIN_DAILY_SCAN_LIMIT", "domain_daily_scan_limit", 3)


def audit_retention_days() -> int:
    return _int("AUDIT_RETENTION_DAYS", "audit_retention_days", 365)


def admin_emails() -> frozenset:
    """Admin accounts come from env ADMIN_EMAILS only. Unset/empty = no admins."""
    global _warned_no_admins
    admins = frozenset(e.strip().lower()
                       for e in (os.getenv("ADMIN_EMAILS") or "").split(",")
                       if e.strip())
    if not admins and not _warned_no_admins:
        _log.warning("ADMIN_EMAILS is not set — no admin accounts: daily caps apply "
                     "to everyone and beta alerts/scheduled scans are suppressed.")
        _warned_no_admins = True
    return admins


def is_admin_email(email) -> bool:
    return bool(email) and str(email).strip().lower() in admin_emails()


def beta_invite_code() -> str:
    raw = os.getenv("BETA_INVITE_CODE")
    if raw is None:
        raw = _yaml().get("beta_invite_code", "") or ""
    return str(raw).strip()


# ── Scan owner (per thread / context) ───────────────────────────────────────
_scan_owner = contextvars.ContextVar("sankofaeye_scan_owner", default=None)


@contextmanager
def scan_owner(email, features=None, alert_to=None, kind="manual"):
    """Mark the scan running inside this block as owned by `email`.
    `features`: the owner's plan features (set), or None = not supplied.
    `alert_to`: where the owner's alert e-mails go (confirmed alert address, else
    the account e-mail). `kind`: "manual" or "scheduled" (source budgets)."""
    token = _scan_owner.set({
        "email": email,
        "features": None if features is None else frozenset(features),
        "alert_to": alert_to or email,
        "kind": kind if kind in ("manual", "scheduled") else "manual",
    })
    try:
        yield
    finally:
        _scan_owner.reset(token)


def current_scan_owner_is_admin() -> bool:
    """True for admin-owned scans and for owner-less runs (CLI)."""
    owner = _scan_owner.get()
    return owner is None or is_admin_email(owner["email"])


def current_scan_owner_allows(feature) -> bool:
    """Plan gate inside the scan pipeline. Owner-less (CLI) and admin scans: always.
    Otherwise the owner's plan features decide; features not supplied = not allowed."""
    owner = _scan_owner.get()
    if owner is None or is_admin_email(owner["email"]):
        return True
    return owner["features"] is not None and feature in owner["features"]


def current_scan_kind() -> str:
    """"manual" (web, API, CLI) or "scheduled" (monitoring)."""
    owner = _scan_owner.get()
    return owner["kind"] if owner else "manual"


def current_scan_user_recipient():
    """The non-admin owner's alert recipient, or None for admin / CLI scans."""
    owner = _scan_owner.get()
    if owner is None or is_admin_email(owner["email"]):
        return None
    return owner["alert_to"] or owner["email"] or None


def scan_alert_targets(config) -> tuple:
    """(email, phone) for pipeline alerts. config.alerts is used ONLY for admin and
    owner-less (CLI) scans; a user's scan alerts go to that user alone (no phone)."""
    user_to = current_scan_user_recipient()
    owner = _scan_owner.get()
    if owner is not None and not is_admin_email(owner["email"]):
        return (user_to, None)
    alerts = (config or {}).get("alerts", {}) or {}
    return (alerts.get("email"), alerts.get("phone"))
