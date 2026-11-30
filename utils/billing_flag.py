"""
SankofaEye — Billing / beta feature flag (single source of truth).

Read by the web app, the scheduler and the alert engine so they can never
disagree. Values come from config.yaml with optional env overrides:

    billing_enabled            env BILLING_ENABLED   (true/false/1/0/yes/no)
    twilio_enabled             env TWILIO_ENABLED    (WhatsApp/SMS master switch)
    beta_daily_scan_limit      env BETA_DAILY_SCAN_LIMIT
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


def operator_settings() -> dict:
    """{"name", "privacy_contact"} from config.yaml `operator:` (empty strings if unset)."""
    op = _yaml().get("operator") or {}
    return {"name": str(op.get("name") or "").strip(),
            "privacy_contact": str(op.get("privacy_contact") or "").strip()}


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
def scan_owner(email):
    """Mark the scan running inside this block as owned by `email`."""
    token = _scan_owner.set(email)
    try:
        yield
    finally:
        _scan_owner.reset(token)


def current_scan_owner_is_admin() -> bool:
    """True for admin-owned scans and for owner-less runs (CLI)."""
    owner = _scan_owner.get()
    return owner is None or is_admin_email(owner)
