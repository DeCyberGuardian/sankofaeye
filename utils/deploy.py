"""
SankofaEye — deployment settings (env only; values are never printed).

    APP_ENV              production → refuse to start without a secret key (>= 32 chars)
                         or with debug on
    SECRET_KEY           session signing key (FLASK_SECRET_KEY is still accepted)
    TRUSTED_PROXY_COUNT  0 (default) = no proxy: X-Forwarded-For is ignored entirely.
                         1 = one trusted proxy in front (cloudflared tunnel to a
                         127.0.0.1-bound app, or Caddy on the same VM)
    COOKIE_SECURE        auto (default: Secure cookies when PUBLIC_BASE_URL is https),
                         true, or false (e.g. local http testing)
"""

import os

MIN_SECRET_LEN = 32
_TRUE = ("1", "true", "yes", "on")


def is_production() -> bool:
    return (os.getenv("APP_ENV") or "").strip().lower() == "production"


def secret_key() -> str:
    """SECRET_KEY, else the older FLASK_SECRET_KEY; '' when neither is set."""
    return (os.getenv("SECRET_KEY") or os.getenv("FLASK_SECRET_KEY") or "").strip()


def debug_requested() -> bool:
    return (os.getenv("FLASK_DEBUG") or "").strip().lower() in _TRUE


def production_problems(app_debug: bool = False) -> list:
    """Why the app must not start in production (names only, never values)."""
    if not is_production():
        return []
    out = []
    if not secret_key():
        out.append("SECRET_KEY is not set")
    elif len(secret_key()) < MIN_SECRET_LEN:
        out.append(f"SECRET_KEY is shorter than {MIN_SECRET_LEN} characters")
    if debug_requested() or app_debug:
        out.append("debug mode is on (unset FLASK_DEBUG)")
    return out


def trusted_proxy_count() -> int:
    raw = (os.getenv("TRUSTED_PROXY_COUNT") or "0").strip()
    try:
        n = int(raw)
    except ValueError:
        raise ValueError("TRUSTED_PROXY_COUNT must be a whole number (0, 1, …)")
    if n < 0 or n > 5:
        raise ValueError("TRUSTED_PROXY_COUNT must be between 0 and 5")
    return n


def cookie_secure() -> bool:
    mode = (os.getenv("COOKIE_SECURE") or "auto").strip().lower()
    if mode in ("true", "1", "yes", "on"):
        return True
    if mode in ("false", "0", "no", "off"):
        return False
    if mode != "auto":
        raise ValueError("COOKIE_SECURE must be auto, true or false")
    return (os.getenv("PUBLIC_BASE_URL") or "").strip().lower().startswith("https://")
