"""
Executive exposure check — e-mail sending.

Plain text + simple HTML alternative (no images, no tracking pixels, no link
rewriting). SMTP settings from env: SMTP_HOST, SMTP_PORT (587 STARTTLS / 465
SSL), SMTP_USER, SMTP_PASSWORD, SMTP_FROM. A failure returns (False, reason)
and never raises; the caller must not mark anything as sent on failure. The
reason is "<ExceptionType>: <message>" with the password, addresses and tokens
redacted.
"""

import os
import smtplib
import ssl
from email.message import EmailMessage
from email.utils import make_msgid

from utils import billing_flag
from utils import exec_crypto
from utils import exec_exposure as core

SMTP_TIMEOUT = 20


def smtp_settings() -> dict:
    return {
        "host": (os.getenv("SMTP_HOST") or "").strip(),
        "port": int((os.getenv("SMTP_PORT") or "587").strip() or 587),
        "user": (os.getenv("SMTP_USER") or "").strip(),
        "password": os.getenv("SMTP_PASSWORD") or "",
        "from": (os.getenv("SMTP_FROM") or os.getenv("SMTP_USER") or "").strip(),
    }


def sending_blockers() -> list:
    """Reasons sending is blocked (empty list = ready). Names only, never values."""
    out = []
    s = smtp_settings()
    if not billing_flag.public_base_url():
        out.append("PUBLIC_BASE_URL is not set")
    if not s["host"]:
        out.append("SMTP_HOST is not set")
    if not s["from"]:
        out.append("SMTP_FROM is not set")
    if not core.pepper_configured():
        out.append("EXEC_HMAC_PEPPER is not set")
    if not exec_crypto.data_key_configured():
        out.append("EXEC_DATA_KEY is not set or invalid")
    op = billing_flag.operator_settings()
    if not (op["name"] and op["privacy_contact"]):
        out.append("operator name / privacy contact are not set")
    return out


def link(path: str) -> str:
    """Absolute link from PUBLIC_BASE_URL only (never the request Host header)."""
    base = billing_flag.public_base_url()
    if not base:
        raise RuntimeError("PUBLIC_BASE_URL is not set")
    return base + path


def build_message(to: str, subject: str, text: str, html: str = None) -> EmailMessage:
    s = smtp_settings()
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = s["from"]
    msg["To"] = to
    msg["Message-ID"] = make_msgid()
    msg["Auto-Submitted"] = "auto-generated"
    msg.set_content(text)
    if html:
        msg.add_alternative(html, subtype="html")
    return msg


def send(msg: EmailMessage) -> tuple:
    """Send one message. Returns (ok, error) with a short fixed error text."""
    s = smtp_settings()
    if not s["host"] or not s["from"]:
        return False, "SMTP not configured"
    try:
        if s["port"] == 465:
            server = smtplib.SMTP_SSL(s["host"], s["port"], timeout=SMTP_TIMEOUT,
                                      context=ssl.create_default_context())
        else:
            server = smtplib.SMTP(s["host"], s["port"], timeout=SMTP_TIMEOUT)
        with server:
            if s["port"] != 465:
                server.starttls(context=ssl.create_default_context())
            if s["user"]:
                server.login(s["user"], s["password"])
            server.send_message(msg)
        return True, ""
    except Exception as e:                    # never raises; caller records send_failed
        return False, describe_error(e, s["password"])


def describe_error(e: BaseException, password: str = None) -> str:
    """'<Type>: <message>' with the SMTP password, addresses and tokens redacted."""
    if password is None:
        password = smtp_settings()["password"]
    return f"{type(e).__name__}: {core.redact(str(e), secrets=[password])}"[:240]
