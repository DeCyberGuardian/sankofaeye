"""
SankofaEye — shared HTTP helper for optional keyed sources
(Hunter.io, GitHub code search, SecurityTrails).

One fixed third-party URL per call. Redirects are never followed. Keys are
sent in headers only (never in the URL, so they cannot leak into logs).
Retries with exponential backoff on network errors and on the status codes
the caller says are transient. Never raises.
"""

import time
from datetime import datetime, timezone

import requests

USER_AGENT = "SankofaEye/1.0"


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def base_result(module: str, domain: str, source: str) -> dict:
    return {"module": module, "target": domain, "source": source, "sources": [source],
            "started_at": now(), "retrieved_at": None, "status": "ok", "error": None}


def call(url: str, timeout: int, headers: dict = None, params: dict = None,
         attempts: int = 2, backoff: float = 1.0, retry_codes=(500, 502, 503, 504)):
    """
    Returns (code, data, error):
      code  — HTTP status, or None when no response was received
      data  — parsed JSON for HTTP 200, else None
      error — short fixed reason ("" when OK); never contains the key or body
    """
    hdrs = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    hdrs.update(headers or {})
    code, err = None, "request failed"
    for attempt in range(attempts):
        try:
            resp = requests.get(url, headers=hdrs, params=params, timeout=timeout,
                                allow_redirects=False)
            code = resp.status_code
            if code == 200:
                try:
                    return code, resp.json(), ""
                except ValueError:
                    return code, None, "invalid JSON"
            if 300 <= code < 400:
                return code, None, f"HTTP {code} redirect not followed"
            err = f"HTTP {code}"
            if code not in retry_codes:
                return code, None, err
        except requests.Timeout:
            code, err = None, "timed out"
        except requests.RequestException as e:
            code, err = None, f"connection failed ({type(e).__name__})"
        if attempt < attempts - 1:
            time.sleep(backoff * (2 ** attempt))
    return code, None, err
