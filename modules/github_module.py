"""
SankofaEye — GitHub code search module (optional, GITHUB_TOKEN)

GET https://api.github.com/search/code?q="<domain>"  (one request per scan;
code search requires authentication and allows 10 requests/minute; only the
default branch of each repository is searched).

Stored per match: repository name + URL, file path + URL, and — if a
credential pattern is found in the match fragment — the TYPE of secret only.
The fragment and any matched value are inspected in memory and discarded:
no code, no secret value, is ever stored or reported.
"""

import os
import re

from utils.logger import SankofaLogger
from modules.keyed_http import base_result, call, now

log = SankofaLogger("github")

SEARCH_URL = "https://api.github.com/search/code"
SRC_GITHUB = "github_code_search"
MAX_RESULTS = 30

# (secret type, pattern). Patterns only classify; matches are never stored.
SECRET_PATTERNS = [
    ("Private key", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY")),
    ("AWS access key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("Slack token", re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    ("Stripe live key", re.compile(r"\b[sr]k_live_[0-9A-Za-z]{20,}\b")),
    ("Connection string with password",
     re.compile(r"(?i)\b(?:mysql|postgres(?:ql)?|mongodb(?:\+srv)?|redis|smtps?|ftp)://"
                r"[^:\s/@]+:[^@\s/]+@")),
    ("Password or secret assignment",
     re.compile(r"(?i)\b(?:password|passwd|pwd|secret|api[_-]?key|auth[_-]?token|"
                r"access[_-]?token)\b\s*[:=]\s*['\"][^'\"\s]{6,}['\"]")),
]


def detect_secret_type(fragment: str):
    """Name of the first credential pattern in `fragment`, or None. Stores nothing."""
    text = str(fragment or "")
    for name, pattern in SECRET_PATTERNS:
        if pattern.search(text):
            return name
    return None


def _reason(code, err) -> tuple:
    if code == 401:
        return "error", "authentication failed (HTTP 401)"
    if code == 403:
        return "rate_limited", "rate limit or access denied (HTTP 403)"
    if code == 429:
        return "rate_limited", "rate limit (HTTP 429)"
    if code == 422:
        return "error", "query rejected (HTTP 422)"
    return "error", err or "request failed"


def run(domain: str, timeout: int = 20, max_results: int = MAX_RESULTS) -> dict:
    result = base_result("github", domain, SRC_GITHUB)
    result.update({"total_count": 0, "matches": [], "secret_matches": 0,
                   "incomplete_results": False})
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    if not token:
        result["status"] = "no_key"
        return result
    headers = {"Authorization": f"Bearer {token}",
               "Accept": "application/vnd.github.text-match+json"}
    per_page = max(1, min(int(max_results or MAX_RESULTS), 100))
    try:
        code, data, err = call(SEARCH_URL, timeout, headers,
                               {"q": f'"{domain}"', "per_page": per_page},
                               retry_codes=(500, 502, 503, 504))
        result["retrieved_at"] = now()
        if code != 200 or not isinstance(data, dict):
            result["status"], result["error"] = _reason(code, err if code != 200 else "invalid JSON")
            return result
        result["total_count"] = int(data.get("total_count") or 0)
        result["incomplete_results"] = bool(data.get("incomplete_results"))
        for item in (data.get("items") or [])[:per_page]:
            if not isinstance(item, dict):
                continue
            repo = item.get("repository") or {}
            secret = None
            for tm in item.get("text_matches") or []:
                secret = detect_secret_type((tm or {}).get("fragment"))
                if secret:
                    break
            result["matches"].append({
                "repo":        str(repo.get("full_name") or "")[:140],
                "repo_url":    _gh_url(repo.get("html_url")),
                "path":        str(item.get("path") or "")[:200],
                "file_url":    _gh_url(item.get("html_url")),
                "secret_type": secret,
                "source": SRC_GITHUB, "retrieved_at": result["retrieved_at"],
            })
        result["secret_matches"] = sum(1 for m in result["matches"] if m["secret_type"])
    except Exception as e:                      # never fail the scan
        log.error(f"[GitHub] unexpected error: {type(e).__name__}")
        result["status"], result["error"] = "error", "unexpected error"
    log.info(f"[GitHub] {result['status']} | files mentioning domain: {result['total_count']} | "
             f"possible credentials: {result['secret_matches']}")
    return result


def _gh_url(url) -> str:
    """Keep only https://github.com/... links."""
    u = str(url or "")
    return u[:300] if u.startswith("https://github.com/") else ""
