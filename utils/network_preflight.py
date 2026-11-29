"""
SankofaEye — Network preflight

Some networks (captive portals, filtering resolvers, hotel / mobile hotspots)
answer A queries but drop TXT. SPF / DMARC / DKIM then fail and the score is
provisional, so warn before any module runs.
"""

import dns.exception
import dns.resolver

PREFLIGHT_NAME = "google.com"
PREFLIGHT_LIFETIME = 5.0
WARNING = ("This network cannot resolve DNS TXT records; results will be provisional. "
           "Use a different network.")


class NetworkPreflightError(RuntimeError):
    """Raised by run_scan(strict_network=True) when the preflight fails."""


def check_txt(name: str = PREFLIGHT_NAME, lifetime: float = PREFLIGHT_LIFETIME) -> dict:
    """TXT lookup through the system resolver. Never raises."""
    try:
        answer = dns.resolver.resolve(name, "TXT", lifetime=lifetime)
        if len(list(answer)) == 0:
            return {"ok": False, "name": name, "reason": "empty TXT answer"}
        return {"ok": True, "name": name, "reason": ""}
    except dns.exception.Timeout:
        reason = "timed out"
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
        reason = "no TXT answer"
    except dns.resolver.NoNameservers:
        reason = "no nameserver answered"
    except Exception as e:                       # resolver misconfigured, no network
        reason = type(e).__name__
    return {"ok": False, "name": name, "reason": reason}


def preflight(strict: bool = False, log=None) -> dict:
    """
    Run the TXT check. On failure print a loud warning and either continue
    (default) or raise NetworkPreflightError (strict).
    Returns {"ok", "name", "reason", "warning"} for storing with the findings.
    """
    res = check_txt()
    res["warning"] = "" if res["ok"] else WARNING
    if not res["ok"]:
        bar = "!" * 78
        msg = f"{WARNING} (TXT lookup of {res['name']} failed: {res['reason']})"
        print(f"\n{bar}\n  WARNING: {msg}\n{bar}\n", flush=True)
        if log is not None:
            log.warning(f"[Preflight] {msg}")
        if strict:
            raise NetworkPreflightError(WARNING)
    return res
