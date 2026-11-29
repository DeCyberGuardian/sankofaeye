"""
SankofaEye — theHarvester Module
AfriWealth Cyber Intelligence

Wraps theHarvester to collect emails, hostnames, and DNS records.
Install: pip install theHarvester  OR  clone from github.com/laramies/theHarvester

theHarvester 5.x: "bing" was removed (an unknown source makes the whole run
exit 1 with "Invalid source"), and -f NAME writes NAME.json / NAME.xml /
NAME.jsonl. Results are read from NAME.json in a private temp directory;
stdout is only a fallback and is filtered to the target domain (the banner
contains the author's e-mail address).
"""

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

from utils.logger import SankofaLogger

log = SankofaLogger("harvester")

# Keyless passive sources accepted by theHarvester 5.0.0 (verified with -b).
SOURCES = "certspotter,crtsh,duckduckgo"

_EMAIL_RE = re.compile(r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}")
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def find_binary():
    """theHarvester on PATH, or next to the running interpreter (venv/bin)."""
    found = shutil.which("theHarvester") or shutil.which("theharvester")
    if found:
        return found
    cand = os.path.join(os.path.dirname(sys.executable), "theHarvester")
    return cand if os.path.isfile(cand) and os.access(cand, os.X_OK) else None


def _in_scope(name: str, domain: str) -> bool:
    name = name.lower().strip(".")
    return name == domain or name.endswith("." + domain)


def _clean(domain: str, emails, hosts, ips) -> dict:
    domain = domain.lower()
    em = {e.strip().lower() for e in emails or [] if isinstance(e, str)}
    em = {e for e in em if "@" in e and _in_scope(e.split("@", 1)[1], domain)}
    hs = set()
    for h in hosts or []:
        if not isinstance(h, str):
            continue
        h = h.split(":", 1)[0].strip().lower()      # older output: "host:ip"
        if _in_scope(h, domain):
            hs.add(h)
    ip = {i.strip() for i in ips or [] if isinstance(i, str) and _IP_RE.fullmatch(i.strip())}
    return {"emails": sorted(em), "hosts": sorted(hs), "ips": sorted(ip)}


def _from_json(path: str, domain: str):
    try:
        with open(path, "r") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    return _clean(domain, data.get("emails"), data.get("hosts"), data.get("ips"))


def _from_text(text: str, domain: str) -> dict:
    hosts = re.findall(rf"[\w\-\.]+\.{re.escape(domain)}", text)
    return _clean(domain, _EMAIL_RE.findall(text), hosts, _IP_RE.findall(text))


def run(domain: str, timeout: int = 60) -> dict:
    result = {
        "module": "theharvester",
        "target": domain,
        "emails": [],
        "hosts": [],
        "ips": [],
        "status": "ok",
        "error": None,
    }

    binary = find_binary()
    if not binary:
        msg = "theHarvester not found. Install: pip install theHarvester"
        log.warning(msg)
        result["status"] = "skipped"
        result["error"] = msg
        return result

    log.info(f"[theHarvester] Harvesting emails and hosts for {domain}...")

    try:
        with tempfile.TemporaryDirectory(prefix="sankofaeye-harv-") as tmp:
            out_base = os.path.join(tmp, "harvester_out")
            proc = subprocess.run(
                [binary, "-q", "-d", domain, "-b", SOURCES, "-f", out_base],
                capture_output=True, text=True, timeout=timeout, cwd=tmp,
            )
            output = (proc.stdout or "") + (proc.stderr or "")
            if proc.returncode != 0:
                if "invalid source" in output.lower() or "not supported" in output.lower():
                    result["error"] = "theHarvester rejected the source list (version mismatch)"
                else:
                    result["error"] = f"theHarvester exited with code {proc.returncode}"
                result["status"] = "error"
                log.error(f"[theHarvester] {result['error']}")
                return result
            parsed = _from_json(out_base + ".json", domain) or _from_text(output, domain)

        result.update(parsed)
        log.info(f"[theHarvester] Emails: {len(result['emails'])}, "
                 f"Hosts: {len(result['hosts'])}, IPs: {len(result['ips'])}")

    except subprocess.TimeoutExpired:
        result["status"] = "timeout"
        result["error"] = f"theHarvester timed out after {timeout}s"
        log.warning(result["error"])
    except Exception as e:
        result["status"] = "error"
        result["error"] = str(e)
        log.error(f"[theHarvester] {e}")

    return result
