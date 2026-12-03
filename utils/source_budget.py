"""
SankofaEye — per-source daily budgets (config.yaml `source_budgets:`).

A budget is the number of scans per UTC day that may call a source (e.g. hunter,
virustotal, otx). When it is reached the source is skipped and reported as
"Not checked: daily budget reached" — never as clean.

Manual scans come first: manual (web / API / CLI) scans may use the whole budget;
scheduled (monitoring) scans may only use what is left while total use today is
below `scheduled_max_fraction` of the budget (default 0.5), so at least that
share stays free for manual scans.

Usage is counted in a small SQLite file shared by the web app, the scheduler and
the CLI (env SOURCE_BUDGET_DB; default DATA_DIR/source_budget.db, else instance/source_budget.db). A source is
counted when the scan decides to call it, atomically (BEGIN IMMEDIATE).
"""

import os
import sqlite3
from datetime import datetime

from utils import billing_flag

_BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STATUS = "budget_exhausted"

# Budget key → pipeline module key (VirusTotal and URLScan share one module, so a
# virustotal budget skips both; both are then reported as not checked).
ALIASES = {"virustotal": "vt_urlscan", "urlscan": "vt_urlscan", "censys": "shodan",
           "theharvester": "harvester"}


def _db_path() -> str:
    p = (os.getenv("SOURCE_BUDGET_DB") or "").strip()
    if p:
        return p
    from utils.paths import data_path            # DATA_DIR/source_budget.db when set
    return data_path("budget")


def settings() -> dict:
    cfg = billing_flag._yaml().get("source_budgets") or {}
    daily = {}
    for k, v in (cfg.get("daily") or {}).items():
        try:
            n = int(v)
        except (TypeError, ValueError):
            continue
        if n >= 0:
            daily[ALIASES.get(str(k).strip().lower(), str(k).strip().lower())] = n
    try:
        frac = float(cfg.get("scheduled_max_fraction", 0.5))
    except (TypeError, ValueError):
        frac = 0.5
    return {"daily": daily, "scheduled_max_fraction": min(max(frac, 0.0), 1.0)}


def _today() -> str:
    return datetime.utcnow().date().isoformat()


def _connect():
    con = sqlite3.connect(_db_path(), timeout=10, isolation_level=None)
    con.execute("CREATE TABLE IF NOT EXISTS source_usage ("
                "day TEXT NOT NULL, source TEXT NOT NULL, kind TEXT NOT NULL, "
                "count INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (day, source, kind))")
    return con


def limit_for(source, kind) -> int:
    """Max total uses today before `kind` is refused (None = no budget)."""
    s = settings()
    budget = s["daily"].get(source)
    if budget is None:
        return None
    if kind == "scheduled":
        return int(budget * s["scheduled_max_fraction"])
    return budget


def used_today(source, day=None) -> int:
    con = _connect()
    try:
        row = con.execute("SELECT COALESCE(SUM(count), 0) FROM source_usage "
                          "WHERE day = ? AND source = ?", (day or _today(), source)).fetchone()
        return int(row[0])
    finally:
        con.close()


def try_consume(source, kind=None) -> bool:
    """Reserve one use of `source` for this scan. False = budget reached (skip it)."""
    kind = kind or billing_flag.current_scan_kind()
    limit = limit_for(source, kind)
    if limit is None:
        return True
    day = _today()
    con = _connect()
    try:
        con.execute("BEGIN IMMEDIATE")
        used = con.execute("SELECT COALESCE(SUM(count), 0) FROM source_usage "
                           "WHERE day = ? AND source = ?", (day, source)).fetchone()[0]
        if used >= limit:
            con.execute("ROLLBACK")
            return False
        con.execute("INSERT INTO source_usage (day, source, kind, count) VALUES (?, ?, ?, 1) "
                    "ON CONFLICT(day, source, kind) DO UPDATE SET count = count + 1",
                    (day, source, kind))
        con.execute("COMMIT")
        return True
    finally:
        con.close()


def skipped_result(module_key, default: dict) -> dict:
    """A module result marking the source as skipped by budget (never clean)."""
    r = dict(default or {})
    r.update({"status": STATUS, "error": None})
    if module_key == "vt_urlscan":
        r["virustotal"] = {"status": STATUS}
        r["urlscan"] = {"status": STATUS}
    return r
