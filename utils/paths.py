"""
SankofaEye — where data lives (env DATA_DIR).

With DATA_DIR set (e.g. /data on a persistent disk), everything the app writes lives
under it:
    DATA_DIR/sankofaeye.db      database (unless DATABASE_URL is set)
    DATA_DIR/output/            reports, scheduled scans
    DATA_DIR/source_budget.db   per-source budgets (unless SOURCE_BUDGET_DB is set)
    DATA_DIR/logs/              logs
    DATA_DIR/background.lock    single runner of in-process background jobs
Without it, the historical locations are kept, so nothing moves.
"""

import os

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_LEGACY = {
    "db": os.path.join(REPO, "sankofaeye_web", "instance", "sankofaeye.db"),
    "output": os.path.join(REPO, "output"),
    "budget": os.path.join(REPO, "instance", "source_budget.db"),
    "logs": os.path.join(REPO, "logs"),
    "lock": os.path.join(REPO, "instance", "background.lock"),
}
_NAMES = {"db": "sankofaeye.db", "output": "output", "budget": "source_budget.db",
          "logs": "logs", "lock": "background.lock"}


def data_dir():
    """Absolute DATA_DIR, or None when unset (legacy layout)."""
    raw = (os.getenv("DATA_DIR") or "").strip()
    return os.path.abspath(os.path.expanduser(raw)) if raw else None


def data_path(kind: str) -> str:
    """Path for one of: db, output, budget, logs, lock (parent folders created)."""
    base = data_dir()
    path = os.path.join(base, _NAMES[kind]) if base else _LEGACY[kind]
    folder = path if kind in ("output", "logs") else os.path.dirname(path)
    os.makedirs(folder, exist_ok=True)
    return path
