"""
In-process background jobs (scheduled scans + daily purges), run exactly once.

gunicorn runs ONE worker (gunicorn.conf.py) and calls start(app) after it boots. The
jobs run only in the process that holds an exclusive lock on DATA_DIR/background.lock,
and the standalone scheduler (python scheduler/scan_scheduler.py) takes the same
lock — so starting both, or a second app process, can never duplicate a scan or a
purge. The exec sender/checker keep their own restart-safe claims.
"""

import fcntl
import os
import sys
import threading
import time

from utils.paths import data_path

INTERVAL_SECONDS = 3600          # scheduled-scan check; purges are daily (scan_scheduler)
_lock_file = None                # kept open for the life of the process (holds the lock)
_started = False


def acquire_lock(path=None):
    """Open + exclusively lock the background lock file. Returns the open file (keep
    it open to hold the lock) or None if another process holds it."""
    path = path or data_path("lock")
    f = open(path, "a+")
    try:
        fcntl.flock(f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        f.close()
        return None
    f.seek(0)
    f.truncate()
    f.write(str(os.getpid()))
    f.flush()
    return f


def _loop(app):
    import scheduler.scan_scheduler as ss
    last = {}
    while True:
        try:
            ss.run_all_scheduled(app)
        except Exception as e:
            print(f"[background] scheduled scans error: {type(e).__name__}", file=sys.stderr,
                  flush=True)
        ss.run_due_maintenance(app, last)
        time.sleep(INTERVAL_SECONDS)


def start(app) -> bool:
    """Start the background thread if this process wins the lock. True if started."""
    global _lock_file, _started
    if _started:
        return True
    if (os.getenv("RUN_BACKGROUND_JOBS") or "1").strip().lower() in ("0", "false", "no", "off"):
        print("[background] disabled (RUN_BACKGROUND_JOBS=0)", file=sys.stderr, flush=True)
        return False
    _lock_file = acquire_lock()
    if _lock_file is None:
        print("[background] jobs already running in another process — not starting here",
              file=sys.stderr, flush=True)
        return False
    _started = True
    threading.Thread(target=_loop, args=(app,), daemon=True, name="background-jobs").start()
    print(f"[background] scheduled scans + purges running in pid {os.getpid()}",
          file=sys.stderr, flush=True)
    return True
