"""
gunicorn settings for SankofaEye (production / demo). From the repo root:

    venv/bin/gunicorn -c gunicorn.conf.py

ONE worker, several threads. Scheduled scans, purges and the executive sender/checker
run inside the app process; a single worker keeps one copy of them (they are also
guarded by a file lock and restart-safe claims). Scale with threads, not workers.
"""

import os

_REPO = os.path.dirname(os.path.abspath(__file__))
chdir = os.path.join(_REPO, "sankofaeye_web")
pythonpath = ",".join([_REPO, chdir])
wsgi_app = "app:app"
bind = os.getenv("BIND", "127.0.0.1:8000")      # never 0.0.0.0 unless behind a firewall
workers = 1                                     # deliberately fixed (WEB_CONCURRENCY ignored)
worker_class = "gthread"
threads = int(os.getenv("GUNICORN_THREADS", "8"))
timeout = 120                                   # PDFs / SMTP; scans run in background threads
graceful_timeout = 30
preload_app = False                             # app (and its threads) start in the worker
accesslog = "-"
errorlog = "-"
# No query strings or headers in the access log, and token links (their token is a
# path segment, e.g. /exec/r/<token>) are masked by RedactingLogger below.
access_log_format = '%(h)s "%(m)s %(U)s" %(s)s %(b)s %(L)ss'
logger_class = "gunicorn_logging.RedactingLogger"
forwarded_allow_ips = "127.0.0.1"               # ProxyFix in the app decides what to trust


def post_worker_init(worker):
    """Start the in-process scheduled scans + purges (once, under the file lock)."""
    import background
    from app import app
    background.start(app)
