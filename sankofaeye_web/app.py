"""
SankofaEye Web — Flask Application
Brand strings come from config.yaml (brand:)

Free tier:  1 scan/month, watermarked report
Starter:    $49/month — 5 domains, monthly scans
Professional: $149/month — 20 domains, weekly scans + executive one-pager
"""

import os
import sys
import json
import uuid
import threading
from datetime import datetime

from flask import Flask, render_template, request, redirect, url_for, \
                  flash, send_file, jsonify, session
from flask_login import LoginManager, login_user, logout_user, \
                        login_required, current_user
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash

# ── Path setup — allow imports from the parent sankofaeye package ──────────────
BASE_DIR  = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WEB_DIR   = os.path.dirname(os.path.abspath(__file__))   # sankofaeye_web/
sys.path.insert(0, BASE_DIR)

# Data locations (env DATA_DIR; default = the historical paths). The SQLite DB is an
# absolute path so the same database is used whatever directory the app starts in.
from utils.paths import data_path as _data_path
from utils import deploy as _deploy
_DEFAULT_DB_URI = "sqlite:///" + _data_path("db")

app = Flask(__name__)

# Production guard: refuse to start without a real secret key or with debug on.
_problems = _deploy.production_problems(app.debug)
if _problems:
    raise RuntimeError("Refusing to start with APP_ENV=production: " + "; ".join(_problems)
                       + ". See docs/DEPLOY.md.")
app.config["SECRET_KEY"]             = _deploy.secret_key() or os.urandom(32).hex()
app.config["SQLALCHEMY_DATABASE_URI"] = os.getenv("DATABASE_URL", _DEFAULT_DB_URI)
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
app.config["SCAN_OUTPUT_DIR"]         = _data_path("output")
app.config["MAX_FREE_SCANS_PER_MONTH"] = 1

# Behind a proxy (cloudflared / Caddy): trust exactly TRUSTED_PROXY_COUNT hops of
# X-Forwarded-For / -Proto. 0 (default) = no proxy: those headers are ignored, so
# request.remote_addr (audit IP, lockouts) can't be spoofed.
app.config["TRUSTED_PROXY_COUNT"] = _deploy.trusted_proxy_count()
if app.config["TRUSTED_PROXY_COUNT"]:
    from werkzeug.middleware.proxy_fix import ProxyFix
    _n = app.config["TRUSTED_PROXY_COUNT"]
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=_n, x_proto=_n)

# Cookies: COOKIE_SECURE=auto|true|false (auto = Secure when PUBLIC_BASE_URL is https).
_secure = _deploy.cookie_secure()
app.config.update(
    SESSION_COOKIE_SECURE=_secure, REMEMBER_COOKIE_SECURE=_secure,
    SESSION_COOKIE_HTTPONLY=True, REMEMBER_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax", REMEMBER_COOKIE_SAMESITE="Lax",
    PREFERRED_URL_SCHEME="https" if _secure else "http",
)

# ── Beta / billing flag (config.yaml + env override; see utils/billing_flag.py) ─
from utils import billing_flag as _bf
app.config["BILLING_ENABLED"]           = _bf.billing_enabled()
app.config["TWILIO_ENABLED"]            = _bf.twilio_enabled()
app.config["BETA_DAILY_AI_QUERY_LIMIT"] = _bf.beta_daily_ai_query_limit()
app.config["ADMIN_EMAILS"]              = _bf.admin_emails()

db           = SQLAlchemy(app)
login_manager = LoginManager(app)
login_manager.login_view = "auth.login"

# ── In-memory job registry ─────────────────────────────────────────────────────
# { job_id: { status, progress, domain, pdf_path, exec_path, error, started_at } }
JOBS = {}

# ── Register blueprints ───────────────────────────────────────────────────────
from routes.auth    import auth_bp
from routes.scan    import scan_bp
from routes.reports import reports_bp
from routes.tracker import tracker_bp
from routes.intelligence import intelligence_bp
from routes.api import api_bp
from routes.admin import admin_bp

app.register_blueprint(auth_bp)
app.register_blueprint(scan_bp)
app.register_blueprint(reports_bp)
if app.config["BILLING_ENABLED"]:
    # Billing off → routes.billing is never imported: no payment SDK, no
    # PAYSTACK_*/STRIPE_* env reads, and every /billing/* URL returns 404.
    from routes.billing import billing_bp
    app.register_blueprint(billing_bp)
app.register_blueprint(tracker_bp)
app.register_blueprint(intelligence_bp)
app.register_blueprint(api_bp)
app.register_blueprint(admin_bp)


def scan_completeness(job) -> dict:
    """{"provisional": bool, "core_checks_failed": [...]} from a job's JSON."""
    from utils.completeness import from_json_file
    return from_json_file(getattr(job, "json_path", None))


def _plan_globals() -> dict:
    """Plan helpers for every template (no payment; see utils/plans.py)."""
    from utils import plans as _plans
    user = current_user if current_user and current_user.is_authenticated else None
    return {
        "has_feature":   lambda name: _plans.has_feature(user, name),
        "plan_note":     _plans.note,
        "plan_info":     (_plans.plan_info(user) if user else {}),
        "sales_contact": _plans.sales_contact(),
    }


@app.context_processor
def inject_globals():
    import os
    from utils.brand import load_brand
    brand = load_brand()
    if not app.config["BILLING_ENABLED"]:
        return {"stripe_enabled": False, "stripe_pub_key": "",
                "paystack_enabled": False, "brand": brand,
                "scan_completeness": scan_completeness, **_plan_globals()}
    return {
        **_plan_globals(),
        "brand":            brand,
        "scan_completeness": scan_completeness,
        "stripe_enabled":   bool(os.getenv("STRIPE_SECRET_KEY")),
        "stripe_pub_key":   os.getenv("STRIPE_PUBLISHABLE_KEY", ""),
        "paystack_enabled": bool(os.getenv("PAYSTACK_SECRET_KEY")),
    }


@app.route("/")
def index():
    if current_user.is_authenticated:
        return redirect(url_for("scan.dashboard"))
    return redirect(url_for("auth.login"))


@app.errorhandler(404)
def not_found(e):
    return render_template("error.html", code=404,
                           message="Page not found"), 404


@app.errorhandler(500)
def server_error(e):
    return render_template("error.html", code=500,
                           message="Internal server error"), 500


# ── Models (defined here for simplicity; move to models.py for scale) ──────────

from flask_login import UserMixin

class User(db.Model, UserMixin):
    __tablename__ = "users"
    id            = db.Column(db.Integer, primary_key=True)
    email         = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(256), nullable=False)
    plan          = db.Column(db.String(20), default="free")   # free/starter/professional
    created_at              = db.Column(db.DateTime, default=datetime.utcnow)
    stripe_customer_id      = db.Column(db.String(64),  nullable=True)
    stripe_subscription_id  = db.Column(db.String(64),  nullable=True)
    alert_email             = db.Column(db.String(255), nullable=True)
    alert_phone             = db.Column(db.String(20),  nullable=True)
    alert_channels          = db.Column(db.String(100), default="email")
    alert_webhook           = db.Column(db.String(512), nullable=True)
    api_key                 = db.Column(db.String(64),  unique=True, nullable=True,
                                        default=lambda: uuid.uuid4().hex)
    scans                   = db.relationship("ScanJob", backref="user", lazy=True)

    def set_password(self, pw):
        self.password_hash = generate_password_hash(pw)

    def check_password(self, pw):
        return check_password_hash(self.password_hash, pw)

    @property
    def scan_limit(self):
        # -1 = unlimited (Enterprise)
        return {"free": 1, "starter": 5, "professional": 20, "enterprise": -1}.get(self.plan, 1)

    def scans_this_month(self):
        now = datetime.utcnow()
        return ScanJob.query.filter_by(user_id=self.id).filter(
            db.extract("year",  ScanJob.created_at) == now.year,
            db.extract("month", ScanJob.created_at) == now.month,
            ScanJob.status == "complete",
        ).count()

    # ── Beta (billing disabled) helpers ───────────────────────
    @property
    def is_admin(self):
        return (self.email or "").strip().lower() in app.config["ADMIN_EMAILS"]

    @property
    def effective_plan(self):
        """Current plan key. Billing off: the admin-assigned plan (user_plans; expired
        or none = free; admins = the top plan). Feature gates use utils.plans.has_feature."""
        if app.config["BILLING_ENABLED"]:
            return self.plan
        from utils import plans as _plans
        if self.is_admin:
            return list(_plans.catalog())[-1]
        return _plans.plan_for(self)

    def scans_today(self):
        """Scans since 00:00 UTC; queued/running/complete count, failed don't."""
        start = datetime.utcnow().replace(hour=0, minute=0, second=0, microsecond=0)
        return ScanJob.query.filter(
            ScanJob.user_id == self.id,
            ScanJob.created_at >= start,
            ScanJob.status != "failed",
        ).count()

    @property
    def daily_scan_limit(self):
        """Scans per UTC day from the user's plan (-1 = admin, uncapped)."""
        from utils import plans as _plans
        return _plans.daily_limit(self)

    def ai_queries_today(self):
        start = datetime.utcnow().replace(hour=0, minute=0, second=0, microsecond=0)
        return AiQueryLog.query.filter(
            AiQueryLog.user_id == self.id,
            AiQueryLog.created_at >= start,
        ).count()

    @property
    def daily_ai_query_limit(self):
        return -1 if self.is_admin else app.config["BETA_DAILY_AI_QUERY_LIMIT"]


class UserPlan(db.Model):
    """Current plan per user, set by an admin (no payment). No row = free."""
    __tablename__ = "user_plans"
    id         = db.Column(db.Integer, primary_key=True)
    user_id    = db.Column(db.Integer, db.ForeignKey("users.id"), unique=True, nullable=False)
    plan       = db.Column(db.String(32), nullable=False, default="free")
    expires_on = db.Column(db.Date, nullable=True)        # valid through this UTC date
    updated_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_by = db.Column(db.String(120), nullable=True)  # admin e-mail


class PlanChange(db.Model):
    """Audit: one row per plan / expiry change."""
    __tablename__ = "plan_changes"
    id             = db.Column(db.Integer, primary_key=True)
    user_id        = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    user_email     = db.Column(db.String(120), nullable=True)
    old_plan       = db.Column(db.String(32), nullable=True)
    new_plan       = db.Column(db.String(32), nullable=False)
    old_expires_on = db.Column(db.Date, nullable=True)
    new_expires_on = db.Column(db.Date, nullable=True)
    changed_by     = db.Column(db.String(120), nullable=False)
    created_at     = db.Column(db.DateTime, default=datetime.utcnow, nullable=False, index=True)


class NotifySetting(db.Model):
    """Per-user e-mail settings. No row = defaults (report-ready e-mails on)."""
    __tablename__ = "user_notify_settings"
    id                    = db.Column(db.Integer, primary_key=True)
    user_id               = db.Column(db.Integer, db.ForeignKey("users.id"), unique=True, nullable=False)
    report_ready_email    = db.Column(db.Boolean, nullable=False, default=True)
    confirmed_alert_email = db.Column(db.String(255), nullable=True)   # proven via single-use link
    confirmed_at          = db.Column(db.DateTime, nullable=True)


class AlertEmailToken(db.Model):
    """Single-use confirmation link for a user's alert address (hash only)."""
    __tablename__ = "alert_email_tokens"
    id         = db.Column(db.Integer, primary_key=True)
    user_id    = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    email      = db.Column(db.String(255), nullable=False)    # the address being confirmed
    token_hmac = db.Column(db.String(64), unique=True, nullable=False)
    created_at = db.Column(db.DateTime, nullable=False)
    expires_at = db.Column(db.DateTime, nullable=False)
    used_at    = db.Column(db.DateTime, nullable=True)


class MonitoredDomain(db.Model):
    """Weekly monitoring, opted in per domain by the user (default off)."""
    __tablename__ = "monitored_domains"
    __table_args__ = (db.UniqueConstraint("user_id", "domain"),)
    id         = db.Column(db.Integer, primary_key=True)
    user_id    = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    domain     = db.Column(db.String(255), nullable=False)       # normalised
    enabled    = db.Column(db.Boolean, nullable=False, default=False)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow)


class ScanJob(db.Model):
    __tablename__ = "scan_jobs"
    id          = db.Column(db.String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id     = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    domain      = db.Column(db.String(255), nullable=False)
    status      = db.Column(db.String(20), default="queued")  # queued/running/complete/failed
    risk_score  = db.Column(db.Integer,  nullable=True)
    risk_rating = db.Column(db.String(20), nullable=True)
    pdf_path    = db.Column(db.String(512), nullable=True)
    exec_path   = db.Column(db.String(512), nullable=True)
    json_path   = db.Column(db.String(512), nullable=True)
    error_msg   = db.Column(db.Text, nullable=True)
    created_at  = db.Column(db.DateTime, default=datetime.utcnow)
    completed_at= db.Column(db.DateTime, nullable=True)


class AiQueryLog(db.Model):
    """One row per answered Aegis-INT AI query (beta daily cap)."""
    __tablename__ = "ai_query_log"
    id         = db.Column(db.Integer, primary_key=True)
    user_id    = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    job_id     = db.Column(db.String(36), nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, index=True)


class ScanAudit(db.Model):
    """One row per scan request (web / api / cli), allowed or blocked."""
    __tablename__ = "scan_audit"
    id                  = db.Column(db.Integer, primary_key=True)
    user_id             = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True, index=True)
    user_email          = db.Column(db.String(120), nullable=True, index=True)  # as at request time
    domain              = db.Column(db.String(255), nullable=False, index=True)  # normalised
    attestation_version = db.Column(db.String(32), nullable=True)
    source              = db.Column(db.String(8), nullable=False)    # web | api | cli
    outcome             = db.Column(db.String(32), nullable=False)   # see routes/scan_guard.py
    ip                  = db.Column(db.String(64), nullable=True)
    user_agent          = db.Column(db.String(512), nullable=True)
    scan_job_id         = db.Column(db.String(36), nullable=True)
    created_at          = db.Column(db.DateTime, default=datetime.utcnow, nullable=False, index=True)


class BlockedDomain(db.Model):
    """Domains non-admins may not scan (domain-owner opt-out)."""
    __tablename__ = "blocked_domains"
    id         = db.Column(db.Integer, primary_key=True)
    domain     = db.Column(db.String(255), unique=True, nullable=False)  # normalised
    reason     = db.Column(db.String(500), nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    created_by = db.Column(db.String(120), nullable=True)  # admin email


@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))


# ── App context globals (shared with blueprints via app.config) ────────────────
app.config["JOBS"] = JOBS
app.config["DB"]   = db
app.config["USER_MODEL"]     = User
app.config["SCAN_JOB_MODEL"] = ScanJob
app.config["AI_QUERY_MODEL"] = AiQueryLog
app.config["SCAN_AUDIT_MODEL"]     = ScanAudit
app.config["BLOCKED_DOMAIN_MODEL"] = BlockedDomain
app.config["USER_PLAN_MODEL"]      = UserPlan
app.config["PLAN_CHANGE_MODEL"]    = PlanChange
app.config["NOTIFY_SETTING_MODEL"] = NotifySetting
app.config["ALERT_TOKEN_MODEL"]    = AlertEmailToken
app.config["MONITORED_DOMAIN_MODEL"] = MonitoredDomain

# ── Executive exposure check (new tables only; routes only when enabled) ─────
from exec_models import define_models as _define_exec_models
app.config["EXEC_MODELS"] = _define_exec_models(db)
app.config["EXEC_EXPOSURE_ENABLED"] = _bf.exec_exposure_enabled()
if app.config["EXEC_EXPOSURE_ENABLED"]:
    from routes.exec_exposure import exec_bp
    app.register_blueprint(exec_bp)

# Own-address e-mail check: its own switch, independent of the executive check.
app.config["EMAIL_CHECK_ENABLED"] = _bf.email_check_enabled()
if app.config["EMAIL_CHECK_ENABLED"]:
    from routes.email_check import email_check_bp
    app.register_blueprint(email_check_bp)

# Create any missing tables (e.g. ai_query_log) — existing tables are untouched.
# No user is ever created here: accounts come from scripts/create_admin.py.
with app.app_context():
    db.create_all()
    try:
        if User.query.first() is None:
            print("[setup] No users yet — create an admin with: "
                  "python scripts/create_admin.py <email>", file=sys.stderr)
    except Exception:
        pass  # tables not created yet (e.g. a maintenance script suppressed create_all)

# Executive exposure: resume queued invitations after a restart. Anything stuck in
# "sending" > 10 min becomes send_failed for the admin to retry (never auto-resent);
# the claim is a conditional UPDATE, so two processes can never send the same invite.
if app.config["EXEC_EXPOSURE_ENABLED"]:
    try:
        import exec_service as _exec_service
        _exec_service.resume_on_start(app)
    except Exception as _e:
        print(f"[exec] resume on start skipped: {type(_e).__name__}", file=sys.stderr)


@app.route("/healthz")
def healthz():
    """Liveness + DB check for Docker / uptime monitors. No login; no versions, paths
    or settings in the response."""
    from sqlalchemy import text as _text
    try:
        db.session.execute(_text("SELECT 1"))
        ok = True
    except Exception:
        db.session.rollback()
        ok = False
    resp = jsonify({"status": "ok" if ok else "error", "db": "ok" if ok else "error"})
    resp.status_code = 200 if ok else 503
    resp.headers["Cache-Control"] = "no-store"
    return resp


if __name__ == "__main__":
    # Local development only (production: gunicorn -c gunicorn.conf.py, docs/DEPLOY.md).
    # Debug only outside production; bound to this machine, never 0.0.0.0.
    app.run(debug=not _deploy.is_production(), host="127.0.0.1", port=5000)