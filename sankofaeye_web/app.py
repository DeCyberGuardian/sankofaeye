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

# Pin the SQLite DB to an absolute path anchored to this file's location so the
# same database is used no matter which directory the app is launched from.
# (CWD-relative "sqlite:///sankofaeye.db" previously created duplicate empty DBs.)
_INSTANCE_DIR = os.path.join(WEB_DIR, "instance")
os.makedirs(_INSTANCE_DIR, exist_ok=True)
_DEFAULT_DB_URI = "sqlite:///" + os.path.join(_INSTANCE_DIR, "sankofaeye.db")

app = Flask(__name__)
app.config["SECRET_KEY"]             = os.getenv("FLASK_SECRET_KEY", os.urandom(32).hex())
app.config["SQLALCHEMY_DATABASE_URI"] = os.getenv("DATABASE_URL", _DEFAULT_DB_URI)
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
app.config["SCAN_OUTPUT_DIR"]         = os.path.join(BASE_DIR, "output")
app.config["MAX_FREE_SCANS_PER_MONTH"] = 1

# ── Beta / billing flag (config.yaml + env override; see utils/billing_flag.py) ─
from utils import billing_flag as _bf
app.config["BILLING_ENABLED"]           = _bf.billing_enabled()
app.config["TWILIO_ENABLED"]            = _bf.twilio_enabled()
app.config["BETA_DAILY_SCAN_LIMIT"]     = _bf.beta_daily_scan_limit()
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


@app.context_processor
def inject_globals():
    import os
    from utils.brand import load_brand
    brand = load_brand()
    if not app.config["BILLING_ENABLED"]:
        return {"stripe_enabled": False, "stripe_pub_key": "",
                "paystack_enabled": False, "brand": brand,
                "scan_completeness": scan_completeness}
    return {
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
        """Plan used for feature gates. Beta: everyone is 'professional'.
        Per-use paid features (LLM, Twilio) have their own beta gates."""
        if app.config["BILLING_ENABLED"]:
            return self.plan
        return "professional"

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
        return -1 if self.is_admin else app.config["BETA_DAILY_SCAN_LIMIT"]

    def ai_queries_today(self):
        start = datetime.utcnow().replace(hour=0, minute=0, second=0, microsecond=0)
        return AiQueryLog.query.filter(
            AiQueryLog.user_id == self.id,
            AiQueryLog.created_at >= start,
        ).count()

    @property
    def daily_ai_query_limit(self):
        return -1 if self.is_admin else app.config["BETA_DAILY_AI_QUERY_LIMIT"]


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

# ── Executive exposure check (new tables only; routes only when enabled) ─────
from exec_models import define_models as _define_exec_models
app.config["EXEC_MODELS"] = _define_exec_models(db)
app.config["EXEC_EXPOSURE_ENABLED"] = _bf.exec_exposure_enabled()
if app.config["EXEC_EXPOSURE_ENABLED"]:
    from routes.exec_exposure import exec_bp
    app.register_blueprint(exec_bp)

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


if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0", port=5000)