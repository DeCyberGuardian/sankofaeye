"""Auth routes: login, register, logout."""

from flask import Blueprint, render_template, request, redirect, url_for, flash, current_app
from flask_login import login_user, logout_user, login_required, current_user

auth_bp = Blueprint("auth", __name__)


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("scan.dashboard"))

    if request.method == "POST":
        User     = current_app.config["USER_MODEL"]
        email    = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        user     = User.query.filter_by(email=email).first()
        if user and user.check_password(password):
            login_user(user, remember=True)
            return redirect(url_for("scan.dashboard"))
        flash("Invalid email or password.", "error")

    return render_template("login.html")


@auth_bp.route("/register", methods=["GET", "POST"])
def register():
    if current_user.is_authenticated:
        return redirect(url_for("scan.dashboard"))

    # Optional beta invite code (config beta_invite_code / env BETA_INVITE_CODE).
    # Empty → registration stays open.
    from utils.billing_flag import beta_invite_code
    import hmac
    invite_code = beta_invite_code()

    if request.method == "POST":
        User = current_app.config["USER_MODEL"]
        db   = current_app.config["DB"]

        email    = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm  = request.form.get("confirm_password", "")
        supplied = request.form.get("invite_code", "").strip()

        if invite_code and not hmac.compare_digest(supplied.encode(), invite_code.encode()):
            flash("A valid beta invite code is required to register.", "error")
        elif not email or not password:
            flash("Email and password are required.", "error")
        elif password != confirm:
            flash("Passwords do not match.", "error")
        elif len(password) < 8:
            flash("Password must be at least 8 characters.", "error")
        elif User.query.filter_by(email=email).first():
            flash("An account with that email already exists.", "error")
        else:
            user = User(email=email, plan="free")
            user.set_password(password)
            db.session.add(user)
            db.session.commit()
            login_user(user, remember=True)
            if current_app.config["BILLING_ENABLED"]:
                flash("Account created. You are on the free plan — 1 scan per month.", "success")
            else:
                # New accounts are on Free (no user_plans row = free).
                from utils import plans as _plans
                n = _plans.catalog()["free"]["daily_scan_limit"]
                flash(f"Account created. Welcome to the SankofaEye beta. You are on the "
                      f"Free plan ({n} scan{'' if n == 1 else 's'} a day).", "success")
            return redirect(url_for("scan.dashboard"))

    from utils import plans as _plans
    return render_template("register.html", invite_required=bool(invite_code),
                           free_plan=_plans.catalog()["free"])


@auth_bp.route("/logout")
@login_required
def logout():
    logout_user()
    return redirect(url_for("auth.login"))
