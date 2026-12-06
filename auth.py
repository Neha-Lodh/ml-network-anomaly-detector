"""
auth.py
--------
Authentication + authorisation (Flask-Login) and a small CSRF guard.

Roles
  admin    everything: manage users, retrain models, plus all analyst abilities
  analyst  upload & analyse traffic, view all pages, update alert status

Security details
  * Passwords are stored as salted hashes (werkzeug) - never in plain text.
  * First run: /setup creates the first admin (only works while there are 0 users).
  * Login attempts are throttled (5 failures / 5 min per IP+username).
  * A dummy hash check runs for unknown usernames so timing doesn't reveal which usernames exist.
  * `next=` redirects are checked so they can't point to another website.
  * Every POST must carry a CSRF token (checked in before_request).
"""

import re
import secrets
import time
from functools import wraps
from urllib.parse import urlparse

from flask import (Blueprint, abort, current_app, flash, redirect, render_template,
                   request, session, url_for)
from flask_login import (LoginManager, UserMixin, current_user, login_required,
                         login_user, logout_user)
from werkzeug.security import check_password_hash, generate_password_hash

import database as db
from config import Config

ROLES = ("admin", "analyst")
REG_MAX, REG_WINDOW = 10, 3600          # sign-up attempts per client IP per hour
MIN_PASSWORD_LENGTH = 10
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")

login_manager = LoginManager()
login_manager.login_view = "auth.login"
login_manager.session_protection = "strong"
login_manager.login_message = "Please log in to continue."
login_manager.login_message_category = "error"

bp = Blueprint("auth", __name__)
_DUMMY_HASH = generate_password_hash("not-a-real-password")


class User(UserMixin):
    def __init__(self, row):
        self.id = row["id"]
        self.username = row["username"]
        self.role = row["role"]

    @property
    def is_admin(self):
        return self.role == "admin"


def is_simple() -> bool:
    """Simple mode (default): open registration, everybody equal. Read per request so it can be switched in tests."""
    return Config.AUTH_MODE != "roles"


def can_train() -> bool:
    if not current_user.is_authenticated:
        return False
    return Config.ALLOW_WEB_TRAINING if is_simple() else current_user.role == "admin"


@bp.app_context_processor
def _auth_flags():
    """Flags the templates use instead of looking at roles directly."""
    return {
        "auth_simple": is_simple(),
        "can_train": can_train(),
        "can_manage_users": (not is_simple()) and current_user.is_authenticated and current_user.role == "admin",
        "registration_open": is_simple(),
    }


@login_manager.user_loader
def load_user(user_id):
    try:
        row = db.get_user_by_id(user_id)
    except Exception:
        return None
    return User(row) if row else None


def training_required(view):
    """Route guard for model retraining: admin in roles mode; in simple mode only if ALLOW_WEB_TRAINING is on."""
    @wraps(view)
    def wrapper(*args, **kwargs):
        if not current_user.is_authenticated:
            return current_app.login_manager.unauthorized()
        if not can_train():
            abort(403, description="Retraining from the website is turned off. Models are trained when the site is built.")
        return view(*args, **kwargs)
    return wrapper


def admin_only(view):
    """User-management routes: they exist only in roles mode (simple mode has no admin)."""
    @wraps(view)
    def wrapper(*args, **kwargs):
        if is_simple():
            abort(404)
        if not current_user.is_authenticated:
            return current_app.login_manager.unauthorized()
        if current_user.role != "admin":
            abort(403)
        return view(*args, **kwargs)
    return wrapper


def roles_required(*roles):
    """Use under @login_required. Returns 403 if the user's role isn't allowed."""
    def decorator(view):
        @wraps(view)
        def wrapper(*args, **kwargs):
            if not current_user.is_authenticated:
                return current_app.login_manager.unauthorized()
            if current_user.role not in roles:
                abort(403)
            return view(*args, **kwargs)
        return wrapper
    return decorator


# ---------------------------------------------------------------
# CSRF
# ---------------------------------------------------------------

def csrf_token():
    if "_csrf" not in session:
        session["_csrf"] = secrets.token_hex(32)
    return session["_csrf"]


def check_csrf():
    if request.method in ("POST", "PUT", "PATCH", "DELETE"):
        sent = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token", "")
        expected = session.get("_csrf", "")
        if not expected or not secrets.compare_digest(sent, expected):
            abort(400, description="Invalid or missing CSRF token. Reload the page and try again.")


# ---------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------

_failures = {}  # (ip, username) -> [timestamps]
THROTTLE_MAX, THROTTLE_WINDOW = 5, 300


def _throttled(key):
    now = time.time()
    recent = [t for t in _failures.get(key, []) if now - t < THROTTLE_WINDOW]
    _failures[key] = recent
    return len(recent) >= THROTTLE_MAX


def _is_safe_next(target):
    if not target:
        return False
    p = urlparse(target)
    return p.scheme == "" and p.netloc == "" and target.startswith("/") and not target.startswith("//")


def validate_new_credentials(username, password):
    if not USERNAME_RE.match(username or ""):
        return "Username must be 3-32 characters: letters, numbers, dot, dash, underscore."
    if len(password or "") < MIN_PASSWORD_LENGTH:
        return f"Password must be at least {MIN_PASSWORD_LENGTH} characters."
    if password.lower() == username.lower():
        return "Password must not be the same as the username."
    return None


# ---------------------------------------------------------------
# Routes
# ---------------------------------------------------------------

@bp.route("/setup", methods=["GET", "POST"])
def setup():
    """Create the first admin account (roles mode). Disabled as soon as any user exists."""
    if is_simple():
        return redirect(url_for("auth.register"))
    if db.count_users() > 0:
        return redirect(url_for("auth.login"))
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        error = validate_new_credentials(username, password)
        if not error and password != request.form.get("confirm", ""):
            error = "Passwords do not match."
        if Config.SETUP_TOKEN and not secrets.compare_digest(
                request.form.get("setup_token", "").encode(), Config.SETUP_TOKEN.encode()):
            error = "Wrong setup token."
        if error:
            flash(error, "error")
        else:
            try:
                db.create_user(username, generate_password_hash(password), "admin")
            except ValueError as e:
                flash(str(e), "error")
            else:
                flash("Admin account created. Please log in.", "success")
                return redirect(url_for("auth.login"))
    return render_template("setup.html", token_required=bool(Config.SETUP_TOKEN))


@bp.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("home"))
    if db.count_users() == 0 and not is_simple():
        return redirect(url_for("auth.setup"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        key = (request.remote_addr, username.lower())

        if _throttled(key):
            flash("Too many failed attempts. Please wait a few minutes and try again.", "error")
            return render_template("login.html"), 429

        row = db.get_user_by_username(username)
        ok = check_password_hash(row["password_hash"] if row else _DUMMY_HASH, password)
        if row and ok:
            _failures.pop(key, None)
            session.pop("_csrf", None)          # fresh CSRF token after login
            login_user(User(row))
            nxt = request.args.get("next")
            return redirect(nxt if _is_safe_next(nxt) else url_for("home"))

        _failures.setdefault(key, []).append(time.time())
        flash("Invalid username or password.", "error")
    return render_template("login.html")


@bp.route("/logout", methods=["POST"])
@login_required
def logout():
    logout_user()
    session.clear()
    flash("You have been logged out.", "success")
    return redirect(url_for("auth.login"))


_reg_attempts = {}


@bp.route("/register", methods=["GET", "POST"])
def register():
    """Simple mode: anyone can create an account. Everyone who registers is a normal user."""
    if not is_simple():
        abort(404)
    if current_user.is_authenticated:
        return redirect(url_for("home"))
    code_required = bool(Config.REGISTRATION_CODE)

    if request.method == "POST":
        now, ip = time.time(), request.remote_addr
        recent = [t for t in _reg_attempts.get(ip, []) if now - t < REG_WINDOW]
        _reg_attempts[ip] = recent
        if len(recent) >= REG_MAX:
            flash("Too many sign-up attempts from this address. Please try again later.", "error")
            return render_template("register.html", code_required=code_required), 429
        _reg_attempts[ip].append(now)

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        error = validate_new_credentials(username, password)
        if not error and password != request.form.get("confirm", ""):
            error = "Passwords do not match."
        if not error and code_required and not secrets.compare_digest(
                request.form.get("registration_code", "").encode(), Config.REGISTRATION_CODE.encode()):
            error = "Wrong registration code."
        if not error and db.username_taken(username):
            error = "That username is already taken."
        if error:
            flash(error, "error")
        else:
            try:
                new_id = db.create_user(username, generate_password_hash(password), "user")
            except ValueError as e:
                flash(str(e), "error")
            else:
                row = db.get_user_by_id(new_id) or db.get_user_by_username(username)
                session.pop("_csrf", None)
                login_user(User(row))
                flash(f"Welcome, {username}! Your account has been created.", "success")
                return redirect(url_for("home"))
    return render_template("register.html", code_required=code_required)


@bp.route("/account", methods=["GET", "POST"])
@login_required
def account():
    """Change your own password (there is no admin to reset it for you)."""
    if request.method == "POST":
        row = db.get_user_by_id(current_user.id)
        current_pw, new_pw = request.form.get("current_password", ""), request.form.get("new_password", "")
        if not row or not check_password_hash(row["password_hash"], current_pw):
            flash("Your current password is wrong.", "error")
        elif new_pw != request.form.get("confirm", ""):
            flash("The new passwords do not match.", "error")
        else:
            error = validate_new_credentials(current_user.username, new_pw)
            if error:
                flash(error, "error")
            else:
                db.update_user_password(current_user.id, generate_password_hash(new_pw))
                flash("Password changed.", "success")
                return redirect(url_for("auth.account"))
    return render_template("account.html", min_len=MIN_PASSWORD_LENGTH)


@bp.route("/users")
@admin_only
def users_page():
    return render_template("users.html", users=db.list_users(), roles=ROLES, min_len=MIN_PASSWORD_LENGTH)


@bp.route("/users/create", methods=["POST"])
@admin_only
def users_create():
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    role = request.form.get("role", "analyst")
    error = validate_new_credentials(username, password)
    if not error and role not in ROLES:
        error = "Invalid role."
    if error:
        flash(error, "error")
    else:
        try:
            db.create_user(username, generate_password_hash(password), role)
            flash(f"User '{username}' created as {role}.", "success")
        except ValueError as e:
            flash(str(e), "error")
    return redirect(url_for("auth.users_page"))


@bp.route("/users/<int:user_id>/password", methods=["POST"])
@admin_only
def users_reset_password(user_id):
    password = request.form.get("password", "")
    if len(password) < MIN_PASSWORD_LENGTH:
        flash(f"Password must be at least {MIN_PASSWORD_LENGTH} characters.", "error")
    elif not db.get_user_by_id(user_id):
        flash("User not found.", "error")
    else:
        db.update_user_password(user_id, generate_password_hash(password))
        flash("Password updated.", "success")
    return redirect(url_for("auth.users_page"))


@bp.route("/users/<int:user_id>/delete", methods=["POST"])
@admin_only
def users_delete(user_id):
    if user_id == current_user.id:
        flash("You can't delete your own account.", "error")
    else:
        db.delete_user(user_id)
        flash("User deleted.", "success")
    return redirect(url_for("auth.users_page"))


def seed_admin_from_env():
    """
    Deployment helper: if ADMIN_USERNAME and ADMIN_PASSWORD are set and there are no users yet, create that admin.
    On hosts with a throw-away disk (SQLite on a free Render instance) this recreates the same admin after every
    restart, so nobody else can claim the public /setup page. Does nothing once any user exists.
    """
    username, password = Config.ADMIN_USERNAME, Config.ADMIN_PASSWORD
    if is_simple() or not (username and password):
        return False
    try:
        if db.count_users() > 0:
            return False
        error = validate_new_credentials(username, password)
        if error:
            print(f"[auth] ADMIN_USERNAME/ADMIN_PASSWORD rejected: {error}")
            return False
        db.create_user(username, generate_password_hash(password), "admin")
        print(f"[auth] created admin '{username}' from environment variables")
        return True
    except ValueError:      # another worker created it first
        return False
    except Exception as e:
        print(f"[auth] could not seed the admin account: {e}")
        return False
