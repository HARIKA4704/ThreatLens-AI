from functools import wraps

from flask import (Blueprint, abort, flash, g, jsonify, redirect, render_template, request, session, url_for)
from sqlalchemy.exc import IntegrityError
from werkzeug.security import check_password_hash, generate_password_hash

from database.db import db
from database.models import User, log_activity, utcnow
from database.queries import username_taken
from extensions import limiter
from .forms import validate_registration

bp = Blueprint("auth", __name__)

# Checked when the account does not exist, so response time does not reveal which accounts do.
_DUMMY_HASH = generate_password_hash("no-such-account")


def login_required(view):
    @wraps(view)
    def wrapped(*a, **kw):
        if g.get("user") is None:
            if request.path.startswith("/api/"):
                return jsonify(error="authentication required"), 401
            flash("Please log in to continue.", "warning")
            return redirect(url_for("auth.login"))
        return view(*a, **kw)
    return wrapped


def admin_required(view):
    @wraps(view)
    @login_required
    def wrapped(*a, **kw):
        if not g.user.is_admin:
            abort(403)
        return view(*a, **kw)
    return wrapped


@bp.route("/register", methods=["GET", "POST"])
@limiter.limit("10 per hour", methods=["POST"])
def register():
    if g.get("user"):
        return redirect(url_for("main.dashboard"))
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        errors = validate_registration(username, email, request.form.get("password", ""), request.form.get("confirm", ""))
        if not errors and username_taken(username):
            errors.append("That username or email is already registered.")
        if not errors:
            user = User(username=username, email=email, role="user")  # public sign-up is never admin
            user.set_password(request.form["password"])
            db.session.add(user)
            try:
                db.session.commit()
            except IntegrityError:
                db.session.rollback()
                errors.append("That username or email is already registered.")
            else:
                log_activity("register", f"user {username}", user.id)
                flash("Account created. Please log in.", "success")
                return redirect(url_for("auth.login"))
        for e in errors:
            flash(e, "danger")
        return render_template("register.html", username=username, email=email), 400
    return render_template("register.html")


@bp.route("/login", methods=["GET", "POST"])
@limiter.limit("10 per minute", methods=["POST"])
def login():
    if g.get("user"):
        return redirect(url_for("main.dashboard"))
    if request.method == "POST":
        ident = request.form.get("username", "").strip().lower()
        password = request.form.get("password", "")
        user = User.query.filter((db.func.lower(User.username) == ident) | (User.email == ident)).first()
        if user:
            ok = user.check_password(password)
        else:
            check_password_hash(_DUMMY_HASH, password)
            ok = False
        if user and ok and user.is_active_account:
            session.clear()  # prevents session fixation
            session["user_id"] = user.id
            session.permanent = True
            user.last_login = utcnow()
            db.session.commit()
            log_activity("login", "", user.id)
            flash(f"Welcome back, {user.username}.", "success")
            return redirect(url_for("main.dashboard"))
        log_activity("login_failed", f"identifier={ident[:60]}", user.id if user else None)
        flash("Invalid credentials or inactive account.", "danger")  # same message for all failures
        return render_template("login.html"), 401
    return render_template("login.html")


@bp.route("/logout", methods=["POST"])
def logout():
    if g.get("user"):
        log_activity("logout", "", g.user.id)
    session.clear()
    flash("You have been logged out.", "info")
    return redirect(url_for("auth.login"))
