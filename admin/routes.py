from flask import Blueprint, abort, flash, g, redirect, render_template, request, url_for
from sqlalchemy import func

from auth.routes import admin_required
from database.db import db
from database.models import ActivityLog, Investigation, User, log_activity
from database.queries import get_stats

bp = Blueprint("admin", __name__, url_prefix="/admin")


@bp.route("/")
@admin_required
def dashboard():
    counts = dict(db.session.query(Investigation.user_id, func.count()).group_by(Investigation.user_id).all())
    users = User.query.order_by(User.created_at.desc()).all()
    logs = ActivityLog.query.order_by(ActivityLog.created_at.desc()).limit(25).all()
    return render_template("admin.html", stats=get_stats(None), users=users, counts=counts, logs=logs)


def _target(user_id):
    user = db.session.get(User, user_id)
    if user is None:
        abort(404)
    if user.id == g.user.id:
        flash("You cannot change your own role or status.", "warning")
        return None
    return user


@bp.route("/users/<int(max=2147483647):user_id>/role", methods=["POST"])
@admin_required
def set_role(user_id):
    user, role = _target(user_id), request.form.get("role")
    if user and role in ("user", "admin"):
        user.role = role
        db.session.commit()
        log_activity("admin_role_change", f"{user.username} -> {role}", g.user.id)
        flash(f"{user.username} is now '{role}'.", "success")
    return redirect(url_for("admin.dashboard"))


@bp.route("/users/<int(max=2147483647):user_id>/toggle", methods=["POST"])
@admin_required
def toggle_active(user_id):
    user = _target(user_id)
    if user:
        user.is_active_account = not user.is_active_account
        db.session.commit()
        log_activity("admin_toggle_user", f"{user.username} active={user.is_active_account}", g.user.id)
        flash(f"{user.username} is now {'active' if user.is_active_account else 'disabled'}.", "success")
    return redirect(url_for("admin.dashboard"))
