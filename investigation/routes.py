import json
from io import BytesIO

from flask import (Blueprint, Response, abort, current_app, flash, g, jsonify, redirect, render_template,
                   request, send_file, url_for)

from auth.routes import login_required
from database.db import db
from database.models import Investigation, log_activity
from extensions import limiter
from ml.feature_extraction import normalize_url
from ml.predict import load_metrics
from reports.pdf_generator import build_pdf, from_earlier_model
from .analysis import run_investigation, save_investigation

bp = Blueprint("investigation", __name__)


def _own_or_404(inv_id):
    inv = db.session.get(Investigation, inv_id)
    if inv is None or (inv.user_id != g.user.id and not g.user.is_admin):
        abort(404)  # 404 (not 403) so IDs of other users' records are not revealed
    return inv


@bp.route("/investigate", methods=["GET", "POST"])
@login_required
@limiter.limit("30 per minute;300 per day", methods=["POST"])  # daily cap protects the free database
def investigate():
    if request.method == "POST":
        raw = request.form.get("url", "")
        normalized, err = normalize_url(raw)
        if err:
            flash(err, "danger")
            return render_template("investigate.html", url=raw[:300]), 400
        result = run_investigation(normalized, current_app.config["MODEL_PATH"], current_app.config)
        inv = save_investigation(g.user, raw, normalized, result)
        log_activity("investigate", f"#{inv.id} {inv.domain} score={inv.risk_score}", g.user.id)
        flash("Investigation complete. The URL was analysed as text only - it was never visited.", "success")
        return redirect(url_for("investigation.details", inv_id=inv.id))
    return render_template("investigate.html")


@bp.route("/history")
@login_required
def history():
    q = Investigation.query.filter_by(user_id=g.user.id)
    term = request.args.get("q", "").strip()[:100]
    label = request.args.get("label", "")
    level = request.args.get("level", "")
    if term:
        esc = term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        q = q.filter(Investigation.normalized_url.ilike(f"%{esc}%", escape="\\"))
    if label in ("phishing", "legitimate", "official", "unavailable"):
        q = q.filter(Investigation.ml_label == label)
    if level in ("Low", "Medium", "High", "Critical"):
        q = q.filter(Investigation.risk_level == level)
    page = min(max(request.args.get("page", 1, type=int), 1), 100_000)  # huge values overflow the database
    pagination = q.order_by(Investigation.created_at.desc()).paginate(page=page, per_page=10, error_out=False)
    return render_template("history.html", pagination=pagination, q=term, label=label, level=level)


@bp.route("/investigations/<int(max=2147483647):inv_id>")
@login_required
def details(inv_id):
    inv = _own_or_404(inv_id)
    return render_template("details.html", inv=inv,
                           earlier_model=from_earlier_model(inv, load_metrics(current_app.config["MODEL_PATH"])))


@bp.route("/investigations/<int(max=2147483647):inv_id>/delete", methods=["POST"])
@login_required
def delete(inv_id):
    inv = _own_or_404(inv_id)
    db.session.delete(inv)
    db.session.commit()
    log_activity("delete_investigation", f"#{inv_id}", g.user.id)
    flash("Investigation deleted.", "info")
    return redirect(url_for("investigation.history"))


@bp.route("/investigations/<int(max=2147483647):inv_id>/report.pdf")
@login_required
@limiter.limit("20 per minute")
def report(inv_id):
    inv = _own_or_404(inv_id)
    pdf = build_pdf(inv, load_metrics(current_app.config["MODEL_PATH"]))
    log_activity("report", f"#{inv_id}", g.user.id)
    return send_file(pdf, mimetype="application/pdf", as_attachment=True, download_name=f"threatlens_report_{inv_id}.pdf")


@bp.route("/investigations/<int(max=2147483647):inv_id>/export.json")
@login_required
def export_json(inv_id):
    inv = _own_or_404(inv_id)
    log_activity("export", f"#{inv_id}", g.user.id)
    return Response(json.dumps(inv.to_dict(), indent=2), mimetype="application/json",
                    headers={"Content-Disposition": f"attachment; filename=investigation_{inv_id}.json"})


@bp.route("/api/investigations/<int(max=2147483647):inv_id>")
@login_required
def api_investigation(inv_id):
    return jsonify(_own_or_404(inv_id).to_dict())
