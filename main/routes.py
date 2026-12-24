from flask import Blueprint, Response, current_app, g, jsonify, redirect, render_template, url_for

from auth.routes import login_required
from database.queries import get_stats, recent_investigations
from extensions import limiter
from ml.predict import is_loaded, load_metrics

bp = Blueprint("main", __name__)


# Public homepage
@bp.route("/")
def index():
    if g.get("user"):
        return redirect(url_for("main.dashboard"))
    return render_template("home.html", metrics=load_metrics(current_app.config["MODEL_PATH"]))


# Protected dashboard
@bp.route("/dashboard")
@login_required
def dashboard():
    return render_template(
        "dashboard.html",
        stats=get_stats(g.user.id),
        recent=recent_investigations(g.user.id)
    )


# Public About page
@bp.route("/about")
def about():
    return render_template(
        "about.html",
        metrics=load_metrics(current_app.config["MODEL_PATH"])
    )


@bp.route("/privacy")
def privacy():
    return render_template("privacy.html")


@bp.route("/terms")
def terms():
    return render_template("terms.html")


# Protected statistics API
@bp.route("/api/stats")
@login_required
def api_stats():
    return jsonify(get_stats(g.user.id))


# Public health check. It does not query the database on purpose: the host calls it every few
# seconds, which would keep a free serverless database awake and use up its monthly allowance.
@bp.route("/health")
@limiter.exempt
def health():
    loaded = is_loaded(current_app.config["MODEL_PATH"])
    return jsonify(status="ok", model="loaded" if loaded else "not loaded yet")


# Private pages are not listed here as "Disallow": they need a login anyway, and a crawler must be
# able to fetch a URL to see the "noindex" header that keeps it out of search results.
@bp.route("/robots.txt")
def robots():
    body = f"User-agent: *\nAllow: /\nDisallow: /api/\n\nSitemap: {current_app.config['SITE_URL']}/sitemap.xml\n"
    return Response(body, mimetype="text/plain")


@bp.route("/sitemap.xml")
def sitemap():
    pages = ("main.index", "main.about", "main.privacy", "main.terms")
    xml = render_template("sitemap.xml", urls=[current_app.config["SITE_URL"] + url_for(p) for p in pages])
    return Response(xml, mimetype="application/xml")
