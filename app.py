"""ThreatLens AI - application factory.

Development:  python app.py
Production:   gunicorn "app:create_app()"   (settings in gunicorn.conf.py)
"""
import logging

import click
from flask import Flask, abort, g, jsonify, render_template, request, session

from config import BASE_DIR, Config, check_production
from database.db import db
from database.models import User
from extensions import csrf, limiter

# Exact file, not the whole CDN: anyone can publish scripts on jsDelivr.
CHART_JS_URL = "https://cdn.jsdelivr.net/npm/chart.js@4.4.1/dist/chart.umd.min.js"
CSP = (
    f"default-src 'self'; script-src 'self' {CHART_JS_URL}; style-src 'self'; img-src 'self' data:; "
    "object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")

# Pages search engines may index. Everything else is sent with "noindex".
INDEXABLE = {"main.index", "main.about", "main.privacy", "main.terms"}
# Never need the signed-in user, so they never touch the database.
STATELESS = {"static", "main.health", "main.robots", "main.sitemap"}


def create_app(config_object=Config):
    app = Flask(__name__)
    app.config.from_object(config_object)
    production = app.config["PRODUCTION"]
    if production:
        check_production(app.config)
        logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
        from proxy import trust_proxy
        trust_proxy(app)
    (BASE_DIR / "instance").mkdir(exist_ok=True)

    @app.before_request
    def load_user():
        g.user = None
        if request.endpoint in STATELESS:
            return
        # PostgreSQL cannot store NUL characters; no legitimate form sends them.
        if any("\x00" in value for value in request.values.values()):
            abort(400)
        uid = session.get("user_id")
        if uid:
            user = db.session.get(User, uid)
            if user and user.is_active_account:
                g.user = user
            else:
                session.clear()

    db.init_app(app)
    csrf.init_app(app)
    limiter.init_app(app)

    from admin.routes import bp as admin_bp
    from auth.routes import bp as auth_bp
    from investigation.routes import bp as inv_bp
    from main.routes import bp as main_bp
    for bp in (auth_bp, main_bp, inv_bp, admin_bp):
        app.register_blueprint(bp)

    with app.app_context():
        db.create_all()  # only creates missing tables; never alters or drops existing data

    if production:
        from ml.predict import load_bundle
        if load_bundle(app.config["MODEL_PATH"]) is None:
            raise RuntimeError("Trained model file not found. Check MODEL_PATH.")
        app.logger.info("Database ready, phishing model loaded.")

    @app.context_processor
    def page_settings():
        return {"indexable": request.endpoint in INDEXABLE, "chart_js_url": CHART_JS_URL}

    @app.after_request
    def security_headers(resp):
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "same-origin"
        resp.headers["Content-Security-Policy"] = CSP
        resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), payment=()"
        resp.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        if production:
            resp.headers["Strict-Transport-Security"] = "max-age=31536000"
        if g.get("user") or request.path.startswith(("/login", "/register")):
            resp.headers["Cache-Control"] = "no-store"  # private pages must not stay in caches
        if request.endpoint not in INDEXABLE | STATELESS or resp.status_code >= 400:
            resp.headers["X-Robots-Tag"] = "noindex, nofollow"
        return resp

    @app.template_filter("dt")
    def fmt_dt(value):
        return value.strftime("%d %b %Y, %H:%M UTC") if value else "-"

    def error(code, title, msg):
        def handler(_e):
            if request.path.startswith("/api/"):
                return jsonify(error=title), code
            return render_template("error.html", code=code, title=title, msg=msg), code
        return handler
    app.register_error_handler(403, error(403, "Forbidden", "You do not have permission to view this page."))
    app.register_error_handler(404, error(404, "Not found", "That page or record does not exist."))
    app.register_error_handler(405, error(405, "Method not allowed", "That action is not available here."))
    app.register_error_handler(413, error(413, "Request too large", "The submitted data was too large."))
    app.register_error_handler(429, error(429, "Too many requests", "Please slow down and try again shortly."))
    app.register_error_handler(400, error(400, "Bad request", "The request was invalid or the security token expired."))
    app.register_error_handler(500, error(500, "Server error", "Something went wrong. It has not exposed any details."))

    @app.cli.command("init-db")
    def init_db():
        """Create all tables (safe to run repeatedly)."""
        db.create_all()
        click.echo("Database ready.")

    @app.cli.command("create-admin")
    @click.option("--username", prompt=True)
    @click.option("--email", prompt=True)
    @click.password_option()
    def create_admin(username, email, password):
        """Create an administrator account."""
        from auth.forms import validate_registration
        from database.queries import username_taken
        errs = validate_registration(username, email.lower(), password, password)
        if not errs and username_taken(username):
            errs = ["That username is already registered."]
        if errs:
            raise click.ClickException(" ".join(errs))
        u = User(username=username, email=email.lower(), role="admin")
        u.set_password(password)
        db.session.add(u)
        db.session.commit()
        click.echo(f"Admin '{username}' created.")

    return app


if __name__ == "__main__":
    create_app().run(host="127.0.0.1", port=5000, debug=False)
