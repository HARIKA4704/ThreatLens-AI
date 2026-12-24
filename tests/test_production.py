"""Production configuration, proxy handling and security behaviour."""
import re
from pathlib import Path

import pytest

import config
from app import create_app
from config import Config, check_production, database_url
from database.db import db
from database.models import ActivityLog, User
from tests.conftest import login, register

GOOD_KEY = "k" * 64


@pytest.fixture()
def prod_app(tmp_path, model_dir, monkeypatch):
    # The safety check itself is tested separately; here SQLite stands in for PostgreSQL.
    monkeypatch.setattr("app.check_production", lambda _c: None)

    class ProdConfig(Config):
        TESTING = True
        PRODUCTION = True
        SECRET_KEY = GOOD_KEY
        SESSION_COOKIE_SECURE = True
        CLIENT_IP_HEADER = "CF-Connecting-IP"
        SQLALCHEMY_DATABASE_URI = f"sqlite:///{tmp_path / 'prod.db'}"
        SQLALCHEMY_ENGINE_OPTIONS = {}
        RATELIMIT_STORAGE_URI = "memory://"
        MODEL_PATH = str(model_dir / "phishing_model.joblib")
    from extensions import limiter
    app = create_app(ProdConfig)
    limiter.reset()
    yield app
    limiter.enabled = True


HTTPS = {"X-Forwarded-Proto": "https", "CF-Connecting-IP": "203.0.113.5"}


def token(client, path):
    html = client.get(path, headers=HTTPS, base_url="http://site.test").get_data(as_text=True)
    return re.search(r'name="csrf_token" value="(.+?)"', html).group(1)


def post(client, path, ip="203.0.113.5", **data):
    return client.post(path, data=data, base_url="https://site.test",
                       headers={"X-Forwarded-Proto": "https", "CF-Connecting-IP": ip, "Referer": "https://site.test" + path})


# --- configuration ---------------------------------------------------------------------------

@pytest.mark.parametrize("key,url,ok", [
    (GOOD_KEY, "postgresql+psycopg://u:p@h/d", True),
    ("", "postgresql+psycopg://u:p@h/d", False),
    ("short", "postgresql+psycopg://u:p@h/d", False),
    ("replace-with-a-long-random-secret-value-now", "postgresql+psycopg://u:p@h/d", False),
    (GOOD_KEY, "sqlite:///x.db", False),
])
def test_production_refuses_unsafe_settings(monkeypatch, key, url, ok):
    monkeypatch.setenv("SECRET_KEY", key)
    if ok:
        check_production({"SQLALCHEMY_DATABASE_URI": url})
    else:
        with pytest.raises(RuntimeError) as e:
            check_production({"SQLALCHEMY_DATABASE_URI": url})
        assert not key or key not in str(e.value)  # never print the secret


def test_database_urls():
    for raw in ("postgres://u:p@h/d", "postgresql://u:p@h/d"):
        assert database_url(raw) == "postgresql+psycopg://u:p@h/d"
    assert database_url("").startswith("sqlite:///")


def test_blank_environment_values_mean_default(monkeypatch):
    monkeypatch.setenv("MODEL_PATH", "")
    assert config.env("MODEL_PATH", "default") == "default"


def test_runtime_requirements_cover_every_import():
    root = Path(__file__).resolve().parent.parent
    required = (root / "requirements.txt").read_text(encoding="utf-8").lower()
    names = {"dotenv": "python-dotenv", "sklearn": "scikit-learn", "flask_wtf": "flask-wtf",
             "flask_limiter": "flask-limiter", "flask_sqlalchemy": "flask-sqlalchemy"}
    for package in ("flask", "flask_wtf", "flask_limiter", "flask_sqlalchemy", "sqlalchemy", "werkzeug", "dotenv",
                    "joblib", "sklearn", "tldextract", "requests", "reportlab"):
        assert re.search(rf"^{names.get(package, package)}==", required, re.M), package


# --- behind the proxy ------------------------------------------------------------------------

def test_https_headers_cookie_and_csrf(prod_app):
    c = prod_app.test_client()
    r = c.get("/login", headers=HTTPS, base_url="http://site.test")
    assert "max-age=" in r.headers["Strict-Transport-Security"]
    assert "'unsafe-inline'" not in r.headers["Content-Security-Policy"]
    cookie = r.headers["Set-Cookie"]
    assert "Secure" in cookie and "HttpOnly" in cookie and "SameSite=Lax" in cookie
    assert post(c, "/login", username="a", password="b").status_code == 400  # no CSRF token


def test_full_login_over_https_proxy(prod_app):
    c = prod_app.test_client()
    t = token(c, "/register")
    r = post(c, "/register", csrf_token=t, username="alice", email="a@example.com",
             password="Passw0rd123", confirm="Passw0rd123")
    assert r.status_code == 302
    assert post(c, "/login", csrf_token=t, username="ALICE", password="Passw0rd123").status_code == 302
    with prod_app.app_context():
        assert ActivityLog.query.filter_by(action="login").one().ip_address == "203.0.113.5"


def test_rate_limit_is_per_visitor_and_not_spoofable(prod_app):
    c = prod_app.test_client()
    t = token(c, "/login")
    codes = [c.post("/login", data={"csrf_token": t, "username": "x", "password": "y"}, base_url="https://site.test",
                    headers={**HTTPS, "Referer": "https://site.test/login", "X-Forwarded-For": f"198.51.100.{i}"}).status_code
             for i in range(12)]
    assert codes[:10] == [401] * 10 and codes[10:] == [429, 429]
    assert post(c, "/login", ip="203.0.113.99", csrf_token=t, username="x", password="y").status_code == 401


def test_errors_hide_details(prod_app, monkeypatch):
    prod_app.config["PROPAGATE_EXCEPTIONS"] = False
    monkeypatch.setattr("main.routes.load_metrics", lambda _p: 1 / 0)
    r = prod_app.test_client().get("/about")
    assert r.status_code == 500 and b"ZeroDivisionError" not in r.data and b"Traceback" not in r.data


# --- input handling --------------------------------------------------------------------------

def test_usernames_are_unique_ignoring_case(client, app):
    assert register(client).status_code == 302
    assert register(client, username="ALICE", email="other@example.com").status_code == 400
    with app.app_context():
        assert User.query.count() == 1


def test_hostile_input_never_causes_a_server_error(auth_client):
    assert auth_client.get("/history?q=%00").status_code == 400
    assert auth_client.get("/history?page=99999999999999999999999").status_code == 200
    assert auth_client.get("/history?page=-5").status_code == 200
    assert auth_client.get("/investigations/99999999999999999999").status_code == 404
    assert auth_client.post("/investigate", data={"url": "example.com/" + "a" * 2036}).status_code == 400
    assert auth_client.post("/investigate", data={"url": "a" * 70_000}).status_code == 413


def test_sql_injection_is_treated_as_text(auth_client, app):
    assert login(auth_client.application.test_client(), "' OR 1=1 --", "x").status_code == 401
    assert auth_client.get("/history?q=' OR 1=1 --").status_code == 200
    with app.app_context():
        assert db.session.query(User).count() == 1


def test_investigation_makes_no_network_connection(auth_client, monkeypatch):
    import socket

    def blocked(*_a, **_k):
        raise AssertionError("network access attempted")
    monkeypatch.setattr(socket.socket, "connect", blocked)
    monkeypatch.setattr(socket, "getaddrinfo", blocked)
    for url in ("http://169.254.169.254/latest/meta-data/", "http://127.0.0.1:5000/admin/", "https://example.com/a"):
        assert auth_client.post("/investigate", data={"url": url}).status_code == 302


def test_pdf_handles_long_and_non_latin_urls(auth_client):
    for n, url in enumerate(("https://example.com/" + "a" * 2000, "https://example.com/परीक्षा?<b>&x=1"), 1):
        assert auth_client.post("/investigate", data={"url": url}).status_code == 302
        assert auth_client.get(f"/investigations/{n}/report.pdf").data.startswith(b"%PDF")
