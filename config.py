"""Central configuration. Secrets come from environment variables (.env)."""
import os
import secrets
from datetime import timedelta
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")

MIN_SECRET_LENGTH = 32


def env(name, default=""):
    """Environment variable with blank treated as 'not set' (KEY= lines in .env)."""
    return (os.environ.get(name) or "").strip() or default


def database_url(raw):
    """Use SQLite locally by default; normalise hosted Postgres URLs for the psycopg 3 driver."""
    if not raw:
        return f"sqlite:///{BASE_DIR / 'instance' / 'threatlens.db'}"
    for prefix in ("postgres://", "postgresql://"):
        if raw.startswith(prefix):
            return "postgresql+psycopg://" + raw[len(prefix):]
    return raw


def engine_options(url):
    if not url.startswith("postgresql"):
        return {}
    return {
        "pool_size": 3, "max_overflow": 2,
        "pool_pre_ping": True,  # serverless Postgres drops idle connections
        "pool_recycle": 280,
        # prepare_threshold=None keeps psycopg compatible with pooled (PgBouncer) endpoints.
        "connect_args": {"connect_timeout": 15, "prepare_threshold": None},
    }


def check_production(config):
    """Refuse to start a public site with unsafe settings."""
    problems = []
    key = env("SECRET_KEY")
    if len(key) < MIN_SECRET_LENGTH or key.startswith("replace-with"):
        problems.append(f"SECRET_KEY must be a random value of at least {MIN_SECRET_LENGTH} characters.")
    if config["SQLALCHEMY_DATABASE_URI"].startswith("sqlite"):
        problems.append("DATABASE_URL must be a PostgreSQL URL: SQLite files on the host are erased on every restart.")
    if problems:
        raise RuntimeError("Unsafe production configuration. " + " ".join(problems))


class Config:
    # Render sets RENDER=true. On another host set APP_ENV=production.
    PRODUCTION = bool(env("RENDER")) or env("APP_ENV").lower() == "production"

    # Development fallback only (sessions reset on restart); production requires a real key.
    SECRET_KEY = env("SECRET_KEY") or secrets.token_hex(32)
    SQLALCHEMY_DATABASE_URI = database_url(env("DATABASE_URL"))
    SQLALCHEMY_ENGINE_OPTIONS = engine_options(SQLALCHEMY_DATABASE_URI)
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    MAX_CONTENT_LENGTH = 64 * 1024
    SEND_FILE_MAX_AGE_DEFAULT = 3600 if PRODUCTION else None

    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = PRODUCTION or env("SESSION_COOKIE_SECURE") == "1"
    PERMANENT_SESSION_LIFETIME = timedelta(hours=2)

    WTF_CSRF_ENABLED = True
    RATELIMIT_STORAGE_URI = env("RATELIMIT_STORAGE_URI", "memory://")
    RATELIMIT_IN_MEMORY_FALLBACK_ENABLED = True  # keep limiting if Redis is unreachable
    RATELIMIT_ENABLED = True
    # Header holding the visitor's address, set by the host's edge. Only trusted in production.
    CLIENT_IP_HEADER = env("CLIENT_IP_HEADER", "CF-Connecting-IP")

    # Public site details used in canonical links, Open Graph tags and the sitemap.
    SITE_URL = env("SITE_URL", env("RENDER_EXTERNAL_URL", "http://127.0.0.1:5000")).rstrip("/")
    CONTACT_EMAIL = env("CONTACT_EMAIL")
    GOOGLE_SITE_VERIFICATION = env("GOOGLE_SITE_VERIFICATION")

    MODEL_PATH = env("MODEL_PATH", str(BASE_DIR / "ml" / "model" / "phishing_model.joblib"))
    VT_API_KEY = env("VT_API_KEY")
    ENABLE_DNS_LOOKUP = env("ENABLE_DNS_LOOKUP") == "1"
