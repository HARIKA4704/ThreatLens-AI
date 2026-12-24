import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import create_app  # noqa: E402
from config import Config  # noqa: E402
from database.db import db  # noqa: E402
from database.models import User  # noqa: E402
from ml.train_model import DEMO, train  # noqa: E402


@pytest.fixture(scope="session")
def model_dir(tmp_path_factory):
    d = tmp_path_factory.mktemp("model")
    # The small demo file keeps this fast. The shipped model is tested in test_shipped_model.py.
    train(data_path=DEMO, model_dir=d, quiet=True)
    return d


@pytest.fixture()
def app(tmp_path, model_dir):
    class TestConfig(Config):
        TESTING = True
        PRODUCTION = False
        SESSION_COOKIE_SECURE = False
        SQLALCHEMY_ENGINE_OPTIONS = {}
        RATELIMIT_STORAGE_URI = "memory://"
        WTF_CSRF_ENABLED = False
        RATELIMIT_ENABLED = False
        SQLALCHEMY_DATABASE_URI = f"sqlite:///{tmp_path / 'test.db'}"
        MODEL_PATH = str(model_dir / "phishing_model.joblib")
        VT_API_KEY = ""
        ENABLE_DNS_LOOKUP = False
    return create_app(TestConfig)


@pytest.fixture()
def client(app):
    return app.test_client()


def register(client, username="alice", email="alice@example.com", password="Passw0rd123"):
    return client.post("/register", data={"username": username, "email": email, "password": password, "confirm": password})


def login(client, username="alice", password="Passw0rd123"):
    return client.post("/login", data={"username": username, "password": password})


@pytest.fixture()
def auth_client(client):
    register(client)
    login(client)
    return client


@pytest.fixture()
def make_admin(app):
    def _make(username="boss", password="Adm1nPass99"):
        with app.app_context():
            u = User(username=username, email=f"{username}@example.com", role="admin")
            u.set_password(password)
            db.session.add(u)
            db.session.commit()
        return username, password
    return _make
