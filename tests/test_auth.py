from database.db import db
from database.models import User
from tests.conftest import login, register


def test_register_hashes_password(client, app):
    r = register(client)
    assert r.status_code == 302
    with app.app_context():
        u = User.query.filter_by(username="alice").one()
        assert u.password_hash != "Passw0rd123" and u.role == "user" and u.check_password("Passw0rd123")


def test_register_validation_and_duplicates(client):
    assert register(client, password="short").status_code == 400
    assert register(client, password="allletters").status_code == 400
    assert register(client, username="x!", email="bad").status_code == 400
    assert register(client).status_code == 302
    assert register(client, username="alice2").status_code == 400  # duplicate email
    assert register(client, email="other@example.com").status_code == 400  # duplicate username


def test_login_logout_flow(client):
    register(client)
    assert login(client, password="wrong").status_code == 401
    assert login(client, username="nobody").status_code == 401
    assert login(client).status_code == 302
    assert client.get("/dashboard").status_code == 200
    client.post("/logout")
    assert client.get("/dashboard").status_code == 302


def test_unauthorized_access_redirects(client):
    for path in ["/dashboard", "/investigate", "/history", "/admin/"]:
        assert client.get(path).status_code == 302
    assert client.get("/api/stats").status_code == 401


def test_admin_restricted_to_admins(auth_client, make_admin, app):
    assert auth_client.get("/admin/").status_code == 403
    name, pw = make_admin()
    auth_client.post("/logout")
    login(auth_client, name, pw)
    assert auth_client.get("/admin/").status_code == 200


def test_admin_can_manage_users_not_self(client, make_admin, app):
    register(client)
    name, pw = make_admin()
    login(client, name, pw)
    with app.app_context():
        alice = User.query.filter_by(username="alice").one().id
        boss = User.query.filter_by(username="boss").one().id
    client.post(f"/admin/users/{alice}/toggle")
    client.post(f"/admin/users/{boss}/toggle")  # ignored: self
    with app.app_context():
        assert db.session.get(User, alice).is_active_account is False
        assert db.session.get(User, boss).is_active_account is True
    client.post("/logout")
    assert login(client, "alice", "Passw0rd123").status_code == 401  # disabled account


def test_csrf_enforced_when_enabled(app):
    app.config["WTF_CSRF_ENABLED"] = True
    c = app.test_client()
    assert c.post("/login", data={"username": "a", "password": "b"}).status_code == 400
