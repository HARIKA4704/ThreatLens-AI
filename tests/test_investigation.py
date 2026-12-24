import json

from database.models import ActivityLog, Investigation
from tests.conftest import login, register

BAD = "http://paypal.com.secure-login.xyz/verify?id=1"


def investigate(c, url=BAD):
    return c.post("/investigate", data={"url": url})


def test_invalid_input_rejected_and_not_saved(auth_client, app):
    for bad in ["", "javascript:alert(1)", "http://", "x" * 3000]:
        assert investigate(auth_client, bad).status_code == 400
    with app.app_context():
        assert Investigation.query.count() == 0


def test_investigation_saved_and_viewable(auth_client, app):
    r = investigate(auth_client)
    assert r.status_code == 302
    page = auth_client.get(r.headers["Location"])
    assert page.status_code == 200 and b"Suspicious indicators" in page.data and b"never" in page.data.lower()
    with app.app_context():
        inv = Investigation.query.one()
        assert inv.indicators and 0 <= inv.risk_score <= 100 and inv.ml_label in ("phishing", "legitimate")
        assert ActivityLog.query.filter_by(action="investigate").count() == 1


def test_xss_is_escaped(auth_client):
    r = investigate(auth_client, "http://example.com/<script>alert(1)</script>")
    page = auth_client.get(r.headers["Location"]).data
    assert b"<script>alert(1)</script>" not in page


def test_history_search_filter_pagination(auth_client):
    investigate(auth_client, BAD)
    investigate(auth_client, "https://www.python.org/")
    assert b"python.org" in auth_client.get("/history?q=python").data
    assert b"paypal" not in auth_client.get("/history?q=python").data
    assert auth_client.get("/history?q=%25&page=99").status_code == 200
    assert auth_client.get("/history?label=bogus&level=bogus").status_code == 200


def test_other_users_cannot_access_records(client, make_admin):
    register(client)
    login(client)
    investigate(client)
    client.post("/logout")
    register(client, "bob", "bob@example.com")
    login(client, "bob")
    for p in ["/investigations/1", "/investigations/1/report.pdf", "/investigations/1/export.json", "/api/investigations/1"]:
        assert client.get(p).status_code == 404
    assert client.post("/investigations/1/delete").status_code == 404
    client.post("/logout")
    name, pw = make_admin()
    login(client, name, pw)
    assert client.get("/investigations/1").status_code == 200  # admin may view


def test_pdf_and_json_export(auth_client):
    investigate(auth_client)
    pdf = auth_client.get("/investigations/1/report.pdf")
    assert pdf.status_code == 200 and pdf.data.startswith(b"%PDF") and pdf.mimetype == "application/pdf"
    data = json.loads(auth_client.get("/investigations/1/export.json").data)
    assert data["id"] == 1 and "risk_score" in data


def test_delete_removes_record_and_indicators(auth_client, app):
    investigate(auth_client)
    assert auth_client.post("/investigations/1/delete").status_code == 302
    with app.app_context():
        from database.models import ThreatIndicator
        assert Investigation.query.count() == 0 and ThreatIndicator.query.count() == 0


def test_dashboard_uses_real_data(auth_client):
    empty = auth_client.get("/api/stats").get_json()
    assert empty["total"] == 0
    investigate(auth_client)
    investigate(auth_client, "https://www.python.org/")
    s = auth_client.get("/api/stats").get_json()
    assert s["total"] == 2 and s["phishing"] + s["legitimate"] == 2 and sum(s["risk_levels"].values()) == 2
    assert sum(s["activity"]["values"]) == 2
    for p in ["/dashboard", "/investigate", "/history", "/about"]:
        assert auth_client.get(p).status_code == 200


def test_security_headers_and_404(auth_client):
    r = auth_client.get("/dashboard")
    assert r.headers["X-Frame-Options"] == "DENY" and "Content-Security-Policy" in r.headers
    assert auth_client.get("/nope").status_code == 404
