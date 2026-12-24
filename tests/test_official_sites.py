"""Official addresses are recognised, and tricks that imitate or misuse them are not."""
import pytest

from database.db import db
from database.models import Investigation
from intelligence.official_sites import DOMAINS, LANDING, PROTECTED, SIGN_IN, official_site
from investigation.analysis import run_investigation
from ml.feature_extraction import normalize_url, registered_domain
from tests.test_shipped_model import MODEL


@pytest.mark.parametrize("url, owner", [
    ("https://www.paypal.com/signin", "PayPal"), ("https://accounts.google.com/signin", "Google"),
    ("https://accounts.google.com/v3/signin/identifier?continue=https%3A%2F%2Fmail.google.com%2Fmail%2F&service=mail", "Google"),
    ("https://netbanking.hdfcbank.com/netbanking/", "HDFC Bank"), ("https://retail.onlinesbi.sbi/retail/login.htm", "State Bank of India"),
    ("https://www.hdfc.bank.in/", "a bank regulated by the Reserve Bank of India"), ("https://secure.login.gov/", "a US government organisation"),
    ("https://www.facebook.com/login/", "Facebook"), ("http://github.com/login", "GitHub")])
def test_official_addresses(url, owner):
    assert official_site(url) == owner
    result = run_investigation(url, MODEL)
    assert result["risk_level"] == "Low" and result["ml"]["label"] == "official" and owner in result["explanation"]


@pytest.mark.parametrize("url", [
    # look-alikes
    "https://paypal.com.secure-login.xyz/signin", "https://notpaypal.com/signin", "https://hdfc.bank.in.evil.example/login",
    "https://hdfcbank.in/login", "https://sonalibank.in/login", "https://bank.in/login", "https://xn--pypal-4ve.com/signin",
    # tricks in the address itself
    "https://www.paypal.com@evil.example/signin", "https://evil.example\\@www.paypal.com/signin", "https://www.paypal.com:8443/signin",
    # real sites forwarding to another one
    "https://accounts.google.com/ServiceLogin?continue=https://evil.example/", "https://accounts.google.com/ServiceLogin?continue=evil.example/x",
    "https://accounts.google.com/ServiceLogin?continue=https%253A%252F%252Fevil.example", "https://accounts.google.com/ServiceLogin?continue=//evil.example",
    "https://accounts.google.com/ServiceLogin?continue=https://mail.google.com@evil.example/", "https://accounts.google.com/ServiceLogin?continue=1.2.3.4/x",
    "https://accounts.google.com/ServiceLogin?continue=aHR0cHM6Ly9ldmlsLmV4YW1wbGU=", "https://accounts.google.com/ServiceLogin?continue=https://docs.google.com/forms/d/1",
    "https://www.hdfc.bank.in/https:/evil.example", "https://www.hdfc.bank.in/go/evil.example\\login", "https://www.hdfc.bank.in/go?to=https:%5C%5Cevil.example",
    # pages that anyone can publish on real sites
    "https://www.paypal.com/invoice/p/1", "https://www.paypal.com/signin/../invoice/p/1", "https://www.paypal.com/signin/%2e%2e/invoice/p/1",
    "https://www.facebook.com/security-page", "https://docs.google.com/forms/d/1/viewform", "https://evil.github.io/login", "https://github.com/evil/login"])
def test_tricks_are_not_recognised(url):
    assert official_site(url) is None


def test_recognition_never_changes_other_links():
    r = run_investigation("https://paypal.com.secure-login.xyz/signin", MODEL)
    assert r["ml"]["label"] == "phishing" and r["risk_level"] in ("High", "Critical") and r["intel"]["domain"]["official_site"] is None


def test_international_names_are_read_like_a_browser_does():
    assert normalize_url("https://americanexpre\u00df.com/login")[0] == "https://xn--americanexpre-ndb.com/login"
    assert normalize_url("https://stra\u00dfe.de/")[0] == "https://xn--strae-oqa.de/"
    assert normalize_url("https://pay\u200cpal.com/signin")[0] is None
    assert normalize_url("https://m\u00fcnchen.de/")[0] == "https://xn--mnchen-3ya.de/"
    assert normalize_url("https://\u2665.com/")[0].startswith("https://xn--")


def test_lists_are_well_formed():
    assert registered_domain("netbanking.hdfc.bank.in") == "hdfc.bank.in"
    for host in [*DOMAINS, *PROTECTED, *SIGN_IN, *LANDING]:
        assert host == host.lower().strip(".") and not host.startswith("www.")
    assert not set(DOMAINS) & set(SIGN_IN)
    assert all(start == "" or start.startswith("/") for _name, starts in SIGN_IN.values() for start in starts)


def test_result_page_pdf_and_history_explain_it(app, auth_client):
    app.config["MODEL_PATH"] = MODEL
    auth_client.post("/investigate", data={"url": "https://www.paypal.com/signin"})
    with app.app_context():
        inv = db.session.scalars(db.select(Investigation)).one()
        inv_id = inv.id
        assert inv.ml_label == "official" and inv.ml_probability > 0.9 and inv.risk_level == "Low"
    page = auth_client.get(f"/investigations/{inv_id}").get_data(as_text=True)
    assert 'class="card lv-box lv-low" id="official-site"' in page  # not an alert: script.js removes green alerts after 6 seconds
    assert "It belongs to PayPal" in page and "Not counted" in page and "Unconfirmed" not in page and "earlier model" not in page
    assert auth_client.get(f"/investigations/{inv_id}/report.pdf").data.startswith(b"%PDF-")
    assert b"paypal.com/signin" in auth_client.get("/history?label=official").data
    stats = auth_client.get("/api/stats").get_json()
    assert (stats["total"], stats["official"], stats["phishing"], stats["unavailable"]) == (1, 1, 0, 0)
    assert b"Official websites" in auth_client.get("/dashboard").data
