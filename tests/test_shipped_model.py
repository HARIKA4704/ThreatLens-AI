"""Checks on the real model that is deployed (ml/model/phishing_model.joblib)."""
from pathlib import Path

import pytest

from database.db import db
from database.models import Investigation
from investigation.analysis import run_investigation
from ml.link_features import LINK_FEATURES
from ml.predict import load_bundle, load_metrics, predict_url

FILE = Path(__file__).resolve().parent.parent / "ml" / "model" / "phishing_model.joblib"
MODEL = str(FILE)


def test_model_and_metrics_are_the_documented_ones():
    bundle, metrics = load_bundle(MODEL), load_metrics(MODEL)
    assert bundle["version"] == 2 and bundle["feature_names"] == metrics["features"] == LINK_FEATURES
    assert bundle["model_name"] == metrics["selected_model"] and bundle["trained_at"] == metrics["trained_at_utc"]
    assert list(bundle["model"].classes_) == list(bundle["text_model"].classes_) == [0, 1]
    test, old = metrics["test"], metrics["old_model_same_test"]
    assert (metrics["test_links"], test["accuracy"], test["false_alarm_rate"], test["recall"]) == (3750, 0.8611, 0.1328, 0.8549)
    assert (old["accuracy"], old["false_alarm_rate"]) == (0.4997, 0.9936)
    assert FILE.stat().st_size < 10_000_000


@pytest.mark.parametrize("url", ["http://paypal.com.secure-login.xyz/verify?id=1", "http://192.168.10.5/login/verify",
                                 "https://secure-sbi-update.top/account/confirm"])
def test_suspicious_urls(url):
    r = run_investigation(url, MODEL)
    assert r["ml"]["label"] == "phishing" and r["risk_level"] in ("High", "Critical")


@pytest.mark.parametrize("url", [
    "https://www.python.org", "https://www.google.com/", "https://github.com/python/cpython", "https://en.wikipedia.org/wiki/Phishing",
    "https://www.python.org/downloads/", "https://docs.python.org/3/library/re.html", "https://stackoverflow.com/questions/11227809"])
def test_ordinary_links_are_low_risk(url):
    assert run_investigation(url, MODEL)["risk_level"] == "Low"


def test_typing_an_address_differently_gives_the_same_prediction():
    same = ("https://www.wikipedia.org", "https://www.wikipedia.org/", "http://wikipedia.org", "https://wikipedia.org/")
    assert len({predict_url(u, MODEL)["phishing_probability"] for u in same}) == 1


@pytest.mark.xfail(strict=True, reason="Known limitation: login pages of sites that are not on the official list look like phishing.")
@pytest.mark.parametrize("url", ["https://moodle.org/login/index.php", "https://news.ycombinator.com/login"])
def test_unlisted_login_pages_known_limitation(url):
    assert run_investigation(url, MODEL)["risk_level"] == "Low"


def test_pages_show_the_measured_results(app, client):
    app.config["MODEL_PATH"] = MODEL
    for path in ("/", "/about"):
        page = client.get(path).get_data(as_text=True)
        for number in ("86.1%", "13.3%", "85.5%", "422,089", "3,750"):
            assert number in page, (path, number)
        assert "99.62%" not in page or "Previous Random Forest" in page


def test_results_from_the_previous_model_are_labelled(app, auth_client):
    app.config["MODEL_PATH"] = MODEL
    auth_client.post("/investigate", data={"url": "https://en.wikipedia.org/wiki/Phishing"})
    with app.app_context():
        inv = db.session.scalars(db.select(Investigation)).one()
        inv_id, now = inv.id, inv.explanation
    assert b"earlier model" not in auth_client.get(f"/investigations/{inv_id}").data
    with app.app_context():
        db.session.get(Investigation, inv_id).explanation = now.replace(load_metrics(MODEL)["selected_model"], "RandomForest")
        db.session.commit()
    assert b"This result came from an earlier model" in auth_client.get(f"/investigations/{inv_id}").data
    assert auth_client.get(f"/investigations/{inv_id}/report.pdf").data.startswith(b"%PDF-")
