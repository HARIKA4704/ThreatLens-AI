"""Checks on the real model that is deployed (ml/model/phishing_model.joblib)."""
from pathlib import Path

import pytest

from investigation.analysis import run_investigation
from ml.feature_extraction import FEATURE_NAMES
from ml.predict import load_bundle, load_metrics

MODEL = str(Path(__file__).resolve().parent.parent / "ml" / "model" / "phishing_model.joblib")


def test_model_and_metrics_are_the_documented_ones():
    bundle, metrics = load_bundle(MODEL), load_metrics(MODEL)
    assert bundle["model_name"] == metrics["selected_model"] == "RandomForest"
    assert bundle["feature_names"] == FEATURE_NAMES and list(bundle["model"].classes_) == [0, 1]
    assert (metrics["total_records_used"], metrics["train_size"], metrics["test_size"]) == (235152, 188569, 46583)
    assert metrics["domain_overlap"] == 0 and metrics["label_convention"] == "0=legitimate, 1=phishing"
    test = metrics["models"]["RandomForest"]["test"]
    assert (test["accuracy"], test["precision"], test["recall"], test["f1"]) == (0.9962, 0.9984, 0.9925, 0.9954)


@pytest.mark.parametrize("url", ["http://paypal.com.secure-login.xyz/verify?id=1", "http://192.168.10.5/login/verify",
                                 "https://secure-sbi-update.top/account/confirm"])
def test_suspicious_urls(url):
    r = run_investigation(url, MODEL)
    assert r["ml"]["label"] == "phishing" and r["risk_level"] in ("High", "Critical")


@pytest.mark.parametrize("url", ["https://www.python.org", "https://www.wikipedia.org"])
def test_plain_home_pages(url):
    r = run_investigation(url, MODEL)
    assert r["ml"]["label"] == "legitimate" and r["risk_level"] == "Low"


@pytest.mark.xfail(strict=True, reason="Known limitation: legitimate training rows are only https://www. home pages, "
                                       "so ordinary links are predicted as phishing. Fixing it needs retraining.")
@pytest.mark.parametrize("url", ["https://www.google.com/", "https://github.com/python/cpython",
                                 "https://en.wikipedia.org/wiki/Phishing", "https://www.python.org/downloads/"])
def test_ordinary_links_known_limitation(url):
    assert run_investigation(url, MODEL)["ml"]["label"] == "legitimate"
