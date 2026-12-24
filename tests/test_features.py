import pytest

from investigation.analysis import risk_level, run_investigation
from ml.feature_extraction import FEATURE_NAMES, extract_features, normalize_url


def test_normalize_valid_adds_scheme_and_lowercases():
    assert normalize_url("Example.COM/Path")[0] == "http://example.com/Path"
    assert normalize_url("https://a.example.com:8443/x?y=1#frag")[0] == "https://a.example.com:8443/x?y=1"


@pytest.mark.parametrize("bad", ["", "   ", "javascript:alert(1)", "ftp://example.com", "file:///etc/passwd",
                                 "http://", "not a url", "http://localhost", "http://[::1]/", "a" * 2100,
                                 "data:text/html,hi", "http://exa mple.com"])
def test_normalize_rejects_bad_input(bad):
    url, err = normalize_url(bad)
    assert url is None and err


def test_feature_vector_shape_and_values():
    f = extract_features("http://192.168.0.1/login@verify")
    assert list(f) == FEATURE_NAMES
    assert f["has_ip"] == 1 and f["uses_https"] == 0 and f["suspicious_keyword_count"] >= 2
    g = extract_features("https://www.python.org/downloads")
    assert g["has_ip"] == 0 and g["uses_https"] == 1 and g["num_subdomains"] == 1


def test_brand_mismatch_and_shortener():
    assert extract_features("http://paypal.com.evil-site.xyz/a")["brand_mismatch"] == 1
    assert extract_features("https://www.paypal.com/signin")["brand_mismatch"] == 0
    assert extract_features("http://bit.ly/abc")["is_shortener"] == 1


@pytest.mark.parametrize("score,level", [(0, "Low"), (29, "Low"), (30, "Medium"), (59, "Medium"),
                                         (60, "High"), (79, "High"), (80, "Critical"), (100, "Critical")])
def test_risk_level_boundaries(score, level):
    assert risk_level(score) == level


def test_model_predictions_and_scoring(app):
    mp = app.config["MODEL_PATH"]
    bad = run_investigation("http://paypal.com.secure-login.xyz/verify?id=1", mp)
    good = run_investigation("https://www.github.com/python", mp)
    assert bad["ml"]["label"] == "phishing" and good["ml"]["label"] == "legitimate"
    assert bad["risk_score"] > good["risk_score"]
    assert 0 <= good["risk_score"] <= 100 and 0 <= bad["risk_score"] <= 100
    assert bad["ml"]["phishing_probability"] != bad["heuristic_score"]  # distinct measures
    assert "guarantee" in good["explanation"].lower()


def test_works_without_model(tmp_path):
    r = run_investigation("http://bit.ly/x", str(tmp_path / "missing.joblib"))
    assert r["ml"] is None and r["risk_score"] == r["heuristic_score"]
