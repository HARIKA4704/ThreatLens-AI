"""The second model: its features, and that the app can use its file format."""
import joblib
import numpy as np
import pandas as pd
import pytest

from investigation.analysis import run_investigation
from ml.link_features import LINK_FEATURES, link_shape, link_text, link_vector
from ml.predict import predict_url
from ml.train_link_model import fit, score


@pytest.mark.parametrize("same", ["https://www.example.com/", "http://example.com", "https://EXAMPLE.com", "http://www.example.com"])
def test_www_https_and_final_slash_do_not_matter(same):
    assert link_vector(same) == link_vector("https://www.example.com") and link_text(same) == link_text("https://example.com")


def test_vector_matches_its_names():
    for url in ("https://a.co", "http://1.2.3.4:8080/x.php?a=1&b=2", "http://user@xn--e1afmkfd.web.app//a/%20b/.well-known/"):
        assert len(link_vector(url)) == len(LINK_FEATURES)
    f = dict(zip(LINK_FEATURES, link_vector("http://paypal-login.web.app:8080/.x/wp-admin/a.php?id=1")))
    assert f["free_hosting"] and f["has_port"] and f["brand_in_host"] and f["hidden_folder"] and f["wordpress_folder"]
    assert f["script_extension"] and f["num_query_params"] == 1
    own = dict(zip(LINK_FEATURES, link_vector("https://www.paypal.com/signin")))
    assert not own["brand_in_host"] and not own["brand_in_path"]


def test_shapes():
    assert [link_shape(u) for u in ("https://a.co/", "https://a.co/b", "https://a.co/?c=1")] == ["home", "path", "query"]


def test_score_counts_false_alarms():
    s = score(np.array([0, 0, 0, 0, 1, 1]), np.array([.1, .2, .3, .9, .8, .4]))
    assert (s["false_alarm_rate"], s["recall"], s["confusion_matrix"]) == (0.25, 0.5, [[3, 1], [1, 1]])


def test_app_can_use_the_new_file_format(tmp_path):
    safe = [f"https://site{i}.org/{p}" for i in range(150) for p in ("", "news/today", "find?q=1")]
    bad = [f"http://login-verify{i}.xyz/{p}" for i in range(150) for p in ("", "account/update.php", "a?id=1")]
    d = pd.DataFrame({"url": safe + bad, "y": [0] * len(safe) + [1] * len(bad)})
    d["shape"], d["text"], d["x"] = d["url"].map(link_shape), d["url"].map(link_text), d["url"].map(link_vector)
    path = tmp_path / "phishing_model.joblib"
    joblib.dump(fit(d), path)
    good, evil = predict_url("https://site999.org/news/today", str(path)), predict_url("http://login-verify999.xyz/a?id=1", str(path))
    assert good["label"] == "legitimate" and evil["label"] == "phishing"
    result = run_investigation("http://login-verify999.xyz/a?id=1", str(path))
    assert result["ml"]["model_name"] in result["explanation"] and result["risk_score"] >= 50
