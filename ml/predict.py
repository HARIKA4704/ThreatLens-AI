"""Load the saved model and predict. Load only model files you trained yourself (joblib = pickle)."""
import json
from pathlib import Path

import joblib

from .feature_extraction import feature_vector
from .link_features import phishing_probability

_cache = {}


def load_bundle(path):
    p = Path(path)
    if not p.exists():
        return None
    key = (str(p), p.stat().st_mtime)
    if key not in _cache:
        bundle = joblib.load(p)
        if hasattr(bundle["model"], "n_jobs"):
            bundle["model"].n_jobs = 1  # one URL at a time: threads only add delay and memory
        _cache.clear()
        _cache[key] = bundle
    return _cache[key]


def is_loaded(path):
    return any(name == str(Path(path)) for name, _mtime in _cache)


def load_metrics(path):
    m = Path(path).parent / "metrics.json"
    return json.loads(m.read_text(encoding="utf-8")) if m.exists() else None


def predict_url(url, model_path):
    """Return dict or None if no trained model is available."""
    bundle = load_bundle(model_path)
    if bundle is None:
        return None
    if bundle.get("version") == 2:
        p = float(phishing_probability(bundle, [url])[0])
    else:
        model = bundle["model"]
        X = [feature_vector(url)]  # same order as bundle['feature_names']
        p = float(model.predict_proba(X)[0][list(model.classes_).index(1)])
    return {
        "label": "phishing" if p >= 0.5 else "legitimate",
        "phishing_probability": p,
        "model_name": bundle["model_name"],
        "synthetic_training_data": bool(bundle.get("synthetic")),
    }
