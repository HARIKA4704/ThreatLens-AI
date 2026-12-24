
"""Train and compare the FIRST model (Random Forest, PhiUSIIL only) using domain-aware validation.

The website now uses the model from ml/train_link_model.py. By default this script saves to
ml/model/random_forest/ so that it cannot replace the live model.
"""

import argparse
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

import ipaddress
import joblib
import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import (
    GroupShuffleSplit,
    StratifiedGroupKFold,
    cross_val_score,
)
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

from ml.feature_extraction import (
    FEATURE_NAMES,
    feature_vector,
    registered_domain,
)

REAL = ROOT / "dataset" / "urls.csv"
DEMO = ROOT / "dataset" / "demo_urls_SYNTHETIC.csv"
PHIUSIIL = ROOT / "dataset" / "processed" / "phiusiil_cleaned.csv"

POS = {"1", "phishing", "bad", "malicious", "phish"}
NEG = {"0", "legitimate", "good", "benign", "legit"}


def normalize_training_url(raw):
    """Normalize training URLs without the live application's length limit."""

    if raw is None or not str(raw).strip():
        return None

    url = str(raw).strip()

    if any(c.isspace() or ord(c) < 32 for c in url):
        return None

    if "://" not in url:
        url = "http://" + url

    try:
        parts = urlsplit(url)

        scheme = parts.scheme.lower()
        if scheme not in ("http", "https"):
            return None

        host = parts.hostname
        if not host:
            return None

        host = host.lower().rstrip(".")
        port = parts.port

        try:
            host = ipaddress.ip_address(host).compressed
        except ValueError:
            host = host.encode("idna").decode("ascii")

        if not host:
            return None

        # Preserve user information so existing URL features remain meaningful.
        userinfo = parts.netloc.rpartition("@")[0]
        netloc = (userinfo + "@" if userinfo else "") + host

        if port is not None:
            netloc += f":{port}"

        # Preserve the query and fragment-free URL structure.
        return urlunsplit((
            scheme,
            netloc,
            parts.path,
            parts.query,
            "",
        ))

    except (ValueError, UnicodeError):
        return None


def load_dataset(path, invert=False):
    """Load labelled URLs and convert labels to ThreatLens convention.

    ThreatLens convention:
        0 = legitimate
        1 = phishing

    For PhiUSIIL, use --invert-labels because:
        0 = phishing
        1 = legitimate
    """

    df = pd.read_csv(path)
    df.columns = [str(c).strip().lower() for c in df.columns]

    if "url" not in df.columns or "label" not in df.columns:
        raise SystemExit("Dataset needs columns 'url' and 'label'.")

    info = {"rows_raw": int(len(df))}

    df = df[["url", "label"]].dropna().copy()

    lab = df["label"].astype(str).str.strip().str.lower()

    keep = lab.isin(POS | NEG)
    df = df.loc[keep].copy()
    lab = lab.loc[keep]

    # Existing dataset convention: 1 means phishing.
    y = lab.isin(POS).astype(int)

    # Flip labels when the source dataset uses 1 = legitimate.
    if invert:
        y = 1 - y

    df = pd.DataFrame({
        "url": df["url"].astype(str),
        "y": y.values,
    })

    df["url"] = df["url"].map(normalize_training_url)

    before_duplicates = len(df)
    df = df.dropna(subset=["url"])
    invalid_urls_removed = before_duplicates - len(df)

    before_deduplication = len(df)
    df = df.drop_duplicates(subset="url")
    duplicates_removed = before_deduplication - len(df)

    info.update({
        "rows_after_cleaning": int(len(df)),
        "invalid_urls_removed": int(invalid_urls_removed),
        "duplicates_removed": int(duplicates_removed),
    })

    return df.reset_index(drop=True), info


def metrics_for(y_true, y_pred):
    return {
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "precision": round(
            float(precision_score(y_true, y_pred, zero_division=0)), 4
        ),
        "recall": round(
            float(recall_score(y_true, y_pred, zero_division=0)), 4
        ),
        "f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "confusion_matrix": confusion_matrix(
            y_true, y_pred, labels=[0, 1]
        ).tolist(),
    }


def train(
    data_path=None,
    model_dir=None,
    invert_labels=False,
    seed=42,
    quiet=False,
):
    log = (lambda *args: None) if quiet else print

    model_dir = Path(model_dir or ROOT / "ml" / "model" / "random_forest")
    model_dir.mkdir(parents=True, exist_ok=True)

    if data_path is None:
        if PHIUSIIL.exists():
            data_path = PHIUSIIL
            invert_labels = True
        elif REAL.exists():
            data_path = REAL
        else:
            data_path = DEMO

            if not DEMO.exists():
                from dataset.make_demo_dataset import main as make_demo
                make_demo()

    data_path = Path(data_path)
    is_demo = data_path.name == DEMO.name

    if is_demo:
        log(
            "WARNING: Using SYNTHETIC demo data. "
            "Metrics are NOT real-world performance."
        )

    log("\nLoading dataset...")
    df, info = load_dataset(data_path, invert_labels)

    log(f"Dataset: {data_path.name}")
    log(f"Cleaning information: {info}")

    if len(df) < 100:
        raise SystemExit("Not enough valid records for reliable training.")

    if df["y"].nunique() != 2:
        raise SystemExit("Dataset must contain both legitimate and phishing URLs.")

    log("\nExtracting URL features...")
    X = np.asarray(
        [feature_vector(url) for url in df["url"]],
        dtype=float,
    )
    y = df["y"].to_numpy()

    # Group URLs by registered domain.
    groups = df["url"].map(
        lambda url: registered_domain(
            (urlsplit(url).hostname or "").lower()
        )
    ).to_numpy()

    if any(not group for group in groups):
        raise SystemExit("Some URLs could not be assigned a domain group.")

    log(f"Total feature records: {len(X)}")
    log(f"Unique registered domains: {len(set(groups))}")
    log(f"Feature count: {len(FEATURE_NAMES)}")

    # Keep each registered domain entirely in one partition.
    splitter = GroupShuffleSplit(
        n_splits=1,
        test_size=0.20,
        random_state=seed,
    )

    tr, te = next(splitter.split(X, y, groups))

    X_tr, X_te = X[tr], X[te]
    y_tr, y_te = y[tr], y[te]
    groups_tr = groups[tr]

    if len(np.unique(y_tr)) < 2 or len(np.unique(y_te)) < 2:
        raise SystemExit(
            "Train/test split lost a class. Try another random seed."
        )

    train_domains = set(groups_tr)
    test_domains = set(groups[te])

    if train_domains.intersection(test_domains):
        raise SystemExit("Domain leakage detected in train/test split.")

    log("\nTRAIN/TEST SPLIT")
    log(f"Training records: {len(tr)}")
    log(f"Testing records: {len(te)}")
    log(f"Training domains: {len(train_domains)}")
    log(f"Testing domains: {len(test_domains)}")
    log("Domain overlap: 0")

    candidates = {
        "RandomForest": RandomForestClassifier(
            n_estimators=200,
            class_weight="balanced",
            random_state=seed,
            n_jobs=-1,
        ),
        "LogisticRegression": make_pipeline(
            StandardScaler(),
            LogisticRegression(
                max_iter=1000,
                class_weight="balanced",
                random_state=seed,
            ),
        ),
    }

    # Group-aware stratified cross-validation.
    unique_train_domains = len(set(groups_tr))
    n_splits = min(5, unique_train_domains)

    if n_splits < 2:
        raise SystemExit("Not enough training domains for cross-validation.")

    cv = StratifiedGroupKFold(
        n_splits=n_splits,
        shuffle=True,
        random_state=seed,
    )

    cv_splits = list(cv.split(X_tr, y_tr, groups_tr))

    for fold_train, fold_valid in cv_splits:
        if len(np.unique(y_tr[fold_train])) < 2:
            raise SystemExit("A cross-validation training fold has one class.")
        if len(np.unique(y_tr[fold_valid])) < 2:
            raise SystemExit("A cross-validation validation fold has one class.")

        fold_train_domains = set(groups_tr[fold_train])
        fold_valid_domains = set(groups_tr[fold_valid])

        if fold_train_domains.intersection(fold_valid_domains):
            raise SystemExit("Domain leakage detected inside cross-validation.")

    results = {}
    best_name = None
    best_cv = -1

    log(f"\n{n_splits}-FOLD GROUP-AWARE CROSS-VALIDATION")

    for name, model in candidates.items():
        scores = cross_val_score(
            model,
            X_tr,
            y_tr,
            cv=cv_splits,
            scoring="f1",
            n_jobs=1,
            error_score="raise",
        )

        mean_score = float(scores.mean())
        std_score = float(scores.std())

        results[name] = {
            "cv_f1_mean": round(mean_score, 4),
            "cv_f1_std": round(std_score, 4),
            "cv_f1_folds": [round(float(s), 4) for s in scores],
        }

        log(
            f"{name}: F1 = {mean_score:.4f} "
            f"(+/- {std_score:.4f})"
        )

        if mean_score > best_cv:
            best_name = name
            best_cv = mean_score

    # Evaluate both models on the untouched test set.
    log("\nTEST SET EVALUATION")

    for name, model in candidates.items():
        model.fit(X_tr, y_tr)
        predictions = model.predict(X_te)

        results[name]["test"] = metrics_for(y_te, predictions)

        test_metrics = results[name]["test"]

        log(f"\n{name}")
        log(f"Accuracy:  {test_metrics['accuracy']}")
        log(f"Precision: {test_metrics['precision']}")
        log(f"Recall:    {test_metrics['recall']}")
        log(f"F1-score:  {test_metrics['f1']}")
        log(f"Confusion matrix: {test_metrics['confusion_matrix']}")

    log(f"\nSelected model: {best_name}")

    # Refit selected model on all available data after final evaluation.
    final_model = candidates[best_name]
    final_model.fit(X, y)

    report = {
        "trained_at_utc": datetime.now(timezone.utc).isoformat(
            timespec="seconds"
        ),
        "dataset_file": data_path.name,
        "dataset_is_synthetic_demo": is_demo,
        "label_convention": "0=legitimate, 1=phishing",
        "source_labels_inverted": bool(invert_labels),
        **info,
        "total_records_used": int(len(df)),
        "train_size": int(len(tr)),
        "test_size": int(len(te)),
        "unique_registered_domains": int(len(set(groups))),
        "train_domains": int(len(train_domains)),
        "test_domains": int(len(test_domains)),
        "domain_overlap": 0,
        "class_counts_total": {
            "legitimate": int((y == 0).sum()),
            "phishing": int((y == 1).sum()),
        },
        "split": (
            f"GroupShuffleSplit by registered domain, "
            f"80/20, seed {seed}"
        ),
        "cross_validation": (
            f"StratifiedGroupKFold, {n_splits} folds, "
            "grouped by registered domain"
        ),
        "selected_model": best_name,
        "models": results,
        "features": FEATURE_NAMES,
        "confusion_matrix_labels": ["legitimate", "phishing"],
        "final_model_training": (
            "Selected model refitted on the complete dataset "
            "after holdout evaluation."
        ),
    }

    bundle = {
        "model": final_model,
        "feature_names": FEATURE_NAMES,
        "model_name": best_name,
        "trained_at": report["trained_at_utc"],
        "synthetic": is_demo,
    }

    # Write temporary files first so a failed save does not destroy
    # the existing model or metrics.
    model_temp = model_dir / "phishing_model.joblib.tmp"
    metrics_temp = model_dir / "metrics.json.tmp"

    joblib.dump(bundle, model_temp)

    metrics_temp.write_text(
        json.dumps(report, indent=2),
        encoding="utf-8",
    )

    # Replace the destination files only after both temporary files exist.
    os.replace(model_temp, model_dir / "phishing_model.joblib")
    os.replace(metrics_temp, model_dir / "metrics.json")

    log("\nTRAINING COMPLETE")
    log(f"Selected model: {best_name}")
    log(f"Saved model and metrics to: {model_dir}")

    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser()

    parser.add_argument("--data", default=None)
    parser.add_argument("--invert-labels", action="store_true")
    parser.add_argument("--seed", type=int, default=42)

    args = parser.parse_args()

    train(
        data_path=args.data,
        invert_labels=args.invert_labels,
        seed=args.seed,
    )
