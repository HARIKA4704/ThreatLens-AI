"""Train the live model on home pages AND ordinary links, then test it on a separate benchmark.

Never overwrites the live model: results go to ml/model/candidate/. Compare first, then copy both files to ml/model/.

Data (see dataset/README.md): phishing and home pages from PhiUSIIL, ordinary links from Simple English Wikipedia,
and the Hannousse & Yahiouche benchmark for testing only. No URL is ever opened.

    python ml/train_link_model.py            train on everything, test on the benchmark, save the candidate
    python ml/train_link_model.py --holdout  only measure the method on unseen PhiUSIIL / Wikipedia websites
"""
import argparse
import gzip
import html
import json
import random
import re
import sys
import time
from collections import defaultdict
from concurrent.futures import ProcessPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.linear_model import SGDClassifier
from sklearn.metrics import confusion_matrix, roc_auc_score
from sklearn.model_selection import GroupShuffleSplit

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from ml.feature_extraction import feature_vector, is_ip, normalize_url, registered_domain  # noqa: E402
from ml.link_features import (LINK_FEATURES, TEXT_LENGTH, link_shape, link_text, link_vector,  # noqa: E402
                              phishing_probability, vectorizer)

RAW, PROCESSED = ROOT / "dataset" / "raw", ROOT / "dataset" / "processed"
PHIUSIIL = PROCESSED / "phiusiil_cleaned.csv"
WIKI_DUMP = RAW / "simplewiki_links" / "simplewiki-latest-externallinks.sql.gz"
WIKI_CSV = PROCESSED / "wikipedia_links.csv"
BENCHMARK = RAW / "hannousse_benchmark"
CANDIDATE = ROOT / "ml" / "model" / "candidate"
OLD = ROOT / "ml" / "model" / "backup" / "random_forest_model.joblib"  # the first model, kept for comparison
NAME = "Gradient boosting + letter patterns"
NGRAMS = (3, 4, 18)
SEED = 42
MAX_PER_SITE = 12
SHAPE_SHARE = {"home": 0.40, "path": 0.45, "query": 0.15}
NOT_ORDINARY = {"archive.org", "archive.is", "archive.today", "archive.ph", "webcitation.org", "wikipedia.org", "wikimedia.org",
                "wikidata.org", "toolforge.org", "wmflabs.org", "wiktionary.org", "wikibooks.org", "wikisource.org"}


def wikipedia_links():
    """Ordinary links: sites cited on two or more Wikipedia pages, at most 12 links per site."""
    if WIKI_CSV.exists():
        return pd.read_csv(WIKI_CSV)["url"].tolist()
    row = re.compile(rb"^\(\d+,(\d+),'((?:[^'\\]|\\.)*)','((?:[^'\\]|\\.)*)'\)")
    hosts, pages, links = {}, defaultdict(set), defaultdict(dict)
    with gzip.open(WIKI_DUMP, "rb") as fh:
        for line in fh:
            m = row.match(line)
            if not m:
                continue
            page, dom, path = m.groups()
            if dom not in hosts:  # stored reversed: 'https://org.example.www.'
                h = re.match(r"^(https?)://([^:/]+?)\.?(:\d+)?$", dom.decode("utf-8", "replace"))
                host = ".".join(reversed(h.group(2).split("."))) if h else ""
                good = "." in host and not host[0].isdigit() and not is_ip(host)
                hosts[dom] = (f"{h.group(1)}://{host}{h.group(3) or ''}", registered_domain(host)) if good else None
            if hosts[dom]:
                start, site = hosts[dom]
                pages[site].add(page)
                links[site][start + re.sub(r"\\(.)", r"\1", path.decode("utf-8", "replace"))] = None
    rng, keep = random.Random(SEED), []
    for site, urls in links.items():
        if site not in NOT_ORDINARY and len(pages[site]) >= 2:
            keep += [n for n, err in map(normalize_url, rng.sample(list(urls), min(len(urls), MAX_PER_SITE))) if not err]
    pd.DataFrame({"url": keep}).to_csv(WIKI_CSV, index=False)
    return keep


def _describe(raw):
    url, err = normalize_url(html.unescape(raw))
    if err:
        return None
    return url, registered_domain(urlsplit(url).hostname), link_shape(url), link_text(url), link_vector(url)


def table(pool, urls, labels, source):
    """One row per address; the same address with and without www/https counts once."""
    rows = [(*r, y, s) for r, y, s in zip(pool.map(_describe, urls, chunksize=2000), labels, source) if r]
    d = pd.DataFrame(rows, columns=["url", "site", "shape", "text", "x", "y", "source"])
    return d.drop_duplicates("text").reset_index(drop=True)


def fit(d):
    """Within home pages, paths and queries both classes weigh the same, so having a path is not evidence by itself."""
    w = d["shape"].map(SHAPE_SHARE).to_numpy() / d.groupby(["y", "shape"])["url"].transform("size").to_numpy()
    w = w * len(d) / w.sum()
    y = d["y"].to_numpy()
    model = HistGradientBoostingClassifier(learning_rate=0.06, max_iter=400, max_leaf_nodes=31, min_samples_leaf=100,
                                           l2_regularization=5, early_stopping=False, random_state=SEED)
    model.fit(np.array(d["x"].to_list(), dtype=np.float32), y, sample_weight=w)
    text = SGDClassifier(loss="log_loss", alpha=2e-6, max_iter=6, tol=None, random_state=SEED)
    text.fit(vectorizer(*NGRAMS).transform(d["text"].str.slice(0, TEXT_LENGTH)), y, sample_weight=w)
    return {"version": 2, "model": model, "text_model": text, "ngrams": NGRAMS, "feature_names": LINK_FEATURES,
            "model_name": NAME, "trained_at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "synthetic": False}


def score(y, p):
    y, p = np.asarray(y), np.asarray(p)
    tn, fp, fn, tp = (int(v) for v in confusion_matrix(y, p >= 0.5, labels=[0, 1]).ravel())
    out = {"safe_links": tn + fp, "phishing_links": fn + tp,
           "false_alarm_rate": round(fp / (tn + fp), 4) if tn + fp else None,
           "accuracy": round((tp + tn) / len(y), 4), "precision": round(tp / (tp + fp), 4) if tp + fp else 0.0,
           "recall": round(tp / (tp + fn), 4) if tp + fn else None, "confusion_matrix": [[tn, fp], [fn, tp]]}
    out["f1"] = round(2 * tp / (2 * tp + fp + fn), 4) if tp else 0.0
    if 0 < y.sum() < len(y):
        out["ranking_auc"] = round(float(roc_auc_score(y, p)), 4)
    return out


def old_scores(urls):
    return joblib.load(OLD)["model"].predict_proba([feature_vector(u) for u in urls])[:, 1]


def main(holdout=False):
    t0 = time.time()
    ph = pd.read_csv(PHIUSIIL)
    ph.columns = [c.lower() for c in ph.columns]
    wiki = wikipedia_links()
    print(f"wikipedia links {len(wiki)} ({time.time() - t0:.0f}s)")
    with ProcessPoolExecutor(6) as pool:
        # PhiUSIIL uses 1 = legitimate; ThreatLens uses 1 = phishing.
        d = table(pool, list(ph["url"]) + wiki, list(1 - ph["label"]) + [0] * len(wiki),
                  ["phiusiil"] * len(ph) + ["wikipedia"] * len(wiki))
        bench = {}
        for part in ("train", "test"):
            b = pd.read_parquet(BENCHMARK / f"{part}.parquet", columns=["url", "status"])
            bench[part] = table(pool, b["url"], (b["status"] == "phishing").astype(int), ["benchmark"] * len(b))
    bench_sites = set(bench["train"]["site"]) | set(bench["test"]["site"])
    d = d[~d["site"].isin(bench_sites)].sample(frac=1, random_state=SEED).reset_index(drop=True)
    print(f"training links {len(d)} on {d['site'].nunique()} websites ({time.time() - t0:.0f}s)")

    if holdout:
        tr, te = next(GroupShuffleSplit(1, test_size=0.2, random_state=SEED).split(d, groups=d["site"]))
        bundle, te = fit(d.iloc[tr]), d.iloc[te]
        p = phishing_probability(bundle, te["url"])
        for source, y in (("phiusiil", 0), ("wikipedia", 0), ("phiusiil", 1)):
            k = ((te["source"] == source) & (te["y"] == y)).to_numpy()
            print(f"unseen websites, {source}, {'phishing' if y else 'safe'}: {k.sum()} links, called phishing {np.mean(p[k] >= .5):.1%}")
        return None

    bundle = fit(d)
    exam = bench["test"]
    p = phishing_probability(bundle, exam["url"])
    result = {"new": score(exam["y"], p), "old": score(exam["y"], old_scores(exam["url"])) if OLD.exists() else None}
    result["new_by_shape"] = {s: score(exam["y"][exam["shape"] == s], p[(exam["shape"] == s).to_numpy()]) for s in SHAPE_SHARE}
    report = {
        "trained_at_utc": bundle["trained_at"], "selected_model": NAME, "label_convention": "0=legitimate, 1=phishing",
        "training_links": len(d), "training_websites": int(d["site"].nunique()),
        "training_counts": {f"{'phishing' if y else 'safe'}_{s}": int(n) for (y, s), n in d.groupby(["y", "source"]).size().items()},
        "features": LINK_FEATURES, "letter_groups": f"{NGRAMS[0]}-{NGRAMS[1]} characters",
        "test_set": "Hannousse & Yahiouche benchmark, test part; none of its websites were used for training",
        "test_links": len(exam), "test": result["new"], "old_model_same_test": result["old"], "test_by_shape": result["new_by_shape"],
        "note": "Settings were chosen on the benchmark's other part. Benchmark results do not guarantee real-world performance.",
    }
    CANDIDATE.mkdir(parents=True, exist_ok=True)
    joblib.dump(bundle, CANDIDATE / "phishing_model.joblib", compress=3)
    (CANDIDATE / "metrics.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    exam.assign(new=p).drop(columns=["x", "text"]).to_csv(PROCESSED / "exam_scores.csv", index=False)
    print(json.dumps(result, indent=1))
    print(f"saved to {CANDIDATE}, {(CANDIDATE / 'phishing_model.joblib').stat().st_size / 1e6:.1f} MB ({time.time() - t0:.0f}s)")
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--holdout", action="store_true")
    main(parser.parse_args().holdout)
