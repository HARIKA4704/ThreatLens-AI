"""
ThreatLens AI - PhiUSIIL dataset acquisition and inspection
Source: UCI Machine Learning Repository, dataset 967
License: Creative Commons Attribution 4.0 International (CC BY 4.0)

This script downloads the documented UCI dataset through ucimlrepo.
It does NOT visit, crawl, resolve, or request any URL contained in the dataset.
It writes only the raw URL and label columns into dataset/raw/.
"""

from pathlib import Path
import json
import sys

try:
    import pandas as pd
    from ucimlrepo import fetch_ucirepo
except ImportError as exc:
    print("Missing package:", exc)
    print("Install with: python -m pip install pandas ucimlrepo")
    sys.exit(1)

PROJECT_ROOT = Path(__file__).resolve().parent
RAW_DIR = PROJECT_ROOT / "dataset" / "raw"
RAW_DIR.mkdir(parents=True, exist_ok=True)

OUTPUT_CSV = RAW_DIR / "phiusiil_urls_raw.csv"
OUTPUT_REPORT = RAW_DIR / "phiusiil_acquisition_report.json"
OUTPUT_README = RAW_DIR / "SOURCE_AND_LICENSE.txt"

print("Downloading PhiUSIIL dataset metadata and data from UCI (dataset ID 967)...")
print("No URLs inside the dataset will be opened or contacted.")

dataset = fetch_ucirepo(id=967)

features = dataset.data.features
targets = dataset.data.targets

if features is None or targets is None:
    raise RuntimeError("UCI returned no feature or target data.")

if "URL" not in features.columns:
    raise ValueError(
        "Expected a raw 'URL' column. Available columns: "
        + ", ".join(map(str, features.columns))
    )

if "label" not in targets.columns:
    if targets.shape[1] == 1:
        targets = targets.rename(columns={targets.columns[0]: "label"})
    else:
        raise ValueError(
            "Could not identify the target label column. Available columns: "
            + ", ".join(map(str, targets.columns))
        )

raw = pd.DataFrame({
    "url": features["URL"].astype("string"),
    "label": pd.to_numeric(targets["label"], errors="coerce")
})

before = len(raw)
raw["url"] = raw["url"].str.strip()
raw = raw.dropna(subset=["url", "label"])
raw = raw[raw["url"] != ""]
raw = raw[raw["label"].isin([0, 1])]
after_basic_clean = len(raw)

# UCI label mapping: 1 = legitimate, 0 = phishing.
# Keep the source labels unchanged; document the mapping explicitly.
duplicate_rows = int(raw.duplicated(subset=["url"]).sum())
raw = raw.drop_duplicates(subset=["url"], keep="first").reset_index(drop=True)

raw["label"] = raw["label"].astype("int64")
raw.to_csv(OUTPUT_CSV, index=False, encoding="utf-8")

counts = raw["label"].value_counts().sort_index().to_dict()
report = {
    "dataset_name": "PhiUSIIL Phishing URL (Website)",
    "source": "UCI Machine Learning Repository",
    "uci_dataset_id": 967,
    "official_url": "https://archive.ics.uci.edu/dataset/967/phiusil-phishing-url-dataset",
    "citation": (
        "Prasad, A. & Chandra, S. (2024). PhiUSIIL Phishing URL (Website) "
        "[Dataset]. UCI Machine Learning Repository. "
        "https://doi.org/10.1016/j.cose.2023.103545"
    ),
    "license": "Creative Commons Attribution 4.0 International (CC BY 4.0)",
    "label_mapping": {"1": "legitimate", "0": "phishing"},
    "rows_returned_before_cleaning": int(before),
    "rows_after_basic_cleaning_before_deduplication": int(after_basic_clean),
    "duplicate_url_rows_removed": duplicate_rows,
    "rows_saved": int(len(raw)),
    "class_counts": {
        "0_phishing": int(counts.get(0, 0)),
        "1_legitimate": int(counts.get(1, 0))
    },
    "columns_saved": ["url", "label"],
    "note": (
        "Only URL strings and labels were saved. URLs were not opened, "
        "resolved, crawled, or contacted. Recompute lexical features "
        "using ThreatLens AI's own feature_extraction.py."
    )
}

OUTPUT_REPORT.write_text(json.dumps(report, indent=2), encoding="utf-8")
OUTPUT_README.write_text(
    "PhiUSIIL Phishing URL (Website)\n"
    "Source: UCI Machine Learning Repository, dataset ID 967\n"
    "Official page: https://archive.ics.uci.edu/dataset/967/phiusil-phishing-url-dataset\n"
    "Citation: Prasad, A. & Chandra, S. (2024). PhiUSIIL Phishing URL (Website) "
    "[Dataset]. UCI Machine Learning Repository. "
    "https://doi.org/10.1016/j.cose.2023.103545\n"
    "License: Creative Commons Attribution 4.0 International (CC BY 4.0).\n"
    "Label 1 = legitimate; label 0 = phishing.\n"
    "The raw URLs are data only. Do not open or crawl them during preprocessing.\n",
    encoding="utf-8"
)

print("\nACQUISITION COMPLETE")
print("CSV:", OUTPUT_CSV)
print("Report:", OUTPUT_REPORT)
print("Rows saved:", len(raw))
print("Phishing (label 0):", int(counts.get(0, 0)))
print("Legitimate (label 1):", int(counts.get(1, 0)))
print("Duplicate URL rows removed:", duplicate_rows)
print("\nReview the report before training. This script does not train or replace a model.")
