
from pathlib import Path
import json
import pandas as pd
from urllib.parse import urlsplit

# Project paths
BASE_DIR = Path(__file__).resolve().parent
RAW_FILE = BASE_DIR / "raw" / "phiusiil_urls_raw.csv"
OUTPUT_DIR = BASE_DIR / "processed"

OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

OUTPUT_FILE = OUTPUT_DIR / "phiusiil_cleaned.csv"
REPORT_FILE = OUTPUT_DIR / "preprocessing_report.json"

print("Loading PhiUSIIL dataset...")

df = pd.read_csv(RAW_FILE)

# Validate required columns
required_columns = {"url", "label"}

if not required_columns.issubset(df.columns):
    raise ValueError("Dataset must contain url and label columns.")

initial_count = len(df)

# Clean whitespace and normalize labels
df["url"] = df["url"].astype("string").str.strip()
df["label"] = pd.to_numeric(df["label"], errors="coerce")

# Remove missing and empty values
df = df.dropna(subset=["url", "label"])
df = df[df["url"] != ""]

# Keep documented binary labels only
df = df[df["label"].isin([0, 1])]
df["label"] = df["label"].astype(int)

# Remove exact duplicate URL strings
df = df.drop_duplicates(subset=["url"]).reset_index(drop=True)

# Extract domains for leakage investigation.
# This parses URL text only; it does not resolve or contact domains.
def extract_domain(value):
    try:
        candidate = value if "://" in value else "//" + value
        host = urlsplit(candidate).hostname
        return host.lower().rstrip(".") if host else None
    except (ValueError, AttributeError):
        return None

df["domain"] = df["url"].map(extract_domain)

# Records without parseable hostnames are reported separately.
invalid_domain_count = int(df["domain"].isna().sum())

# Domain overlap across labels is important to investigate.
domain_label_counts = (
    df.dropna(subset=["domain"])
      .groupby("domain")["label"]
      .nunique()
)

domains_with_both_labels = int((domain_label_counts > 1).sum())

# Save cleaned URL and label data.
df[["url", "label", "domain"]].to_csv(OUTPUT_FILE, index=False)

report = {
    "dataset": "PhiUSIIL",
    "initial_records": int(initial_count),
    "cleaned_records": int(len(df)),
    "removed_records": int(initial_count - len(df)),
    "phishing_records_label_0": int((df["label"] == 0).sum()),
    "legitimate_records_label_1": int((df["label"] == 1).sum()),
    "invalid_domain_records": invalid_domain_count,
    "unique_domains": int(df["domain"].nunique()),
    "domains_with_both_labels": domains_with_both_labels,
    "url_length_max": int(df["url"].str.len().max()),
    "output_file": str(OUTPUT_FILE)
}

REPORT_FILE.write_text(
    json.dumps(report, indent=4),
    encoding="utf-8"
)

print("\nPREPROCESSING COMPLETE")
print(json.dumps(report, indent=4))
print("\nSaved:", OUTPUT_FILE)
print("Report:", REPORT_FILE)
