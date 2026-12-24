
from pathlib import Path
import pandas as pd

BASE_DIR = Path(__file__).resolve().parent
INPUT_FILE = BASE_DIR / "processed" / "phiusiil_cleaned.csv"

print("Loading cleaned dataset...")
df = pd.read_csv(INPUT_FILE)

# Count labels for each hostname
domain_summary = (
    df.groupby("domain")
    .agg(
        total_urls=("url", "count"),
        unique_labels=("label", "nunique"),
        phishing_urls=("label", lambda x: (x == 0).sum()),
        legitimate_urls=("label", lambda x: (x == 1).sum())
    )
    .reset_index()
)

# Domains appearing with both labels
mixed_domains = domain_summary[
    domain_summary["unique_labels"] > 1
].sort_values("total_urls", ascending=False)

print("\nDATASET SUMMARY")
print("Total URLs:", len(df))
print("Unique domains:", df["domain"].nunique())
print("Mixed-label domains:", len(mixed_domains))

print("\nMIXED-LABEL DOMAIN DETAILS")
if mixed_domains.empty:
    print("No mixed-label domains found.")
else:
    print(mixed_domains.to_string(index=False))

    print("\nSAMPLE URLS FROM MIXED-LABEL DOMAINS")
    sample_domains = mixed_domains["domain"].head(10)

    for domain in sample_domains:
        print(f"\nDomain: {domain}")
        sample = df[df["domain"] == domain][["url", "label"]].head(6)
        print(sample.to_string(index=False))

# Save the detailed report
output_file = BASE_DIR / "processed" / "domain_leakage_report.csv"
mixed_domains.to_csv(output_file, index=False)

print("\nReport saved:", output_file)
