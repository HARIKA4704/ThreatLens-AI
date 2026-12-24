
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import numpy as np
from urllib.parse import urlsplit

from sklearn.model_selection import GroupShuffleSplit, StratifiedGroupKFold

from ml.train_model import PHIUSIIL, load_dataset
from ml.feature_extraction import FEATURE_NAMES, feature_vector, registered_domain

print("Loading complete dataset...")
df, info = load_dataset(PHIUSIIL, invert=True)

print("Records:", len(df))
print("Cleaning:", info)

print("\nExtracting all URL features...")
X = np.asarray(
    [feature_vector(url) for url in df["url"]],
    dtype=float
)

y = df["y"].to_numpy()

print("Feature matrix:", X.shape)
print("All values finite:", bool(np.isfinite(X).all()))
print("Feature count:", len(FEATURE_NAMES))

if not np.isfinite(X).all():
    raise SystemExit("ERROR: Invalid feature values found.")

print("\nChecking registered domains...")
groups = df["url"].map(
    lambda url: registered_domain(
        (urlsplit(url).hostname or "").lower()
    )
).to_numpy()

print("Unique domains:", len(set(groups)))

splitter = GroupShuffleSplit(
    n_splits=1,
    test_size=0.20,
    random_state=42
)

train_idx, test_idx = next(splitter.split(X, y, groups))

train_groups = set(groups[train_idx])
test_groups = set(groups[test_idx])

overlap = train_groups.intersection(test_groups)

print("\nTRAIN/TEST VALIDATION")
print("Training records:", len(train_idx))
print("Testing records:", len(test_idx))
print("Domain overlap:", len(overlap))

if overlap:
    raise SystemExit("ERROR: Domain leakage detected.")

print("\nChecking grouped cross-validation...")
cv = StratifiedGroupKFold(
    n_splits=5,
    shuffle=True,
    random_state=42
)

for fold, (tr, val) in enumerate(
    cv.split(X[train_idx], y[train_idx], groups[train_idx]),
    start=1
):
    fold_train_domains = set(groups[train_idx][tr])
    fold_valid_domains = set(groups[train_idx][val])

    fold_overlap = fold_train_domains.intersection(fold_valid_domains)

    print(
        f"Fold {fold}: "
        f"train={len(tr)}, "
        f"validation={len(val)}, "
        f"domain overlap={len(fold_overlap)}"
    )

    if fold_overlap:
        raise SystemExit("ERROR: Cross-validation domain leakage.")

print("\nALL VALIDATION CHECKS PASSED.")
print("No model was trained or overwritten.")
