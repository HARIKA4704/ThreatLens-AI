# Dataset notes

## PhiUSIIL (used for the shipped model)
- **Source:** PhiUSIIL Phishing URL (Website), UCI Machine Learning Repository, dataset 967: https://archive.ics.uci.edu/dataset/967/phiusil-phishing-url-dataset
- **Citation:** Prasad, A. & Chandra, S. (2024). PhiUSIIL Phishing URL (Website) [Dataset]. UCI Machine Learning Repository. https://doi.org/10.1016/j.cose.2023.103545
- **License:** Creative Commons Attribution 4.0 International (CC BY 4.0), https://creativecommons.org/licenses/by/4.0/
- **Changes made:** only the URL and label columns were used; duplicates were removed; labels were inverted (the source uses 1 = legitimate, ThreatLens uses 1 = phishing); 20 features were recomputed from the URL text.
- The CSV files are **not** in this repository. Recreate them with `python download_phiusiil.py` and `python dataset/preprocess_dataset.py`.
- **Known bias:** every legitimate row is an `https://www.` home page without a path. See *Known limitations* in the main README.

## Synthetic demo file

`demo_urls_SYNTHETIC.csv` is **machine-generated** by `make_demo_dataset.py` (columns `url`, `label`; 1 = phishing, 0 = legitimate).
It exists only so the pipeline and tests run offline. **It is not real data. Scores on it are not evidence of real-world accuracy.**

## Using a real dataset
1. Download a documented labelled phishing-URL dataset yourself (e.g. the *PhiUSIIL Phishing URL* dataset on the UCI Machine Learning Repository, or PhishTank / OpenPhish feeds combined with a benign list such as the Tranco top sites).
2. **Read its page for the license and permitted use** and cite it in your report. I could not verify licence terms from this environment, so please confirm them.
3. Save as `dataset/urls.csv` with columns `url,label`. Check how labels are encoded in that dataset's documentation - if 1 means *legitimate* use `--invert-labels`.
4. `python ml/train_model.py` (automatically prefers `dataset/urls.csv`).

Cleaning done by the script: drop missing rows, unify label names, normalise/validate URLs, remove duplicates.
Split: 80/20 `GroupShuffleSplit` by registered domain, so one domain never appears in both train and test. Model selection uses 5-fold CV on the training part only; the test set is scored once.
