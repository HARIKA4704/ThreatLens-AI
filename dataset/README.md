# Dataset notes

## PhiUSIIL (phishing links and home pages for training)
- **Source:** PhiUSIIL Phishing URL (Website), UCI Machine Learning Repository, dataset 967: https://archive.ics.uci.edu/dataset/967/phiusil-phishing-url-dataset
- **Citation:** Prasad, A. & Chandra, S. (2024). PhiUSIIL Phishing URL (Website) [Dataset]. UCI Machine Learning Repository. https://doi.org/10.1016/j.cose.2023.103545
- **License:** Creative Commons Attribution 4.0 International (CC BY 4.0), https://creativecommons.org/licenses/by/4.0/
- **Changes made:** only the URL and label columns were used; duplicates were removed; labels were inverted (the source uses 1 = legitimate, ThreatLens uses 1 = phishing); features were recomputed from the URL text.
- The CSV files are **not** in this repository. Recreate them with `python download_phiusiil.py` and `python dataset/preprocess_dataset.py`.
- **Known bias:** every legitimate row is an `https://www.` home page without a path. This is why ordinary links from another source are added.

## Simple English Wikipedia links (ordinary links for training)
- **Source:** `simplewiki-latest-externallinks.sql.gz` (dump of 1 December 2026), https://dumps.wikimedia.org/simplewiki/
- **Terms:** https://dumps.wikimedia.org/legal.html
- **Selection:** sites cited on two or more pages, at most 12 links per site, no web archives or Wikimedia sites. The links are assumed to be safe and were never opened.
- Save the file in `dataset/raw/simplewiki_links/`.

## Hannousse & Yahiouche benchmark (testing only)
- **Source:** `train.parquet` and `test.parquet` from https://huggingface.co/datasets/pirocheto/phishing-url
- **Citation:** Hannousse, A. & Yahiouche, S. (2021). https://doi.org/10.1016/j.engappai.2021.104347
- **License:** CC BY 4.0
- **Use:** its websites are removed from the training data. `train.parquet` was used to choose settings, `test.parquet` for the final score.
- Save both files in `dataset/raw/hannousse_benchmark/`.

## Synthetic demo file

`demo_urls_SYNTHETIC.csv` is **machine-generated** by `make_demo_dataset.py` (columns `url`, `label`; 1 = phishing, 0 = legitimate).
It exists only so the pipeline and tests run offline. **It is not real data. Scores on it are not evidence of real-world accuracy.**

## Using another dataset with the first model
1. Download a documented labelled phishing-URL dataset yourself (e.g. the *PhiUSIIL Phishing URL* dataset on the UCI Machine Learning Repository, or PhishTank / OpenPhish feeds combined with a benign list such as the Tranco top sites).
2. **Read its page for the license and permitted use** and cite it in your report. I could not verify licence terms from this environment, so please confirm them.
3. Save as `dataset/urls.csv` with columns `url,label`. Check how labels are encoded in that dataset's documentation - if 1 means *legitimate* use `--invert-labels`.
4. `python ml/train_model.py --data dataset/urls.csv`. It saves to `ml/model/random_forest/`, not over the live model.

Cleaning done by the script: drop missing rows, unify label names, normalise/validate URLs, remove duplicates.
Split: 80/20 `GroupShuffleSplit` by registered domain, so one domain never appears in both train and test. Model selection uses 5-fold CV on the training part only; the test set is scored once.
