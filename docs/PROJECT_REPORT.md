# ThreatLens AI – Project Report (draft skeleton)
Fill the bracketed parts yourself; sections marked ACTUAL come from real runs.

## Abstract
ThreatLens AI is a Flask web application that investigates suspicious URLs without visiting them, using lexical features, a scikit-learn classifier and explainable indicators to produce a 0–100 risk score and PDF report. [Add your final real-dataset result here.]
## 1. Introduction / 2. Problem statement
Phishing causes credential theft; users need explainable, safe URL triage.
## 3. Literature survey (outline – you must research and cite real papers)
Lexical URL features for phishing detection · tree ensembles vs linear models · explainability in security tools · public datasets (PhishTank, OpenPhish, UCI PhiUSIIL). [References to be added by you.]
## 4. Existing system / 5. Proposed system
Blocklists miss new URLs and give no explanation; proposed: ML + indicators + explanation + reporting.
## 6. Architecture – see docs/DIAGRAMS.md. 7. Modules – auth, investigation, ML, scoring, intelligence, dashboard, history, PDF, admin.
## 8. Methodology / algorithms
Feature extraction (20 features) → Random Forest and Logistic Regression → CV selection → risk score = 0.5×P(phishing)×100 + 0.5×heuristic.
## 9. Results (ACTUAL, PhiUSIIL dataset)
235,152 records after cleaning, 197,709 registered domains; train 188,569, test 46,583; domain overlap 0; selected RandomForest.

| Model | CV F1 | Accuracy | Precision | Recall | F1 | Confusion matrix [[TN,FP],[FN,TP]] |
|---|---|---|---|---|---|---|
| RandomForest (selected) | 0.9952 | 0.9962 | 0.9984 | 0.9925 | 0.9954 | [[27075, 31], [147, 19330]] |
| LogisticRegression | 0.9857 | 0.9819 | 0.9985 | 0.9583 | 0.978 | [[27078, 28], [813, 18664]] |

These are benchmark results. All legitimate rows in the dataset are `https://www.` home pages without a path, so the model over-predicts phishing on ordinary links (see *Known limitations* in the README).

Testing: `python -m pytest`. [Record your own run here.]
## 10. Conclusion / 11. Future scope
Pipeline, UI, security controls and tests work end to end; the model scores well on its benchmark but needs legitimate training URLs with paths before its verdicts are reliable on ordinary links. Future: broader training data, WHOIS, MFA, sandboxing.
## References
[Add the dataset citation and papers you actually read.]
