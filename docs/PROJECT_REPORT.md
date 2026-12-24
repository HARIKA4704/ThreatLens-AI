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
Link features + letter patterns → gradient boosting and a linear model, averaged → independent test → risk score = 0.5×P(phishing)×100 + 0.5×heuristic.
## 9. Results (ACTUAL, independent benchmark)
Training: 422,089 links on 229,985 websites. Test: 3,750 links from another source; no shared websites.

| Model | Accuracy | Safe links wrongly flagged | Phishing caught | Precision | F1 |
|---|---|---|---|---|---|
| **Current: gradient boosting + letter patterns** | 86.1% | 13.3% | 85.5% | 86.5% | 86.0% |
| Previous: Random Forest | 50.0% | 99.4% | 99.7% | 49.9% | 66.5% |

The first model scored 99.62% on its own dataset because every safe URL there is an `https://www.` home page. These are benchmark results and do not guarantee real-world performance.

Testing: `python -m pytest`. [Record your own run here.]
## 10. Conclusion / 11. Future scope
Pipeline, UI, security controls and tests work end to end. Replacing the first model showed that a high benchmark score can come from a shortcut in the data. Future: newer phishing data, automatic updates of the official-site list, WHOIS, MFA, sandboxing.
## References
[Add the dataset citation and papers you actually read.]
