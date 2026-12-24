Independent test: 3,750 links from the Hannousse & Yahiouche benchmark; none of its websites were used for training. Source: `ml/model/metrics.json`.

| Model | Accuracy | Safe links wrongly flagged | Phishing caught | Precision | F1 |
|---|---|---|---|---|---|
| **Current: gradient boosting + letter patterns** | 86.1% | 13.3% | 85.5% | 86.5% | 86.0% |
| Previous: Random Forest | 50.0% | 99.4% | 99.7% | 49.9% | 66.5% |

Confusion matrices [[TN, FP], [FN, TP]]: current [[1632, 250], [271, 1597]], previous [[12, 1870], [6, 1862]].

The previous model's 99.62% was measured on its own dataset, where a one-line rule scores 99.73%. Benchmark results do not guarantee real-world performance. See *Known limitations* in the README.
