PhiUSIIL dataset, held-out test set of 46,583 URLs, no registered domain shared with training. Source: `ml/model/metrics.json`.

| Model | CV F1 | Accuracy | Precision | Recall | F1 | Confusion matrix [[TN,FP],[FN,TP]] |
|---|---|---|---|---|---|---|
| RandomForest (selected) | 0.9952 | 0.9962 | 0.9984 | 0.9925 | 0.9954 | [[27075, 31], [147, 19330]] |
| LogisticRegression | 0.9857 | 0.9819 | 0.9985 | 0.9583 | 0.978 | [[27078, 28], [813, 18664]] |

These are benchmark results and do not guarantee real-world performance. See *Known limitations* in the README.
