# Placement interview Q&A
**Q: Why does the app never visit the URL?** Opening malicious sites risks malware, tracking and SSRF. Lexical analysis is safe; external reputation is opt-in via a configured provider.
**Q: How do you prevent data leakage?** Features are stateless functions of the URL (no fitted preprocessing leaks); duplicates removed; split grouped by registered domain; model selection by CV on training data only; test set scored once.
**Q: Why compare Random Forest and Logistic Regression?** RF captures non-linear feature interactions; LR is a simple, scaled baseline. Selection by 5-fold CV F1.
**Q: Why F1 and not just accuracy?** Classes can be imbalanced; precision/recall trade-offs matter (false alarms vs missed phishing).
**Q: What does the model probability mean?** An uncalibrated estimate from the model, not a guarantee. The overall score blends it 50/50 with rule-based indicators, and both are shown.
**Q: Your test accuracy is 99.62% – is that good?** It is a benchmark result, not real-world accuracy. In PhiUSIIL every legitimate URL is an `https://www.` home page with no path, so the model partly learned "has a path" = phishing and flags many ordinary links. The test set shares that pattern, so the score cannot reveal it. The fix is to retrain with legitimate URLs that have paths.
**Q: How is the app secured?** Password hashing, CSRF, parameterised ORM queries, output escaping + CSP, role checks, rate limiting, env-based secrets, safe error pages.
**Q: How would you improve it?** Legitimate URLs with paths in the training data + calibration, WHOIS/domain-age, sandboxed page analysis, MFA, Redis rate limiting, Docker deployment.
**Q: What is SSRF and how did you avoid it?** Making the server fetch attacker-chosen URLs. We never fetch the URL; DNS lookup is opt-in and flags non-public addresses.
