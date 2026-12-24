# Placement interview Q&A
**Q: Why does the app never visit the URL?** Opening malicious sites risks malware, tracking and SSRF. Lexical analysis is safe; external reputation is opt-in via a configured provider.
**Q: How do you prevent data leakage?** Duplicates are removed, and every website in the test benchmark is removed from the training data. Settings were chosen on one part of the benchmark and the final score comes from the other part, scored once.
**Q: Why two models?** Gradient boosting reads the link's structure (lengths, subdomains, keywords); a linear model reads groups of 3-4 letters. Averaging them was better than either alone on the development links (ranking score 0.92 against 0.88 and 0.90).
**Q: Why F1 and not just accuracy?** Classes can be imbalanced; precision/recall trade-offs matter (false alarms vs missed phishing).
**Q: What does the model probability mean?** An uncalibrated estimate from the model, not a guarantee. The overall score blends it 50/50 with rule-based indicators, and both are shown.
**Q: Your first model had 99.62%. Why use one with 86.1%?** The 99.62% was a shortcut: every safe URL in PhiUSIIL is an `https://www.` home page, and the rule "anything else is phishing" scores 99.73% there. On an independent benchmark that model was right 50.0% of the time and flagged 99.4% of safe links. The new one is right 86.1% of the time and flags 13.3%.
**Q: How is the app secured?** Password hashing, CSRF, parameterised ORM queries, output escaping + CSP, role checks, rate limiting, env-based secrets, safe error pages.
**Q: How would you improve it?** Recognise the official domains of well-known banks and login pages, add newer phishing data, calibrate the probability, WHOIS/domain age, sandboxed page analysis, MFA, Redis rate limiting.
**Q: What is SSRF and how did you avoid it?** Making the server fetch attacker-chosen URLs. We never fetch the URL; DNS lookup is opt-in and flags non-public addresses.
