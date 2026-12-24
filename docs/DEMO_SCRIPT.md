# 5-minute demo script
1. **Intro (30s)** – "ThreatLens analyses links as text, never visits them, and explains its verdict."
2. **Register & log in (30s)** – mention hashed passwords, CSRF, rate limiting.
3. **Investigate a bad link (90s)** – `http://paypal.com.secure-login.xyz/verify?id=1`. Show ML probability vs heuristic score vs overall score, the indicator list and recommendations.
4. **Investigate a normal link (45s)** – `https://www.python.org` (no slash at the end). Point out the "low score ≠ guaranteed safe" wording.
5. **Edge cases (30s)** – submit `javascript:alert(1)` → rejected.
6. **Dashboard & history (45s)** – charts built from real rows; search/filter; export JSON; download PDF.
7. **Admin (30s)** – role management, activity log, 403 for normal users.
8. **Honest limitations (30s)** – trained on PhiUSIIL, 99.62% on its test set. Then investigate `https://en.wikipedia.org/wiki/Phishing` and show the "model and rules disagree" notice: the dataset has no legitimate links with paths.
