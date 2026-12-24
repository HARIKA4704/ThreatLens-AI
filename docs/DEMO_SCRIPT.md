# 5-minute demo script
1. **Intro (30s)** – "ThreatLens analyses links as text, never visits them, and explains its verdict."
2. **Register & log in (30s)** – mention hashed passwords, CSRF, rate limiting.
3. **Investigate a bad link (90s)** – `http://paypal.com.secure-login.xyz/verify?id=1`. Show ML probability vs heuristic score vs overall score, the indicator list and recommendations.
4. **Investigate a normal link (45s)** – `https://en.wikipedia.org/wiki/Phishing`. Point out the "low score ≠ guaranteed safe" wording.
5. **Edge cases (30s)** – submit `javascript:alert(1)` → rejected.
6. **Dashboard & history (45s)** – charts built from real rows; search/filter; export JSON; download PDF.
7. **Admin (30s)** – role management, activity log, 403 for normal users.
8. **Honest limitations (30s)** – 86.1% on an independent test, 13.3% false alarms. Then investigate `https://www.paypal.com/signin` (recognised as official) and `https://moodle.org/login/index.php` (flagged, "model and rules disagree"): login pages use the same words as phishing, so only known owners can be recognised.
