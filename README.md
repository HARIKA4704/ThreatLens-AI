# ThreatLens AI

**AI-powered cyber threat intelligence and phishing investigation platform.**

ThreatLens AI analyses suspicious URLs **as text only**. It never opens, crawls or downloads the website. A machine learning model and a set of explainable rules each assess the link, and the result is a 0–100 risk score with reasons, recommended actions and a PDF report.

> **Please read [Known limitations](#known-limitations).** The model scores 99.62% on its benchmark, but it often marks ordinary links as phishing.

## Features

- Registration, login and logout with hashed passwords and roles
- URL validation and 20 lexical features
- Random Forest detection, compared with Logistic Regression by cross-validation
- Risk score: 50% model probability + 50% heuristic rules, shown separately and explained
- Private investigation history with search, filters, delete, JSON export and PDF reports
- Dashboard statistics and charts, and an admin panel
- Optional DNS and VirusTotal lookups, off by default

## Run it on Windows

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt
python app.py
```

Open http://127.0.0.1:5000. Settings are optional locally; to change them, copy `.env.example` to `.env`.

| Command | Purpose |
|---|---|
| `python -m pytest` | Run all tests |
| `flask --app app create-admin` | Create an administrator |
| `flask --app app init-db` | Create missing tables (safe to repeat) |

## Structure

```
app.py config.py extensions.py proxy.py    application factory, settings, trusted proxy
auth/ main/ investigation/ admin/          routes
ml/                                        features, prediction, training, trained model
intelligence/ reports/ database/           lookups, PDF, tables and queries
templates/ static/                         pages, styles, scripts
tests/ docs/ dataset/                      tests, project documents, dataset notes
render.yaml gunicorn.conf.py               production deployment
```

## Deploy (Render + Neon, both free)

```
Visitor ──HTTPS──> Render web service (Gunicorn + Flask + model) ──TLS──> Neon PostgreSQL
```

Render's free disk is erased at every restart, so accounts and investigations live in an external PostgreSQL database. Render's own free PostgreSQL expires 30 days after creation; Neon's free plan has no time limit.

1. **Database:** at [neon.com](https://neon.com) create a free project in **Singapore** and copy its connection string.
2. **Website:** at [render.com](https://render.com) choose **New > Blueprint**, connect this repository and enter `DATABASE_URL` when asked. `SECRET_KEY` is generated for you.
3. Wait for **Live**, then open `https://<your-service>.onrender.com/health`. It should show `"model": "loaded"`.
4. **Admin account:** Render's free plan has no shell, so create it from your PC:

```powershell
$env:DATABASE_URL = "your Neon connection string"
flask --app app create-admin
Remove-Item Env:DATABASE_URL
```

### Environment variables

| Name | Required in production | Purpose |
|---|---|---|
| `SECRET_KEY` | Yes | Signs sessions. At least 32 random characters. |
| `DATABASE_URL` | Yes | PostgreSQL connection string. SQLite is refused in production. |
| `CONTACT_EMAIL` | Recommended | Public contact on the privacy and terms pages. |
| `GOOGLE_SITE_VERIFICATION` | No | Google Search Console code. |
| `SITE_URL` | Custom domain only | Public address for canonical links and the sitemap. |
| `RATELIMIT_STORAGE_URI` | No | Redis-compatible store. Default: memory. |
| `VT_API_KEY`, `ENABLE_DNS_LOOKUP` | No | Optional lookups. |
| `APP_ENV=production` | Not on Render | Turns on production mode on other hosts. |

### Google Search

1. In [Search Console](https://search.google.com/search-console) add a **URL prefix** property with your site address.
2. Choose **HTML tag**, copy only the `content` value into `GOOGLE_SITE_VERIFICATION` on Render, wait for the redeploy, then click **Verify**.
3. Under **Sitemaps** submit `sitemap.xml`.
4. Paste the homepage address into **URL inspection** and click **Request indexing**. Repeat for `/about`.
5. Check progress under **Indexing > Pages**.

Google decides whether and when to index a page. Indexing and ranking are never guaranteed.

### Free plan limits

- The site sleeps after 15 minutes without visitors, and the next visit takes about a minute.
- **While asleep, Render answers `/robots.txt` with "disallow all"**, which can delay or prevent Google indexing. An always-on paid plan avoids this.
- 512 MB memory and a small shared CPU; one process only.
- In-memory rate limits reset when the site restarts.
- Neon free: 1 GB storage and 100 compute hours a month.

## Model and dataset

PhiUSIIL Phishing URL Dataset: 235,152 records, 197,709 registered domains, 188,569 training and 46,583 test records, with no registered domain in both sets.

| Model | CV F1 | Accuracy | Precision | Recall | F1 |
|---|---|---|---|---|---|
| **Random Forest** (selected) | 99.52% | 99.62% | 99.84% | 99.25% | 99.54% |
| Logistic Regression | 98.57% | 98.19% | 99.85% | 95.83% | 97.80% |

Labels: 0 = legitimate, 1 = phishing. Load only model files you trained yourself: joblib files can run code.

### Known limitations

**The benchmark does not predict real-world accuracy.** Every legitimate URL in PhiUSIIL is an `https://www.` home page with no path, so the model partly learned that a path means phishing. We took 1,500 legitimate addresses from the dataset and changed only their form:

| Legitimate address | Marked as phishing |
|---|---|
| Exactly as in the dataset | 0.0% |
| With a slash at the end | 100.0% |
| With `/about` added | 100.0% |
| Without `www.` | 91.1% |

For example, `https://github.com/python/cpython` is predicted as phishing. The site shows a notice when the model and the rules disagree. A real fix needs retraining with legitimate URLs that have paths.

Also: only URL text is analysed, rules can be evaded, WHOIS is not implemented, and there is no email verification, password reset or self-service account deletion.

## Security

Salted scrypt password hashes · CSRF tokens · Secure, HttpOnly, SameSite cookies · session reset at login · ORM parameterised queries · autoescaping with a strict Content Security Policy · HSTS · per-visitor rate limits · other users' records return 404 · private pages are not cached or indexed · secrets only in environment variables · submitted URLs are never requested by the server.

## Attribution

Prasad, A. & Chandra, S. (2024). *PhiUSIIL Phishing URL (Website)* [Dataset]. UCI Machine Learning Repository. https://doi.org/10.1016/j.cose.2023.103545. Licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Changes are listed in [dataset/README.md](dataset/README.md).
