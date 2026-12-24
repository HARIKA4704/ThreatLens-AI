# ThreatLens AI

**AI-powered cyber threat intelligence and phishing investigation platform.**

ThreatLens AI analyses suspicious URLs **as text only**. It never opens, crawls or downloads the website. A machine learning model and a set of explainable rules each assess the link, and the result is a 0–100 risk score with reasons, recommended actions and a PDF report.

**Live site:** https://threatlens-ai-ylmd.onrender.com (free hosting: the first visit can take a minute)

> **Please read [Known limitations](#known-limitations).** On an independent test the model is right 86.1% of the time. It still flags some real login pages and misses some phishing.

## Features

- Registration, login and logout with hashed passwords and roles
- URL validation, and link features that never require opening the website
- Two combined models: gradient boosting on link structure and a linear model on letter patterns
- Recognition of official bank, payment and sign-in addresses, so real login pages are not reported as phishing
- Risk score: 50% model probability + 50% heuristic rules, shown separately and explained. For an official address the model is not counted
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

**Training:** 422,089 links on 229,985 websites: 94,005 phishing links and 133,544 home pages from PhiUSIIL, and 194,540 ordinary links cited by Simple English Wikipedia.

**Independent test:** 3,750 links from the Hannousse & Yahiouche benchmark. None of its websites were used for training. Settings were chosen on the benchmark's other part, and this part was scored once.

| Model | Accuracy | Safe links wrongly flagged | Phishing caught | Precision | F1 |
|---|---|---|---|---|---|
| **Current: gradient boosting + letter patterns** | 86.1% | 13.3% | 85.5% | 86.5% | 86.0% |
| Previous: Random Forest | 50.0% | 99.4% | 99.7% | 49.9% | 66.5% |

Labels: 0 = legitimate, 1 = phishing. Load only model files you trained yourself: joblib files can run code.

### Why the first model was replaced

It scored 99.62% on held-out PhiUSIIL data. But every legitimate address there is an `https://www.` home page, so the single rule "anything else is phishing" already scores 99.73%. The model had learned that shortcut and flagged almost every ordinary link.

The current model ignores `http`/`https`, a leading `www.` and a final slash, learns from ordinary links with paths, and gives home pages and deep links equal weight in both classes.

### Train it again

```powershell
python ml/train_link_model.py            # saves to ml/model/candidate/, never over the live model
python ml/train_link_model.py --holdout  # also measure it on unseen PhiUSIIL and Wikipedia websites
```

The data files are listed in [dataset/README.md](dataset/README.md). The previous Random Forest is in the Git history (commit `f3872c8`) and can be retrained with `python ml/train_model.py`.

### Known limitations

- **False alarms:** 13.3% of safe links are marked as phishing. Login pages of websites that are not on the official list are affected most, for example `https://moodle.org/login/index.php`.
- **Official list:** `intelligence/official_sites.py` covers well-known services, every `.bank.in`, `.bank` and `.gov` address, and nothing else. It must be updated by hand. Real websites can still be misused by scammers.
- **Missed phishing:** 14.5% of phishing links are not recognised by the model.
- The benchmark is from 2020 and half of it is phishing. Real traffic looks different, so real-world accuracy will differ.
- Wikipedia links are assumed to be safe; a few may not be.
- Only URL text is analysed, rules can be evaded, WHOIS is not implemented, and there is no email verification, password reset or self-service account deletion.

## Security

Salted scrypt password hashes · CSRF tokens · Secure, HttpOnly, SameSite cookies · session reset at login · ORM parameterised queries · autoescaping with a strict Content Security Policy · HSTS · per-visitor rate limits · other users' records return 404 · private pages are not cached or indexed · secrets only in environment variables · submitted URLs are never requested by the server.

## Attribution

Prasad, A. & Chandra, S. (2024). *PhiUSIIL Phishing URL (Website)* [Dataset]. UCI Machine Learning Repository. https://doi.org/10.1016/j.cose.2023.103545. Licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Changes are listed in [dataset/README.md](dataset/README.md).

Hannousse, A. & Yahiouche, S. (2021). *Web page phishing detection* [Dataset]. https://doi.org/10.1016/j.engappai.2021.104347. Licensed under CC BY 4.0. Used for choosing settings and testing only.

Simple English Wikipedia contributors. External links table, Wikimedia database dump of 1 December 2026. https://dumps.wikimedia.org/simplewiki/
