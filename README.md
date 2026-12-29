# PhishGuard — Hybrid Phishing Link Detection & TLS Security Analyzer

**Live Application:** [https://phishguard-akshay.onrender.com/](https://phishguard-akshay.onrender.com/)  
**GitHub Repository:** [Akshay-M-Gupta/PhishGuard](https://github.com/Akshay-M-Gupta/PhishGuard-Smart-phishing-link-detection-and-risk-awareness.)  
**Development Level:** Research-Based Functional MVP  
**Developer:** Akshay Gupta

---

## Project Objectives
PhishGuard is a hybrid machine learning and rule-based cybersecurity analysis platform built with Django and scikit-learn. It evaluates URLs across lexical/lookalike ML signals, transport encryption (HTTP vs. HTTPS), live TLS certificate validation, domain registration (RDAP), and optional threat intelligence—while enforcing strict SSRF protection and never executing untrusted remote pages.

---

## Working Features
- **Try Live Demo (No Registration):** Instant URL scanner with controlled test fixtures (`http://http.badssl.com/`, `https://expired.badssl.com/`, `https://self-signed.badssl.com/`, `https://wrong.host.badssl.com/`, `https://example.org`, and lookalike URLs), isolated session scan history, search/filter, and **Reset Demo**.
- **Hybrid Security Dashboard:** Displays separate sections for **Overall Security Verdict**, **ML Phishing Probability**, **Connection Security (HTTP vs. HTTPS)**, **SSL/TLS Certificate Status**, **Domain Reputation & RDAP**, **Threat Intelligence**, **Detected Indicators**, **Explainable AI ML Contributions**, **Recommended Actions**, and **Checks That Could Not Be Completed**.
- **Transport & Certificate Safety:** Explicitly flags insecure `http://` links (such as `http://http.badssl.com/`) with a prominent warning even when ML URL-text probability is low, without fabricating a 100% phishing score. Detects expired, self-signed, and hostname-mismatched certificates.
- **Application Security:** Blocks private/loopback/link-local/cloud-metadata IPs (`127.0.0.0/8`, `10.0.0.0/8`, `169.254.169.254`, `::1`, `localhost`, etc.), pins resolved public IPs to prevent DNS rebinding, performs TLS handshakes only (never downloads untrusted HTML/JS), enforces rate limits, and renders all analyzed URLs as **non-clickable text**.
- **Downloadable Reports & API:** Per-scan **PDF** report (`/scan/<id>/report.pdf`), session history **CSV** (`/history/export.csv`), Dataset Explorer (`/dataset/`), Model Comparison & API Docs (`/methodology/`, `/api/v1/analyze`, `/api/v1/models`, `/health/`).

---

## Dataset Source, License & Preprocessing
- **Dataset:** PhiUSIIL Phishing URL (Website) Dataset — [UCI Machine Learning Repository #967](https://archive.ics.uci.edu/dataset/967/phiusil-phishing-url-dataset) (`doi:10.1016/j.cose.2023.103545`)
- **License:** `CC BY 4.0`
- **Record Counts:** `235,795` original → `2,000` curated domain-unique URLs (`1,000` phishing / `1,000` legitimate; `1,200` train / `400` validation / `400` test).
- **Leakage Prevention & Bias Mitigation:** Deduplicated to **1 URL per normalized domain** so zero domain overlap exists across splits. Excluded live-scraped HTML features and excluded `is_https` from ML training features so transport protocol is evaluated independently without distorting HTTP test sites.

---

## Verified Model Evaluation (`docs/evaluation.json`)
| Model | Val F1 | Test ROC-AUC | Accuracy | Precision | Recall | F1 | Brier |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| Majority baseline | 0.673 | 0.500 | 0.455 | 0.455 | 1.000 | 0.625 | 0.5450 |
| Logistic regression | 0.722 | 0.832 | 0.812 | 0.836 | 0.731 | 0.780 | 0.1429 |
| **Random forest** *(Selected)* | **0.724** | **0.844** | **0.818** | **0.856** | **0.720** | **0.782** | **0.1416** |
| Gradient boosting | 0.714 | 0.851 | 0.807 | 0.843 | 0.709 | 0.770 | 0.1388 |

*Test Confusion Matrix (Selected Model):* `TN=196, FP=22, FN=51, TP=131`. *(Excluded `www.` prefix, bare `/` path, and `is_https` crawling artifacts from ML features so transport security is judged separately without penalizing plain URLs.)*

---

## Local Setup & Testing
```bash
pip install -r requirements.txt
python manage.py migrate
python manage.py test -v 2
python manage.py collectstatic --noinput
python launcher.py --smoke-test
```
**Environment Variables:** `DJANGO_DEBUG` (`0` in production), `DJANGO_SECRET_KEY`, `DJANGO_ALLOWED_HOSTS`, `GOOGLE_SAFE_BROWSING_API_KEY` *(optional; if omitted, Safe Browsing is honestly reported as unavailable)*.

---

## Live Screenshots
![PhishGuard URL Scanner](docs/screenshots/01-home.png)
![PhishGuard HTTP Security Warning Result](docs/screenshots/02-scanner-result.png)
![PhishGuard Dataset Explorer Mobile](docs/screenshots/03-dataset-mobile.png)

---

## Limitations
- Never certifies a site as completely safe.
- Offline ML model does not inspect page DOM/JavaScript (by design, to avoid visiting active phishing hosts).
- External RDAP or Google Safe Browsing checks depend on network availability and optional API credentials.
