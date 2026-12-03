# SecureHire – Fake Job & Internship Offer Detection System

SecureHire checks a job or internship offer **before a student applies**. It is designed to identify fake job postings, fraudulent internship offers and suspicious recruitment links, to help colleges, students, the placement cell and internship coordinators.

It generates a **scam risk score (0–100)**, lists the **suspicious details** behind the score, and keeps a **history of verified and suspicious offers**.

## How it works

1. **Rule engine** (`rules.py`) – scans the offer text and recruiter email for known scam red flags: fee/deposit requests, asking to send money, no-interview promises, false urgency, WhatsApp/Telegram recruitment, unrealistic earnings, requests for Aadhaar/PAN/bank details, free email domains, and email/company mismatch.
2. **Link analyzer** (`link_check.py`) – inspects the recruitment URL (without opening it): URL shorteners, no HTTPS, suspicious endings (.xyz, .top…), IP addresses, `@` in URL, lookalike brand domains (e.g. `tcs-jobs.xyz`), many hyphens/subdomains, phishing words.
3. **Scoring engine** (`scoring.py`) – `Final score = 0.6 × Rule score + 0.4 × Link score`. If no link is given, the rule score is used alone. If either score alone is 60 or more, the final score is raised to at least 71 (High Risk).
4. **Database** (`db.py`) – every check is saved in SQLite with its status.

| Score | Label | Status |
|---|---|---|
| 0–30 | Safe | Verified |
| 31–70 | Suspicious | Suspicious |
| 71–100 | High Risk | Suspicious |

## Tech stack
Python 3, Flask, SQLite, HTML/CSS/JavaScript. No paid services.

## Run locally
```bash
python -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt
python app.py
```
Open http://127.0.0.1:5000

## Tests
```bash
pip install pytest
python -m pytest
```

## API
- `POST /api/check` – JSON `{company, email, url, text}` → `{score, label, status, flags, breakdown}`
- `GET /api/history?status=Verified|Suspicious`

## Security
- Parameterised SQL queries (no SQL injection)
- Results rendered with `textContent` (no XSS)
- Links are analysed as text, never opened

## Deploy free (Render)
Build: `pip install -r requirements.txt` · Start: `gunicorn app:app`
