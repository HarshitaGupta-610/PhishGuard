<p align="center"><img src="frontend/public/logo.svg" width="96" alt="PhishGuard logo"></p>

# PhishGuard — Don't Just Detect. Investigate.

PhishGuard is an autonomous phishing-investigation agent. Instead of sending an email to an LLM and returning a label, a custom Python agent **plans**, **runs specialised tools**, **collects evidence**, **notices what is missing**, optionally **investigates further**, and produces an **explainable verdict**. The React UI streams the agent's real steps live.

* **Backend:** Python 3.10+, FastAPI, Pydantic, SQLAlchemy (SQLite by default, PostgreSQL-compatible)
* **ML / NLP:** scikit-learn (TF-IDF + Logistic Regression vs Naive Bayes), NLTK stemmer, pandas, NumPy
* **Reasoning:** rule-based expert checks, forward-chaining predicate logic, fuzzy logic, evidence-weighted scoring
* **Integrations:** VirusTotal, URLhaus, Gemini (all optional, all environment-configured)
* **Frontend:** React 19 + Vite, plain CSS design system, Recharts, Lucide icons

---

## 1. Quick start

Requirements: **Python 3.10+** and **Node.js 18+** (developed on Python 3.12 / Node 22).

```bash
# 1) configure (all keys optional)
cp .env.example .env

# 2) backend
cd backend
python -m venv .venv
source .venv/bin/activate            # Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -r requirements.txt
python -m scripts.train_model        # optional: a trained model is already included; this retrains it
uvicorn app.main:app --reload --port 8000

# 3) frontend (new terminal)
cd frontend
npm install
npm run dev                          # http://localhost:5173  (proxies /api to :8000)
```

**Single-process mode (no Vite dev server):** `cd frontend && npm install && npm run build`, then start the backend; FastAPI serves `frontend/dist` at **http://localhost:8000**. API docs: http://localhost:8000/docs.

`make setup / train / test / backend / frontend / build` wraps the same commands (Linux/macOS).

On first start the backend trains the model if the artifact is missing (or incompatible with your scikit-learn version). Open the site and **create an account** (a username and password); everything you investigate is saved to that account. Optionally set `SEED_ON_STARTUP=true` to fill an empty database with ~22 sample investigations produced by the real agent; they are assigned to the first account that registers.

**Upgrading an existing install:** start the new version against your current database. The new `users`/session tables and owner columns are added in place, no rows are deleted, and existing investigations, lookups and preferences are handed to the first account you register (or to `LEGACY_DATA_OWNER` if you set it).

### Docker (configuration provided, see "Verification status")
```bash
cp .env.example .env
docker compose up --build                       # http://localhost:8000
docker compose --profile postgres up --build    # with PostgreSQL (set DATABASE_URL in .env accordingly)
```

**Pushing to GitHub and deploying a website:** see [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) (GitHub steps, Render blueprint, Docker/VPS, security checklist).

## 2. API keys you may want to configure

| Variable | Used for | Without it |
|---|---|---|
| `VIRUSTOTAL_API_KEY` | URL + domain reputation, domain age (read-only lookups; URLs are **not** submitted for scanning) | Reputation shown as **unavailable** |
| `URLHAUS_API_KEY` | abuse.ch URLhaus lookups (a free Auth-Key is required by the API) | Shown as **unavailable** |
| `GEMINI_API_KEY` (+ `GEMINI_MODEL`) | Optional planning hints and plain-language explanation | Deterministic template explanation is used |

Put them in `.env` (never committed). Use **Settings → Test connection** to verify each one. No finding from these providers is ever invented: unavailable, rate-limited and errored lookups are recorded and displayed as such, and they lower the reported confidence.

## 3. How the agent works

```
email → Planner ─► parse_email → analyze_content / extract_urls / check_email_authentication / analyze_sender / analyze_attachments
                └► analyze_domain (sender, reply-to, return-path, each link host)
                └► check_url_reputation (most suspicious URLs first)
                └► calculate_risk ─► Review: ambiguous or missing data? ─► extra lookups ─► calculate_risk ─► generate_report
```

* `backend/app/agent/planner.py` – state machine choosing the next tools from the current state and listing what is missing; the **review** stage plans additional investigation (unchecked URLs, domain reputation) when the score is ambiguous (30–70) or confidence is low, and may ask Gemini for suggestions that are restricted to a tool whitelist.
* `tools.py` – `parse_email`, `analyze_content`, `extract_urls`, `analyze_domain`, `check_url_reputation`, `check_email_authentication`, `calculate_risk`, plus `analyze_sender`, `analyze_attachments`, `check_domain_reputation`. Each returns a `ToolResult` and adds `Evidence` (severity + score contribution).
* `orchestrator.py` – executes the plan, persists every step to the database as it happens (the UI reads them over Server-Sent Events), and survives individual tool failures.
* `report.py` – assembles the structured report; Gemini (if configured) writes the narrative **only from the evidence summary**, never the body text, and never decides the verdict.

**Scoring (explainable).** `final = 0.40·rules + 0.35·ML + 0.25·fuzzy` (re-normalised if a source is missing). *Rules* = saturating sum of evidence points including predicate-logic inferences (e.g. `urgent ∧ requests_credentials ∧ link_to_lookalike_domain ⇒ credential_harvest_attempt`). A malicious verdict from VirusTotal/URLhaus floors the score at 92. Thresholds (default 70 / 40) are adjustable in Settings. **Confidence is a heuristic** (agreement between scorers × data coverage × distance from thresholds), not a calibrated probability.

## 4. Machine learning — please read

* Pipeline: custom cleaning + Porter stemming → TF-IDF (1–2-grams) → Logistic Regression **or** Multinomial Naive Bayes, selected by group-aware cross-validation. Inference also returns the n-grams that pushed the score up.
* **Training data is mostly synthetic.** No public corpus is bundled. `app/ml/dataset.py` generates ~3,000 emails from hand-written phishing and legitimate templates (including hard negatives such as genuine security notices and subtle phishing). Evaluation uses a **group split by template**, so the test set contains templates never seen in training. Included metrics (see `app/ml/artifacts/metrics.json` and Settings): precision ≈ 0.81, recall ≈ 0.89, F1 ≈ 0.85, ROC-AUC ≈ 0.93. These are **optimistic for real-world mail**. For serious use, add real labelled CSVs (`text,label`) to `backend/data/external/` and retrain.
* The model is one signal among several; it can be wrong in both directions (e.g. it can over-score short messages that resemble its templates).

## 5. Project structure

```
backend/
  app/
    main.py config.py database.py models.py schemas.py seed.py auth.py security.py
    api/            auth.py investigations.py dashboard.py intel.py settings.py     # REST + SSE routes
    agent/          planner.py tools.py orchestrator.py state.py report.py lookup.py
    analyzers/      email_parser.py content.py domain.py auth.py sender.py
    reasoning/      predicates.py fuzzy.py scoring.py evidence.py
    ml/             dataset.py preprocess.py model.py artifacts/ (trained model + metrics)
    intel/          virustotal.py urlhaus.py gemini.py base.py (cache)
  scripts/          train_model.py make_samples.py
  data/samples/     fictional .eml samples        data/external/  your datasets
  tests/            parsers, analyzers, reasoning, ML, integrations (mocked), agent, API
frontend/           React app (src/pages, src/components, src/styles) + public/ logo & favicons
docs/API.md  Dockerfile  docker-compose.yml  .env.example  Makefile
```

## 6. Tests

```bash
cd backend && python -m pytest -q
```
Covers: accounts and sessions, sign-in required on every data route, two-user data isolation, persistence across logout and restart, migration of pre-accounts data, deployment helpers (database-URL normalisation, auth), email/HTML/attachment parsing, lookalike domains, SPF/DKIM/DMARC parsing, sender spoofing, predicate/fuzzy/scoring logic, ML training + inference, VirusTotal/URLhaus/Gemini response handling via mocked HTTP (including "unavailable", 404, 429 and network errors), the full agent workflow on all samples, SSE streaming, upload validation, filtering, exports, dashboard, graph, preferences and indicator lookup.

## 7. Safety model

* Links are **never opened or fetched** by PhishGuard; attachments are **never executed** (names, types and SHA-256 only). Reputation lookups are read-only queries to third parties (the URL/host is shared with VirusTotal/URLhaus; disable in Settings to stay offline).
* Uploads: `.eml`/`.txt` only, size-limited, parsed as data. Emails are stored in your local database.
* Gemini receives only a redacted evidence summary (titles, domains, scores), never the email body, and can be disabled in Settings.
* API keys live in server-side environment variables and are never returned by the API.
* **Accounts:** anyone can register. Passwords are hashed with scrypt (random salt per password); sessions are random tokens in an `HttpOnly` cookie and only their SHA-256 is stored. Every data endpoint requires sign-in and filters by the owner on the server, so another user's id returns 404. Failed sign-ins and sign-ups are rate-limited. Serve over HTTPS. `BASIC_AUTH_USER` / `BASIC_AUTH_PASSWORD` remain available as an optional extra password in front of the whole site.
* VirusTotal/URLhaus/Gemini keys are shared by all users of a deployment; they are never returned by the API.

## 8. Known limitations

* No live DNS/WHOIS: SPF/DKIM/DMARC are read from headers recorded by the receiving server (absent headers are reported as unavailable, not guessed); domain age is only known when VirusTotal supplies it.
* Registered-domain extraction uses a small built-in public-suffix list, not the full PSL.
* Attachments are not malware-scanned. `.msg` files are unsupported (export as `.eml`).
* English-centric lexicon and training data. Accounts have no password reset or email verification (no email is collected); a forgotten password cannot be recovered.
* Seeded sample investigations were produced offline (no intelligence keys), so they show reputation as unavailable.
