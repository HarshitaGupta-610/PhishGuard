# From laptop to GitHub to a live website

## 1. Push to GitHub

```bash
unzip phishguard.zip && cd phishguard
git init -b main
git add .
git status                 # sanity check: there must be NO .env, *.db, node_modules/ or dist/ in this list
git commit -m "Initial commit: PhishGuard"
```
Create an **empty** repository on github.com (no README/licence), then:
```bash
git remote add origin https://github.com/<you>/phishguard.git
git push -u origin main
```
Or with the GitHub CLI: `gh repo create phishguard --private --source . --push`.

* Start **private** until you have reviewed the code. `.gitignore` already excludes `.env`, databases, `node_modules`, `dist` and caches.
* **Never commit real API keys.** If one is ever pushed by accident, revoke it at the provider and generate a new one: deleting the commit is not enough.
* `.github/workflows/ci.yml` runs the backend tests and the frontend build on every push; check the **Actions** tab turns green.
* Add a `LICENSE` file of your choice before making the repo public (none is included).

## 2. Before ANY public deployment (checklist)

| Do this | Why |
|---|---|
| Serve over **HTTPS only** | Sign-in passwords and the session cookie travel with every request; the platforms below provide HTTPS automatically. The cookie is marked `Secure` automatically over HTTPS. |
| Know that **anyone can register** | Every account is private, but each one can run investigations on **your** VirusTotal/Gemini quota. Optionally add `BASIC_AUTH_USER` / `BASIC_AUTH_PASSWORD` to put a shared password in front of the sign-in page and keep the site invite-only. |
| Keep a **backup** of the database | Accounts and every user's history live there. Existing data from before accounts is kept and assigned to the first account (or `LEGACY_DATA_OWNER`). |
| `SEED_ON_STARTUP=false` | Production should not contain demo data. |
| Put API keys in the host's **secret/environment** settings, never in files | Keys are only read server-side. |
| Use PostgreSQL, or a persistent disk for SQLite | Container filesystems are wiped on redeploy; SQLite there loses your history. |
| Keep **one** app instance | Investigations run as in-process background tasks; a platform that stops the container mid-run (free tiers that "sleep", deploys) will interrupt a running investigation. |

## 3. Option A: Render (simplest; `render.yaml` included)

1. Push to GitHub (step 1).
2. Render dashboard → **New → Blueprint** → select the repo. It creates the web service (built from the `Dockerfile`: React build + FastAPI in one container) and a PostgreSQL database, and wires `DATABASE_URL` automatically (PhishGuard converts Render's `postgres://` URL itself).
3. When prompted, fill in `BASIC_AUTH_USER`, `BASIC_AUTH_PASSWORD` and any of `VIRUSTOTAL_API_KEY`, `URLHAUS_API_KEY`, `GEMINI_API_KEY` (all optional).
4. Open the `https://<name>.onrender.com` URL, log in, then **Settings → Test connection** for each key.

Check Render's current free-tier terms: free web services sleep when idle, and free databases may expire. Use paid plans for anything you rely on.

## 4. Option B: any Docker host (Railway, Fly.io, Google Cloud Run, Azure, etc.)

The `Dockerfile` listens on `$PORT` (default 8000) and has a health check at `/api/health`. Set the same environment variables as above and attach a PostgreSQL database (`DATABASE_URL=postgresql://user:pass@host/db`).
Cloud Run note: use `--min-instances=1 --max-instances=1` and allow long requests (the live trace holds a connection open for ~10 s).

## 5. Option C: your own VPS with HTTPS

```bash
# on the server (Docker installed), after cloning your repo
cp .env.example .env && nano .env              # set BASIC_AUTH_*, keys, DATABASE_URL (or keep SQLite: the compose volume persists it)
docker compose up -d --build                    # app on :8000
# then Caddy for HTTPS: edit deploy/Caddyfile with your domain, DNS A record -> server IP
caddy run --config deploy/Caddyfile
```
If you use nginx instead of Caddy, add `proxy_buffering off;` for `/api/` so the live trace streams.

## 6. After deploying

* `GET /api/health` should return `{"status":"ok"}` (this path is intentionally not password-protected).
* Run an investigation from the UI and confirm the live trace appears step by step.
* VirusTotal's free API allows ~4 requests/minute; if lookups report "rate limited", lower **Settings → Reputation lookups per email**.
* Updating: `git push` → Render rebuilds automatically (or `docker compose up -d --build` on a VPS).
* Back up the database (Render Postgres backups, or copy the SQLite volume).

## 7. What has and has not been tested

Tested: backend tests (33), frontend production build, running the backend serving the built UI, password protection in a real browser including live streaming, and a from-scratch install from the ZIP.
**Not tested** (no Docker/Render/PostgreSQL in the build environment): building the Docker image, `docker-compose.yml`, `render.yaml`, the PostgreSQL code path, and the Caddy config. They follow standard patterns, but expect to fix small things on first deploy and tell me if something fails.
