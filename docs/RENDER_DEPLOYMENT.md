# Render Free Deployment Guide (Fictional Judge Demo Only)

This guide explains how to deploy the **isolated judge demonstration version** of the Digital Crime Evidence Protection Locker System on **Render's Free Web Service plan** from the public GitHub repository (`https://github.com/bhavyabhavi1124-del/digital-crime-evidence-locker`).

> **Important Scope Notice:** This configuration deploys **synthetic fictional demonstration data only** on Render's **ephemeral filesystem**. Changes made during a live demo session (new cases, uploads, custody transfers, user edits) **are not persisted** across Render service restarts or idle spin-downs; each fresh container startup deterministically re-initializes and verifies the fictional dataset.

---

## 1. Render Service Configuration (`render.yaml`)

The repository includes [`render.yaml`](../render.yaml) (Render Blueprint) and [`render_start.py`](../render_start.py):

| Setting | Value |
| :--- | :--- |
| **Runtime** | Python (`3.12.1`) |
| **Plan** | Free (`plan: free`) — single application instance |
| **Build Command** | `pip install -r requirements.txt` |
| **Start Command** | `python render_start.py` |
| **Health Check Path** | `/health` (returns HTTP `200` JSON `{"status": "ok"}`) |
| **WSGI Server** | Waitress bound to `0.0.0.0:$PORT` (`DEBUG=False`) |

---

## 2. Environment Variables Required on Render

Never commit `.env`, `SECRET_KEY`, or demo passwords to the public GitHub repository. Configure these environment variables in **Render Dashboard -> Service -> Environment** (or via Blueprint prompt):

| Variable | Required | Default / Blueprint Value | Purpose |
| :--- | :---: | :--- | :--- |
| `SECRET_KEY` | **Yes** | Auto-generated (`generateValue: true`) | Signs Flask sessions and CSRF tokens |
| `FLASK_ENV` | Yes | `production` | Runs hardened production config (`DEBUG=False`) |
| `HOST` | Yes | `0.0.0.0` | Required Render container bind address |
| `PORT` | Auto | Provided by Render (fallback `10000`) | Listening port checked by Render proxy |
| `SESSION_COOKIE_SECURE` | Yes | `True` | Enforces HTTPS-only session cookies behind Render TLS |
| `TRUST_PROXY_HEADERS` | Yes | `True` | Enables `ProxyFix` for Render `X-Forwarded-*` headers |
| `SMTP_ENABLED` | No | `False` | Keeps SMTP disabled unless explicitly configured |
| `DEMO_DATABASE_PATH` | Yes | `instance/render_demo_locker.db` | Isolated demo SQLite file |
| `DEMO_EVIDENCE_STORAGE_DIR` | Yes | `instance/render_demo_evidence_locker` | Isolated synthetic evidence directory |
| `DEMO_ADMIN_PASSWORD` | Recommended | *Set privately in Render UI (`sync: false`)* | Password assigned to `demo_admin` on startup seeding (must satisfy password complexity policy: >=10 chars, upper, lower, digit, special char) |
| `DEMO_STAFF_PASSWORD` | Recommended | *Set privately in Render UI (`sync: false`)* | Password assigned to `demo_police_1`, `demo_police_2`, `demo_evidence_1`, `demo_investigator_1`, `demo_investigator_2` |

> **Security Tip:** Because `render.yaml` marks `DEMO_ADMIN_PASSWORD` and `DEMO_STAFF_PASSWORD` with `sync: false`, Render prompts you privately during Blueprint setup without ever storing passwords in GitHub. If left unset, `seed_demo_data.py` generates strong cryptographic temporary passwords per startup.

---

## 3. What `render_start.py` Does on Startup

Every time the Render container starts or wakes from spin-down, `python render_start.py` executes in sequence:

1. Validates `SECRET_KEY` is present and `PORT` is a valid integer (`1..65535`).
2. Blocks any target matching `instance/locker.db` or `instance/evidence_locker`.
3. Runs Alembic migrations (`68a6e0da0768 -> 7b016a84cde4`) against `DEMO_DATABASE_PATH`.
4. Idempotently seeds **6 demo users** (all 4 roles), **8 fictional cases**, **12 suspects**, **20 synthetic evidence artifacts**, and **99 custody events** (`scripts/seed_demo_data.py`), creating zero duplicates if restarting on an existing disk.
5. Verifies the SHA-256 digest of all 20 synthetic evidence files and validates all 20 custody hash chains.
6. Wraps the Flask app (`DEBUG=False`, `WTF_CSRF_ENABLED=True`) with `ProxyFix` and starts a single Waitress WSGI server on `0.0.0.0:$PORT`.

---

## 4. Step-by-Step Deployment Checklist

1. Push your local commits to GitHub (verify `.env`, `instance/`, `*.db*`, and `*.zip` are NOT tracked).
2. Log in to **Render Dashboard** -> **New +** -> **Blueprint** (or **Web Service**) and connect `bhavyabhavi1124-del/digital-crime-evidence-locker`.
3. Confirm:
   - **Build Command:** `pip install -r requirements.txt`
   - **Start Command:** `python render_start.py`
   - **Health Check Path:** `/health`
4. Enter strong, unique values for `DEMO_ADMIN_PASSWORD` and `DEMO_STAFF_PASSWORD` in Render's private Environment panel.
5. Trigger deploy and wait until Render reports `Live` and `GET /health` returns `200 {"status": "ok"}`.
6. Open `https://<your-render-service>.onrender.com/auth/login` and sign in using the demo usernames (`demo_admin`, `demo_police_1`, `demo_evidence_1`, `demo_investigator_1`) with the passwords you configured in Render.

---

## 5. Known Render Free Plan Limitations

- **Ephemeral Filesystem:** Render Free containers do not include persistent disks; any changes made during live judging revert to the baseline seeded state whenever the service restarts or spins down after inactivity.
- **Cold Start Spin-Down:** After ~15 minutes without HTTP traffic, Render Free spins down the container; the next visit takes ~30–60 seconds to spin up, run idempotent demo initialization, and respond.
- **Single-Instance SQLite:** Designed strictly for low-concurrency single-instance prototype demonstrations (not high-concurrency production load balancing).
