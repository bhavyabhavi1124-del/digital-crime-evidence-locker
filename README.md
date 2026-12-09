# Digital Crime Evidence Protection Locker System

A security-focused Flask web application prototype for managing crime cases, suspects, digital evidence, chain of custody, audit trails, and forensic reporting across four distinct staff roles.

## Current Status: Phase 6 Complete (Evidence Reports & PDF/CSV Export)

Implemented across Phases 1–6:
- Modular Flask Application Factory (`app/__init__.py`) and environment-driven configuration (`app/config.py`)
- SQLite engine configured with `PRAGMA foreign_keys=ON` and `PRAGMA journal_mode=WAL`, managed via Flask-Migrate / Alembic (`migrations/`)
- `USERS`, `LOGIN_ATTEMPTS`, `AUDIT_LOGS`, `CASES`, `SUSPECTS`, `EVIDENCE`, and `CHAIN_OF_CUSTODY` ORM models
- Salted `scrypt` password hashing via Werkzeug, global CSRF protection (`Flask-WTF`), `POST`-only logout, and 3-failure / 15-minute lockout
- System Administrator user lifecycle management (`/admin/users*`) and dedicated role-specific dashboards for all four roles (`admin`, `police_staff`, `evidence_staff`, `investigator`)
- Case Management (`/cases*`) with unique case numbers, validated single-investigator assignment, lifecycle transitions, and object-level isolation
- Suspect Management (`/suspects*`) linked to existing cases with duplicate-reference prevention and soft archival
- Digital Evidence Management (`/evidence*`) with 50 MB upload cap, 8-format allowlist (`JPG`, `JPEG`, `PNG`, `PDF`, `MP4`, `MP3`, `TXT`, `CSV`), magic-byte/text signature validation, private UUID storage, streaming SHA-256 hashing, immutable uploader snapshots, and integrity-verified downloads
- Append-Only Chain-of-Custody Management (`/custody*`) across all 9 event types, CAS concurrency protection, idempotent submission tokens, deterministic SHA-256 hash chaining, and `scripts/backfill_custody.py`
- Evidence Reports & Exports (`/reports*`) delivering in-memory ReportLab PDFs (multi-page, repeated headers, XML-escaped text, page numbering) and UTF-8-BOM CSVs with formula-injection protection across Case Summary, Evidence Inventory, Chain-of-Custody, and Suspect Summary reports
- Automated Pytest security and functional test suite (`tests/` — 36 passing tests)

> **Note:** Audit Log UI viewers (`Phase 7`) and final deployment packaging (`Phase 8`) are scheduled for upcoming phases and are not yet implemented.

## Quickstart (Windows PowerShell)

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
Copy-Item .env.example .env
```

Generate a strong `SECRET_KEY` and place it in `.env`:

```powershell
python -c "import secrets; print(secrets.token_hex(32))"
```

Initialize the database and create the initial System Administrator:

```powershell
python scripts/init_db.py
python scripts/create_admin.py
```

Run the development server:

```powershell
python run.py
```

Run the test suite:

```powershell
pytest
```

## Documentation

- [Local Setup Guide (Windows PowerShell)](docs/LOCAL_SETUP.md)
- [Development Log](docs/DEVELOPMENT_LOG.md)
- [Project Architecture](docs/PROJECT_ARCHITECTURE.md)
- [Database Schema](docs/DATABASE_SCHEMA.md)
- [API & Route Documentation](docs/API_DOCUMENTATION.md)
- [Security Architecture](docs/SECURITY.md)
- [Testing Guide](docs/TESTING.md)


### Phase 7 Status Update (Audit Logs, Security Alerts & SMTP Verification)
- **Completed:** Administrator-only Security Overview (`/audit/security`), Audit Log Viewer (`/audit/logs`), Login Security & Attempt Viewer (`/audit/login-attempts`), SMTP Status & Test Email Workflow (`/audit/smtp`), and throttled TLS/SSL security alert notifications.
- **Verified Tests:** `42 passed in 35.29s` across Phases 1–7 via `.\.venv\Scripts\python.exe -m pytest`.


---

### Phase 8 Quick Windows Launch (`setup.bat` / `run.bat`) & Deployment Docs
- Portable setup and Waitress startup scripts: [setup.bat](setup.bat), [run.bat](run.bat), and WSGI entry point [wsgi.py](wsgi.py).
- Production & teammate guides: [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) and [docs/TEAM_HANDOFF.md](docs/TEAM_HANDOFF.md).
- Complete automated test verification (Phases 1–8): **46 passed in 39.71s** (`.\.venv\Scripts\python.exe -m pytest`).
- Render Free Judge Demo Hosting Guide: [docs/RENDER_DEPLOYMENT.md](docs/RENDER_DEPLOYMENT.md) and Blueprint [render.yaml](render.yaml).
