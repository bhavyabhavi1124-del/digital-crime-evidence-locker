# Judge Demonstration Guide (Isolated Demo Environment)

This guide explains how to launch, walk through, and reset the **isolated demonstration dataset** (`instance/demo_locker.db` and `instance/demo_evidence_locker/`) without ever touching the primary development database (`instance/locker.db`) or real user accounts.

---

## 1. Environment Isolation

| Resource | Primary Development Environment | Isolated Demo Environment |
| :--- | :--- | :--- |
| **SQLite Database** | `instance/locker.db` *(untouched)* | `instance/demo_locker.db` |
| **Evidence Storage** | `instance/evidence_locker/` *(untouched)* | `instance/demo_evidence_locker/` |
| **Launcher** | `run.bat` | `run_demo.bat` |

`scripts/seed_demo_data.py` explicitly blocks execution if target paths resolve to `instance/locker.db` or `instance/evidence_locker/`.

---

## 2. Initializing & Seeding the Isolated Demo Database

Run the idempotent demo seeding script from the project root in Windows PowerShell:

```powershell
.\.venv\Scripts\python.exe scripts\seed_demo_data.py
```

What this does automatically:
1. Initializes `instance/demo_locker.db` and applies all Alembic migrations (`68a6e0da0768 -> 7b016a84cde4`).
2. Creates `instance/demo_evidence_locker/`.
3. Seeds **6 demo accounts** (all 4 roles) using cryptographic temporary password generation and salted Werkzeug hashing, **8 fictional `[DEMO]` crime cases**, **12 fictional suspects**, **20 synthetic evidence artifacts** (`PDF`, `PNG`, `CSV`, `TXT`) with genuine SHA-256 digests, and **99 hash-chained custody events** covering every lifecycle state (`COLLECTED`, `REGISTERED`, `RECEIVED`, `STORED`, `TRANSFERRED`, `RETRIEVED`, `RETURNED`, `INTEGRITY_VERIFIED`).
4. Prints the newly generated temporary demo passwords once to your terminal.

Running `seed_demo_data.py` a second time is safe and idempotent (`+0` duplicate records created).

---

## 3. Demo Usernames & Rotating / Changing Passwords

Temporary random demo passwords are generated securely when `seed_demo_data.py` first creates accounts (never stored in plaintext or hardcoded in documentation):

| Role | Username | Full Name | Staff/Badge ID |
| :--- | :--- | :--- | :--- |
| System Administrator | `demo_admin` | Alex Mercer `[DEMO Admin]` | `DEMO-ADM-001` |
| Police Station Staff | `demo_police_1` | Sgt. Maya Lin `[DEMO Police]` | `DEMO-POL-101` |
| Police Station Staff | `demo_police_2` | Ofc. Daniel Brooks `[DEMO Police]` | `DEMO-POL-102` |
| Evidence Room Staff | `demo_evidence_1` | Claire Vance `[DEMO Evidence Room]` | `DEMO-EVD-201` |
| Investigation Staff | `demo_investigator_1` | Det. Marcus Cole `[DEMO Investigator]` | `DEMO-INV-301` |
| Investigation Staff | `demo_investigator_2` | Det. Priya Nair `[DEMO Investigator]` | `DEMO-INV-302` |

- **To generate and print fresh temporary passwords** for all existing demo accounts:
  ```powershell
  .\.venv\Scripts\python.exe scripts\seed_demo_data.py --rotate-passwords
  ```
- **To change a demo user's password via UI:** Sign in and use **Change Password** (`/auth/change-password`), or sign in as `demo_admin` -> **Manage Users** -> **Reset Password**.

---

## 4. Starting the Application in Demo Mode

### Option A: One-command batch launcher (Recommended)

```bat
run_demo.bat
```

### Option B: Explicit PowerShell Waitress launch

```powershell
$env:DATABASE_URL = "sqlite:///$((Resolve-Path .\instance).Path.Replace('\','/'))/demo_locker.db"
$env:EVIDENCE_STORAGE_DIR = (Resolve-Path .\instance\demo_evidence_locker).Path
$env:HOST = "127.0.0.1"
$env:PORT = "8000"
.\.venv\Scripts\python.exe wsgi.py
```

Open **`http://127.0.0.1:8000`** in Chrome or Edge.

---

## 5. Switching Roles During a Live Presentation

- **Single browser:** Click **Sign Out** (POST `/auth/logout` with CSRF protection) in the top navbar, then log in as the next role.
- **Side-by-side multi-role demo:** Open normal Chrome for `demo_admin` and an Incognito window (or Edge InPrivate) for `demo_police_1` / `demo_evidence_1` / `demo_investigator_1` to avoid session cookie collisions.

---

## 6. Suggested Judge Walkthrough Sequence

1. **System Administrator (`demo_admin`):**
   - Show populated dashboard metrics (cases, suspects, evidence, users).
   - Open **Manage Users** to demonstrate role separation and account controls.
   - Open **Security & Audit** -> **Security Overview**, **Audit Logs** (filterable, read-only), **Login Attempts** (shows failed + successful login history without exposing secrets), and **SMTP Alert Status** (redacted credentials).
2. **Police Station Staff (`demo_police_1`):**
   - Show **Cases** (`CASE-DEMO-2026-001`..`008`) and **Suspects** (`SUS-DEMO-001`..`012`).
   - Open an item such as `EV-DEMO-001` or upload a sample `.txt`/`.pdf` to show magic-byte validation, UUID out-of-webroot storage, SHA-256 digest generation, and automatic `COLLECTED` + `REGISTERED` custody rows.
3. **Evidence Room Staff (`demo_evidence_1`):**
   - Open **Pending Receipts** (`/custody/pending`), showing items awaiting intake (`EV-DEMO-001`..`003`).
   - Receive an item (`RECEIVED`), assign locker storage (`STORED`), and trigger **Verify Integrity** (`INTEGRITY_VERIFIED`).
   - Inspect **Chain of Custody** timeline showing hash-linked integrity verification badges.
4. **Investigation Staff (`demo_investigator_1`):**
   - Show scoped **Investigation Dashboard** (only cases assigned to Det. Cole — attempting another investigator's case URL returns `403`).
   - Retrieve assigned evidence (`RETRIEVED`), download verified file (`GET /evidence/<id>/download` without creating duplicate custody rows), and return evidence (`RETURNED`).
5. **Reports Export (`/reports`):**
   - Export **Case Summary**, **Evidence Inventory**, **Chain-of-Custody** (showing verified hash-chain status), and **Suspect Summary** in both **ReportLab PDF** and **formula-safe CSV**.

---

## 7. Safely Resetting ONLY the Demo Environment

To wipe and rebuild the demo dataset without ever risking `instance/locker.db`:

```powershell
Remove-Item -Force -ErrorAction SilentlyContinue .\instance\demo_locker.db, .\instance\demo_locker.db-wal, .\instance\demo_locker.db-shm
Remove-Item -Recurse -Force -ErrorAction SilentlyContinue .\instance\demo_evidence_locker
.\.venv\Scripts\python.exe scripts\seed_demo_data.py
```
