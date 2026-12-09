# Teammate Setup & Handoff Guide

Welcome to the **Digital Crime Evidence Protection Locker System**! This beginner-friendly guide explains how to extract, configure, initialize, and run the portable Windows package on your machine.

---

## 1. What the Project Does

The Digital Crime Evidence Protection Locker System is a role-based Flask + SQLite web application designed for secure digital forensics workflow management across four distinct staff roles:

- **System Administrator (`admin`):** Manages user accounts, roles, account activation/unlocking, system-wide reporting, audit log viewer, failed login monitoring, and SMTP security alert verification.
- **Police Station Staff (`police_staff`):** Registers crime cases, assigns investigators, registers suspects, and uploads initial digital evidence files (with SHA-256 hashing and initial collection/registration custody logs).
- **Evidence Room Staff (`evidence_staff`):** Receives registered evidence, assigns physical/locker storage references, executes explicit integrity checks, transfers custody, and manages check-out/return workflows.
- **Investigation Staff (`investigator`):** Views only assigned cases, retrieves authorized evidence, downloads verified evidence files, returns evidence, and exports case-scoped reports.

---

## 2. Required Software

- **Windows 10 / 11**
- **Python 3.11 or newer** (make sure **"Add Python to PATH"** is checked during installation)
- A modern web browser (Chrome, Edge, or Firefox)
- *(No external database server is needed; SQLite is built into Python.)*

---

## 3. How to Extract the ZIP

1. Locate `Digital_Crime_Evidence_Locker_Final.zip`.
2. Right-click the ZIP -> **Extract All...** and choose a clean folder path (for example, `C:\Projects\Digital_Crime_Evidence_Locker`).
3. Open **Command Prompt (`cmd`)** or **PowerShell** inside the extracted folder.

---

## 4. How to Configure `.env`

- Look inside the extracted folder:
  - `.env.example` is the documented template with safe placeholders.
  - If a privately shared `.env` was included for your teammate setup: **keep it strictly private**. Never commit `.env` to Git/GitHub, never share it publicly, and **generate your own `SECRET_KEY` and SMTP credentials** before running an independent or long-lived deployment:
    ```powershell
    python -c "import secrets; print(secrets.token_hex(32))"
    ```
- If `.env` is missing, copy `.env.example` to `.env`, set `SECRET_KEY=` to a freshly generated 64-character hex string, and keep `HOST=127.0.0.1`, `PORT=8000`, `SESSION_COOKIE_SECURE=False` for local HTTP access.

---

## 5. How to Run `setup.bat`

Double-click **`setup.bat`** (or run `setup.bat` in Command Prompt from the extracted folder).

`setup.bat` automatically:
1. Checks that Python is installed (`python` or `py -3`).
2. Creates a local `.venv` virtual environment (if one does not exist).
3. Upgrades `pip` and installs all required dependencies from `requirements.txt` (including `Waitress`, `Flask`, `ReportLab`, and `Pytest`).
4. Verifies `.env` exists (without overwriting an existing `.env`).
5. Initializes/upgrades the local SQLite database (`instance/locker.db`) via Alembic migrations (without deleting an existing database).

---

## 6. How to Run `run.bat`

Once `setup.bat` finishes with `[SUCCESS]`, start the Waitress production-style WSGI server by running:

```bat
run.bat
```

Waitress will start in non-debug mode (`DEBUG=False`) bound safely to localhost.

---

## 7. How to Access the Application

Open your browser and go to:

```text
http://127.0.0.1:8000
```

You will be redirected to `/auth/login`.

---

## 8. How to Initialize or Upgrade the Database

`setup.bat` handles both fresh database creation and schema upgrades automatically. If you ever need to run migrations manually:

```powershell
.\.venv\Scripts\python.exe scripts\init_db.py
.\.venv\Scripts\python.exe -m flask db upgrade
```

- No real case/user/evidence database is bundled in the ZIP, so your extracted copy starts cleanly with an empty database ready for your own bootstrap administrator and test records.

---

## 9. How Evidence Files Are Stored

- Uploaded evidence files are validated by extension, magic-byte file signature, and the 50 MB size limit (`MAX_EVIDENCE_FILE_SIZE_MB=50` / `MAX_CONTENT_LENGTH=52428800`).
- Accepted formats: `JPG`, `JPEG`, `PNG`, `PDF`, `MP4`, `MP3`, `TXT`, `CSV`.
- Files are stored outside `app/static/` inside `EVIDENCE_STORAGE_DIR` (default `instance/evidence_locker/`) using generated UUID filenames. Original filenames are kept only as database metadata, and SHA-256 digests are verified on every download.

---

## 10. How to Create or Use an Administrator Account

If you just initialized a fresh database, create your first System Administrator interactively:

```powershell
.\.venv\Scripts\python.exe scripts\create_admin.py
```

Follow the prompts for username, email, full name, badge/staff ID, and password (minimum security complexity enforced). Then sign in at `http://127.0.0.1:8000/auth/login` and create Police Station Staff, Evidence Room Staff, and Investigation Staff accounts via **Manage Users**.

---

## 11. Troubleshooting Common Errors

| Issue | Solution |
| :--- | :--- |
| **`Python 3.11+ was not found in PATH`** | Reinstall Python with **Add python.exe to PATH** enabled, then open a new Command Prompt and re-run `setup.bat`. |
| **`Virtual environment (.venv) was not found`** | Run `setup.bat` before running `run.bat`. |
| **`Configuration file .env was not found`** | Copy `.env.example` to `.env`, generate a `SECRET_KEY`, paste it into `.env`, and re-run `setup.bat`. |
| **`STARTUP ERROR: SECRET_KEY environment variable is required`** | Open `.env` and ensure `SECRET_KEY=` is populated and saved (no quotes needed). |
| **Login redirects back to `/auth/login` repeatedly** | Ensure `SESSION_COOKIE_SECURE=False` when accessing `http://127.0.0.1:8000` over HTTP (not HTTPS). |
| **Port `8000` is already in use** | Change `PORT=8001` in `.env` and re-run `run.bat`. |
| **Account locked after 3 wrong passwords** | Wait 15 minutes or sign in as System Administrator -> **Manage Users** -> click **Unlock**. |
| **PowerShell script execution disabled (`Activate.ps1`)** | Use `setup.bat` / `run.bat` in Command Prompt, or run `.\.venv\Scripts\python.exe ...` directly. |
