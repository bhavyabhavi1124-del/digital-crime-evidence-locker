# Local Setup Guide (Windows PowerShell)

This guide covers setting up and running the **Digital Crime Evidence Protection Locker System** locally on Windows using PowerShell.

## Prerequisites

- **OS:** Windows 10 / 11
- **Python:** Python 3.11 or newer (tested on Python 3.12.1) with `pip` and `venv`
- **Shell:** Windows PowerShell

Verify Python is available:

```powershell
python --version
python -m pip --version
```

---

## 1. Open the Project Directory

Navigate to the project root folder:

```powershell
cd "a:\Digital Crime Evidence"
```

---

## 2. Create and Activate Virtual Environment

Create a local virtual environment inside `.venv`:

```powershell
python -m venv .venv
```

Activate the virtual environment in PowerShell:

```powershell
.\.venv\Scripts\Activate.ps1
```

Once activated, your prompt will be prefixed with `(.venv)`.

> **Tip:** If script execution is restricted in your PowerShell session, you can allow local scripts for the current user (see [Common Setup Errors](#8-common-setup-errors-and-solutions)) or invoke `.\.venv\Scripts\python.exe` directly for commands.

---

## 3. Install Dependencies

Upgrade `pip` if needed and install all packages from `requirements.txt`:

```powershell
python -m pip install -r requirements.txt
```

---

## 4. Create `.env` and Generate `SECRET_KEY`

Copy the environment template to `.env`:

```powershell
Copy-Item .env.example .env
```

Generate a cryptographically strong 64-character hex `SECRET_KEY`:

```powershell
python -c "import secrets; print(secrets.token_hex(32))"
```

Open `.env` in your editor and replace the placeholder value on the `SECRET_KEY=` line with the generated output:

```ini
SECRET_KEY=<paste-your-generated-64-char-hex-key-here>
```

> **Security Warning:** Never commit `.env`, share your `SECRET_KEY`, or store real passwords/SMTP credentials in documentation or source control. `.env` is excluded by `.gitignore`.

---

## 5. Review `.env` Configuration Options

Reference of configuration variables defined in `.env.example`:

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `FLASK_APP` | `run.py` | Flask entry point |
| `FLASK_ENV` | `development` | Configuration profile (`development`, `testing`, `production`) |
| `SECRET_KEY` | *(required)* | Session signing and CSRF token secret |
| `DATABASE_URL` | *(blank)* | Leave blank to use SQLite at `instance/locker.db` |
| `EVIDENCE_STORAGE_DIR` | `instance/evidence_locker` | Private out-of-webroot evidence directory (stores UUID-named files; never inside `app/static/`) |
| `MAX_EVIDENCE_FILE_SIZE_MB` | `50` | Maximum upload size in MB (8 allowed formats: `JPG`, `JPEG`, `PNG`, `PDF`, `MP4`, `MP3`, `TXT`, `CSV`) |
| `SESSION_LIFETIME_MINUTES` | `30` | Session inactivity timeout |
| `SESSION_COOKIE_SECURE` | `False` | Keep `False` on local `http://127.0.0.1`; set `True` behind HTTPS |
| `MAX_FAILED_LOGIN_ATTEMPTS` | `3` | Consecutive failures before temporary lockout |
| `ACCOUNT_LOCKOUT_MINUTES` | `15` | Lockout duration in minutes |
| `SMTP_ENABLED` | `False` | Keep `False` for local dev unless testing an SMTP relay |
| `SMTP_HOST` | *(blank)* | SMTP server hostname |
| `SMTP_PORT` | `587` | SMTP server port |
| `SMTP_USE_TLS` | `True` | Enable STARTTLS |
| `SMTP_USE_SSL` | `False` | Enable implicit SMTPS (`SMTP_SSL`, typically port 465) |
| `SMTP_TIMEOUT_SECONDS` | `5` | Socket timeout for SMTP connections |
| `SMTP_USERNAME` | *(blank)* | SMTP login username (provide only in local `.env`) |
| `SMTP_PASSWORD` | *(blank)* | SMTP login password/app password (provide only in local `.env`) |
| `MAIL_DEFAULT_SENDER` | *(blank)* | Primary default sender address for security alerts (fallback: `SMTP_FROM_EMAIL`) |
| `SMTP_FROM_EMAIL` | *(blank)* | Legacy alias for `MAIL_DEFAULT_SENDER` |
| `SECURITY_ALERT_RECIPIENT` | *(blank)* | Recipient address for security and lockout alerts |
| `SECURITY_ALERT_THROTTLE_SECONDS` | `300` | Deduplication window in seconds per event/target to prevent email flooding |

---

## 6. Initialize the SQLite Database

Run the database initialization script to create `instance/locker.db` and verify SQLite PRAGMAs:

```powershell
python scripts/init_db.py
```

Expected output confirms SQLite is configured with foreign keys and WAL mode enabled:

```text
Database initialized (sqlite:///.../instance/locker.db). foreign_keys=1, journal_mode=wal
```

---

## 7. Create the Initial System Administrator

Run the administrator bootstrap script:

```powershell
python scripts/create_admin.py
```

You will be prompted interactively for:
- Admin username
- Admin email
- Full name
- Badge / Staff ID
- Password and confirmation (input is hidden)

**Password Policy Requirements:**
- Minimum 10 characters
- At least one uppercase letter (`A-Z`)
- At least one lowercase letter (`a-z`)
- At least one digit (`0-9`)
- At least one special character (e.g., `!@#$%^&*`)

For scripted local setup, you may also pass `--username`, `--email`, `--full-name`, and `--badge-id` flags, and supply the password via the `ADMIN_INIT_PASSWORD` environment variable in your current PowerShell session instead of typing it on the command line.

---

## 8. Start the Application and Run Tests

### Start the Local Server

```powershell
python run.py
```

Open your browser to:

```text
http://127.0.0.1:5000
```

### Run the Automated Test Suite

```powershell
pytest
```

Or without activating the virtual environment:

```powershell
.\.venv\Scripts\python.exe -m pytest
```

---

## 9. Common Setup Errors and Solutions

### 1. PowerShell blocks `.venv\Scripts\Activate.ps1` (`ExecutionPolicy` / `UnauthorizedAccess`)
- **Cause:** Windows PowerShell defaults to `Restricted` execution policy.
- **Solution:** Allow locally signed/created scripts for your user:
  ```powershell
  Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser
  ```
  Alternatively, bypass activation by calling `.\.venv\Scripts\python.exe` directly.

### 2. `RuntimeError: SECRET_KEY environment variable is required.`
- **Cause:** `.env` was not created, or `SECRET_KEY` is blank/unset in `.env`.
- **Solution:** Ensure `.env` exists in the project root (`Copy-Item .env.example .env`) and set `SECRET_KEY` to a generated hex string (not blank).

### 3. `ModuleNotFoundError: No module named 'flask'`
- **Cause:** Dependencies were installed globally or not yet installed inside `.venv`, or the virtual environment is not active.
- **Solution:** Activate `.venv` (`.\.venv\Scripts\Activate.ps1`) and run `python -m pip install -r requirements.txt`.

### 4. Password rejected by `scripts/create_admin.py`
- **Cause:** The entered password does not satisfy the 10-character complexity policy.
- **Solution:** Re-run `python scripts/create_admin.py` with a password containing at least 10 characters, uppercase, lowercase, a number, and a symbol.

### 5. `Error: A user with that username, email, or badge/staff ID already exists.`
- **Cause:** `create_admin.py` enforces uniqueness on `username`, `email`, and `badge_or_staff_id`.
- **Solution:** Use distinct values when creating an additional administrator account.

### 6. Login fails with `400 Bad Request` or redirects back to login on localhost
- **Cause:** `SESSION_COOKIE_SECURE=True` was set in `.env` while accessing the app over plain `http://127.0.0.1:5000`. Browsers will not send `Secure` cookies over non-HTTPS connections.
- **Solution:** Keep `SESSION_COOKIE_SECURE=False` in `.env` for local HTTP development.


---

## Waitress Deployment & Windows Batch Automation

- Additional optional environment variables in `.env.example`: `HOST` (`127.0.0.1`), `PORT` (`8000`), `WAITRESS_THREADS` (`4`), and `MAX_CONTENT_LENGTH` (`52428800`).
- Portable root batch scripts: `setup.bat` (creates `.venv`, upgrades `pip`, installs `requirements.txt`, checks `.env`, runs `scripts/init_db.py` + `flask db upgrade`) and `run.bat` (validates environment and starts Waitress via `wsgi.py`).
- See [DEPLOYMENT.md](DEPLOYMENT.md) for reverse-proxy/TLS instructions and [TEAM_HANDOFF.md](TEAM_HANDOFF.md) for extracted-ZIP onboarding.
