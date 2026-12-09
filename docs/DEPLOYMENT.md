# Production Deployment Guide (Windows / Waitress)

This guide covers running the **Digital Crime Evidence Protection Locker System** in a production-style Windows deployment using the **Waitress** WSGI server.

---

## 1. Entry Point and WSGI Server

- **Never** use Flask's development server (`flask run` or `python run.py`) for production or shared testing.
- Use the hardened WSGI entry point [`wsgi.py`](../wsgi.py) (launched automatically by [`run.bat`](../run.bat)):
  - Loads `.env` if present.
  - Defaults `FLASK_ENV=production` and explicitly enforces `app.debug = False`.
  - Requires a strong, non-empty `SECRET_KEY` (exits cleanly with a configuration error message if missing, without exposing secrets or stack traces).
  - Binds to `127.0.0.1:8000` by default (`HOST=127.0.0.1`, `PORT=8000`, `WAITRESS_THREADS=4`).

---

## 2. Environment Configuration

Copy `.env.example` to `.env` (or securely transfer the private configuration) and verify the following settings:

| Setting | Local HTTP Waitress | HTTPS Reverse-Proxy Production |
| :--- | :--- | :--- |
| `FLASK_ENV` | `production` | `production` |
| `SECRET_KEY` | 64-char hex key | Unique 64-char hex key per installation |
| `HOST` | `127.0.0.1` | `127.0.0.1` (behind local IIS/Nginx/Caddy) |
| `PORT` | `8000` | `8000` |
| `SESSION_COOKIE_SECURE` | `False` | `True` (requires TLS/HTTPS) |
| `DATABASE_URL` | blank (`instance/locker.db`) | SQLite path or hardened SQL database URL |
| `EVIDENCE_STORAGE_DIR` | `instance/evidence_locker` | Dedicated restricted NTFS folder outside webroot |
| `MAX_CONTENT_LENGTH` | `52428800` (50 MB) | Configured byte limit |
| `SMTP_ENABLED` | `False` (unless relay ready) | `True` with TLS (`SMTP_USE_TLS=True`) or SSL (`SMTP_USE_SSL=True`) |

> Never commit `.env` or share secrets in version control. Always use unique `SECRET_KEY` and SMTP credentials per deployment.

---

## 3. Enabling Network / Remote Access Safely

By default, Waitress binds strictly to `127.0.0.1` so the application is not exposed on the local network or internet.

If authorized multi-workstation LAN or remote access is required:

1. Place a TLS-terminating reverse proxy (e.g., Nginx, Caddy, or IIS ARR) in front of `127.0.0.1:8000` so credentials, session cookies, and evidence uploads/downloads are encrypted in transit.
2. Set `SESSION_COOKIE_SECURE=True` in `.env`.
3. Restrict Windows Firewall rules so only authorized subnets/workstations can reach the proxy port, and never expose port `8000` directly if running behind a local reverse proxy.

---

## 4. Database Initialization, Upgrades, and Backups

```powershell
# Initialize or upgrade schema to Alembic head (preserves existing data)
.\.venv\Scripts\python.exe scripts\init_db.py
.\.venv\Scripts\python.exe -m flask db upgrade

# Bootstrap initial System Administrator (if none exists)
.\.venv\Scripts\python.exe scripts\create_admin.py
```

- SQLite enforces `PRAGMA foreign_keys=ON;` and `PRAGMA journal_mode=WAL;` on every connection.
- For backups, use SQLite's online backup API (`sqlite3 ... ".backup ..."`) rather than copying `locker.db` blindly while transactions are active, and keep `instance/locker.db` and `EVIDENCE_STORAGE_DIR` backed up atomically onto restricted read-only/WORM media.

---

## 5. Security & Forensic Integrity Limitations

While the application enforces RBAC, object-level access checks, CSRF protection, private UUID-named file storage, SHA-256 verification on download, and hash-chained append-only `chain_of_custody` rows:

- Application-level append-only rules and SQLite hash chaining **cannot** prevent tampering by an attacker or malicious insider who obtains direct privileged OS filesystem access or direct SQLite write access (`locker.db` / `EVIDENCE_STORAGE_DIR`).
- For full forensic assurance in live agency production:
  - Lock down Windows NTFS ACLs on `instance/` so only the dedicated service account has read/write permissions.
  - Ship audit logs and custody hashes off-host to an append-only central log/SIEM server.
  - Maintain periodic offline / WORM snapshots of both the database and `EVIDENCE_STORAGE_DIR`.
