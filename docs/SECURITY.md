# Security Architecture

## Phase 1 Controls Implemented

1. **Password Hashing & Policy**
   - Passwords are hashed using Werkzeug's `generate_password_hash` (`scrypt` with per-user salt). Plaintext passwords are never stored or logged.
   - Minimum password policy: 10+ characters containing uppercase, lowercase, digit, and special character (`app/security/validators.py`).

2. **Database-Enforced Roles & Backend RBAC**
   - `users.role` is constrained at the SQLite schema level (`CHECK (role IN ('admin', 'police_staff', 'evidence_staff', 'investigator'))`).
   - Route access is guarded by `@roles_required(...)` and `@active_user_required` on the backend. Denied requests log an `ACCESS_DENIED` audit event and return HTTP `403`.

3. **Active-Account & Session Security**
   - `login_manager.user_loader` rejects deactivated accounts (`is_active = False`), and `@active_user_required` terminates sessions if an account is deactivated or locked mid-session.
   - `session.clear()` is executed prior to `login_user()` and on logout to prevent session fixation.
   - `SESSION_COOKIE_HTTPONLY = True`, `SESSION_COOKIE_SAMESITE = "Lax"`, `SESSION_COOKIE_SECURE` configurable via `.env`, `session_protection = "strong"`, and configurable `PERMANENT_SESSION_LIFETIME` (default 30 minutes).
   - Authenticated responses set `Cache-Control: no-store, no-cache, must-revalidate, private`.

4. **CSRF Protection & POST-Only Logout**
   - `CSRFProtect` is enabled globally for all state-changing `POST` requests including `/auth/login`, `/auth/logout`, and `/auth/change-password`.
   - `GET /auth/logout` is disallowed (`405 Method Not Allowed`).

5. **Failed Login Tracking, Lockout & SMTP Alerts**
   - Every login attempt is recorded in `login_attempts` and `audit_logs`.
   - Defaults (configurable via `.env`): `MAX_FAILED_LOGIN_ATTEMPTS=3`, `ACCOUNT_LOCKOUT_MINUTES=15`.
   - Three consecutive failed logins set `locked_until` for 15 minutes and trigger **at most one** SMTP alert per lockout event (`lockout_alert_sent`).
   - Successful authentication (after lockout expiry or unlock) resets `failed_login_count` and `lockout_alert_sent`.
   - When `SMTP_ENABLED=False` or SMTP config is incomplete, delivery is skipped honestly and logged without claiming an email was sent.

6. **Secret Management**
   - `SECRET_KEY` and `SMTP_*` credentials are read strictly from environment variables (`.env` is git-ignored). Startup fails if `SECRET_KEY` is missing outside testing.

## Phase 4 Evidence Upload, Storage & Integrity Controls

1. **Upload Size & Format Allowlist**
   - Maximum upload size is enforced server-side at **50 MB** (`MAX_EVIDENCE_FILE_SIZE_MB=50` / `MAX_CONTENT_LENGTH`, returning HTTP `413` and service-layer rejection).
   - Exactly **8 approved formats** are allowed: `JPG`, `JPEG`, `PNG`, `PDF`, `MP4`, `MP3`, `TXT`, `CSV`.
   - Browser-supplied `Content-Type` is ignored. Binary formats undergo magic-byte inspection via `filetype`, while `TXT`/`CSV` undergo binary-prefix, null-byte, and UTF-8 validation (`app/security/validators.py`).
2. **Private UUID Storage & Path Traversal Protection**
   - Evidence files are stored outside `app/static/` under `EVIDENCE_STORAGE_DIR` (default `instance/evidence_locker/YYYY/MM/<uuid4>.<ext>`).
   - Path traversal characters (`..`, `/`, `\`, null bytes) are rejected on upload, and `resolve_safe_storage_path()` verifies resolved paths remain inside the storage root.
   - Physical storage paths are never exposed in templates or API responses.
3. **Streaming SHA-256 & Download Auditing**
   - SHA-256 digests are computed in 64 KB chunks during upload and re-verified against the stored file on every `GET /evidence/<id>/download`.
   - Integrity mismatches set `TAMPER_ALERT` (or `MISSING`), block the download (`409` / `404`), and record `EVIDENCE_INTEGRITY_FAILURE` in `audit_logs`.
   - Successful downloads record `EVIDENCE_DOWNLOADED` or `ADMIN_EVIDENCE_ACCESSED` without mutating `custody_status`, `current_custodian_id`, or creating duplicate custody records.
4. **Immutable Uploader Snapshots**
   - `uploaded_by_username_snapshot` and `uploaded_by_role_snapshot` are captured from the authenticated database user at upload time and remain intact even if the account is later renamed or reassigned.

## Phase 5 Append-Only Custody, State Machine & Hash-Chaining Controls

1. **Strict State-Transition & Concurrency Control**
   - `custody_service.py` enforces the custody state machine (`REGISTERED -> RECEIVED -> STORED/TRANSFERRED -> RETRIEVED/RETURNED`) and rejects invalid transitions.
   - All custody transitions use an atomic conditional SQL `UPDATE` (`WHERE id = :id AND custody_status = :expected_status`) plus per-form `idempotency_key` checks so concurrent requests and double-submissions cannot produce conflicting or duplicate custody events.
2. **Append-Only Ledger & Hash Chaining**
   - `chain_of_custody` exposes only append operations—no edit or delete routes exist.
   - Each row computes a deterministic SHA-256 `integrity_hash` over its canonical JSON event fields and `previous_event_hash`. `verify_custody_chain()` detects altered payloads, broken links, or chronological anomalies.
3. **Download vs. Custody Separation**
   - `GET /evidence/<id>/download` logs `audit_logs` only and never appends `chain_of_custody` entries or alters `custody_status`/`current_custodian_id`.
   - Explicit `INTEGRITY_VERIFIED` / `INTEGRITY_FAILED` events do not mutate `custody_status` or `current_custodian_id`.

## Phase 6 Reporting & Export Security Controls

1. **Report Role Matrix & Object-Level Scoping**
   - `ALLOWED_REPORT_TYPES_BY_ROLE` (`app/security/permissions.py`) restricts `evidence_staff` to `evidence_inventory` and `chain_of_custody` reports (`403` + `ACCESS_DENIED` audit on `case_summary` or `suspect_summary`).
   - All report queries filter through `scope_cases_query`, `scope_evidence_query`, and `scope_suspects_query` so `investigator` exports contain only assigned-case records (arbitrary `case_number` / `evidence_code` filters never leak unassigned records).
   - Sensitive suspect fields (`contact_info`, `address`) are governed by `can_view_suspect_sensitive_fields()`.
2. **In-Memory Generation, PDF Escaping & CSV Formula Protection**
   - PDFs and CSVs are generated purely in memory (`io.BytesIO` / `io.StringIO`) and never persisted inside `app/static/`.
   - All user-controlled strings in ReportLab `Paragraph` cells are XML-escaped (`xml.sax.saxutils.escape`) to prevent PDF markup injection or layout breaks.
   - All CSV cells are sanitized via `sanitize_csv_cell()`, prefixing `'` to values beginning with `=`, `+`, `-`, `@`, `\t`, or `\r` (including after leading spaces) to prevent spreadsheet formula injection.
3. **Export Auditing & Credential Hygiene**
   - `POST /reports/export` requires a valid CSRF token and records `REPORT_EXPORTED` in `audit_logs` with the report reference number (`RPT-...`), format, and record count—never storing passwords, `SECRET_KEY`, filesystem paths, or raw report contents.

## Threat Model & Forensic Integrity Limitations (Design Baseline)

- Application-level append-only controls, hash-chained `chain_of_custody` records, uploader snapshots, and SHA-256 verification protect against application misuse, unauthorized web roles, and silent disk corruption, **not** against an adversary or administrator with direct OS filesystem or SQLite database access (who could alter files and recompute hashes directly in SQLite).
- Production deployments should enforce OS-level service-account isolation, encrypted off-host immutable/WORM backups, and external append-only audit log forwarding (detailed in `DEPLOYMENT.md` in Phase 8).


---

## Phase 7 Security Controls (Audit Viewers & SMTP Alerting)

1. **Read-Only Audit & Login History:** Neither `audit_logs` nor `login_attempts` exposes create/edit/delete endpoints to administrators; historical entries cannot be altered through the web UI.
2. **Credential & Data Protection:** No passwords, password hashes, `SECRET_KEY`, session cookies, or full evidence file contents are rendered in the audit viewers, security overview, or SMTP notification bodies. `SMTP_PASSWORD` is never returned by `get_smtp_status()` or displayed on `/audit/smtp`.
3. **Throttled SMTP Security Alerts:**
   - Disabled by default (`SMTP_ENABLED=False`). Supports both STARTTLS (`SMTP_USE_TLS`) and implicit SSL (`SMTP_USE_SSL`).
   - Sends notifications for account lockouts (1 alert per lockout event, not every failed attempt), unauthorized `403` access denials (`UNAUTHORIZED_ACCESS`), evidence integrity verification/download failures (`EVIDENCE_INTEGRITY_FAILURE`), and administrator user-lifecycle changes (`ADMIN_ACCOUNT_CHANGE`).
   - Deduplicates repeated identical alerts within `SECURITY_ALERT_THROTTLE_SECONDS` (default `300`) by checking recent `AuditLog(action='SECURITY_ALERT_SENT')` entries.
4. **Failure Isolation & Timeout Safety:** Security alerts execute after the primary database transaction commits using a bounded socket timeout (`SMTP_TIMEOUT_SECONDS`). SMTP exceptions are caught safely, recorded as `SECURITY_ALERT_FAILED` audit entries, and never abort database security logging or expose raw stack traces to the UI.


---

## Phase 8 Final Security Review Summary

- **No Hardcoded Secrets:** Verified across `app/`, `scripts/`, and `migrations/`; `SECRET_KEY`, `SMTP_USERNAME`, and `SMTP_PASSWORD` come exclusively from environment variables. `.env`, `instance/`, `*.db*`, `.venv/`, and caches are excluded in `.gitignore`.
- **Debug & Transport:** `wsgi.py` enforces `DEBUG=False`, binds safely to `127.0.0.1` by default, keeps `HttpOnly` + `SameSite=Lax` cookies, and documents TLS reverse-proxy setup with `SESSION_COOKIE_SECURE=True` in `docs/DEPLOYMENT.md`.
- **Injection & Template Safety:** SQLAlchemy parameterized ORM queries are used across all services (only fixed SQLite PRAGMAs use `text()`), ReportLab PDF text uses `xml.sax.saxutils.escape`, and CSV exports neutralize leading `=`, `+`, `-`, `@`, `\t`, `\r` characters.
- **Authorization & Evidence Security:** Backend routes and service helpers enforce role-based and object-level checks, CSRF tokens on all POST state changes, private out-of-webroot storage (`EVIDENCE_STORAGE_DIR`), magic-byte + extension validation, 50 MB size cap, and SHA-256 verification on download without creating duplicate custody transitions.
- **Known Prototype Limitations:** Application-level append-only rules and SQLite custody hash chaining do not stop direct modification by a user with privileged local OS filesystem or SQLite write access. Production deployments require strict NTFS ACLs, WORM backups, and external log/SIEM shipping.
