# Testing Guide

## Test Framework & Isolation

Automated tests run via **Pytest** (`pyproject.toml` configures `testpaths = ["tests"]` and `-p no:flask` to prevent `pytest-flask` from pushing an outer request context across `test_client()` calls).

Each test uses an isolated temporary SQLite file (`tmp_path / "test_locker.db"`) with `PRAGMA foreign_keys=ON`, `PRAGMA journal_mode=WAL`, and real `WTF_CSRF_ENABLED=True` form tokens extracted via `tests/conftest.py`.

Run the full suite:

```powershell
.\.venv\Scripts\python.exe -m pytest
```

---

## Test Modules & Legacy Test Case Mapping

| File | Coverage | Preserved Test Case IDs |
| :--- | :--- | :--- |
| `tests/test_phase1_auth_and_security.py` | App config, SQLite PRAGMAs, CLI `init_db.py` & `create_admin.py`, login/POST logout, CSRF, 3-strike 15m lockout & mocked SMTP alert, 4-role dashboard 403 matrix, inactive user blocking, password change | `TC-01`, `TC-02`, `TC-11` |
| `tests/test_phase2_users_and_dashboards.py` | Admin user creation/edit/filter, self-demotion/self-deactivation blocks, unlock, password reset, validation, non-admin 403 matrix, role dashboards | `TC-03`, `TC-11`, `TC-12` |
| `tests/test_phase3_cases_and_suspects.py` | Case registration, uniqueness, investigator assignment/reassignment & invalid/inactive rejection, status transitions & archival lock, multi-suspect registration & duplicate reference checks, object-level URL isolation (`investigator`, `evidence_staff`, `admin`), CSRF on POST routes, real dashboard stats | `TC-04`, `TC-05`, `TC-11`, `TC-12` |
| `tests/test_phase4_evidence.py` | Evidence registration, cross-case suspect rejection, 8-format uploads, signature spoofing, 50 MB / size cap & 413 handling, path traversal rejection, UUID storage outside `static/`, SHA-256 hashing, immutable uploader snapshots, tamper & missing-file detection, download auditing without custody duplication, RBAC & archival | `TC-06`, `TC-07`, `TC-08`, `TC-11`, `TC-12` |
| `tests/test_phase5_custody.py` | Initial `COLLECTED`+`REGISTERED` events, idempotent historical backfill, receipt/storage/retrieval/return/transfer workflows, state-machine rejections, self/inactive/unauthorized transfer blocks, explicit integrity verification, hash-chain tamper detection, duplicate & concurrent transition guards, 4-role RBAC & CSRF | `TC-09`, `TC-11`, `TC-12` |
| `tests/test_phase6_reports.py` | Case Summary, Evidence Inventory, Chain-of-Custody, and Suspect Summary PDF/CSV exports, multi-page PDF headers, tamper flag in custody reports, UTF-8 BOM + CSV formula injection protection, role matrix & investigator scoping, sensitive suspect masking, invalid date-range/filter validation, empty report handling, CSRF & `REPORT_EXPORTED` auditing | `TC-11`, `TC-12` |

---

## Latest Verified Execution (Phase 6)

Command: `.\.venv\Scripts\python.exe -m pytest`  
Result: **36 passed in 27.77s** (0 failed, 0 skipped, 0 warnings).


---

## Phase 7 Test Coverage (`tests/test_phase7_audit_and_alerts.py`)

Automated Pytest verification runs with `SMTP_ENABLED=False` by default and monkeypatches `smtplib.SMTP` / `smtplib.SMTP_SSL` when verifying alert delivery so zero real network emails are sent.

Covered scenarios:
- Administrator-only access to `/audit/security`, `/audit/logs`, `/audit/login-attempts`, `/audit/smtp`, and `403` enforcement for `police_staff`, `evidence_staff`, and `investigator`.
- Audit Log pagination (page 1/2), newest-first ordering, multi-field filtering (`username`, `action`, `outcome`, `reference`), invalid date range validation, no password hashes displayed, and 404/405 rejection on edit/delete attempts.
- Login Attempt viewer filtering (`failed`, `success`, `lockout_triggered`, `locked_accounts`), active lockout banner, and preservation of the 3-failure / 15-minute lockout policy.
- Security Overview 24h / 7d metric calculations and live locked-account reporting.
- Mocked SMTP alerts for lockout, SSL mode (`SMTP_SSL`), throttling/deduplication, failure resilience (`OSError` does not roll back `EVIDENCE_INTEGRITY_FAILURE` and records `SECURITY_ALERT_FAILED`), credential hiding on `/audit/smtp`, and CSRF-protected `POST /audit/smtp/test`.

**Latest Verified Full Test Run (Phases 1–7):**

```powershell
.\.venv\Scripts\python.exe -m pytest
# Result: 42 passed in 35.29s (0 failed, 0 skipped, 0 warnings)
```


---

## Phase 8 Final Integration, Migration & Waitress Coverage (`tests/test_phase8_integration.py`)

Covered validations:
- Full end-to-end journey (`Auth -> Users -> Cases/Suspects -> Evidence Upload -> Custody Receipt/Storage/Verify/Retrieve/Return/Hash-Chain -> Download Separation -> All 4 PDF/CSV Exports -> Audit Viewer & Security Overview`).
- Fresh SQLite initialization purely through `flask db upgrade` + idempotent `scripts/init_db.py` (`8` tables created, `PRAGMA foreign_keys=1`, `journal_mode=WAL`).
- Waitress WSGI hardening (`create_wsgi_app()`, `DEBUG=False`, CSRF/cookie/upload cap flags, clean `wsgi.py` exit on missing `SECRET_KEY` without traceback/secret leak) plus live Waitress HTTP `200` verification (`Server: waitress`, `X-Frame-Options: DENY`).
- `.env.example`, `setup.bat`, and `run.bat` portability and placeholder checks.

**Latest Verified Full Test Run (Phases 1–8):**

```powershell
.\.venv\Scripts\python.exe -m pytest
# Result: 46 passed in 39.71s (0 failed, 0 skipped, 0 warnings)
```
