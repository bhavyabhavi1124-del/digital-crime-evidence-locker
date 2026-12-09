# Route & Endpoint Documentation

All `POST` endpoints enforce Flask-WTF CSRF protection and `GET` endpoints remain read-only.

## Authentication (`/auth`)
- `GET, POST /auth/login` — Public login page and credential submission.
- `POST /auth/logout` — Authenticated (all roles); clears session and records `LOGOUT`.
- `GET, POST /auth/change-password` — Authenticated active users; enforces 10-char password policy.

## Dashboards
- `GET /` — Redirects authenticated user to role dashboard, else `/auth/login`.
- `GET /admin/dashboard` — `admin` only.
- `GET /police/dashboard` — `police_staff` only.
- `GET /evidence-room/dashboard` — `evidence_staff` only.
- `GET /investigation/dashboard` — `investigator` only.

## User Management (`/admin/users`) — `admin` only
- `GET /admin/users` — List and filter users (`q`, `role`, `status`).
- `GET, POST /admin/users/create` — Create user account.
- `GET, POST /admin/users/<int:user_id>/edit` — Update user metadata, role, and active status.
- `POST /admin/users/<int:user_id>/toggle-active` — Activate/deactivate target user (self-deactivation blocked).
- `POST /admin/users/<int:user_id>/unlock` — Clear temporary lockout and failure counters.
- `GET, POST /admin/users/<int:user_id>/reset-password` — Admin password reset.

## Case Management (`/cases`)
- `GET /cases` — All active roles (`investigator` scoped to `assigned_investigator_id == current_user.id`); filters: `q`, `status`, `crime_type`, `investigator_id`, `page`.
- `GET, POST /cases/create` — `police_staff` only.
- `GET /cases/<int:case_id>` — All active roles (object-level check for `investigator`; `403` + `ACCESS_DENIED` audit on unauthorized case ID).
- `GET, POST /cases/<int:case_id>/edit` — `police_staff` only (blocked when `ARCHIVED`).
- `POST /cases/<int:case_id>/assign` — `police_staff` only; assigns/reassigns active `investigator`.
- `POST /cases/<int:case_id>/status` — `police_staff` only; enforces `ALLOWED_CASE_TRANSITIONS`.

## Suspect Management (`/suspects`)
- `GET /suspects` — All active roles (`investigator` scoped to assigned cases); filters: `q`, `case_id`, `status`, `archived`, `page`.
- `GET, POST /suspects/create` and `/cases/<int:case_id>/suspects/create` — `police_staff` only.
- `GET /suspects/<int:suspect_id>` — All active roles (object-level check for `investigator`; `contact_info`/`address` hidden for `evidence_staff`).
- `GET, POST /suspects/<int:suspect_id>/edit` — `police_staff` only (case association locked; supports `is_archived`).

## Evidence Management (`/evidence`)
- `GET /evidence` — All active roles (`investigator` scoped to assigned cases); filters: `q`, `case_id`, `suspect_id`, `evidence_type`, `collection_date`, `uploader_id`, `custody_status`, `archived`, `page`.
- `GET, POST /evidence/register` — `police_staff` only; multipart upload (50 MB max, 8 formats), streaming SHA-256, uploader snapshots, and `EVIDENCE_REGISTERED` audit log.
- `GET /evidence/<int:evidence_id>` — All active roles (object-level check for `investigator`; physical storage paths never exposed).
- `GET /evidence/<int:evidence_id>/download` — All active roles (object-level check for `investigator`). Recomputes SHA-256 from stored file before streaming; logs `EVIDENCE_DOWNLOADED` / `ADMIN_EVIDENCE_ACCESSED` (or `EVIDENCE_INTEGRITY_FAILURE` + `409`/`404` on tamper/missing). **Never creates `CHAIN_OF_CUSTODY` records or mutates `custody_status`.**
- `POST /evidence/<int:evidence_id>/archive` — `admin` only (CSRF-protected); sets `is_archived=True` and logs `EVIDENCE_ARCHIVED` while preserving files and snapshots.
- `GET /evidence/api/cases/<int:case_id>/suspects` — `police_staff` only; JSON suspect list for dynamic form filtering.

## Chain-of-Custody Management (`/custody`)
- `GET /custody` — `admin`, `evidence_staff`; recent custody and integrity event overview.
- `GET /custody/pending` — `evidence_staff` only; registered evidence awaiting receipt and received/returned items awaiting locker storage.
- `GET /custody/evidence/<int:evidence_id>` — All active roles (`investigator` scoped to assigned cases); chronological custody timeline, hash-chain verification badge, and separated file download audit activity.
- `GET, POST /custody/evidence/<int:evidence_id>/receive` — `evidence_staff` only (`REGISTERED -> RECEIVED`).
- `GET, POST /custody/evidence/<int:evidence_id>/storage` — `evidence_staff` only (`RECEIVED | TRANSFERRED | RETURNED -> STORED`).
- `GET, POST /custody/evidence/<int:evidence_id>/transfer` — `evidence_staff` only (rejects self-transfers, inactive users, and unauthorized roles).
- `GET, POST /custody/evidence/<int:evidence_id>/retrieve` — `evidence_staff` or assigned `investigator` (`STORED | TRANSFERRED | RETURNED -> RETRIEVED`).
- `GET, POST /custody/evidence/<int:evidence_id>/return` — `evidence_staff` or assigned holding `investigator` (`RETRIEVED | TRANSFERRED -> RETURNED`).
- `POST /custody/evidence/<int:evidence_id>/verify-integrity` — `admin`, `evidence_staff`, or assigned `investigator`; recomputes SHA-256 and appends `INTEGRITY_VERIFIED` or `INTEGRITY_FAILED` without altering `custody_status`.


## Reports & Exports (`/reports`)
- `GET /reports` — All active roles; renders the Reports dashboard displaying only report types authorized for the current role.
- `POST /reports/export` — All active roles (CSRF-protected); validates filters (`report_type`, `export_format`, `case_number`, `case_status`, `evidence_code`, `evidence_type`, `custody_status`, `investigator_id`, `date_from`, `date_to`), enforces role matrix (`admin`, `police_staff`, `investigator` -> all 4 reports scoped by role; `evidence_staff` -> `evidence_inventory` & `chain_of_custody` only; `403` + `ACCESS_DENIED` on unauthorized report type), generates PDF or UTF-8-BOM CSV in memory, logs `REPORT_EXPORTED`, and streams attachment download.


---

## Phase 7: Audit Logs, Security Overview & SMTP Verification (`audit_bp`, `/audit/*`)

All routes under `/audit/*` are strictly restricted to authenticated, active **System Administrators** (`@roles_required("admin")`) and return `403 Forbidden` (plus `ACCESS_DENIED` audit log and throttled security alert) for non-admin roles.

| Route | Method | Access | Purpose |
| :--- | :--- | :--- | :--- |
| `/audit/security` | `GET` | `admin` | Security Overview dashboard with 24h & 7d DB-backed metrics, active lockouts, recent incidents, and SMTP configuration badge |
| `/audit/logs` | `GET` | `admin` | Paginated (25/page), newest-first read-only Audit Log viewer; filters by `username`, `action`, `outcome`, `reference`, `date_from`, `date_to` |
| `/audit/login-attempts` | `GET` | `admin` | Paginated (25/page), newest-first Login Security & Attempt viewer; filters by `username`, `status` (`failed`, `success`, `lockout_triggered`, `locked_accounts`), `date_from`, `date_to` |
| `/audit/smtp` | `GET` | `admin` | Safe SMTP configuration status page (host, port, TLS/SSL mode, sender, recipient, password-set boolean without exposing `SMTP_PASSWORD`) |
| `/audit/smtp/test` | `POST` | `admin` | CSRF-protected test email trigger to `SECURITY_ALERT_RECIPIENT`; logs `SMTP_TEST_SENT` or `SMTP_TEST_FAILED` without raw exception leakage |


---

## Phase 8: Production WSGI Entry Point (`wsgi.py` / Waitress)

- **`wsgi.py`** exposes `create_wsgi_app()` (usable with `waitress-serve --call wsgi:create_wsgi_app` or directly via `python wsgi.py` / `run.bat`).
- Forces `app.debug = False` and `DEBUG = False`, requires `SECRET_KEY`, applies security response headers (`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, authenticated `Cache-Control: no-store`), and defaults to `http://127.0.0.1:8000`.
