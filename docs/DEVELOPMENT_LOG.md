# Development Log

This log tracks implementation progress across all eight planned phases of the **Digital Crime Evidence Protection Locker System**.

---

## Project Development Roadmap

| Phase | Title | Status |
| :--- | :--- | :--- |
| **Phase 1** | Project Foundation, Database, and Authentication | **Completed** |
| **Phase 2** | User Management and Role-Based Dashboards | **Completed** |
| **Phase 3** | Case and Suspect Management | **Completed** |
| **Phase 4** | Evidence Registration, Upload, and Retrieval | **Completed** |
| **Phase 5** | Chain-of-Custody Management | **Completed** |
| **Phase 6** | Reports, PDF and CSV Exports | **Completed** |
| **Phase 7** | Audit Logs, Lockout Security, and SMTP Alerts | Pending |
| **Phase 8** | Integration, Testing, Documentation, and Deployment | Pending |

---

## Phase 1 Summary: Project Foundation, Database, and Authentication

**Goal:** Establish the Modular Monolith Flask architecture, SQLite database foundation with security PRAGMAs, user/audit/login-attempt models, authentication workflows, role-based authorization decorators, lockout security, and automated Pytest verification.

### Files Created in Phase 1

- **Project Root & Config:**
  - `.env.example`
  - `.gitignore`
  - `pyproject.toml`
  - `requirements.txt`
  - `run.py`
  - `README.md`
- **Documentation (`docs/`):**
  - `docs/PROJECT_ARCHITECTURE.md`
  - `docs/SECURITY.md`
- **Application Core (`app/`):**
  - `app/__init__.py` (Application Factory, SQLite PRAGMAs, security headers, error handlers)
  - `app/config.py` (`DevelopmentConfig`, `TestingConfig`, `ProductionConfig`)
  - `app/extensions.py` (`db`, `migrate`, `login_manager`, `csrf`)
- **Models (`app/models/`):**
  - `app/models/__init__.py` (`utc_now` helper & model exports)
  - `app/models/user.py` (`User` with role `CHECK` constraint and `LoginAttempt`)
  - `app/models/audit.py` (`AuditLog`)
- **Security Layer (`app/security/`):**
  - `app/security/__init__.py`
  - `app/security/decorators.py` (`@active_user_required`, `@roles_required`)
  - `app/security/validators.py` (`validate_password_strength`)
- **Services (`app/services/`):**
  - `app/services/__init__.py`
  - `app/services/audit_service.py` (`record_audit`)
  - `app/services/auth_service.py` (`authenticate_user`, `record_logout_event`, `change_user_password`)
  - `app/services/email_service.py` (`send_lockout_alert`)
- **Blueprints (`app/blueprints/`):**
  - `app/blueprints/__init__.py`
  - `app/blueprints/auth/__init__.py`, `forms.py`, `routes.py`
  - `app/blueprints/dashboards/__init__.py`, `routes.py`
- **Templates & Static Assets:**
  - `app/static/css/app.css`
  - `app/templates/base.html`
  - `app/templates/auth/login.html`, `change_password.html`
  - `app/templates/dashboards/role_dashboard.html`
  - `app/templates/errors/400.html`, `403.html`, `404.html`, `500.html`
- **CLI Scripts (`scripts/`):**
  - `scripts/init_db.py`
  - `scripts/create_admin.py`
- **Tests (`tests/`):**
  - `tests/conftest.py`
  - `tests/test_phase1_auth_and_security.py`

### Features Implemented in Phase 1

1. **Application Factory & Configuration:** Environment-driven configuration with strict `SECRET_KEY` requirement outside testing.
2. **SQLite Security & Integrity Setup:** Connection-level `PRAGMA foreign_keys=ON;` and `PRAGMA journal_mode=WAL;`.
3. **Database Models:** `users`, `login_attempts`, and `audit_logs` tables with constraints and indexes.
4. **Password Security:** Salted `scrypt` hashing via Werkzeug and 10-character complexity enforcement.
5. **Authentication & Session Hardening:** Bootstrap 5 login page, `POST`-only CSRF-protected logout, authenticated password change, `HttpOnly`/`SameSite=Lax` cookies, `strong` Flask-Login session protection, open-redirect check, and `session.clear()` on login/logout.
6. **Role-Based Access Control:** Backend `@roles_required` and `@active_user_required` decorators for all four roles (`admin`, `police_staff`, `evidence_staff`, `investigator`) with `ACCESS_DENIED` audit logging on HTTP `403`.
7. **Lockout & SMTP Preparation:** 3 consecutive failed logins trigger a configurable 15-minute lockout and at most one SMTP alert per lockout event (with `SMTP_ENABLED=False` default so delivery is never faked).
8. **CLI Bootstrapping:** `scripts/init_db.py` and `scripts/create_admin.py` for database setup and admin creation without hardcoded credentials.

### Phase 1 Test Results

Command: `.\.venv\Scripts\python.exe -m pytest`  
Result: **10 passed in 5.33s** (0 failed, 0 skipped)

- `test_app_requires_secret_key_outside_testing` — PASSED
- `test_database_initializes_with_sqlite_pragmas` — PASSED
- `test_init_db_script_initializes_sqlite_database` — PASSED
- `test_create_admin_script_bootstraps_hashed_admin` — PASSED
- `test_successful_login_and_post_logout_invalidates_session` — PASSED
- `test_invalid_login_rejected_and_csrf_enforced` — PASSED
- `test_three_consecutive_failures_trigger_15_min_lockout_and_single_smtp_alert` — PASSED
- `test_all_four_roles_authenticate_and_unauthorized_dashboards_return_403` — PASSED
- `test_inactive_user_cannot_login_or_keep_active_session` — PASSED
- `test_authenticated_user_can_change_password` — PASSED

### Phase 1 Environment & Manual Browser Verification (2026-12-09)

- **Environment & Database:** Verified `.venv`, zero broken dependencies (`pip check`), `.env` with non-placeholder `SECRET_KEY`, and `instance/locker.db` with `PRAGMA foreign_keys=1`, `PRAGMA journal_mode=wal`, and tables `['audit_logs', 'login_attempts', 'users']`.
- **Administrator Bootstrap:** Verified active System Administrator account exists in SQLite (`role='admin'`, `is_active=True`) created via `scripts/create_admin.py` (`ADMIN_BOOTSTRAPPED` audit entry recorded).
- **Manual Browser Workflow (`http://127.0.0.1:5000/auth/login`):**
  - Administrator login succeeded and redirected to `/admin/dashboard` (`HTTP 200`).
  - Dashboard displayed the administrator's username and `System Administrator` role.
  - Clicking **Sign Out** (`POST /auth/logout`) redirected to `/auth/login` (`HTTP 302` -> `200`) with the logout confirmation message.
  - Revisiting `/admin/dashboard` after logout redirected back to `/auth/login` (`HTTP 302`, `Location: /auth/login?next=%2Fadmin%2Fdashboard`).
- **Audit & Login Attempt Verification:** Verified `LOGIN_SUCCESS` and `LOGOUT` entries in `audit_logs` and successful authentication records in `login_attempts`.
- **Server Shutdown:** Stopped the Flask development server cleanly (`127.0.0.1:5000` closed).

---

## Phase 2 Summary: User Management and Role-Based Dashboards

**Goal:** Deliver full System Administrator user lifecycle management with backend RBAC enforcement and replace Phase 1 dashboard shells with four dedicated role-specific dashboards.

### Files Created / Modified in Phase 2

- **Services:**
  - `app/services/user_service.py` (user CRUD, role assignment, activation/deactivation, unlock, password reset, dashboard aggregations)
- **Blueprints & Forms:**
  - `app/blueprints/__init__.py` (registered `admin_bp`)
  - `app/blueprints/admin/__init__.py`, `forms.py`, `routes.py` (`/admin/users*` routes)
  - `app/blueprints/dashboards/routes.py` (wired dedicated dashboards and real summary/activity data)
- **Templates:**
  - `app/templates/base.html` (role-aware `User Management` link for System Administrators)
  - `app/templates/admin/users_list.html`, `user_create.html`, `user_edit.html`, `user_reset_password.html`
  - `app/templates/dashboards/admin_dashboard.html`, `police_dashboard.html`, `evidence_room_dashboard.html`, `investigation_dashboard.html`
  - Removed obsolete `app/templates/dashboards/role_dashboard.html`
- **Tests:**
  - `tests/test_phase2_users_and_dashboards.py` (preserving reference test case IDs `TC-03`, `TC-11`, `TC-12`)

### Features Implemented in Phase 2

1. **System Administrator User Management (`/admin/users`):**
   - List and filter users by search query (`username`, `full_name`, `email`, `badge_or_staff_id`), role, and account status (`active`, `inactive`, `locked`).
   - Create users with unique username/email/badge validation, 10-character password policy, salted `scrypt` hashing, and `USER_CREATED` audit logging (`TC-03`, `TC-12`).
   - Edit user profile, role, and active status while blocking admin self-demotion or self-deactivation (`USER_UPDATED`).
   - CSRF-protected `POST` account activation/deactivation (`USER_ACTIVATED` / `USER_DEACTIVATED`), manual lockout reset (`USER_UNLOCKED`), and administrative password reset (`ADMIN_PASSWORD_RESET`).
   - All `/admin/users*` endpoints enforced via `@roles_required('admin')` (`TC-11`).
2. **Role-Specific Dashboards:**
   - `System Administrator Dashboard`: Live user/active/inactive/locked counts, role distribution, recent audit events, and quick links to User Management.
   - `Police Station Staff Dashboard`, `Evidence Room Staff Dashboard`, and `Investigation Staff Dashboard`: Role-specific operational scope views and personal recent audit activity, strictly isolated per role.

### Phase 2 Test Results

Command: `.\.venv\Scripts\python.exe -m pytest`  
Result: **17 passed in 9.39s** (0 failed, 0 skipped, 0 warnings) — 10 Phase 1 tests + 7 Phase 2 tests:

- `test_tc03_admin_creates_user_and_new_user_can_login` — PASSED (`TC-03`)
- `test_tc12_user_creation_input_validation_and_uniqueness` — PASSED (`TC-12`)
- `test_tc11_non_admin_roles_denied_user_management_routes` — PASSED (`TC-11`)
- `test_admin_lists_filters_and_edits_user_without_self_demotion` — PASSED
- `test_admin_toggle_active_and_self_deactivation_blocked` — PASSED
- `test_admin_unlocks_locked_account_and_resets_password` — PASSED
- `test_role_dashboards_render_real_summaries_and_csrf_on_admin_posts` — PASSED

---

## Phase 3 Summary: Case and Suspect Management

**Goal:** Implement full Case and Suspect management with Alembic schema migrations, service-layer validation, object-level RBAC, audit logging, and real database-backed dashboard metrics.

### Files Created / Modified in Phase 3

- **Migrations (`migrations/`):**
  - Initialized Alembic (`migrations/`) and applied `migrations/versions/68a6e0da0768_add_cases_and_suspects_tables.py` preserving all existing Phase 1/2 SQLite records.
- **Models & Security:**
  - `app/models/case.py` (`Case` and `Suspect` models, constraints, indexes, transition rules)
  - `app/models/__init__.py` (exported `Case`, `Suspect`, and lifecycle constants)
  - `app/security/permissions.py` (object-level authorization & query scoping)
- **Services:**
  - `app/services/case_service.py` (case CRUD, active-investigator assignment validation, status transition validation, metrics)
  - `app/services/suspect_service.py` (suspect registration, same-case reference duplicate checks, editing, soft archival)
- **Blueprints, Forms & Templates:**
  - `app/blueprints/__init__.py` (registered `cases_bp` and `suspects_bp`)
  - `app/blueprints/cases/__init__.py`, `forms.py`, `routes.py`
  - `app/blueprints/suspects/__init__.py`, `forms.py`, `routes.py`
  - `app/blueprints/dashboards/routes.py` (wired `get_case_dashboard_metrics`)
  - `app/templates/base.html` (added `Cases` and `Suspects` navigation links)
  - `app/templates/cases/` (`cases_list.html`, `case_create.html`, `case_detail.html`, `case_edit.html`)
  - `app/templates/suspects/` (`suspects_list.html`, `suspect_create.html`, `suspect_detail.html`, `suspect_edit.html`)
  - Updated `app/templates/dashboards/` (`admin_dashboard.html`, `police_dashboard.html`, `evidence_room_dashboard.html`, `investigation_dashboard.html`)
- **Tests & Documentation:**
  - `tests/test_phase3_cases_and_suspects.py` (preserving reference test case IDs `TC-04`, `TC-05`, `TC-11`, `TC-12`)
  - Updated `README.md`, `docs/PROJECT_ARCHITECTURE.md`, `docs/DEVELOPMENT_LOG.md`
  - Created `docs/DATABASE_SCHEMA.md`, `docs/API_DOCUMENTATION.md`, `docs/TESTING.md`

### Phase 3 Test Results

Command: `.\.venv\Scripts\python.exe -m pytest`  
Result: **22 passed in 24.63s** (0 failed, 0 skipped, 0 warnings) — 10 Phase 1 + 7 Phase 2 + 5 Phase 3 tests:

- `test_tc04_police_registers_case_uniqueness_and_validation` — PASSED (`TC-04`, `TC-12`)
- `test_case_investigator_assignment_reassignment_and_invalid_rejected` — PASSED
- `test_case_update_status_transitions_and_search_filters` — PASSED
- `test_tc05_suspect_registration_validation_and_duplicate_checks` — PASSED (`TC-05`, `TC-12`)
- `test_tc11_object_level_rbac_and_csrf_for_cases_and_suspects` — PASSED (`TC-11`)

---

## Phase 4 Summary: Digital Evidence Registration, Secure File Upload, and Retrieval

**Goal:** Deliver the `EVIDENCE` model and migration, 50 MB / 8-format upload validation, private UUID storage, streaming SHA-256 hashing, immutable uploader snapshots, integrity-verified downloads without custody duplication, and controlled administrative archival.

### Files Created / Modified in Phase 4

- **Migrations (`migrations/`):**
  - `migrations/versions/269faef99794_add_evidence_table.py` (added `evidence` table and `ix_evidence_collected_by_id` + indexes while preserving all existing records)
- **Models & Security:**
  - `app/models/evidence.py` (`Evidence` model with uploader snapshots, file/SHA-256 metadata, custody & integrity status, archival flag)
  - `app/models/__init__.py` (exported `Evidence` and status/type constants)
  - `app/security/hashing.py` (`compute_file_sha256`, `resolve_safe_storage_path`)
  - `app/security/validators.py` (8-format allowlist, path traversal guard, `filetype` magic-byte & UTF-8 text signature verification)
  - `app/security/permissions.py` (`can_view_evidence`, `scope_evidence_query`, `authorize_evidence_view_or_403`)
- **Services, Blueprints, Forms & Templates:**
  - `app/services/evidence_service.py` (atomic UUID upload + SHA-256 + orphan rollback, search/filters, SHA-256 download verification, admin archival, dashboard metrics)
  - `app/blueprints/__init__.py` (registered `evidence_bp`)
  - `app/blueprints/evidence/__init__.py`, `forms.py`, `routes.py`
  - `app/blueprints/cases/routes.py` & `app/templates/cases/case_detail.html` (linked evidence table & registration link)
  - `app/blueprints/dashboards/routes.py` & all 4 dashboard templates (live evidence metrics)
  - `app/__init__.py` & `app/templates/errors/413.html` (`413 File Too Large` handler)
  - `app/templates/base.html` (added `Evidence` navigation link)
  - `app/templates/evidence/` (`evidence_list.html`, `evidence_register.html`, `evidence_detail.html`)
- **Tests & Documentation:**
  - `tests/test_phase4_evidence.py` (`TC-06`, `TC-07`, `TC-08`, `TC-11`, `TC-12`)
  - Updated `README.md`, `docs/DEVELOPMENT_LOG.md`, `docs/PROJECT_ARCHITECTURE.md`, `docs/DATABASE_SCHEMA.md`, `docs/API_DOCUMENTATION.md`, `docs/SECURITY.md`, `docs/TESTING.md`, `docs/LOCAL_SETUP.md`

### Phase 4 Test Results

Command: `.\.venv\Scripts\python.exe -m pytest`  
Result: **26 passed in 20.45s** (0 failed, 0 skipped, 0 warnings) — 10 Phase 1 + 7 Phase 2 + 5 Phase 3 + 4 Phase 4 tests:

- `test_tc06_evidence_registration_suspect_cross_case_and_validation` — PASSED (`TC-06`, `TC-12`)
- `test_tc07_supported_formats_signature_path_traversal_and_snapshot_immutability` — PASSED (`TC-07`)
- `test_oversized_upload_rejected_without_orphan_file` — PASSED
- `test_tc08_tc11_download_integrity_rbac_filters_and_no_custody_duplication` — PASSED (`TC-08`, `TC-11`)

---

## Phase 5 Summary: Chain-of-Custody Management

**Goal:** Deliver the append-only, hash-chained `CHAIN_OF_CUSTODY` ledger across all 9 event types, centralized state-transition and concurrency validation, initial/backfill custody history, all 5 operational custody workflows, explicit integrity verification events, and role-scoped custody views.

### Files Created / Modified in Phase 5

- **Migrations & Scripts:**
  - `migrations/versions/7b016a84cde4_add_chain_of_custody_table_and_evidence_.py`
  - `scripts/backfill_custody.py` (idempotent initial custody history backfill for pre-Phase 5 evidence)
- **Models & Services:**
  - `app/models/custody.py` (`ChainOfCustody` model with all 9 event types and hash-chain fields)
  - `app/models/evidence.py` (added `current_storage_location` and `current_locker_reference`)
  - `app/models/__init__.py`
  - `app/services/custody_service.py` (state machine, CAS updates, idempotency keys, hash chaining & verification, backfill, and custody metrics)
  - `app/services/evidence_service.py` (transactional initial `COLLECTED` + `REGISTERED` creation)
- **Blueprints, Forms & Templates:**
  - `app/blueprints/__init__.py` (registered `custody_bp`)
  - `app/blueprints/custody/__init__.py`, `forms.py`, `routes.py`
  - `app/blueprints/dashboards/routes.py` & dashboard templates (`admin_dashboard.html`, `evidence_room_dashboard.html`, `investigation_dashboard.html`)
  - `app/templates/base.html` & `app/templates/evidence/evidence_detail.html`
  - `app/templates/custody/` (`custody_overview.html`, `pending_receipts.html`, `custody_history.html`, `custody_receive.html`, `custody_storage.html`, `custody_transfer.html`, `custody_retrieve.html`, `custody_return.html`)
- **Tests & Documentation:**
  - `tests/test_phase5_custody.py` (`TC-09`, `TC-11`, `TC-12`)
  - Updated `README.md`, `docs/DEVELOPMENT_LOG.md`, `docs/PROJECT_ARCHITECTURE.md`, `docs/DATABASE_SCHEMA.md`, `docs/API_DOCUMENTATION.md`, `docs/SECURITY.md`, `docs/TESTING.md`

### Phase 5 Test Results

Command: `.\.venv\Scripts\python.exe -m pytest`  
Result: **31 passed in 50.52s** (0 failed, 0 skipped, 0 warnings) — 10 Phase 1 + 7 Phase 2 + 5 Phase 3 + 4 Phase 4 + 5 Phase 5 tests:

- `test_initial_custody_creation_and_idempotent_historical_backfill` — PASSED
- `test_tc09_receipt_storage_retrieval_return_and_invalid_transitions` — PASSED (`TC-09`)
- `test_transfers_reject_self_inactive_and_unauthorized_recipients` — PASSED
- `test_explicit_integrity_events_and_download_separation` — PASSED
- `test_append_only_hash_chain_tamper_detection_concurrency_and_rbac` — PASSED (`TC-11`)

---

## Phase 6 Summary: Evidence Reports and PDF/CSV Export

**Goal:** Deliver role-scoped, in-memory PDF (ReportLab) and UTF-8-BOM CSV exports across Case Summary, Evidence Inventory, Chain-of-Custody, and Suspect Summary reports with strict RBAC, formula injection protection, XML escaping, filter validation, and export auditing.

### Files Created / Modified in Phase 6

- **Services & Security:**
  - `app/security/permissions.py` (added `ALLOWED_REPORT_TYPES_BY_ROLE`, `get_allowed_report_types`, `can_generate_report_type`)
  - `app/services/report_service.py` (in-memory ReportLab PDFs with `_NumberedCanvas` page numbers & `repeatRows=1`, UTF-8-BOM CSV with `sanitize_csv_cell`, filter validation, `REPORT_EXPORTED` audit logging)
- **Blueprints, Forms & Templates:**
  - `app/blueprints/__init__.py` (registered `reports_bp`)
  - `app/blueprints/reports/__init__.py`, `forms.py`, `routes.py` (`/reports`, `POST /reports/export`)
  - `app/templates/reports/reports_dashboard.html`
  - `app/templates/base.html` (added `Reports` navigation link)
  - `app/templates/cases/case_detail.html` & `app/templates/custody/custody_history.html` (added CSRF-protected quick-export buttons)
- **Tests & Documentation:**
  - `tests/test_phase6_reports.py` (5 comprehensive test functions covering all 14 Phase 6 requirements)
  - Updated `README.md`, `docs/DEVELOPMENT_LOG.md`, `docs/PROJECT_ARCHITECTURE.md`, `docs/API_DOCUMENTATION.md`, `docs/SECURITY.md`, `docs/TESTING.md`

### Phase 6 Test Results

Command: `.\.venv\Scripts\python.exe -m pytest`  
Result: **36 passed in 27.77s** (0 failed, 0 skipped, 0 warnings) — 10 Phase 1 + 7 Phase 2 + 5 Phase 3 + 4 Phase 4 + 5 Phase 5 + 5 Phase 6 tests:

- `test_pdf_exports_for_all_four_report_types_and_tamper_flag` — PASSED
- `test_csv_exports_formula_injection_and_bom` — PASSED
- `test_multipage_pdf_generation` — PASSED
- `test_report_rbac_investigator_scoping_and_sensitive_masking` — PASSED
- `test_filter_validation_empty_reports_and_csrf_protection` — PASSED

### Deferred Features (Planned for Later Phases)

- **Phase 7:** Audit log and login-attempt UI viewers (`TC-10`) and full alerting workflows.
- **Phase 8:** Full integration testing, `DEPLOYMENT.md`, and Waitress deployment configuration.
- **SMTP Live Verification:** Lockout email sending was tested using a mocked `smtplib.SMTP` client; live mail-server delivery remains unverified until configured in an environment with an SMTP relay.

---

## Current Project Status

- **Completed:** Phases 1, 2, 3, 4, 5 & 6 (verified with 36/36 passing Pytest tests).
- **Next Milestone:** **Phase 7 — Audit Logs, Failed Login Security, and Email Alerts**.


---

## Phase 7: Audit Logs, Failed Login Security, Security Alerts & Email Notifications — **COMPLETED**

- **Implemented Modules & Files:**
  - `app/config.py`, `.env.example`: Added `SMTP_USE_SSL`, `MAIL_DEFAULT_SENDER` (retaining `SMTP_FROM_EMAIL` fallback), and `SECURITY_ALERT_THROTTLE_SECONDS` (default `300`).
  - `app/services/email_service.py`: Added `get_smtp_status()`, TLS/SSL `_deliver_email()`, throttled `send_security_alert()`, and admin `send_test_security_alert()`.
  - `app/services/audit_service.py`: Added `list_audit_logs()`, `list_login_attempts()`, `get_distinct_audit_actions()`, and `get_security_overview_metrics()` (24h & 7d windows + active lockouts).
  - Event alert wiring (post-commit) in `app/security/decorators.py`, `app/security/permissions.py`, `app/services/report_service.py`, `app/services/evidence_service.py`, `app/services/custody_service.py`, and `app/services/user_service.py`.
  - `app/blueprints/audit/` (`__init__.py`, `forms.py`, `routes.py`) and templates (`security_overview.html`, `audit_logs.html`, `login_attempts.html`, `smtp_status.html`), plus navbar/dashboard links in `base.html` and `dashboards/admin_dashboard.html`.
  - `tests/test_phase7_audit_and_alerts.py`: 6 new security, viewer, filtering, throttling, and mocked SMTP tests.
- **Database Migration:** None required (reused existing `audit_logs`, `login_attempts`, and `users` schema without modifying historical records).
- **Actual Phase 1–7 Pytest Results:** `.\.venv\Scripts\python.exe -m pytest` -> **42 passed in 35.29s** (0 failed, 0 skipped, 0 warnings).
- **Next Milestone:** Phase 8 — End-to-End Integration, Deployment Configuration & Final Documentation.


---

## Phase 8: Final Integration, Deployment, Documentation & Portable ZIP Handoff — **COMPLETED**

- **Implemented Deliverables:**
  - `requirements.txt`, `wsgi.py`, `app/config.py`, `app/__init__.py`: Added `waitress>=3.0.0,<4.0`, production WSGI launcher (`127.0.0.1:8000`, `DEBUG=False`), dynamic `SECRET_KEY` fallback, and `MAX_CONTENT_LENGTH` configuration.
  - `migrations/versions/68a6e0da0768_add_cases_and_suspects_tables.py` & `scripts/init_db.py`: Made Alembic migrations fully self-bootstrapping on fresh SQLite databases while remaining idempotent on existing databases.
  - `setup.bat` & `run.bat`: Relative-path (`%~dp0`) Windows setup and Waitress launch scripts.
  - `docs/DEPLOYMENT.md` & `docs/TEAM_HANDOFF.md`, plus completed updates to `README.md`, `docs/LOCAL_SETUP.md`, `docs/PROJECT_ARCHITECTURE.md`, `docs/DATABASE_SCHEMA.md`, `docs/API_DOCUMENTATION.md`, `docs/SECURITY.md`, and `docs/TESTING.md`.
  - `tests/test_phase8_integration.py`: 4 integration, migration, Waitress, and script tests.
- **Actual Phase 1–8 Pytest Results:** `.\.venv\Scripts\python.exe -m pytest` -> **46 passed in 39.71s** (0 failed, 0 skipped, 0 warnings).
- **Live Waitress Verification:** Probed `wsgi.py` Waitress server on `http://127.0.0.1:8123/auth/login` -> `HTTP: 200 Server: waitress X-Frame-Options: DENY`.
