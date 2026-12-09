# Database Schema

The application uses **SQLite** with connection-level enforcement of:
- `PRAGMA foreign_keys=ON;`
- `PRAGMA journal_mode=WAL;`

Schema changes are managed via **Flask-Migrate / Alembic** (`migrations/`).

---

## Implemented Tables (Phases 1–5)

### 1. `users`
- **PK:** `id` (`INTEGER PRIMARY KEY AUTOINCREMENT`)
- **Columns:** `username` (`UNIQUE`, `NOT NULL`, indexed), `email` (`UNIQUE`, `NOT NULL`), `full_name` (`NOT NULL`), `badge_or_staff_id` (`UNIQUE`, `NOT NULL`), `role` (`NOT NULL`, indexed, `CHECK (role IN ('admin', 'police_staff', 'evidence_staff', 'investigator'))`), `password_hash` (`NOT NULL`), `is_active` (`BOOLEAN`, `NOT NULL`, default `1`, indexed), `failed_login_count` (`INTEGER`, `NOT NULL`, default `0`), `locked_until` (`DATETIME`, nullable), `lockout_alert_sent` (`BOOLEAN`, `NOT NULL`, default `0`), `last_login_at` (`DATETIME`, nullable), `created_by_id` (`FK -> users.id`, `ON DELETE SET NULL`), `created_at`, `updated_at`.

### 2. `login_attempts`
- **PK:** `id`
- **Columns:** `user_id` (`FK -> users.id`, `ON DELETE SET NULL`), `username_attempted`, `ip_address`, `user_agent`, `success`, `failure_reason`, `triggered_lockout`, `alert_sent`, `attempted_at`.
- **Indexes:** `ix_login_attempts_user_time (username_attempted, attempted_at)`, `ix_login_attempts_ip_time (ip_address, attempted_at)`.

### 3. `audit_logs`
- **PK:** `id`
- **Columns:** `user_id` (`FK -> users.id`, `ON DELETE SET NULL`, indexed), `username_snapshot`, `role_snapshot`, `action` (indexed), `target_type`, `target_id`, `outcome` (`CHECK (outcome IN ('SUCCESS', 'FAILURE', 'DENIED'))`, indexed), `ip_address`, `user_agent`, `details`, `created_at` (indexed).

### 4. `cases`
- **PK:** `id`
- **Columns:**
  - `case_number` (`VARCHAR(50)`, `UNIQUE`, `NOT NULL`, indexed)
  - `title` (`VARCHAR(200)`, `NOT NULL`)
  - `description` (`TEXT`, `NOT NULL`)
  - `crime_type` (`VARCHAR(100)`, `NOT NULL`, indexed)
  - `incident_date` (`DATETIME`, `NOT NULL`)
  - `location` (`VARCHAR(255)`, `NOT NULL`)
  - `police_station` (`VARCHAR(150)`, `NOT NULL`)
  - `status` (`VARCHAR(30)`, `NOT NULL`, default `'OPEN'`, indexed, `CHECK (status IN ('OPEN', 'UNDER_INVESTIGATION', 'PENDING_REVIEW', 'CLOSED', 'ARCHIVED'))`)
  - `priority` (`VARCHAR(20)`, `NOT NULL`, default `'MEDIUM'`, `CHECK (priority IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL'))`)
  - `created_by_id` (`INTEGER`, `FK -> users.id`, `ON DELETE RESTRICT`, `NOT NULL`)
  - `assigned_investigator_id` (`INTEGER`, `FK -> users.id`, `ON DELETE SET NULL`, nullable, indexed)
  - `created_at`, `updated_at`

### 5. `suspects`
- **PK:** `id`
- **Columns:**
  - `suspect_code` (`VARCHAR(50)`, `UNIQUE`, `NOT NULL`, indexed)
  - `case_id` (`INTEGER`, `FK -> cases.id`, `ON DELETE RESTRICT`, `NOT NULL`, indexed)
  - `full_name` (`VARCHAR(120)`, `NOT NULL`, indexed)
  - `alias` (`VARCHAR(100)`, nullable)
  - `date_of_birth` (`DATE`, nullable)
  - `gender` (`VARCHAR(30)`, nullable)
  - `contact_info` (`VARCHAR(150)`, nullable — hidden from `evidence_staff` in UI)
  - `address` (`TEXT`, nullable — hidden from `evidence_staff` in UI)
  - `national_id_or_ref` (`VARCHAR(80)`, nullable — unique per non-archived suspect within a case)
  - `description` (`TEXT`, `NOT NULL`)
  - `status` (`VARCHAR(30)`, `NOT NULL`, default `'PERSON_OF_INTEREST'`, `CHECK (status IN ('PERSON_OF_INTEREST', 'DETAINED', 'CHARGED', 'CLEARED', 'AT_LARGE'))`)
  - `notes` (`TEXT`, nullable)
  - `is_archived` (`BOOLEAN`, `NOT NULL`, default `0`)
  - `recorded_by_id` (`INTEGER`, `FK -> users.id`, `ON DELETE RESTRICT`, `NOT NULL`)
  - `created_at`, `updated_at`

### 6. `evidence`
- **PK:** `id`
- **Columns:**
  - `evidence_code` (`VARCHAR(60)`, `UNIQUE`, `NOT NULL`, indexed)
  - `case_id` (`INTEGER`, `FK -> cases.id`, `ON DELETE RESTRICT`, `NOT NULL`, indexed)
  - `suspect_id` (`INTEGER`, `FK -> suspects.id`, `ON DELETE SET NULL`, nullable, indexed — validated to belong to `case_id`)
  - `evidence_type` (`VARCHAR(60)`, `NOT NULL`, indexed)
  - `evidence_title` (`VARCHAR(200)`, `NOT NULL`)
  - `description` (`TEXT`, `NOT NULL`)
  - `collected_by_name` (`VARCHAR(120)`, `NOT NULL`)
  - `collected_by_id` (`INTEGER`, `FK -> users.id`, `ON DELETE RESTRICT`, nullable, indexed via `ix_evidence_collected_by_id`)
  - `collection_datetime` (`DATETIME`, `NOT NULL`, indexed)
  - `collection_location` (`VARCHAR(255)`, `NOT NULL`)
  - `collection_method` (`VARCHAR(150)`, `NOT NULL`)
  - `uploaded_by_id` (`INTEGER`, `FK -> users.id`, `ON DELETE RESTRICT`, `NOT NULL`, indexed)
  - `uploaded_by_username_snapshot` (`VARCHAR(64)`, `NOT NULL` — immutable uploader username at upload)
  - `uploaded_by_role_snapshot` (`VARCHAR(30)`, `NOT NULL` — immutable uploader role at upload)
  - `original_filename` (`VARCHAR(255)`, `NOT NULL` — display metadata only)
  - `stored_filename` (`VARCHAR(128)`, `UNIQUE`, `NOT NULL` — UUID filename on disk)
  - `storage_path` (`VARCHAR(255)`, `NOT NULL` — relative path inside `EVIDENCE_STORAGE_DIR`)
  - `file_extension` (`VARCHAR(16)`, `NOT NULL`)
  - `mime_type` (`VARCHAR(120)`, `NOT NULL` — server-assigned canonical MIME type)
  - `file_size` (`INTEGER`, `NOT NULL`, `CHECK (file_size > 0)`)
  - `sha256_hash` (`VARCHAR(64)`, `NOT NULL`, indexed)
  - `custody_status` (`VARCHAR(30)`, `NOT NULL`, default `'REGISTERED'`, indexed, `CHECK (custody_status IN ('REGISTERED', 'RECEIVED', 'STORED', 'TRANSFERRED', 'RETRIEVED', 'RETURNED'))`)
  - `integrity_status` (`VARCHAR(30)`, `NOT NULL`, default `'VERIFIED'`, `CHECK (integrity_status IN ('VERIFIED', 'TAMPER_ALERT', 'MISSING'))`)
  - `current_custodian_id` (`INTEGER`, `FK -> users.id`, `ON DELETE RESTRICT`, nullable, indexed)
  - `current_storage_location` (`VARCHAR(255)`, nullable — mirrors latest `STORED` location)
  - `current_locker_reference` (`VARCHAR(100)`, nullable — mirrors latest `STORED` locker reference)
  - `uploaded_at`, `updated_at`, `last_verified_at` (`DATETIME`)
  - `is_archived` (`BOOLEAN`, `NOT NULL`, default `0`, indexed)

### 7. `chain_of_custody`
- **PK:** `id`
- **Columns:**
  - `evidence_id` (`INTEGER`, `FK -> evidence.id`, `ON DELETE RESTRICT`, `NOT NULL`, indexed)
  - `event_type` (`VARCHAR(30)`, `NOT NULL`, indexed, `CHECK (event_type IN ('COLLECTED', 'REGISTERED', 'RECEIVED', 'STORED', 'TRANSFERRED', 'RETRIEVED', 'RETURNED', 'INTEGRITY_VERIFIED', 'INTEGRITY_FAILED'))`)
  - `from_user_id` (`INTEGER`, `FK -> users.id`, `ON DELETE RESTRICT`, nullable, indexed)
  - `to_user_id` (`INTEGER`, `FK -> users.id`, `ON DELETE RESTRICT`, nullable, indexed)
  - `performed_by_id` (`INTEGER`, `FK -> users.id`, `ON DELETE RESTRICT`, `NOT NULL`, indexed)
  - `event_datetime` (`DATETIME`, `NOT NULL`, indexed)
  - `from_location`, `to_location`, `storage_location` (`VARCHAR(255)`, nullable)
  - `locker_reference` (`VARCHAR(100)`, nullable — preserves historical storage locker references)
  - `notes` (`TEXT`, `NOT NULL`)
  - `expected_hash`, `file_sha256_at_event` (`VARCHAR(64)`, nullable)
  - `verification_result` (`VARCHAR(30)`, nullable)
  - `previous_event_hash` (`VARCHAR(64)`, nullable)
  - `integrity_hash` (`VARCHAR(64)`, `NOT NULL` — deterministic SHA-256 hash chain over canonical event payload + `previous_event_hash`)
  - `idempotency_key` (`VARCHAR(64)`, nullable, indexed)
  - `created_at` (`DATETIME`, `NOT NULL`)
- **Composite Index:** `ix_custody_evidence_event_time (evidence_id, event_datetime, id)`

---

## Relationships (Phases 1–5)

- `users` **1 : M** `cases` (`created_by_id`)
- `users` **1 : M** `cases` (`assigned_investigator_id` — at most one active `investigator` per case)
- `cases` **1 : M** `suspects` (`case_id`, `ON DELETE RESTRICT`)
- `cases` **1 : M** `evidence` (`case_id`, `ON DELETE RESTRICT`)
- `suspects` **1 : M** `evidence` (`suspect_id`, `ON DELETE SET NULL`, cross-case links rejected)
- `users` **1 : M** `evidence` (`uploaded_by_id`, `collected_by_id`, `current_custodian_id`)
- `evidence` **1 : M** `chain_of_custody` (`evidence_id`, `ON DELETE RESTRICT` — append-only)
- `users` **1 : M** `chain_of_custody` (`from_user_id`, `to_user_id`, `performed_by_id`)
- `users` **1 : M** `audit_logs` & `login_attempts`


---

## Fresh Installation vs Existing Database Migration Validation (Phase 8)

- Initial migration revision `68a6e0da0768` inspects the SQLite catalog and creates baseline Phase 1 tables (`users`, `login_attempts`, `audit_logs`) if absent before creating `cases` and `suspects`.
- Subsequent revisions `269faef99794` (`evidence`) and `7b016a84cde4` (`chain_of_custody` + `evidence` snapshot columns) apply sequentially to `alembic_version = 7b016a84cde4 (head)`.
- Both `flask db upgrade` on a fresh SQLite file and upgrading existing databases preserve data and enforce `PRAGMA foreign_keys=ON` and `PRAGMA journal_mode=WAL`.
