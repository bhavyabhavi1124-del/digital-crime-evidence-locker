# Project Architecture

## Overview

The **Digital Crime Evidence Protection Locker System** follows a **Modular Monolith** structure built around Flask's Application Factory, Blueprints, and a dedicated Service Layer.

## Implemented Structure (Phases 1–6)

- `run.py`: Loads `.env` and launches the app factory (`create_app`).
- `app/__init__.py`: Initializes extensions (`SQLAlchemy`, `Flask-Migrate`, `Flask-Login`, `CSRFProtect`), attaches SQLite `PRAGMA` listeners (`foreign_keys=ON`, `journal_mode=WAL`), enforces `SECRET_KEY` presence, registers blueprints, adds security headers, and renders HTTP error pages.
- `app/config.py`: `DevelopmentConfig`, `TestingConfig`, and `ProductionConfig` reading secrets and policy thresholds from environment variables.
- `app/models/`:
  - `user.py`: `User` (with DB `CHECK` constraint on the 4 roles) and `LoginAttempt`.
  - `audit.py`: `AuditLog` (immutable operational/security log with actor snapshots).
  - `case.py`: `Case` (with `assigned_investigator_id`, lifecycle status, priority) and `Suspect` (linked to `Case`, soft-archival flag).
  - `evidence.py`: `Evidence` (with collection metadata, uploader snapshots, UUID storage metadata, SHA-256 digest, `custody_status`, `integrity_status`, current storage/locker fields).
  - `custody.py`: `ChainOfCustody` (append-only, hash-chained 9-event custody and integrity ledger).
- `app/security/`:
  - `decorators.py`: `@active_user_required` and `@roles_required(...)`.
  - `permissions.py`: Object-level authorization (`can_view_case`, `can_view_suspect`, `can_view_evidence`, `can_generate_report_type`, query scoping).
  - `validators.py`: Password complexity policy and 8-format evidence filename/signature validators.
  - `hashing.py`: Streaming SHA-256 digest helper and safe path traversal guard.
- `app/services/`:
  - `auth_service.py`, `user_service.py`, `case_service.py`, `suspect_service.py`, `evidence_service.py`, `custody_service.py`, `report_service.py`, `audit_service.py`, `email_service.py`.
- `app/blueprints/`:
  - `auth/`, `admin/`, `cases/`, `suspects/`, `evidence/`, `custody/`, `reports/`, `audit/`, `dashboards/`.

## Deployment & Operations (Phase 8 Completed)

- `wsgi.py`: Production-style Waitress WSGI entry point (`DEBUG=False`, default `127.0.0.1:8000`).
- `setup.bat` / `run.bat`: Portable Windows bootstrap and Waitress server launcher scripts.
- `docs/DEPLOYMENT.md` & `docs/TEAM_HANDOFF.md`: Production hardening and teammate onboarding guides.
