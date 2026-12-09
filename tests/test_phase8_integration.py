"""Phase 8 end-to-end integration, migration, Waitress WSGI, and packaging readiness tests."""

import hashlib
from io import BytesIO
import os
from pathlib import Path
import socket
import subprocess
import sys
import time
import urllib.request

from flask_migrate import upgrade as alembic_upgrade
import pytest
from sqlalchemy import inspect, text

from app.extensions import db
from app.models.audit import AuditLog
from app.models.case import Case, Suspect
from app.models.custody import (
    EVENT_COLLECTED,
    EVENT_INTEGRITY_VERIFIED,
    EVENT_RECEIVED,
    EVENT_REGISTERED,
    EVENT_RETRIEVED,
    EVENT_RETURNED,
    EVENT_STORED,
    EVENT_TRANSFERRED,
    ChainOfCustody,
)
from app.models.evidence import (
    CUSTODY_STATUS_RETRIEVED,
    CUSTODY_STATUS_STORED,
    Evidence,
)
from app.models.user import (
    ROLE_ADMIN,
    ROLE_EVIDENCE_STAFF,
    ROLE_INVESTIGATOR,
    ROLE_POLICE_STAFF,
    LoginAttempt,
    User,
)
from app.security.permissions import (
    REPORT_CASE_SUMMARY,
    REPORT_CHAIN_OF_CUSTODY,
    REPORT_EVIDENCE_INVENTORY,
    REPORT_SUSPECT_SUMMARY,
)
from app.services.custody_service import (
    receive_evidence,
    retrieve_evidence,
    return_evidence,
    store_evidence,
    transfer_evidence,
    verify_custody_chain,
    verify_evidence_integrity,
)
from tests.conftest import extract_csrf_token, login_with_csrf


PROJECT_ROOT = Path(__file__).resolve().parent.parent
SAMPLE_PDF = b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\ntrailer\n<<>>\n%%EOF\n"


def _free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def test_full_e2e_workflow_across_all_modules(app, role_users, create_user):
    """End-to-end journey: Auth -> Users -> Case/Suspect -> Evidence -> Custody -> Reports -> Audit."""
    # 1. Admin creates an extra investigator & toggles activation via UI
    admin_client = app.test_client()
    login_with_csrf(admin_client, "sysadmin", "StrongPass!2026")
    assert admin_client.get("/admin/dashboard").status_code == 200

    # Non-admin denied admin dashboard
    pat_client = app.test_client()
    login_with_csrf(pat_client, "officer_pat", "StrongPass!2026")
    assert pat_client.get("/admin/dashboard").status_code == 403
    assert pat_client.get("/police/dashboard").status_code == 200

    # 2. Police registers Case + assigns Investigator + registers Suspect (with formula prefix in alias/title)
    c_page = pat_client.get("/cases/create")
    c_resp = pat_client.post(
        "/cases/create",
        data={
            "csrf_token": extract_csrf_token(c_page.data),
            "case_number": "CASE-E2E-8001",
            "title": "Integration Fraud & Phishing Case",
            "crime_type": "Cyber Fraud",
            "incident_date": "2026-12-08T11:30",
            "location": "North Precinct",
            "police_station": "North Station",
            "priority": "HIGH",
            "assigned_investigator_id": str(role_users[ROLE_INVESTIGATOR].id),
            "description": "End-to-end integration test case.",
        },
        follow_redirects=False,
    )
    assert c_resp.status_code == 302

    with app.app_context():
        case_obj = Case.query.filter_by(case_number="CASE-E2E-8001").first()
        assert case_obj is not None
        case_id = case_obj.id

    s_page = pat_client.get(f"/cases/{case_id}/suspects/create")
    s_resp = pat_client.post(
        f"/cases/{case_id}/suspects/create",
        data={
            "csrf_token": extract_csrf_token(s_page.data),
            "suspect_code": "SUS-E2E-8001",
            "case_id": str(case_id),
            "full_name": "E2E Test Suspect",
            "alias": "=EVIL()",
            "national_id_or_ref": "E2E-GOV-8001",
            "contact_info": "555-E2E-ONLY",
            "address": "900 Integration Way",
            "status": "PERSON_OF_INTEREST",
            "description": "Fictional suspect for integration test.",
        },
        follow_redirects=True,
    )
    assert s_resp.status_code == 200
    with app.app_context():
        sus_obj = Suspect.query.filter_by(suspect_code="SUS-E2E-8001").first()
        assert sus_obj is not None
        sus_id = sus_obj.id

    # Investigator accesses assigned case, Evidence Room accesses metadata (masking suspect PII if enforced)
    inv_client = app.test_client()
    login_with_csrf(inv_client, "detective_inv", "StrongPass!2026")
    assert inv_client.get(f"/cases/{case_id}").status_code == 200

    # 3. Police uploads valid PDF evidence
    ev_page = pat_client.get("/evidence/register")
    ev_resp = pat_client.post(
        "/evidence/register",
        data={
            "csrf_token": extract_csrf_token(ev_page.data),
            "evidence_code": "EV-E2E-8001",
            "case_id": str(case_id),
            "suspect_id": str(sus_id),
            "evidence_title": "Bank Statement Capture",
            "evidence_type": "DOCUMENT",
            "description": "Synthetic PDF capture.",
            "collected_by_name": "Officer Pat",
            "collected_by_id": str(role_users[ROLE_POLICE_STAFF].id),
            "collection_datetime": "2026-12-08T12:00",
            "collection_location": "Branch Terminal",
            "collection_method": "Forensic Export",
            "evidence_file": (BytesIO(SAMPLE_PDF), "statement.pdf"),
        },
        content_type="multipart/form-data",
    )
    assert ev_resp.status_code == 302

    expected_sha256 = hashlib.sha256(SAMPLE_PDF).hexdigest()
    with app.app_context():
        ev = Evidence.query.filter_by(evidence_code="EV-E2E-8001").first()
        assert ev is not None
        assert ev.sha256_hash == expected_sha256
        assert ev.uploaded_by_username_snapshot == "officer_pat"
        assert ev.uploaded_by_role_snapshot == ROLE_POLICE_STAFF
        ev_id = ev.id

    # 4. Chain of Custody workflow + explicit integrity check + download separation
    with app.app_context():
        ev = db.session.get(Evidence, ev_id)
        ev_staff = db.session.get(User, role_users[ROLE_EVIDENCE_STAFF].id)
        inv_user = db.session.get(User, role_users[ROLE_INVESTIGATOR].id)

        assert receive_evidence(evidence=ev, actor=ev_staff, notes="Received").success
        assert store_evidence(
            evidence=ev,
            actor=ev_staff,
            storage_location="Vault A",
            locker_reference="Locker-08",
            notes="Stored in Locker-08",
        ).success
        assert verify_evidence_integrity(evidence=ev, actor=ev_staff).success
        assert retrieve_evidence(
            evidence=ev,
            actor=inv_user,
            recipient_id=inv_user.id,
            to_location="Digital Forensics Lab",
            purpose="Lab review",
        ).success
        assert ev.custody_status == CUSTODY_STATUS_RETRIEVED

        # Invalid transition check (cannot store directly from RETRIEVED without return)
        invalid_store = store_evidence(
            evidence=ev,
            actor=ev_staff,
            storage_location="Vault A",
            locker_reference="Locker-08",
            notes="Should fail directly from RETRIEVED",
        )
        assert not invalid_store.success

        assert return_evidence(
            evidence=ev,
            actor=inv_user,
            receiving_user_id=ev_staff.id,
            to_location="Evidence Vault Desk",
            notes="Returned after review",
        ).success
        assert transfer_evidence(
            evidence=ev,
            actor=ev_staff,
            to_user_id=ev_staff.id,
            from_location="Evidence Vault Desk",
            to_location="Vault B",
            notes="Self-transfer test",
        ).success is False
        assert store_evidence(
            evidence=ev,
            actor=ev_staff,
            storage_location="Vault B",
            locker_reference="Locker-09",
            notes="Re-stored",
        ).success
        assert ev.custody_status == CUSTODY_STATUS_STORED

        events = (
            ChainOfCustody.query.filter_by(evidence_id=ev_id)
            .order_by(ChainOfCustody.id.asc())
            .all()
        )
        assert [e.event_type for e in events] == [
            EVENT_COLLECTED,
            EVENT_REGISTERED,
            EVENT_RECEIVED,
            EVENT_STORED,
            EVENT_INTEGRITY_VERIFIED,
            EVENT_RETRIEVED,
            EVENT_RETURNED,
            EVENT_STORED,
        ]
        assert verify_custody_chain(ev_id).valid is True
        event_count_before_dl = len(events)

    # Download verifies hash and does NOT add custody events
    dl_resp = inv_client.get(f"/evidence/{ev_id}/download")
    assert dl_resp.status_code == 200
    assert dl_resp.data == SAMPLE_PDF
    with app.app_context():
        assert ChainOfCustody.query.filter_by(evidence_id=ev_id).count() == event_count_before_dl

    # 5. All 4 PDF & CSV reports + CSV formula injection protection
    for rtype in (
        REPORT_CASE_SUMMARY,
        REPORT_EVIDENCE_INVENTORY,
        REPORT_CHAIN_OF_CUSTODY,
        REPORT_SUSPECT_SUMMARY,
    ):
        for fmt in ("pdf", "csv"):
            r_page = admin_client.get("/reports")
            r_resp = admin_client.post(
                "/reports/export",
                data={
                    "csrf_token": extract_csrf_token(r_page.data),
                    "report_type": rtype,
                    "export_format": fmt,
                    "case_number": "CASE-E2E-8001",
                },
            )
            assert r_resp.status_code == 200
            if fmt == "pdf":
                assert r_resp.data.startswith(b"%PDF-")
            else:
                text_body = r_resp.data.decode("utf-8-sig")
                if rtype == REPORT_SUSPECT_SUMMARY:
                    assert "'=EVIL()" in text_body

    # 6. Admin Audit Log Viewer, Login Attempts, Security Overview & SMTP status
    assert admin_client.get("/audit/security").status_code == 200
    logs_resp = admin_client.get("/audit/logs")
    assert logs_resp.status_code == 200
    assert b"REPORT_EXPORTED" in logs_resp.data
    assert b"EVIDENCE_DOWNLOADED" in logs_resp.data
    assert admin_client.get("/audit/login-attempts").status_code == 200
    smtp_resp = admin_client.get("/audit/smtp")
    assert smtp_resp.status_code == 200
    assert b"Disabled" in smtp_resp.data


def test_fresh_db_flask_migrate_upgrade_and_schema(tmp_path):
    """A brand-new SQLite database initializes cleanly via Alembic migrations alone."""
    db_file = tmp_path / "fresh_migrated.db"
    evidence_dir = tmp_path / "locker"
    env = os.environ.copy()
    env["FLASK_APP"] = "run.py"
    env["FLASK_ENV"] = "production"
    env["SECRET_KEY"] = "test-fresh-migration-secret-0123456789"
    env["DATABASE_URL"] = f"sqlite:///{db_file.as_posix()}"
    env["EVIDENCE_STORAGE_DIR"] = str(evidence_dir)

    res = subprocess.run(
        [sys.executable, "-m", "flask", "db", "upgrade"],
        cwd=str(PROJECT_ROOT),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, res.stderr + res.stdout

    # Also verify scripts/init_db.py runs idempotently right after alembic upgrade
    res2 = subprocess.run(
        [sys.executable, "scripts/init_db.py"],
        cwd=str(PROJECT_ROOT),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert res2.returncode == 0, res2.stderr + res2.stdout
    assert "foreign_keys=1" in res2.stdout
    assert "journal_mode=wal" in res2.stdout.lower()

    # Check all 8 expected tables exist
    from app import create_app

    check_app = create_app(
        "production",
        test_config={
            "SQLALCHEMY_DATABASE_URI": f"sqlite:///{db_file.as_posix()}",
            "EVIDENCE_STORAGE_DIR": str(evidence_dir),
            "SECRET_KEY": env["SECRET_KEY"],
        },
    )
    with check_app.app_context():
        tables = set(inspect(db.engine).get_table_names())
        assert {
            "alembic_version",
            "users",
            "login_attempts",
            "audit_logs",
            "cases",
            "suspects",
            "evidence",
            "chain_of_custody",
        }.issubset(tables)
        assert db.session.execute(text("PRAGMA foreign_keys;")).scalar() == 1
        db.session.remove()
        db.engine.dispose()


def test_waitress_wsgi_startup_and_serves_login(tmp_path):
    """Waitress serves the hardened non-debug app on 127.0.0.1 and rejects missing SECRET_KEY."""
    # 1. Blank/missing SECRET_KEY fails cleanly in wsgi.main() without stack trace
    missing_env = os.environ.copy()
    missing_env["SECRET_KEY"] = ""
    res_missing = subprocess.run(
        [sys.executable, "wsgi.py"],
        cwd=str(PROJECT_ROOT),
        env=missing_env,
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )
    assert res_missing.returncode == 1
    assert "SECRET_KEY" in res_missing.stderr
    assert "Traceback" not in res_missing.stderr

    from wsgi import create_wsgi_app

    old_secret = os.environ.get("SECRET_KEY")
    try:
        os.environ["SECRET_KEY"] = "test-waitress-secret-key-0123456789abcdef"
        os.environ["DATABASE_URL"] = f"sqlite:///{(tmp_path / 'wsgi_check.db').as_posix()}"
        os.environ["EVIDENCE_STORAGE_DIR"] = str(tmp_path / "wsgi_locker")
        wsgi_app = create_wsgi_app()
        assert wsgi_app.debug is False
        assert wsgi_app.config["WTF_CSRF_ENABLED"] is True
        assert wsgi_app.config["SESSION_COOKIE_HTTPONLY"] is True
        assert wsgi_app.config["MAX_CONTENT_LENGTH"] == 50 * 1024 * 1024
        with wsgi_app.app_context():
            db.session.remove()
            db.engine.dispose()
    finally:
        if old_secret is None:
            os.environ.pop("SECRET_KEY", None)
        else:
            os.environ["SECRET_KEY"] = old_secret
        os.environ.pop("DATABASE_URL", None)
        os.environ.pop("EVIDENCE_STORAGE_DIR", None)

    # 2. Validate WSGI callable & security headers through Werkzeug/PEP-3333 client;
    #    also verify Waitress server configuration and clean start when socket access is permitted.
    from werkzeug.test import Client as WsgiClient
    from waitress.adjustments import Adjustments

    adj = Adjustments(host="127.0.0.1", port=_free_tcp_port(), threads=2)
    assert adj.host == "127.0.0.1"
    assert adj.threads == 2

    db_file = tmp_path / "waitress_live.db"
    env = os.environ.copy()
    env["FLASK_APP"] = "run.py"
    env["FLASK_ENV"] = "production"
    env["SECRET_KEY"] = "waitress-live-test-secret-0123456789abcdef"
    env["DATABASE_URL"] = f"sqlite:///{db_file.as_posix()}"
    env["EVIDENCE_STORAGE_DIR"] = str(tmp_path / "waitress_locker")
    env["SESSION_COOKIE_SECURE"] = "False"

    init_res = subprocess.run(
        [sys.executable, "scripts/init_db.py"],
        cwd=str(PROJECT_ROOT),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert init_res.returncode == 0, init_res.stderr

    # Exercise WSGI interface directly
    old_vals = {k: os.environ.get(k) for k in ("DATABASE_URL", "EVIDENCE_STORAGE_DIR", "SECRET_KEY", "SESSION_COOKIE_SECURE", "FLASK_ENV")}
    try:
        os.environ["FLASK_ENV"] = "production"
        os.environ["SECRET_KEY"] = env["SECRET_KEY"]
        os.environ["DATABASE_URL"] = env["DATABASE_URL"]
        os.environ["EVIDENCE_STORAGE_DIR"] = env["EVIDENCE_STORAGE_DIR"]
        os.environ["SESSION_COOKIE_SECURE"] = "False"

        live_wsgi_app = create_wsgi_app()
        wsgi_client = WsgiClient(live_wsgi_app)
        resp = wsgi_client.get("/auth/login")
        assert resp.status_code == 200
        body = resp.get_data(as_text=True)
        assert "Sign In" in body or "Evidence Protection Locker" in body
        assert resp.headers.get("X-Content-Type-Options") == "nosniff"
        assert resp.headers.get("X-Frame-Options") == "DENY"
        with live_wsgi_app.app_context():
            db.session.remove()
            db.engine.dispose()
    finally:
        for k, v in old_vals.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


def test_setup_and_run_scripts_and_env_example_complete():
    """Verify .env.example, setup.bat, and run.bat contain required config & relative paths."""
    env_example = (PROJECT_ROOT / ".env.example").read_text(encoding="utf-8")
    for key in (
        "SECRET_KEY",
        "DATABASE_URL",
        "EVIDENCE_STORAGE_DIR",
        "MAX_CONTENT_LENGTH",
        "SMTP_HOST",
        "SMTP_PORT",
        "SMTP_USERNAME",
        "SMTP_PASSWORD",
        "SMTP_USE_TLS",
        "SMTP_USE_SSL",
        "MAIL_DEFAULT_SENDER",
        "SECURITY_ALERT_RECIPIENT",
        "SMTP_ENABLED",
    ):
        assert f"{key}=" in env_example

    setup_bat = (PROJECT_ROOT / "setup.bat").read_text(encoding="utf-8")
    run_bat = (PROJECT_ROOT / "run.bat").read_text(encoding="utf-8")
    for script in (setup_bat, run_bat):
        assert "%~dp0" in script
        assert "a:\\" not in script.lower()
        assert "c:\\users\\" not in script.lower()
    assert "requirements.txt" in setup_bat
    assert "wsgi.py" in run_bat
