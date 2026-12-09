"""Tests for isolated judge-ready demonstration dataset seeding and verification."""

import hashlib
from pathlib import Path

import pytest

from app import create_app
from app.extensions import db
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
from app.models.evidence import Evidence
from app.models.user import (
    ROLE_ADMIN,
    ROLE_EVIDENCE_STAFF,
    ROLE_INVESTIGATOR,
    ROLE_POLICE_STAFF,
    User,
)
from app.security.permissions import (
    REPORT_CASE_SUMMARY,
    REPORT_CHAIN_OF_CUSTODY,
    REPORT_EVIDENCE_INVENTORY,
    REPORT_SUSPECT_SUMMARY,
)
from app.services.custody_service import verify_custody_chain
from app.services.evidence_service import compute_file_sha256, resolve_safe_storage_path
from scripts.seed_demo_data import (
    PROD_DEV_DB,
    PROD_DEV_STORAGE,
    seed_demo_environment,
)
from tests.conftest import extract_csrf_token, login_with_csrf


def test_seed_demo_blocks_primary_dev_database_and_storage(tmp_path):
    """Safety guard refuses to target instance/locker.db or instance/evidence_locker."""
    with pytest.raises(RuntimeError, match="Safety block"):
        seed_demo_environment(
            db_path=PROD_DEV_DB,
            storage_dir=tmp_path / "safe_storage",
        )

    with pytest.raises(RuntimeError, match="Safety block"):
        seed_demo_environment(
            db_path=tmp_path / "safe.db",
            storage_dir=PROD_DEV_STORAGE,
        )


def test_seed_demo_idempotent_counts_files_custody_reports_and_isolation(tmp_path):
    """Seeding creates exact isolated demo dataset, stays idempotent, and preserves prod locker.db."""
    prod_hash_before = (
        hashlib.sha256(PROD_DEV_DB.read_bytes()).hexdigest()
        if PROD_DEV_DB.is_file()
        else None
    )

    demo_db = tmp_path / "demo_locker.db"
    demo_storage = tmp_path / "demo_evidence_locker"

    # First run
    s1 = seed_demo_environment(db_path=demo_db, storage_dir=demo_storage)
    assert s1.users_created == 6
    assert s1.cases_created == 8
    assert s1.suspects_created == 12
    assert s1.evidence_created == 20
    assert s1.custody_events_created == 99
    assert s1.custody_chains_verified == 20
    assert len(s1.issued_credentials) == 6

    # Second run (idempotent — zero duplicates)
    s2 = seed_demo_environment(db_path=demo_db, storage_dir=demo_storage)
    assert s2.users_created == 0
    assert s2.users_existing == 6
    assert s2.cases_created == 0
    assert s2.cases_existing == 8
    assert s2.suspects_created == 0
    assert s2.suspects_existing == 12
    assert s2.evidence_created == 0
    assert s2.evidence_existing == 20
    assert s2.custody_events_created == 0
    assert s2.custody_chains_verified == 20

    # Boot isolated Flask app against the seeded demo database
    demo_app = create_app(
        "testing",
        test_config={
            "SQLALCHEMY_DATABASE_URI": f"sqlite:///{demo_db.resolve().as_posix()}",
            "EVIDENCE_STORAGE_DIR": str(demo_storage.resolve()),
            "WTF_CSRF_ENABLED": True,
        },
    )

    creds = {c["username"]: c["password"] for c in s1.issued_credentials}

    with demo_app.app_context():
        # Verify demo_admin profile & all 4 roles present
        admin_user = User.query.filter_by(username="demo_admin").first()
        assert admin_user is not None
        assert admin_user.full_name == "Bhavya"
        assert admin_user.role == ROLE_ADMIN
        assert admin_user.badge_or_staff_id == "DEMO-ADM-001"

        roles_present = {u.role for u in User.query.all()}
        assert roles_present == {
            ROLE_ADMIN,
            ROLE_POLICE_STAFF,
            ROLE_EVIDENCE_STAFF,
            ROLE_INVESTIGATOR,
        }

        # Verify Case <-> Suspect relationships
        assert Case.query.count() == 8
        assert Suspect.query.count() == 12
        for sus in Suspect.query.all():
            assert sus.case is not None

        # Verify all 20 Evidence files exist in demo_storage with matching SHA-256
        all_ev = Evidence.query.all()
        assert len(all_ev) == 20
        for ev in all_ev:
            fpath = resolve_safe_storage_path(demo_storage.resolve(), ev.storage_path)
            assert fpath.is_file()
            actual_sha = compute_file_sha256(fpath)
            assert actual_sha == ev.sha256_hash
            assert fpath.stat().st_size == ev.file_size
            assert verify_custody_chain(ev.id).valid is True

        # Verify all 8 required Chain-of-Custody event types exist
        event_types = {row[0] for row in db.session.query(ChainOfCustody.event_type).distinct()}
        assert {
            EVENT_COLLECTED,
            EVENT_REGISTERED,
            EVENT_RECEIVED,
            EVENT_STORED,
            EVENT_TRANSFERRED,
            EVENT_RETRIEVED,
            EVENT_RETURNED,
            EVENT_INTEGRITY_VERIFIED,
        }.issubset(event_types)

        first_ev_id = all_ev[0].id

    # Exercise dashboards, evidence download, audit viewer, and all 4 PDF/CSV reports
    client = demo_app.test_client()

    # Police dashboard
    assert login_with_csrf(client, "demo_police_1", creds["demo_police_1"]).status_code == 302
    assert client.get("/police/dashboard").status_code == 200
    logout_tok = extract_csrf_token(client.get("/auth/change-password").data)
    client.post("/auth/logout", data={"csrf_token": logout_tok})

    # Evidence Room dashboard
    assert login_with_csrf(client, "demo_evidence_1", creds["demo_evidence_1"]).status_code == 302
    assert client.get("/evidence-room/dashboard").status_code == 200
    assert client.get("/custody/pending").status_code == 200
    logout_tok = extract_csrf_token(client.get("/auth/change-password").data)
    client.post("/auth/logout", data={"csrf_token": logout_tok})

    # Investigator dashboard
    assert login_with_csrf(client, "demo_investigator_1", creds["demo_investigator_1"]).status_code == 302
    assert client.get("/investigation/dashboard").status_code == 200
    logout_tok = extract_csrf_token(client.get("/auth/change-password").data)
    client.post("/auth/logout", data={"csrf_token": logout_tok})

    # Admin dashboard, audit logs, security overview, evidence download, and reports
    assert login_with_csrf(client, "demo_admin", creds["demo_admin"]).status_code == 302
    assert client.get("/admin/dashboard").status_code == 200
    assert client.get("/audit/security").status_code == 200
    assert client.get("/audit/logs").status_code == 200
    assert client.get("/audit/login-attempts").status_code == 200
    assert client.get(f"/evidence/{first_ev_id}/download").status_code == 200

    for rtype in (
        REPORT_CASE_SUMMARY,
        REPORT_EVIDENCE_INVENTORY,
        REPORT_CHAIN_OF_CUSTODY,
        REPORT_SUSPECT_SUMMARY,
    ):
        for fmt in ("pdf", "csv"):
            r_page = client.get("/reports")
            resp = client.post(
                "/reports/export",
                data={
                    "csrf_token": extract_csrf_token(r_page.data),
                    "report_type": rtype,
                    "export_format": fmt,
                },
            )
            assert resp.status_code == 200
            if fmt == "pdf":
                assert resp.data.startswith(b"%PDF-")

    with demo_app.app_context():
        db.session.remove()
        db.engine.dispose()

    # Verify original development locker.db was untouched byte-for-byte
    if prod_hash_before is not None:
        assert hashlib.sha256(PROD_DEV_DB.read_bytes()).hexdigest() == prod_hash_before


def test_seed_demo_updates_existing_admin_display_name_idempotently(tmp_path):
    """Re-running seed_demo_environment updates an older demo_admin full_name to Bhavya without altering credentials."""
    demo_db = tmp_path / "legacy_name_demo.db"
    demo_storage = tmp_path / "legacy_name_locker"

    s1 = seed_demo_environment(db_path=demo_db, storage_dir=demo_storage)
    orig_admin_pw = next(
        c["password"] for c in s1.issued_credentials if c["username"] == "demo_admin"
    )

    check_app = create_app(
        "testing",
        test_config={
            "SQLALCHEMY_DATABASE_URI": f"sqlite:///{demo_db.resolve().as_posix()}",
            "EVIDENCE_STORAGE_DIR": str(demo_storage.resolve()),
        },
    )
    with check_app.app_context():
        admin_row = User.query.filter_by(username="demo_admin").first()
        admin_row.full_name = "Alex Mercer [DEMO Admin]"
        db.session.commit()
        db.session.remove()
        db.engine.dispose()

    # Re-seed without rotating passwords
    s2 = seed_demo_environment(db_path=demo_db, storage_dir=demo_storage)
    assert s2.users_created == 0
    assert s2.users_existing == 6
    assert s2.cases_created == 0
    assert s2.suspects_created == 0
    assert s2.evidence_created == 0
    assert s2.custody_events_created == 0

    with check_app.app_context():
        updated_admin = User.query.filter_by(username="demo_admin").first()
        assert updated_admin.full_name == "Bhavya"
        assert updated_admin.username == "demo_admin"
        assert updated_admin.role == ROLE_ADMIN
        assert updated_admin.badge_or_staff_id == "DEMO-ADM-001"
        assert updated_admin.check_password(orig_admin_pw) is True
        db.session.remove()
        db.engine.dispose()
