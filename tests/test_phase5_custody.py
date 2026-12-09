"""Phase 5 tests: Chain-of-Custody (TC-09), State Machine, Hash Chaining, Concurrency, and RBAC (TC-11)."""

from datetime import datetime
from io import BytesIO
from pathlib import Path
from uuid import uuid4

from app.extensions import db
from app.models.audit import AuditLog
from app.models.case import CASE_STATUS_UNDER_INVESTIGATION, Case
from app.models.custody import (
    EVENT_COLLECTED,
    EVENT_INTEGRITY_FAILED,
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
    CUSTODY_STATUS_RECEIVED,
    CUSTODY_STATUS_REGISTERED,
    CUSTODY_STATUS_RETRIEVED,
    CUSTODY_STATUS_RETURNED,
    CUSTODY_STATUS_STORED,
    CUSTODY_STATUS_TRANSFERRED,
    INTEGRITY_STATUS_TAMPER_ALERT,
    Evidence,
)
from app.models.user import (
    ROLE_ADMIN,
    ROLE_EVIDENCE_STAFF,
    ROLE_INVESTIGATOR,
    ROLE_POLICE_STAFF,
    User,
)
from app.services.custody_service import (
    backfill_initial_custody_for_existing_evidence,
    receive_evidence,
    retrieve_evidence,
    return_evidence,
    store_evidence,
    transfer_evidence,
    verify_custody_chain,
)
from tests.conftest import extract_csrf_token, login_with_csrf


SAMPLE_TXT = b"Forensic log sample for custody tests.\n"


def _setup_case_and_register_evidence(app, role_users, create_user):
    inv_other = create_user(username="detective_other", role=ROLE_INVESTIGATOR, full_name="Other Det")
    ev_staff_2 = create_user(username="custodian_two", role=ROLE_EVIDENCE_STAFF, full_name="Custodian Two")
    with app.app_context():
        police = db.session.get(User, role_users[ROLE_POLICE_STAFF].id)
        inv1_id = role_users[ROLE_INVESTIGATOR].id
        case_a = Case(
            case_number="CASE-COC-A",
            title="Custody Case A",
            description="Case A",
            crime_type="Cybercrime",
            incident_date=datetime(2026, 12, 1, 9, 0),
            location="HQ",
            police_station="Central",
            status=CASE_STATUS_UNDER_INVESTIGATION,
            priority="HIGH",
            created_by_id=police.id,
            assigned_investigator_id=inv1_id,
        )
        case_b = Case(
            case_number="CASE-COC-B",
            title="Custody Case B",
            description="Case B",
            crime_type="Fraud",
            incident_date=datetime(2026, 12, 2, 10, 0),
            location="West",
            police_station="West",
            status=CASE_STATUS_UNDER_INVESTIGATION,
            priority="MEDIUM",
            created_by_id=police.id,
            assigned_investigator_id=inv_other.id,
        )
        db.session.add_all([case_a, case_b])
        db.session.commit()
        case_a_id, case_b_id = case_a.id, case_b.id

    pat_client = app.test_client()
    login_with_csrf(pat_client, "officer_pat", "StrongPass!2026")
    for code, cid in (("EVD-COC-A", case_a_id), ("EVD-COC-B", case_b_id)):
        page = pat_client.get("/evidence/register")
        token = extract_csrf_token(page.data)
        resp = pat_client.post(
            "/evidence/register",
            data={
                "csrf_token": token,
                "evidence_code": code,
                "case_id": str(cid),
                "suspect_id": "0",
                "evidence_title": f"Evidence {code}",
                "evidence_type": "LOG_TEXT",
                "description": "Custody test evidence.",
                "collected_by_name": "Officer Pat",
                "collected_by_id": str(role_users[ROLE_POLICE_STAFF].id),
                "collection_datetime": "2026-12-01T10:00",
                "collection_location": "Scene 1",
                "collection_method": "Export",
                "evidence_file": (BytesIO(SAMPLE_TXT), f"{code}.txt"),
            },
            content_type="multipart/form-data",
        )
        assert resp.status_code == 302

    with app.app_context():
        ev_a_id = Evidence.query.filter_by(evidence_code="EVD-COC-A").first().id
        ev_b_id = Evidence.query.filter_by(evidence_code="EVD-COC-B").first().id

    return case_a_id, case_b_id, ev_a_id, ev_b_id, inv_other.id, ev_staff_2.id


def test_initial_custody_creation_and_idempotent_historical_backfill(
    app, role_users, create_user
):
    """Newly registered evidence creates COLLECTED+REGISTERED; pre-Phase 5 backfill is safe and idempotent."""
    _, _, ev_a_id, _, _, _ = _setup_case_and_register_evidence(
        app, role_users, create_user
    )

    with app.app_context():
        events = ChainOfCustody.query.filter_by(evidence_id=ev_a_id).order_by(ChainOfCustody.id.asc()).all()
        assert [e.event_type for e in events] == [EVENT_COLLECTED, EVENT_REGISTERED]
        assert verify_custody_chain(ev_a_id).valid is True

        # Simulate two pre-Phase 5 evidence rows inserted without custody rows:
        # 1) with collected_by_id, 2) without collected_by_id
        police_id = role_users[ROLE_POLICE_STAFF].id
        case_a_id = db.session.get(Evidence, ev_a_id).case_id
        legacy_with_collector = Evidence(
            evidence_code="EVD-LEGACY-1",
            case_id=case_a_id,
            evidence_type="LOG_TEXT",
            evidence_title="Legacy With Collector",
            description="Legacy",
            collected_by_name="Officer Pat",
            collected_by_id=police_id,
            collection_datetime=datetime(2026, 11, 1, 9, 0),
            collection_location="Old Scene",
            collection_method="Manual",
            uploaded_by_id=police_id,
            uploaded_by_username_snapshot="officer_pat",
            uploaded_by_role_snapshot=ROLE_POLICE_STAFF,
            original_filename="legacy1.txt",
            stored_filename=f"{uuid4().hex}.txt",
            storage_path="2026/11/legacy1.txt",
            file_extension="txt",
            mime_type="text/plain",
            file_size=20,
            sha256_hash="a" * 64,
            uploaded_at=datetime(2026, 11, 1, 10, 0),
        )
        legacy_no_collector = Evidence(
            evidence_code="EVD-LEGACY-2",
            case_id=case_a_id,
            evidence_type="LOG_TEXT",
            evidence_title="Legacy Without Collector ID",
            description="Legacy 2",
            collected_by_name="External Officer",
            collected_by_id=None,
            collection_datetime=datetime(2026, 11, 2, 9, 0),
            collection_location="External Scene",
            collection_method="Manual",
            uploaded_by_id=police_id,
            uploaded_by_username_snapshot="officer_pat",
            uploaded_by_role_snapshot=ROLE_POLICE_STAFF,
            original_filename="legacy2.txt",
            stored_filename=f"{uuid4().hex}.txt",
            storage_path="2026/11/legacy2.txt",
            file_extension="txt",
            mime_type="text/plain",
            file_size=20,
            sha256_hash="b" * 64,
            uploaded_at=datetime(2026, 11, 2, 10, 0),
        )
        db.session.add_all([legacy_with_collector, legacy_no_collector])
        db.session.commit()
        l1_id, l2_id = legacy_with_collector.id, legacy_no_collector.id

        summary1 = backfill_initial_custody_for_existing_evidence()
        assert summary1["initialized_evidence"] == 2
        assert summary1["collected_events_created"] == 1
        assert summary1["skipped_already_initialized"] == 2

        l1_events = ChainOfCustody.query.filter_by(evidence_id=l1_id).order_by(ChainOfCustody.id.asc()).all()
        l2_events = ChainOfCustody.query.filter_by(evidence_id=l2_id).order_by(ChainOfCustody.id.asc()).all()
        assert [e.event_type for e in l1_events] == [EVENT_COLLECTED, EVENT_REGISTERED]
        assert [e.event_type for e in l2_events] == [EVENT_REGISTERED]
        assert "omitted" in l2_events[0].notes
        assert verify_custody_chain(l1_id).valid is True
        assert verify_custody_chain(l2_id).valid is True

        # Repeated run must NOT duplicate any events
        summary2 = backfill_initial_custody_for_existing_evidence()
        assert summary2["initialized_evidence"] == 0
        assert summary2["skipped_already_initialized"] == 4


def test_tc09_receipt_storage_retrieval_return_and_invalid_transitions(
    app, role_users, create_user
):
    """TC-09: Full custody lifecycle RECEIVED -> STORED -> RETRIEVED -> RETURNED + invalid transitions blocked."""
    _, _, ev_a_id, _, _, _ = _setup_case_and_register_evidence(
        app, role_users, create_user
    )

    ev_client = app.test_client()
    login_with_csrf(ev_client, "custodian_ev", "StrongPass!2026")

    # Invalid jump REGISTERED -> STORED or RETRIEVED rejected before receipt
    store_page = ev_client.get(f"/custody/evidence/{ev_a_id}/storage")
    bad_store = ev_client.post(
        f"/custody/evidence/{ev_a_id}/storage",
        data={
            "csrf_token": extract_csrf_token(store_page.data),
            "storage_location": "Vault A",
            "locker_reference": "L-01",
            "notes": "Should fail before receipt",
        },
    )
    assert bad_store.status_code == 200
    assert b"Invalid custody transition" in bad_store.data

    # Evidence Room Staff views pending receipts and receives evidence
    pending = ev_client.get("/custody/pending")
    assert pending.status_code == 200
    assert b"EVD-COC-A" in pending.data

    recv_page = ev_client.get(f"/custody/evidence/{ev_a_id}/receive")
    recv_resp = ev_client.post(
        f"/custody/evidence/{ev_a_id}/receive",
        data={
            "csrf_token": extract_csrf_token(recv_page.data),
            "from_location": "Police Intake",
            "to_location": "Evidence Vault Desk",
            "notes": "Seal checked and accepted.",
        },
        follow_redirects=True,
    )
    assert recv_resp.status_code == 200
    assert b"marked as Received" in recv_resp.data

    # Assign locker storage -> STORED
    store_page = ev_client.get(f"/custody/evidence/{ev_a_id}/storage")
    store_resp = ev_client.post(
        f"/custody/evidence/{ev_a_id}/storage",
        data={
            "csrf_token": extract_csrf_token(store_page.data),
            "storage_location": "Vault Room B",
            "locker_reference": "LOCKER-B14",
            "notes": "Placed in static-shielded locker.",
        },
        follow_redirects=True,
    )
    assert store_resp.status_code == 200
    assert b"LOCKER-B14" in store_resp.data

    # Assigned Investigator explicitly retrieves evidence -> RETRIEVED
    inv_client = app.test_client()
    login_with_csrf(inv_client, "detective_inv", "StrongPass!2026")
    ret_page = inv_client.get(f"/custody/evidence/{ev_a_id}/retrieve")
    assert ret_page.status_code == 200
    ret_resp = inv_client.post(
        f"/custody/evidence/{ev_a_id}/retrieve",
        data={
            "csrf_token": extract_csrf_token(ret_page.data),
            "recipient_id": str(role_users[ROLE_INVESTIGATOR].id),
            "to_location": "Cyber Lab 1",
            "purpose": "Forensic timeline correlation.",
        },
        follow_redirects=True,
    )
    assert ret_resp.status_code == 200
    assert b"retrieved by" in ret_resp.data

    # Assigned Investigator returns evidence to Evidence Room Staff -> RETURNED
    return_page = inv_client.get(f"/custody/evidence/{ev_a_id}/return")
    return_resp = inv_client.post(
        f"/custody/evidence/{ev_a_id}/return",
        data={
            "csrf_token": extract_csrf_token(return_page.data),
            "receiving_user_id": str(role_users[ROLE_EVIDENCE_STAFF].id),
            "to_location": "Evidence Vault Desk",
            "notes": "Analysis complete; returning unchanged.",
        },
        follow_redirects=True,
    )
    assert return_resp.status_code == 200
    assert b"returned to" in return_resp.data

    # Another investigator cannot return evidence on behalf of custodian
    with app.app_context():
        ev = db.session.get(Evidence, ev_a_id)
        assert ev.custody_status == CUSTODY_STATUS_RETURNED
        assert ev.current_custodian_id == role_users[ROLE_EVIDENCE_STAFF].id
        assert ev.current_storage_location == "Vault Room B"
        assert ev.current_locker_reference == "LOCKER-B14"

        events = ChainOfCustody.query.filter_by(evidence_id=ev_a_id).order_by(ChainOfCustody.id.asc()).all()
        assert [e.event_type for e in events] == [
            EVENT_COLLECTED,
            EVENT_REGISTERED,
            EVENT_RECEIVED,
            EVENT_STORED,
            EVENT_RETRIEVED,
            EVENT_RETURNED,
        ]
        assert verify_custody_chain(ev_a_id).valid is True


def test_transfers_reject_self_inactive_and_unauthorized_recipients(
    app, role_users, create_user
):
    """Valid transfers pass; self-transfer, inactive recipients, and unauthorized roles fail."""
    _, _, ev_a_id, _, inv_other_id, ev_staff_2_id = _setup_case_and_register_evidence(
        app, role_users, create_user
    )
    inactive_inv = create_user(
        username="inactive_custodian", role=ROLE_INVESTIGATOR, is_active=False
    )

    with app.app_context():
        ev_staff = db.session.get(User, role_users[ROLE_EVIDENCE_STAFF].id)
        ev = db.session.get(Evidence, ev_a_id)
        assert receive_evidence(evidence=ev, actor=ev_staff, notes="Received").success is True

        # Self-transfer rejected
        self_res = transfer_evidence(
            evidence=ev,
            actor=ev_staff,
            to_user_id=ev_staff.id,
            from_location="Vault",
            to_location="Vault",
            notes="Self transfer",
        )
        assert self_res.success is False
        assert "Self-transfers are not permitted" in self_res.message

        # Inactive recipient rejected
        inact_res = transfer_evidence(
            evidence=ev,
            actor=ev_staff,
            to_user_id=inactive_inv.id,
            from_location="Vault",
            to_location="Lab",
            notes="Inactive user",
        )
        assert inact_res.success is False
        assert "Inactive user accounts" in inact_res.message

        # Unassigned investigator rejected
        unassigned_res = transfer_evidence(
            evidence=ev,
            actor=ev_staff,
            to_user_id=inv_other_id,
            from_location="Vault",
            to_location="Lab",
            notes="Wrong investigator",
        )
        assert unassigned_res.success is False
        assert "not assigned" in unassigned_res.message

        # Admin / Police cannot receive custody transfers
        admin_res = transfer_evidence(
            evidence=ev,
            actor=ev_staff,
            to_user_id=role_users[ROLE_ADMIN].id,
            from_location="Vault",
            to_location="Admin Office",
            notes="Unauthorized role",
        )
        assert admin_res.success is False

        # Valid transfer to second active Evidence Room Staff succeeds
        ok_res = transfer_evidence(
            evidence=ev,
            actor=ev_staff,
            to_user_id=ev_staff_2_id,
            from_location="Vault Intake",
            to_location="Vault Wing 2",
            notes="Shift handoff.",
        )
        assert ok_res.success is True
        assert ev.custody_status == CUSTODY_STATUS_TRANSFERRED
        assert ev.current_custodian_id == ev_staff_2_id


def test_explicit_integrity_events_and_download_separation(
    app, role_users, create_user
):
    """Explicit verification appends INTEGRITY_VERIFIED/FAILED; GET download never creates custody rows."""
    _, _, ev_a_id, _, _, _ = _setup_case_and_register_evidence(
        app, role_users, create_user
    )

    ev_client = app.test_client()
    login_with_csrf(ev_client, "custodian_ev", "StrongPass!2026")

    # Explicit verify-integrity -> INTEGRITY_VERIFIED, custody_status unchanged
    hist_page = ev_client.get(f"/custody/evidence/{ev_a_id}")
    token = extract_csrf_token(hist_page.data)
    ver_resp = ev_client.post(
        f"/custody/evidence/{ev_a_id}/verify-integrity",
        data={"csrf_token": token},
        follow_redirects=True,
    )
    assert ver_resp.status_code == 200
    assert b"Integrity verified" in ver_resp.data

    # Repeated GET downloads never create ChainOfCustody rows
    for _ in range(3):
        dl = ev_client.get(f"/evidence/{ev_a_id}/download")
        assert dl.status_code == 200
        assert dl.data == SAMPLE_TXT

    with app.app_context():
        ev = db.session.get(Evidence, ev_a_id)
        assert ev.custody_status == CUSTODY_STATUS_REGISTERED
        events = ChainOfCustody.query.filter_by(evidence_id=ev_a_id).order_by(ChainOfCustody.id.asc()).all()
        assert [e.event_type for e in events] == [
            EVENT_COLLECTED,
            EVENT_REGISTERED,
            EVENT_INTEGRITY_VERIFIED,
        ]
        ev_rel = ev.storage_path

    # Tamper stored file -> explicit verification logs INTEGRITY_FAILED without modifying custody_status
    storage_root = Path(app.config["EVIDENCE_STORAGE_DIR"]).resolve()
    (storage_root / ev_rel).write_bytes(b"TAMPERED_DATA")

    token = extract_csrf_token(ev_client.get(f"/custody/evidence/{ev_a_id}").data)
    fail_resp = ev_client.post(
        f"/custody/evidence/{ev_a_id}/verify-integrity",
        data={"csrf_token": token},
        follow_redirects=True,
    )
    assert fail_resp.status_code == 200
    assert b"SHA-256 mismatch detected" in fail_resp.data

    with app.app_context():
        ev = db.session.get(Evidence, ev_a_id)
        assert ev.integrity_status == INTEGRITY_STATUS_TAMPER_ALERT
        assert ev.custody_status == CUSTODY_STATUS_REGISTERED
        last_ev = ChainOfCustody.query.filter_by(evidence_id=ev_a_id).order_by(ChainOfCustody.id.desc()).first()
        assert last_ev.event_type == EVENT_INTEGRITY_FAILED
        assert last_ev.verification_result == "MISMATCH"
        assert verify_custody_chain(ev_a_id).valid is True


def test_append_only_hash_chain_tamper_detection_concurrency_and_rbac(
    app, role_users, create_user
):
    """Hash-chain detects direct DB tampering; duplicate & concurrent transitions rejected; RBAC enforced."""
    _, _, ev_a_id, ev_b_id, _, _ = _setup_case_and_register_evidence(
        app, role_users, create_user
    )

    # 1. Duplicate form submission (same submission_token) creates only one event
    ev_client = app.test_client()
    login_with_csrf(ev_client, "custodian_ev", "StrongPass!2026")
    recv_page = ev_client.get(f"/custody/evidence/{ev_a_id}/receive")
    csrf_tok = extract_csrf_token(recv_page.data)
    sub_token = "fixed-idempotency-token-123"

    first_sub = ev_client.post(
        f"/custody/evidence/{ev_a_id}/receive",
        data={
            "csrf_token": csrf_tok,
            "submission_token": sub_token,
            "from_location": "Intake",
            "to_location": "Vault",
            "notes": "First submission",
        },
    )
    assert first_sub.status_code == 302

    dup_sub = ev_client.post(
        f"/custody/evidence/{ev_a_id}/receive",
        data={
            "csrf_token": csrf_tok,
            "submission_token": sub_token,
            "from_location": "Intake",
            "to_location": "Vault",
            "notes": "Duplicate submission",
        },
    )
    assert dup_sub.status_code == 200
    assert b"Duplicate submission detected" in dup_sub.data

    # 2. Simulate concurrent stale state conflict via CAS conditional UPDATE
    with app.app_context():
        ev_staff = db.session.get(User, role_users[ROLE_EVIDENCE_STAFF].id)
        ev_b = db.session.get(Evidence, ev_b_id)
        stale_ev = Evidence(
            id=ev_b.id,
            evidence_code=ev_b.evidence_code,
            custody_status=CUSTODY_STATUS_REGISTERED,
            is_archived=False,
            sha256_hash=ev_b.sha256_hash,
            uploaded_by_id=ev_b.uploaded_by_id,
            current_custodian_id=ev_b.current_custodian_id,
        )
        assert receive_evidence(evidence=ev_b, actor=ev_staff, notes="Winner").success is True
        conflict_res = receive_evidence(evidence=stale_ev, actor=ev_staff, notes="Stale loser")
        assert conflict_res.success is False
        assert "concurrently" in conflict_res.message

    # 3. Append-only: no edit/delete routes exist
    assert ev_client.post(f"/custody/evidence/{ev_a_id}/delete").status_code == 404
    assert ev_client.post(f"/custody/evidence/{ev_a_id}/edit").status_code == 404

    # 4. RBAC & URL manipulation across all 4 roles
    inv_client = app.test_client()
    login_with_csrf(inv_client, "detective_inv", "StrongPass!2026")
    assert inv_client.get(f"/custody/evidence/{ev_a_id}").status_code == 200
    assert inv_client.get(f"/custody/evidence/{ev_b_id}").status_code == 403
    assert inv_client.get("/custody/pending").status_code == 403
    assert inv_client.get(f"/custody/evidence/{ev_a_id}/receive").status_code == 403
    assert inv_client.get(f"/custody/evidence/{ev_b_id}/retrieve").status_code == 403

    pat_client = app.test_client()
    login_with_csrf(pat_client, "officer_pat", "StrongPass!2026")
    assert pat_client.get(f"/custody/evidence/{ev_a_id}").status_code == 200
    assert pat_client.get("/custody/pending").status_code == 403
    assert pat_client.get(f"/custody/evidence/{ev_a_id}/receive").status_code == 403
    assert pat_client.get(f"/custody/evidence/{ev_a_id}/storage").status_code == 403

    admin_client = app.test_client()
    login_with_csrf(admin_client, "sysadmin", "StrongPass!2026")
    assert admin_client.get("/custody").status_code == 200
    assert admin_client.get(f"/custody/evidence/{ev_a_id}").status_code == 200
    assert admin_client.get(f"/custody/evidence/{ev_a_id}/receive").status_code == 403
    assert admin_client.get(f"/custody/evidence/{ev_a_id}/transfer").status_code == 403

    # 5. CSRF enforcement on POST custody routes
    assert ev_client.post(f"/custody/evidence/{ev_a_id}/receive").status_code == 400
    assert ev_client.post(f"/custody/evidence/{ev_a_id}/storage").status_code == 400
    assert ev_client.post(f"/custody/evidence/{ev_a_id}/verify-integrity").status_code == 400

    # 6. Hash-chain detects direct SQL tampering of historical custody row
    with app.app_context():
        assert verify_custody_chain(ev_a_id).valid is True
        tampered_row = ChainOfCustody.query.filter_by(
            evidence_id=ev_a_id, event_type=EVENT_RECEIVED
        ).first()
        tampered_row.notes = "Silently altered historical remark"
        db.session.commit()

        check = verify_custody_chain(ev_a_id)
        assert check.valid is False
        assert check.broken_event_id == tampered_row.id
        assert "Tampered event payload" in check.message
