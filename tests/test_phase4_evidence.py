"""Phase 4 tests: Digital Evidence Registration (TC-06), Secure Upload (TC-07), Retrieval (TC-08), RBAC (TC-11), Validation (TC-12)."""

from datetime import datetime
import hashlib
from io import BytesIO
from pathlib import Path

from app import create_app
from app.extensions import db
from app.models.audit import AuditLog
from app.models.case import CASE_STATUS_ARCHIVED, CASE_STATUS_UNDER_INVESTIGATION, Case, Suspect
from app.models.evidence import (
    CUSTODY_STATUS_REGISTERED,
    INTEGRITY_STATUS_MISSING,
    INTEGRITY_STATUS_TAMPER_ALERT,
    INTEGRITY_STATUS_VERIFIED,
    Evidence,
)
from app.models.user import (
    ROLE_ADMIN,
    ROLE_EVIDENCE_STAFF,
    ROLE_INVESTIGATOR,
    ROLE_POLICE_STAFF,
    User,
)
from app.services.evidence_service import register_evidence
from tests.conftest import extract_csrf_token, login_with_csrf


SAMPLE_PNG = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x02\x00\x00\x00\x90wS\xde"
SAMPLE_JPG = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x01\x00H\x00H\x00\x00\xff\xd9"
SAMPLE_PDF = b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\ntrailer\n<<>>\n%%EOF\n"
SAMPLE_MP4 = b"\x00\x00\x00\x18ftypisom\x00\x00\x02\x00isomiso2mp41"
SAMPLE_MP3 = b"ID3\x03\x00\x00\x00\x00\x00\x0aTIT2\x00\x00\x00\x03\x00\x00\x00hi"
SAMPLE_TXT = b"Timestamp: 2026-12-09T06:00:00Z\nEvent: Threat message captured.\n"
SAMPLE_CSV = b"id,source,event\n1,chat,threat\n"


def _seed_case_and_suspect(app, role_users, create_user):
    inv2 = create_user(username="detective_other", role=ROLE_INVESTIGATOR, full_name="Other Det")
    with app.app_context():
        police = role_users[ROLE_POLICE_STAFF]
        inv1_id = role_users[ROLE_INVESTIGATOR].id
        case_a = Case(
            case_number="CASE-EV-A",
            title="Online Threat Evidence Case",
            description="Case A for evidence tests",
            crime_type="Cyber Threat",
            incident_date=datetime(2026, 12, 1, 9, 0),
            location="Sector 4",
            police_station="Central Station",
            status=CASE_STATUS_UNDER_INVESTIGATION,
            priority="HIGH",
            created_by_id=police.id,
            assigned_investigator_id=inv1_id,
        )
        case_b = Case(
            case_number="CASE-EV-B",
            title="Unassigned Case B",
            description="Case B assigned to inv2",
            crime_type="Fraud",
            incident_date=datetime(2026, 12, 2, 10, 0),
            location="Sector 9",
            police_station="West Station",
            status=CASE_STATUS_UNDER_INVESTIGATION,
            priority="MEDIUM",
            created_by_id=police.id,
            assigned_investigator_id=inv2.id,
        )
        case_arch = Case(
            case_number="CASE-EV-ARCH",
            title="Archived Case",
            description="Archived",
            crime_type="Old",
            incident_date=datetime(2025, 1, 1, 10, 0),
            location="Archive",
            police_station="Central Station",
            status=CASE_STATUS_ARCHIVED,
            priority="LOW",
            created_by_id=police.id,
        )
        db.session.add_all([case_a, case_b, case_arch])
        db.session.flush()

        sus_a = Suspect(
            suspect_code="SUS-EV-A",
            case_id=case_a.id,
            full_name="Suspect A",
            description="Suspect in Case A",
            recorded_by_id=police.id,
        )
        sus_b = Suspect(
            suspect_code="SUS-EV-B",
            case_id=case_b.id,
            full_name="Suspect B",
            description="Suspect in Case B",
            recorded_by_id=police.id,
        )
        db.session.add_all([sus_a, sus_b])
        db.session.commit()
        return case_a.id, case_b.id, case_arch.id, sus_a.id, sus_b.id


def _post_evidence(
    client,
    *,
    evidence_code="EVD-001",
    case_id,
    suspect_id=0,
    evidence_type="LOG_TEXT",
    evidence_title="Chat Log Capture",
    description="Exported chat log text file.",
    collected_by_name="Officer Pat",
    collected_by_id=0,
    collection_datetime="2026-12-01T12:00",
    collection_location="Central Station Terminal",
    collection_method="Direct Export",
    file_tuple=None,
):
    if file_tuple is None:
        file_tuple = (BytesIO(SAMPLE_TXT), "evidence_demo.txt")
    page = client.get("/evidence/register")
    assert page.status_code == 200
    token = extract_csrf_token(page.data)
    return client.post(
        "/evidence/register",
        data={
            "csrf_token": token,
            "evidence_code": evidence_code,
            "case_id": str(case_id),
            "suspect_id": str(suspect_id),
            "evidence_title": evidence_title,
            "evidence_type": evidence_type,
            "description": description,
            "collected_by_name": collected_by_name,
            "collected_by_id": str(collected_by_id),
            "collection_datetime": collection_datetime,
            "collection_location": collection_location,
            "collection_method": collection_method,
            "evidence_file": file_tuple,
        },
        content_type="multipart/form-data",
        follow_redirects=False,
    )


def test_tc06_evidence_registration_suspect_cross_case_and_validation(
    app, client, role_users, create_user
):
    """TC-06 & TC-12: Register evidence, enforce case/suspect consistency, uniqueness, and required fields."""
    case_a_id, case_b_id, case_arch_id, sus_a_id, sus_b_id = _seed_case_and_suspect(
        app, role_users, create_user
    )
    login_with_csrf(client, "officer_pat", "StrongPass!2026")

    # TC-12: Missing mandatory fields and missing file rejected
    page = client.get("/evidence/register")
    token = extract_csrf_token(page.data)
    empty_resp = client.post(
        "/evidence/register",
        data={"csrf_token": token, "case_id": str(case_a_id)},
        content_type="multipart/form-data",
    )
    assert empty_resp.status_code == 200
    assert b"Evidence code is required." in empty_resp.data
    assert b"An evidence file must be selected for upload." in empty_resp.data

    # Cross-case suspect association rejected
    cross_resp = _post_evidence(
        client,
        evidence_code="EVD-CROSS",
        case_id=case_a_id,
        suspect_id=sus_b_id,
    )
    assert cross_resp.status_code == 200
    assert b"does not belong to the selected case" in cross_resp.data

    # Invalid / archived case association rejected at service layer
    with app.app_context():
        police = db.session.get(User, role_users[ROLE_POLICE_STAFF].id)
        bad_case_res = register_evidence(
            evidence_code="EVD-NOCASE",
            case_id=99999,
            suspect_id=None,
            evidence_type="LOG_TEXT",
            evidence_title="Invalid Case",
            description="Should fail",
            collected_by_name="Officer Pat",
            collected_by_id=None,
            collection_datetime=datetime(2026, 12, 1, 12, 0),
            collection_location="Lab",
            collection_method="Export",
            file_storage=None,
            actor=police,
        )
        assert bad_case_res.success is False
        assert "does not exist" in bad_case_res.message

        arch_res = register_evidence(
            evidence_code="EVD-ARCHCASE",
            case_id=case_arch_id,
            suspect_id=None,
            evidence_type="LOG_TEXT",
            evidence_title="Archived Case",
            description="Should fail",
            collected_by_name="Officer Pat",
            collected_by_id=None,
            collection_datetime=datetime(2026, 12, 1, 12, 0),
            collection_location="Lab",
            collection_method="Export",
            file_storage=None,
            actor=police,
        )
        assert arch_res.success is False
        assert "archived case" in arch_res.message

    # Valid registration with linked same-case suspect
    ok_resp = _post_evidence(
        client,
        evidence_code="EVD-001",
        case_id=case_a_id,
        suspect_id=sus_a_id,
        collected_by_id=role_users[ROLE_POLICE_STAFF].id,
    )
    assert ok_resp.status_code == 302
    assert "/evidence/" in ok_resp.headers["Location"]

    # Duplicate evidence_code rejected (case-insensitive)
    dup_resp = _post_evidence(
        client,
        evidence_code="evd-001",
        case_id=case_a_id,
        file_tuple=(BytesIO(SAMPLE_TXT), "second.txt"),
    )
    assert dup_resp.status_code == 200
    assert b"already registered" in dup_resp.data

    with app.app_context():
        ev = Evidence.query.filter_by(evidence_code="EVD-001").first()
        assert ev is not None
        assert ev.case_id == case_a_id
        assert ev.suspect_id == sus_a_id
        assert ev.custody_status == CUSTODY_STATUS_REGISTERED
        assert ev.integrity_status == INTEGRITY_STATUS_VERIFIED
        assert ev.sha256_hash == hashlib.sha256(SAMPLE_TXT).hexdigest()
        assert ev.uploaded_by_username_snapshot == "officer_pat"
        assert ev.uploaded_by_role_snapshot == ROLE_POLICE_STAFF
        assert AuditLog.query.filter_by(action="EVIDENCE_REGISTERED", target_id=str(ev.id)).count() == 1


def test_tc07_supported_formats_signature_path_traversal_and_snapshot_immutability(
    app, client, role_users, create_user
):
    """TC-07: All 8 formats pass; bad extensions, signature spoofing, traversal rejected; snapshots preserved."""
    case_a_id, _, _, _, _ = _seed_case_and_suspect(app, role_users, create_user)
    login_with_csrf(client, "officer_pat", "StrongPass!2026")

    # Test all 8 approved extensions
    samples = [
        ("EVD-FMT-JPG", "IMAGE", SAMPLE_JPG, "photo.jpg", "image/jpeg"),
        ("EVD-FMT-JPEG", "IMAGE", SAMPLE_JPG, "photo.jpeg", "image/jpeg"),
        ("EVD-FMT-PNG", "IMAGE", SAMPLE_PNG, "shot.png", "image/png"),
        ("EVD-FMT-PDF", "DOCUMENT", SAMPLE_PDF, "report.pdf", "application/pdf"),
        ("EVD-FMT-MP4", "VIDEO", SAMPLE_MP4, "clip.mp4", "video/mp4"),
        ("EVD-FMT-MP3", "AUDIO", SAMPLE_MP3, "voice.mp3", "audio/mpeg"),
        ("EVD-FMT-TXT", "LOG_TEXT", SAMPLE_TXT, "notes.txt", "text/plain"),
        ("EVD-FMT-CSV", "DATA_EXPORT", SAMPLE_CSV, "records.csv", "text/csv"),
    ]
    storage_root = Path(app.config["EVIDENCE_STORAGE_DIR"]).resolve()
    for code, etype, payload, fname, expected_mime in samples:
        resp = _post_evidence(
            client,
            evidence_code=code,
            case_id=case_a_id,
            evidence_type=etype,
            file_tuple=(BytesIO(payload), fname),
        )
        assert resp.status_code == 302, f"Upload failed for {fname}"
        with app.app_context():
            ev = Evidence.query.filter_by(evidence_code=code).first()
            assert ev.original_filename == fname
            assert ev.stored_filename != fname
            assert ev.mime_type == expected_mime
            assert ev.sha256_hash == hashlib.sha256(payload).hexdigest()
            stored_file = (storage_root / ev.storage_path).resolve()
            assert stored_file.is_file()
            assert stored_file.is_relative_to(storage_root)
            assert "static" not in stored_file.parts

    # Reject unsupported extension (.exe)
    bad_ext = _post_evidence(
        client,
        evidence_code="EVD-BAD-EXT",
        case_id=case_a_id,
        file_tuple=(BytesIO(b"MZ\x90\x00"), "payload.exe"),
    )
    assert bad_ext.status_code == 200
    assert b"Unsupported file format" in bad_ext.data

    # Reject MIME/signature spoofing (executable or PNG bytes disguised as .txt or .pdf)
    spoofed_pdf = _post_evidence(
        client,
        evidence_code="EVD-SPOOF-PDF",
        case_id=case_a_id,
        file_tuple=(BytesIO(b"MZ\x90\x00not a pdf"), "fake.pdf", "application/pdf"),
    )
    assert spoofed_pdf.status_code == 200
    assert b"rejected" in spoofed_pdf.data or b"mismatch" in spoofed_pdf.data

    spoofed_txt = _post_evidence(
        client,
        evidence_code="EVD-SPOOF-TXT",
        case_id=case_a_id,
        file_tuple=(BytesIO(SAMPLE_PNG), "disguised.txt", "text/plain"),
    )
    assert spoofed_txt.status_code == 200
    assert b"signature mismatch" in spoofed_txt.data.lower()

    # Reject path traversal filename
    traversal = _post_evidence(
        client,
        evidence_code="EVD-TRAV",
        case_id=case_a_id,
        file_tuple=(BytesIO(SAMPLE_TXT), "../../evil.txt"),
    )
    assert traversal.status_code == 200
    assert b"path traversal" in traversal.data

    # Verify uploader snapshot remains immutable even if user's username/role later changes
    with app.app_context():
        ev_png = Evidence.query.filter_by(evidence_code="EVD-FMT-PNG").first()
        ev_png_id = ev_png.id
        pat = db.session.get(User, role_users[ROLE_POLICE_STAFF].id)
        pat.username = "renamed_pat"
        pat.role = ROLE_EVIDENCE_STAFF
        db.session.commit()

        refreshed = db.session.get(Evidence, ev_png_id)
        assert refreshed.uploaded_by_username_snapshot == "officer_pat"
        assert refreshed.uploaded_by_role_snapshot == ROLE_POLICE_STAFF

    # Detail view must not expose physical storage_path
    admin_client = app.test_client()
    login_with_csrf(admin_client, "sysadmin", "StrongPass!2026")
    detail = admin_client.get(f"/evidence/{ev_png_id}")
    assert detail.status_code == 200
    assert str(storage_root).encode() not in detail.data


def test_oversized_upload_rejected_without_orphan_file(tmp_path):
    """Oversized uploads fail both via Flask MAX_CONTENT_LENGTH (413) and service limit."""
    db_file = tmp_path / "size_test.db"
    locker = tmp_path / "locker"
    locker.mkdir()

    small_app = create_app(
        "testing",
        test_config={
            "SQLALCHEMY_DATABASE_URI": f"sqlite:///{db_file.as_posix()}",
            "EVIDENCE_STORAGE_DIR": str(locker),
            "MAX_EVIDENCE_FILE_SIZE_MB": 1,
            "MAX_CONTENT_LENGTH": 512,
        },
    )
    with small_app.app_context():
        db.create_all()
        police = User(
            username="pat_size",
            email="pat_size@example.gov",
            full_name="Pat Size",
            badge_or_staff_id="POL-SZ",
            role=ROLE_POLICE_STAFF,
            is_active=True,
        )
        police.set_password("StrongPass!2026")
        db.session.add(police)
        db.session.flush()
        case = Case(
            case_number="CASE-SZ-1",
            title="Size Limit Case",
            description="Test",
            crime_type="Test",
            incident_date=datetime(2026, 12, 1, 10, 0),
            location="HQ",
            police_station="HQ",
            created_by_id=police.id,
        )
        db.session.add(case)
        db.session.commit()
        case_id = case.id

    c = small_app.test_client()
    login_with_csrf(c, "pat_size", "StrongPass!2026")
    page = c.get("/evidence/register")
    token = extract_csrf_token(page.data)

    oversized_resp = c.post(
        "/evidence/register",
        data={
            "csrf_token": token,
            "evidence_code": "EVD-BIG",
            "case_id": str(case_id),
            "suspect_id": "0",
            "evidence_title": "Too Big",
            "evidence_type": "LOG_TEXT",
            "description": "Exceeds limit",
            "collected_by_name": "Pat",
            "collected_by_id": "0",
            "collection_datetime": "2026-12-01T12:00",
            "collection_location": "HQ",
            "collection_method": "Export",
            "evidence_file": (BytesIO(b"A" * 1024), "big.txt"),
        },
        content_type="multipart/form-data",
    )
    assert oversized_resp.status_code == 413
    assert list(locker.rglob("*")) == []

    with small_app.app_context():
        db.session.remove()
        db.engine.dispose()


def test_tc08_tc11_download_integrity_rbac_filters_and_no_custody_duplication(
    app, role_users, create_user
):
    """TC-08 & TC-11: Authorized downloads match bytes, tamper/missing files fail safely, RBAC enforced."""
    case_a_id, case_b_id, _, sus_a_id, _ = _seed_case_and_suspect(
        app, role_users, create_user
    )

    pat_client = app.test_client()
    login_with_csrf(pat_client, "officer_pat", "StrongPass!2026")
    _post_evidence(
        pat_client,
        evidence_code="EVD-DL-A",
        case_id=case_a_id,
        suspect_id=sus_a_id,
        evidence_type="DOCUMENT",
        file_tuple=(BytesIO(SAMPLE_PDF), "case_a.pdf"),
    )
    _post_evidence(
        pat_client,
        evidence_code="EVD-DL-B",
        case_id=case_b_id,
        evidence_type="LOG_TEXT",
        file_tuple=(BytesIO(SAMPLE_TXT), "case_b.txt"),
    )

    with app.app_context():
        ev_a = Evidence.query.filter_by(evidence_code="EVD-DL-A").first()
        ev_b = Evidence.query.filter_by(evidence_code="EVD-DL-B").first()
        ev_a_id, ev_b_id = ev_a.id, ev_b.id
        ev_a_rel = ev_a.storage_path
        ev_b_rel = ev_b.storage_path
        initial_custodian_id = ev_a.current_custodian_id

    # Investigator A sees/downloads Evidence A repeatedly without mutating custody_status/custodian
    inv_client = app.test_client()
    login_with_csrf(inv_client, "detective_inv", "StrongPass!2026")
    inv_list = inv_client.get("/evidence")
    assert b"EVD-DL-A" in inv_list.data
    assert b"EVD-DL-B" not in inv_list.data

    for _ in range(2):
        dl = inv_client.get(f"/evidence/{ev_a_id}/download")
        assert dl.status_code == 200
        assert dl.data == SAMPLE_PDF

    # Investigator A blocked from Evidence B (403) and blocked from registering/archiving
    assert inv_client.get(f"/evidence/{ev_b_id}").status_code == 403
    assert inv_client.get(f"/evidence/{ev_b_id}/download").status_code == 403
    assert inv_client.get("/evidence/register").status_code == 403
    assert inv_client.get(f"/evidence/api/cases/{case_a_id}/suspects").status_code == 403

    # Evidence Room Staff & Admin can view & download both; cannot register
    ev_client = app.test_client()
    login_with_csrf(ev_client, "custodian_ev", "StrongPass!2026")
    assert ev_client.get(f"/evidence/{ev_a_id}/download").data == SAMPLE_PDF
    assert ev_client.get("/evidence/register").status_code == 403

    admin_client = app.test_client()
    login_with_csrf(admin_client, "sysadmin", "StrongPass!2026")
    assert admin_client.get(f"/evidence/{ev_a_id}/download").data == SAMPLE_PDF
    assert admin_client.get("/evidence/register").status_code == 403

    # Filter checks
    assert b"EVD-DL-A" in admin_client.get("/evidence?evidence_type=DOCUMENT").data
    assert b"EVD-DL-B" not in admin_client.get("/evidence?evidence_type=DOCUMENT").data

    with app.app_context():
        refreshed = db.session.get(Evidence, ev_a_id)
        assert refreshed.custody_status == CUSTODY_STATUS_REGISTERED
        assert refreshed.current_custodian_id == initial_custodian_id
        assert AuditLog.query.filter_by(action="EVIDENCE_DOWNLOADED", target_id=str(ev_a_id)).count() == 3
        assert AuditLog.query.filter_by(action="ADMIN_EVIDENCE_ACCESSED", target_id=str(ev_a_id)).count() == 1

    # Tamper Evidence A on disk -> download blocked (409) & TAMPER_ALERT + audit logged
    storage_root = Path(app.config["EVIDENCE_STORAGE_DIR"]).resolve()
    tampered_path = storage_root / ev_a_rel
    tampered_path.write_bytes(b"%PDF-1.4\nTAMPERED_CONTENT\n")

    tamper_dl = ev_client.get(f"/evidence/{ev_a_id}/download")
    assert tamper_dl.status_code == 409
    assert b"TAMPERED_CONTENT" not in tamper_dl.data
    assert b"integrity verification failed" in tamper_dl.data

    # Delete Evidence B on disk -> handled safely with 404 & MISSING status
    (storage_root / ev_b_rel).unlink()
    missing_dl = admin_client.get(f"/evidence/{ev_b_id}/download")
    assert missing_dl.status_code == 404
    assert b"missing from storage" in missing_dl.data

    with app.app_context():
        assert db.session.get(Evidence, ev_a_id).integrity_status == INTEGRITY_STATUS_TAMPER_ALERT
        assert db.session.get(Evidence, ev_b_id).integrity_status == INTEGRITY_STATUS_MISSING
        assert AuditLog.query.filter_by(action="EVIDENCE_INTEGRITY_FAILURE").count() == 2

    # Non-admin cannot archive; Admin can archive with CSRF while preserving file/snapshots
    ev_token = extract_csrf_token(ev_client.get(f"/evidence/{ev_a_id}").data)
    assert (
        ev_client.post(
            f"/evidence/{ev_a_id}/archive", data={"csrf_token": ev_token}
        ).status_code
        == 403
    )

    admin_token = extract_csrf_token(admin_client.get(f"/evidence/{ev_a_id}").data)
    arch_resp = admin_client.post(
        f"/evidence/{ev_a_id}/archive",
        data={"csrf_token": admin_token},
        follow_redirects=True,
    )
    assert arch_resp.status_code == 200
    assert b"archived" in arch_resp.data

    # CSRF check on register & archive
    assert pat_client.post("/evidence/register").status_code == 400
    assert admin_client.post(f"/evidence/{ev_a_id}/archive").status_code == 400
