"""Phase 3 tests: Case Management (TC-04), Suspect Management (TC-05), RBAC (TC-11), Validation (TC-12)."""

from datetime import datetime

from app.extensions import db
from app.models.audit import AuditLog
from app.models.case import (
    CASE_STATUS_ARCHIVED,
    CASE_STATUS_CLOSED,
    CASE_STATUS_OPEN,
    CASE_STATUS_UNDER_INVESTIGATION,
    Case,
    Suspect,
)
from app.models.user import (
    ROLE_ADMIN,
    ROLE_EVIDENCE_STAFF,
    ROLE_INVESTIGATOR,
    ROLE_POLICE_STAFF,
)
from app.services.case_service import assign_investigator
from app.services.suspect_service import create_suspect
from tests.conftest import extract_csrf_token, login_with_csrf


def _register_case(
    client,
    *,
    case_number="CASE001",
    title="Online Threat Investigation",
    crime_type="Cyber Harassment",
    incident_date="2026-12-01T14:30",
    location="Central District",
    police_station="Metro Precinct 1",
    priority="HIGH",
    assigned_investigator_id="0",
    description="Threatening messages received via online platform.",
):
    page = client.get("/cases/create")
    assert page.status_code == 200
    token = extract_csrf_token(page.data)
    return client.post(
        "/cases/create",
        data={
            "csrf_token": token,
            "case_number": case_number,
            "title": title,
            "crime_type": crime_type,
            "incident_date": incident_date,
            "location": location,
            "police_station": police_station,
            "priority": priority,
            "assigned_investigator_id": str(assigned_investigator_id),
            "description": description,
        },
        follow_redirects=False,
    )


def test_tc04_police_registers_case_uniqueness_and_validation(app, client, role_users):
    """TC-04 & TC-12: Police Staff registers a case; duplicates and empty fields fail."""
    login_with_csrf(client, "officer_pat", "StrongPass!2026")

    # TC-12: Empty mandatory fields rejected
    page = client.get("/cases/create")
    token = extract_csrf_token(page.data)
    empty_resp = client.post("/cases/create", data={"csrf_token": token})
    assert empty_resp.status_code == 200
    assert b"Case number is required." in empty_resp.data
    assert b"Case title is required." in empty_resp.data

    # TC-04: Valid case creation
    resp = _register_case(client, case_number="CASE001")
    assert resp.status_code == 302
    assert "/cases/" in resp.headers["Location"]

    with app.app_context():
        case = Case.query.filter_by(case_number="CASE001").first()
        assert case is not None
        assert case.status == CASE_STATUS_OPEN
        assert case.created_by_id == role_users[ROLE_POLICE_STAFF].id
        assert AuditLog.query.filter_by(action="CASE_CREATED", target_id=str(case.id)).count() == 1

    # Duplicate case_number rejected (case-insensitive)
    dup_resp = _register_case(client, case_number="case001", title="Duplicate Attempt")
    assert dup_resp.status_code == 200
    assert b"already registered" in dup_resp.data


def test_case_investigator_assignment_reassignment_and_invalid_rejected(
    app, client, role_users, create_user
):
    inv2 = create_user(username="detective_two", role=ROLE_INVESTIGATOR, full_name="Det Two")
    inactive_inv = create_user(
        username="inactive_inv", role=ROLE_INVESTIGATOR, is_active=False
    )

    login_with_csrf(client, "officer_pat", "StrongPass!2026")
    _register_case(client, case_number="CASE-ASSIGN-1")

    with app.app_context():
        case_id = Case.query.filter_by(case_number="CASE-ASSIGN-1").first().id

    # Valid assignment -> CASE_ASSIGNED
    detail = client.get(f"/cases/{case_id}")
    token = extract_csrf_token(detail.data)
    assign_resp = client.post(
        f"/cases/{case_id}/assign",
        data={"csrf_token": token, "investigator_id": str(role_users[ROLE_INVESTIGATOR].id)},
        follow_redirects=True,
    )
    assert assign_resp.status_code == 200
    assert b"assigned to" in assign_resp.data

    # Reassignment -> CASE_REASSIGNED
    token = extract_csrf_token(assign_resp.data)
    reassign_resp = client.post(
        f"/cases/{case_id}/assign",
        data={"csrf_token": token, "investigator_id": str(inv2.id)},
        follow_redirects=True,
    )
    assert reassign_resp.status_code == 200
    assert b"Det Two" in reassign_resp.data

    # Invalid role assignment (e.g., police_staff user) rejected
    token = extract_csrf_token(reassign_resp.data)
    bad_role_resp = client.post(
        f"/cases/{case_id}/assign",
        data={"csrf_token": token, "investigator_id": str(role_users[ROLE_POLICE_STAFF].id)},
        follow_redirects=True,
    )
    assert bad_role_resp.status_code == 200
    assert b"Investigation Staff role" in bad_role_resp.data

    # Inactive investigator assignment rejected
    token = extract_csrf_token(bad_role_resp.data)
    inactive_resp = client.post(
        f"/cases/{case_id}/assign",
        data={"csrf_token": token, "investigator_id": str(inactive_inv.id)},
        follow_redirects=True,
    )
    assert inactive_resp.status_code == 200
    assert b"Inactive user accounts cannot be assigned" in inactive_resp.data

    # Nonexistent investigator rejected at service layer
    with app.app_context():
        case_obj = db.session.get(Case, case_id)
        res = assign_investigator(
            case=case_obj, investigator_id=99999, actor=role_users[ROLE_POLICE_STAFF]
        )
        assert res.success is False
        assert "does not exist" in res.message
        assert AuditLog.query.filter_by(action="CASE_ASSIGNED", target_id=str(case_id)).count() == 1
        assert AuditLog.query.filter_by(action="CASE_REASSIGNED", target_id=str(case_id)).count() == 1


def test_case_update_status_transitions_and_search_filters(app, client, role_users):
    login_with_csrf(client, "officer_pat", "StrongPass!2026")
    _register_case(
        client,
        case_number="CASE-LIFE-1",
        title="Financial Phishing Case",
        crime_type="Financial Fraud",
        assigned_investigator_id=role_users[ROLE_INVESTIGATOR].id,
    )
    _register_case(
        client,
        case_number="CASE-LIFE-2",
        title="Server Intrusion Case",
        crime_type="Cyber Intrusion",
    )

    with app.app_context():
        c1_id = Case.query.filter_by(case_number="CASE-LIFE-1").first().id

    # Edit case info
    edit_page = client.get(f"/cases/{c1_id}/edit")
    token = extract_csrf_token(edit_page.data)
    edit_resp = client.post(
        f"/cases/{c1_id}/edit",
        data={
            "csrf_token": token,
            "title": "Financial Phishing Case Updated",
            "crime_type": "Financial Fraud",
            "incident_date": "2026-12-01T15:00",
            "location": "North District",
            "police_station": "Metro Precinct 2",
            "priority": "CRITICAL",
            "description": "Updated phishing case details.",
        },
        follow_redirects=True,
    )
    assert edit_resp.status_code == 200
    assert b"Financial Phishing Case Updated" in edit_resp.data

    # Valid status transition: OPEN -> UNDER_INVESTIGATION -> CLOSED
    token = extract_csrf_token(edit_resp.data)
    st1 = client.post(
        f"/cases/{c1_id}/status",
        data={"csrf_token": token, "status": CASE_STATUS_UNDER_INVESTIGATION},
        follow_redirects=True,
    )
    assert b"Under Investigation" in st1.data

    token = extract_csrf_token(st1.data)
    st2 = client.post(
        f"/cases/{c1_id}/status",
        data={"csrf_token": token, "status": CASE_STATUS_CLOSED},
        follow_redirects=True,
    )
    assert b"Closed" in st2.data

    # Invalid transition from CLOSED -> OPEN rejected
    token = extract_csrf_token(st2.data)
    bad_st = client.post(
        f"/cases/{c1_id}/status",
        data={"csrf_token": token, "status": CASE_STATUS_OPEN},
        follow_redirects=True,
    )
    assert b"Invalid status transition" in bad_st.data

    # Archive case -> subsequent edit blocked
    token = extract_csrf_token(bad_st.data)
    arch = client.post(
        f"/cases/{c1_id}/status",
        data={"csrf_token": token, "status": CASE_STATUS_ARCHIVED},
        follow_redirects=True,
    )
    assert b"Archived" in arch.data

    blocked_edit = client.post(
        f"/cases/{c1_id}/edit",
        data={
            "csrf_token": extract_csrf_token(client.get(f"/cases/{c1_id}/edit").data),
            "title": "Should Fail",
            "crime_type": "Financial Fraud",
            "incident_date": "2026-12-01T15:00",
            "location": "North District",
            "police_station": "Metro Precinct 2",
            "priority": "CRITICAL",
            "description": "Should fail.",
        },
        follow_redirects=True,
    )
    assert b"Archived cases are read-only" in blocked_edit.data

    # Search & filter cases
    search_resp = client.get("/cases?q=Intrusion&status=OPEN")
    assert search_resp.status_code == 200
    assert b"CASE-LIFE-2" in search_resp.data
    assert b"CASE-LIFE-1" not in search_resp.data

    with app.app_context():
        assert AuditLog.query.filter_by(action="CASE_UPDATED", target_id=str(c1_id)).count() == 1
        assert AuditLog.query.filter_by(action="CASE_STATUS_CHANGED", target_id=str(c1_id)).count() == 3


def test_tc05_suspect_registration_validation_and_duplicate_checks(
    app, client, role_users
):
    """TC-05 & TC-12: Register multiple suspects for a case; validate missing & duplicate data."""
    login_with_csrf(client, "officer_pat", "StrongPass!2026")
    _register_case(client, case_number="CASE-SUS-1")

    with app.app_context():
        case_id = Case.query.filter_by(case_number="CASE-SUS-1").first().id

    # Register two suspects on the same case
    for code, name, ref in (
        ("SUS-001", "Demo Suspect One", "GOV-ID-111"),
        ("SUS-002", "Demo Suspect Two", "GOV-ID-222"),
    ):
        page = client.get(f"/cases/{case_id}/suspects/create")
        assert page.status_code == 200
        token = extract_csrf_token(page.data)
        resp = client.post(
            f"/cases/{case_id}/suspects/create",
            data={
                "csrf_token": token,
                "suspect_code": code,
                "case_id": str(case_id),
                "full_name": name,
                "alias": "Shadow",
                "national_id_or_ref": ref,
                "contact_info": "555-0199",
                "address": "123 Hidden Ave",
                "status": "PERSON_OF_INTEREST",
                "description": "Suspect identified from platform logs.",
            },
            follow_redirects=True,
        )
        assert resp.status_code == 200
        assert code.encode() in resp.data

    # TC-12: Missing mandatory suspect fields rejected
    page = client.get("/suspects/create")
    token = extract_csrf_token(page.data)
    empty_resp = client.post(
        "/suspects/create",
        data={"csrf_token": token, "case_id": str(case_id)},
    )
    assert empty_resp.status_code == 200
    assert b"Suspect ID is required." in empty_resp.data
    assert b"Suspect name is required." in empty_resp.data

    # Duplicate national_id_or_ref on same case rejected
    token = extract_csrf_token(empty_resp.data)
    dup_ref_resp = client.post(
        "/suspects/create",
        data={
            "csrf_token": token,
            "suspect_code": "SUS-003",
            "case_id": str(case_id),
            "full_name": "Duplicate Ref Suspect",
            "national_id_or_ref": "gov-id-111",
            "status": "PERSON_OF_INTEREST",
            "description": "Duplicate ref test.",
        },
    )
    assert dup_ref_resp.status_code == 200
    assert b"already registered on case" in dup_ref_resp.data

    # Nonexistent case rejected at service layer
    with app.app_context():
        res = create_suspect(
            suspect_code="SUS-ORPHAN",
            case_id=99999,
            full_name="Orphan Suspect",
            alias=None,
            date_of_birth=None,
            gender=None,
            contact_info=None,
            address=None,
            national_id_or_ref=None,
            description="Should fail.",
            status="PERSON_OF_INTEREST",
            notes=None,
            actor=role_users[ROLE_POLICE_STAFF],
        )
        assert res.success is False
        assert "does not exist" in res.message

        sus1 = Suspect.query.filter_by(suspect_code="SUS-001").first()
        sus1_id = sus1.id

    # Edit suspect updates details and audits SUSPECT_UPDATED
    edit_page = client.get(f"/suspects/{sus1_id}/edit")
    token = extract_csrf_token(edit_page.data)
    edit_resp = client.post(
        f"/suspects/{sus1_id}/edit",
        data={
            "csrf_token": token,
            "full_name": "Demo Suspect One Updated",
            "alias": "Nighthawk",
            "national_id_or_ref": "GOV-ID-111",
            "contact_info": "555-0199",
            "address": "123 Hidden Ave",
            "status": "DETAINED",
            "description": "Updated suspect profile.",
        },
        follow_redirects=True,
    )
    assert edit_resp.status_code == 200
    assert b"Demo Suspect One Updated" in edit_resp.data

    with app.app_context():
        assert Suspect.query.filter_by(case_id=case_id).count() == 2
        assert AuditLog.query.filter_by(action="SUSPECT_CREATED").count() == 2
        assert AuditLog.query.filter_by(action="SUSPECT_UPDATED", target_id=str(sus1_id)).count() == 1


def test_tc11_object_level_rbac_and_csrf_for_cases_and_suspects(
    app, role_users, create_user
):
    """TC-11: Role and object-level isolation across all four roles + CSRF checks."""
    inv2 = create_user(username="detective_b", role=ROLE_INVESTIGATOR, full_name="Det B")

    with app.app_context():
        police = role_users[ROLE_POLICE_STAFF]
        inv1_id = role_users[ROLE_INVESTIGATOR].id
        case_a = Case(
            case_number="CASE-A",
            title="Case Assigned To Det A",
            description="Scope test A",
            crime_type="Fraud",
            incident_date=datetime(2026, 12, 1, 10, 0),
            location="Zone A",
            police_station="Precinct A",
            status=CASE_STATUS_UNDER_INVESTIGATION,
            priority="HIGH",
            created_by_id=police.id,
            assigned_investigator_id=inv1_id,
        )
        case_b = Case(
            case_number="CASE-B",
            title="Case Assigned To Det B",
            description="Scope test B",
            crime_type="Theft",
            incident_date=datetime(2026, 12, 2, 11, 0),
            location="Zone B",
            police_station="Precinct B",
            status=CASE_STATUS_OPEN,
            priority="MEDIUM",
            created_by_id=police.id,
            assigned_investigator_id=inv2.id,
        )
        db.session.add_all([case_a, case_b])
        db.session.flush()

        sus_a = Suspect(
            suspect_code="SUS-A",
            case_id=case_a.id,
            full_name="Suspect Alpha",
            contact_info="555-ALPHA",
            address="10 Alpha Rd",
            description="Alpha description",
            recorded_by_id=police.id,
        )
        sus_b = Suspect(
            suspect_code="SUS-B",
            case_id=case_b.id,
            full_name="Suspect Bravo",
            contact_info="555-BRAVO",
            address="20 Bravo Rd",
            description="Bravo description",
            recorded_by_id=police.id,
        )
        db.session.add_all([sus_a, sus_b])
        db.session.commit()
        case_a_id, case_b_id = case_a.id, case_b.id
        sus_a_id, sus_b_id = sus_a.id, sus_b.id

    # 1. Investigator A sees ONLY Case A & Suspect A; URL manipulation to Case B / Suspect B returns 403
    inv_client = app.test_client()
    login_with_csrf(inv_client, "detective_inv", "StrongPass!2026")

    inv_cases = inv_client.get("/cases")
    assert b"CASE-A" in inv_cases.data
    assert b"CASE-B" not in inv_cases.data

    inv_suspects = inv_client.get("/suspects")
    assert b"SUS-A" in inv_suspects.data
    assert b"SUS-B" not in inv_suspects.data

    assert inv_client.get(f"/cases/{case_a_id}").status_code == 200
    assert inv_client.get(f"/cases/{case_b_id}").status_code == 403
    assert inv_client.get(f"/suspects/{sus_a_id}").status_code == 200
    assert inv_client.get(f"/suspects/{sus_b_id}").status_code == 403

    # Investigator cannot mutate cases, assignments, or suspects
    inv_token = extract_csrf_token(inv_client.get("/investigation/dashboard").data)
    assert inv_client.get("/cases/create").status_code == 403
    assert inv_client.get(f"/cases/{case_a_id}/edit").status_code == 403
    assert (
        inv_client.post(
            f"/cases/{case_a_id}/assign",
            data={"csrf_token": inv_token, "investigator_id": str(inv2.id)},
        ).status_code
        == 403
    )
    assert inv_client.get("/suspects/create").status_code == 403
    assert inv_client.get(f"/suspects/{sus_a_id}/edit").status_code == 403

    # 2. Evidence Room Staff has read-only access and sensitive contact/address masked
    ev_client = app.test_client()
    login_with_csrf(ev_client, "custodian_ev", "StrongPass!2026")
    assert ev_client.get(f"/cases/{case_a_id}").status_code == 200
    assert ev_client.get(f"/cases/{case_b_id}").status_code == 200
    sus_view = ev_client.get(f"/suspects/{sus_a_id}")
    assert sus_view.status_code == 200
    assert b"Restricted for your role" in sus_view.data
    assert b"555-ALPHA" not in sus_view.data
    assert ev_client.get("/cases/create").status_code == 403
    assert ev_client.get("/suspects/create").status_code == 403

    # 3. Admin has system-wide read-only visibility (including contact/address) and 403 on mutations
    admin_client = app.test_client()
    login_with_csrf(admin_client, "sysadmin", "StrongPass!2026")
    assert b"CASE-A" in admin_client.get("/cases").data
    assert b"CASE-B" in admin_client.get("/cases").data
    admin_sus = admin_client.get(f"/suspects/{sus_a_id}")
    assert admin_sus.status_code == 200
    assert b"555-ALPHA" in admin_sus.data
    assert admin_client.get("/cases/create").status_code == 403
    assert admin_client.get(f"/suspects/{sus_a_id}/edit").status_code == 403

    # 4. CSRF enforced on state-changing Case & Suspect POST endpoints
    pat_client = app.test_client()
    login_with_csrf(pat_client, "officer_pat", "StrongPass!2026")
    assert pat_client.post("/cases/create").status_code == 400
    assert pat_client.post(f"/cases/{case_a_id}/assign").status_code == 400
    assert pat_client.post(f"/cases/{case_a_id}/status").status_code == 400
    assert pat_client.post("/suspects/create").status_code == 400
    assert pat_client.post(f"/suspects/{sus_a_id}/edit").status_code == 400

    # 5. Dashboards show real DB metrics
    assert b"Total Cases" in admin_client.get("/admin/dashboard").data
    assert b"Cases You Registered" in pat_client.get("/police/dashboard").data
    assert b"Registered Cases" in ev_client.get("/evidence-room/dashboard").data
    inv_dash = inv_client.get("/investigation/dashboard")
    assert b"CASE-A" in inv_dash.data
    assert b"CASE-B" not in inv_dash.data

    with app.app_context():
        assert AuditLog.query.filter_by(action="ACCESS_DENIED", target_type="CASE").count() >= 1
        assert AuditLog.query.filter_by(action="ACCESS_DENIED", target_type="SUSPECT").count() >= 1
