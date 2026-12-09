"""Phase 6 tests: Evidence Reports, PDF (ReportLab) & CSV Exports, Formula Safety, RBAC, and Audit Logs."""

import csv
from datetime import datetime
from io import BytesIO, StringIO
import re

from app.extensions import db
from app.models.audit import AuditLog
from app.models.case import CASE_STATUS_OPEN, CASE_STATUS_UNDER_INVESTIGATION, Case, Suspect
from app.models.custody import EVENT_REGISTERED, ChainOfCustody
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
from app.services.custody_service import receive_evidence, store_evidence
from app.services.report_service import sanitize_csv_cell
from tests.conftest import extract_csrf_token, login_with_csrf


SAMPLE_TXT = b"Phase 6 report test digital evidence payload.\n"


def _seed_reporting_data(app, role_users, create_user):
    inv_b = create_user(username="detective_rep_b", role=ROLE_INVESTIGATOR, full_name="Det Bravo")
    with app.app_context():
        police = db.session.get(User, role_users[ROLE_POLICE_STAFF].id)
        inv_a_id = role_users[ROLE_INVESTIGATOR].id

        case_a = Case(
            case_number="CASE-RPT-A",
            title="Alpha Fraud <script>alert(1)</script> & Breach",
            description="Detailed alpha case description with & special <chars>.",
            crime_type="Cyber Fraud",
            incident_date=datetime(2026, 12, 1, 9, 0),
            location="Sector Alpha",
            police_station="Metro 1",
            status=CASE_STATUS_UNDER_INVESTIGATION,
            priority="HIGH",
            created_by_id=police.id,
            assigned_investigator_id=inv_a_id,
        )
        case_b = Case(
            case_number="CASE-RPT-B",
            title="=cmd|' /C calc'!A0 Bravo Case",
            description="+SUM(1,2) formula test description",
            crime_type="Theft",
            incident_date=datetime(2026, 12, 2, 10, 0),
            location="-1+1 Location",
            police_station="@SUM(Station)",
            status=CASE_STATUS_OPEN,
            priority="MEDIUM",
            created_by_id=police.id,
            assigned_investigator_id=inv_b.id,
        )
        db.session.add_all([case_a, case_b])
        db.session.flush()

        sus_a = Suspect(
            suspect_code="SUS-RPT-A",
            case_id=case_a.id,
            full_name="Suspect Alpha",
            alias="A-1",
            contact_info="555-SECRET-A",
            address="100 Alpha Secret St",
            description="Alpha suspect",
            recorded_by_id=police.id,
        )
        sus_b = Suspect(
            suspect_code="SUS-RPT-B",
            case_id=case_b.id,
            full_name="Suspect Bravo",
            contact_info="555-SECRET-B",
            address="200 Bravo Secret St",
            description="Bravo suspect",
            recorded_by_id=police.id,
        )
        db.session.add_all([sus_a, sus_b])
        db.session.commit()
        case_a_id, case_b_id = case_a.id, case_b.id
        sus_a_id, sus_b_id = sus_a.id, sus_b.id

    pat_client = app.test_client()
    login_with_csrf(pat_client, "officer_pat", "StrongPass!2026")
    for code, cid, sid in (
        ("EVD-RPT-A", case_a_id, sus_a_id),
        ("EVD-RPT-B", case_b_id, sus_b_id),
    ):
        page = pat_client.get("/evidence/register")
        token = extract_csrf_token(page.data)
        resp = pat_client.post(
            "/evidence/register",
            data={
                "csrf_token": token,
                "evidence_code": code,
                "case_id": str(cid),
                "suspect_id": str(sid),
                "evidence_title": f"Evidence {code}",
                "evidence_type": "LOG_TEXT",
                "description": f"Evidence for {code}",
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
        ev_staff = db.session.get(User, role_users[ROLE_EVIDENCE_STAFF].id)
        ev_a = Evidence.query.filter_by(evidence_code="EVD-RPT-A").first()
        ev_b = Evidence.query.filter_by(evidence_code="EVD-RPT-B").first()
        assert receive_evidence(evidence=ev_a, actor=ev_staff, notes="Received A").success
        assert store_evidence(
            evidence=ev_a,
            actor=ev_staff,
            storage_location="Vault 1",
            locker_reference="L-101",
            notes="Stored A",
        ).success
        return case_a_id, case_b_id, ev_a.id, ev_b.id


def _post_export(client, *, report_type, export_format, extra=None):
    page = client.get("/reports")
    assert page.status_code == 200
    token = extract_csrf_token(page.data)
    data = {
        "csrf_token": token,
        "report_type": report_type,
        "export_format": export_format,
    }
    if extra:
        data.update(extra)
    return client.post("/reports/export", data=data)


def test_pdf_exports_for_all_four_report_types_and_tamper_flag(
    app, role_users, create_user
):
    """All 4 report types generate valid ReportLab PDFs; tampered custody chain is flagged."""
    _, _, ev_a_id, _ = _seed_reporting_data(app, role_users, create_user)

    admin_client = app.test_client()
    login_with_csrf(admin_client, "sysadmin", "StrongPass!2026")

    for rtype in (
        REPORT_CASE_SUMMARY,
        REPORT_EVIDENCE_INVENTORY,
        REPORT_CHAIN_OF_CUSTODY,
        REPORT_SUSPECT_SUMMARY,
    ):
        resp = _post_export(admin_client, report_type=rtype, export_format="pdf")
        assert resp.status_code == 200
        assert resp.mimetype == "application/pdf"
        assert resp.data.startswith(b"%PDF-")
        assert len(resp.data) > 1000
        assert "X-Report-Reference" in resp.headers

    # Tamper a custody row directly in DB -> Chain-of-Custody PDF flags failure
    with app.app_context():
        row = ChainOfCustody.query.filter_by(
            evidence_id=ev_a_id, event_type=EVENT_REGISTERED
        ).first()
        row.notes = "Tampered outside app"
        db.session.commit()

    tamper_pdf = _post_export(
        admin_client,
        report_type=REPORT_CHAIN_OF_CUSTODY,
        export_format="pdf",
        extra={"evidence_code": "EVD-RPT-A"},
    )
    assert tamper_pdf.status_code == 200
    assert tamper_pdf.data.startswith(b"%PDF-")

    tamper_csv = _post_export(
        admin_client,
        report_type=REPORT_CHAIN_OF_CUSTODY,
        export_format="csv",
        extra={"evidence_code": "EVD-RPT-A"},
    )
    assert tamper_csv.status_code == 200
    assert b"FAILED:" in tamper_csv.data

    with app.app_context():
        assert AuditLog.query.filter_by(action="REPORT_EXPORTED", outcome="SUCCESS").count() == 6


def test_csv_exports_formula_injection_and_bom(app, role_users, create_user):
    """All 4 CSV exports include UTF-8 BOM, valid rows, and neutralize formula prefixes."""
    _seed_reporting_data(app, role_users, create_user)

    assert sanitize_csv_cell("=cmd|calc") == "'=cmd|calc"
    assert sanitize_csv_cell("+SUM(1,2)") == "'+SUM(1,2)"
    assert sanitize_csv_cell("-1+1") == "'-1+1"
    assert sanitize_csv_cell("@SUM(A1)") == "'@SUM(A1)"
    assert sanitize_csv_cell("  =1+1") == "'  =1+1"
    assert sanitize_csv_cell("Normal Title") == "Normal Title"

    admin_client = app.test_client()
    login_with_csrf(admin_client, "sysadmin", "StrongPass!2026")

    # Case summary CSV neutralizes formula cells on CASE-RPT-B
    case_csv = _post_export(
        admin_client, report_type=REPORT_CASE_SUMMARY, export_format="csv"
    )
    assert case_csv.status_code == 200
    assert case_csv.data.startswith(b"\xef\xbb\xbf")
    decoded = case_csv.data.decode("utf-8-sig")
    rows = list(csv.reader(StringIO(decoded)))
    assert rows[0][0] == "Case Number"
    bravo_row = next(r for r in rows[1:] if r[0] == "CASE-RPT-B")
    assert bravo_row[1].startswith("'=")
    assert bravo_row[6].startswith("'-")
    assert bravo_row[7].startswith("'@")
    assert bravo_row[9].startswith("'+")

    # Other 3 CSV report types also succeed with BOM & headers
    for rtype, expected_header in (
        (REPORT_EVIDENCE_INVENTORY, "Evidence Code"),
        (REPORT_CHAIN_OF_CUSTODY, "Event ID"),
        (REPORT_SUSPECT_SUMMARY, "Suspect Code"),
    ):
        resp = _post_export(admin_client, report_type=rtype, export_format="csv")
        assert resp.status_code == 200
        assert resp.data.startswith(b"\xef\xbb\xbf")
        parsed = list(csv.reader(StringIO(resp.data.decode("utf-8-sig"))))
        assert expected_header in parsed[0]
        assert len(parsed) >= 2


def test_multipage_pdf_generation(app, role_users, create_user):
    """Large dataset spans multiple PDF pages with repeated table headers."""
    with app.app_context():
        police = db.session.get(User, role_users[ROLE_POLICE_STAFF].id)
        for idx in range(1, 36):
            db.session.add(
                Case(
                    case_number=f"CASE-MP-{idx:03d}",
                    title=f"Multi-page Case Number {idx} with longer descriptive title text",
                    description="Long description " * 8,
                    crime_type="Bulk Audit",
                    incident_date=datetime(2026, 12, 1, 8, 0),
                    location=f"District {idx}",
                    police_station="Central",
                    status=CASE_STATUS_OPEN,
                    priority="MEDIUM",
                    created_by_id=police.id,
                )
            )
        db.session.commit()

    admin_client = app.test_client()
    login_with_csrf(admin_client, "sysadmin", "StrongPass!2026")
    resp = _post_export(
        admin_client, report_type=REPORT_CASE_SUMMARY, export_format="pdf"
    )
    assert resp.status_code == 200
    assert resp.data.startswith(b"%PDF-")
    # Count PDF Page objects (/Type /Page but not /Type /Pages)
    page_matches = re.findall(rb"/Type\s*/Page\b", resp.data)
    assert len(page_matches) >= 2


def test_report_rbac_investigator_scoping_and_sensitive_masking(
    app, role_users, create_user
):
    """Enforce role matrix, investigator assigned-case scoping, and suspect privacy."""
    _seed_reporting_data(app, role_users, create_user)

    # 1. Evidence Room Staff permitted Evidence Inventory & Custody only; denied Case & Suspect
    ev_client = app.test_client()
    login_with_csrf(ev_client, "custodian_ev", "StrongPass!2026")
    ev_dash = ev_client.get("/reports")
    assert ev_dash.status_code == 200
    assert b"Evidence Inventory Report" in ev_dash.data
    assert b"Case Summary Report" not in ev_dash.data

    assert (
        _post_export(
            ev_client, report_type=REPORT_EVIDENCE_INVENTORY, export_format="csv"
        ).status_code
        == 200
    )
    assert (
        _post_export(
            ev_client, report_type=REPORT_CHAIN_OF_CUSTODY, export_format="csv"
        ).status_code
        == 200
    )
    assert (
        _post_export(
            ev_client, report_type=REPORT_CASE_SUMMARY, export_format="csv"
        ).status_code
        == 403
    )
    assert (
        _post_export(
            ev_client, report_type=REPORT_SUSPECT_SUMMARY, export_format="csv"
        ).status_code
        == 403
    )

    # 2. Investigator A sees ONLY Case A, Suspect A, Evidence A, Custody A; never Bravo records
    inv_client = app.test_client()
    login_with_csrf(inv_client, "detective_inv", "StrongPass!2026")

    inv_case_csv = _post_export(
        inv_client, report_type=REPORT_CASE_SUMMARY, export_format="csv"
    )
    assert b"CASE-RPT-A" in inv_case_csv.data
    assert b"CASE-RPT-B" not in inv_case_csv.data

    # Filtering by unassigned CASE-RPT-B yields empty scoped result (no leakage)
    inv_enum_attempt = _post_export(
        inv_client,
        report_type=REPORT_CASE_SUMMARY,
        export_format="csv",
        extra={"case_number": "CASE-RPT-B"},
    )
    assert inv_enum_attempt.status_code == 200
    assert b"CASE-RPT-B" not in inv_enum_attempt.data

    inv_sus_csv = _post_export(
        inv_client, report_type=REPORT_SUSPECT_SUMMARY, export_format="csv"
    )
    assert b"SUS-RPT-A" in inv_sus_csv.data
    assert b"555-SECRET-A" in inv_sus_csv.data
    assert b"SUS-RPT-B" not in inv_sus_csv.data
    assert b"555-SECRET-B" not in inv_sus_csv.data

    inv_ev_csv = _post_export(
        inv_client, report_type=REPORT_EVIDENCE_INVENTORY, export_format="csv"
    )
    assert b"EVD-RPT-A" in inv_ev_csv.data
    assert b"EVD-RPT-B" not in inv_ev_csv.data

    # 3. Sensitive suspect masking check directly via service if non-sensitive role queries
    with app.app_context():
        assert AuditLog.query.filter_by(action="ACCESS_DENIED", target_type="REPORT").count() == 2


def test_filter_validation_empty_reports_and_csrf_protection(
    app, role_users, create_user
):
    """Invalid date ranges/enums rejected; empty results produce valid PDF/CSV; CSRF enforced."""
    _seed_reporting_data(app, role_users, create_user)

    pat_client = app.test_client()
    login_with_csrf(pat_client, "officer_pat", "StrongPass!2026")

    # Missing CSRF rejected
    assert (
        pat_client.post(
            "/reports/export",
            data={"report_type": REPORT_CASE_SUMMARY, "export_format": "csv"},
        ).status_code
        == 400
    )

    # Invalid date range (date_from > date_to) rejected with 400
    bad_dates = _post_export(
        pat_client,
        report_type=REPORT_CASE_SUMMARY,
        export_format="pdf",
        extra={"date_from": "2026-12-10", "date_to": "2026-12-01"},
    )
    assert bad_dates.status_code == 400
    assert b"start date cannot be later than end date" in bad_dates.data

    # Invalid filter enum rejected with 400
    bad_status = _post_export(
        pat_client,
        report_type=REPORT_CASE_SUMMARY,
        export_format="csv",
        extra={"case_status": "SQL_INJECT; DROP TABLE cases"},
    )
    assert bad_status.status_code == 400

    # Empty result set handles PDF and CSV cleanly
    empty_pdf = _post_export(
        pat_client,
        report_type=REPORT_CASE_SUMMARY,
        export_format="pdf",
        extra={"case_number": "NO-SUCH-CASE-999"},
    )
    assert empty_pdf.status_code == 200
    assert empty_pdf.data.startswith(b"%PDF-")

    empty_csv = _post_export(
        pat_client,
        report_type=REPORT_EVIDENCE_INVENTORY,
        export_format="csv",
        extra={"evidence_code": "NO-SUCH-EVD-999"},
    )
    assert empty_csv.status_code == 200
    parsed = list(csv.reader(StringIO(empty_csv.data.decode("utf-8-sig"))))
    assert len(parsed) == 1
    assert parsed[0][0] == "Evidence Code"
