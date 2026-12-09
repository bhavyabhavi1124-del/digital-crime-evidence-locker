"""PDF (ReportLab) and CSV report generation service with RBAC, escaping, and formula safety."""

import csv
from dataclasses import dataclass
from datetime import date, datetime, time
import io
from uuid import uuid4
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import landscape, letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.pdfgen import canvas
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from sqlalchemy import func

from app.extensions import db
from app.models import utc_now
from app.models.case import (
    VALID_CASE_STATUSES,
    Case,
    Suspect,
)
from app.models.custody import ChainOfCustody
from app.models.evidence import (
    VALID_CUSTODY_STATUSES,
    VALID_EVIDENCE_TYPES,
    Evidence,
)
from app.models.user import User
from app.security.permissions import (
    REPORT_CASE_SUMMARY,
    REPORT_CHAIN_OF_CUSTODY,
    REPORT_EVIDENCE_INVENTORY,
    REPORT_SUSPECT_SUMMARY,
    VALID_REPORT_TYPES,
    can_generate_report_type,
    can_view_suspect_sensitive_fields,
    scope_cases_query,
    scope_evidence_query,
    scope_suspects_query,
)
from app.services.audit_service import record_audit
from app.services.custody_service import verify_custody_chain
from app.services.email_service import send_security_alert


REPORT_TYPE_LABELS = {
    REPORT_CASE_SUMMARY: "Case Summary Report",
    REPORT_EVIDENCE_INVENTORY: "Evidence Inventory Report",
    REPORT_CHAIN_OF_CUSTODY: "Chain-of-Custody Report",
    REPORT_SUSPECT_SUMMARY: "Suspect Summary Report",
}

VALID_EXPORT_FORMATS = ("pdf", "csv")

_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


@dataclass(frozen=True)
class ReportFilters:
    report_type: str
    export_format: str
    case_number: str = ""
    case_status: str = ""
    evidence_type: str = ""
    custody_status: str = ""
    evidence_code: str = ""
    investigator_id: int | None = None
    date_from: date | None = None
    date_to: date | None = None


@dataclass(frozen=True)
class GeneratedReport:
    success: bool
    message: str
    status_code: int
    report_ref: str = ""
    filename: str = ""
    mimetype: str = ""
    payload: bytes = b""


class _NumberedCanvas(canvas.Canvas):
    """Canvas subclass adding 'Page X of Y' footers on every generated PDF page."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._saved_page_states = []

    def showPage(self):
        self._saved_page_states.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        total_pages = len(self._saved_page_states)
        for state in self._saved_page_states:
            self.__dict__.update(state)
            self._draw_page_number(total_pages)
            super().showPage()
        super().save()

    def _draw_page_number(self, total_pages: int) -> None:
        self.saveState()
        self.setFont("Helvetica", 8)
        self.setFillColor(colors.HexColor("#555555"))
        page_width = self._pagesize[0]
        self.drawString(
            0.5 * inch,
            0.35 * inch,
            "Digital Crime Evidence Protection Locker System — Confidential Law Enforcement Record",
        )
        self.drawRightString(
            page_width - 0.5 * inch,
            0.35 * inch,
            f"Page {self._pageNumber} of {total_pages}",
        )
        self.restoreState()


def sanitize_csv_cell(value) -> str:
    """Escape values to mitigate CSV formula injection in spreadsheet applications."""
    if value is None:
        return ""
    text = str(value)
    if not text:
        return ""
    stripped = text.lstrip(" ")
    if text[0] in _FORMULA_PREFIXES or (stripped and stripped[0] in _FORMULA_PREFIXES):
        return f"'{text}"
    return text


def _safe_pdf_text(value, fallback: str = "-") -> str:
    """Escape XML entities for safe ReportLab Paragraph rendering."""
    if value is None:
        return fallback
    text = str(value).strip()
    if not text:
        return fallback
    return escape(text).replace("\n", "<br/>")


def _fmt_dt(dt: datetime | None) -> str:
    if dt is None:
        return "-"
    return dt.strftime("%Y-%m-%d %H:%M:%S UTC")


def _validate_filters(user: User, filters: ReportFilters) -> tuple[bool, str, int]:
    if filters.report_type not in VALID_REPORT_TYPES:
        return False, "Unsupported report type requested.", 400
    if not can_generate_report_type(user, filters.report_type):
        return False, "Your role is not authorized to generate this report type.", 403
    if filters.export_format not in VALID_EXPORT_FORMATS:
        return False, "Unsupported export format. Choose PDF or CSV.", 400
    if filters.case_status and filters.case_status not in VALID_CASE_STATUSES:
        return False, "Invalid case status filter.", 400
    if filters.evidence_type and filters.evidence_type not in VALID_EVIDENCE_TYPES:
        return False, "Invalid evidence type filter.", 400
    if filters.custody_status and filters.custody_status not in VALID_CUSTODY_STATUSES:
        return False, "Invalid custody status filter.", 400
    if filters.date_from and filters.date_to and filters.date_from > filters.date_to:
        return False, "Invalid date range: start date cannot be later than end date.", 400
    return True, "OK", 200


def _date_bounds(filters: ReportFilters) -> tuple[datetime | None, datetime | None]:
    start_dt = (
        datetime.combine(filters.date_from, time.min) if filters.date_from else None
    )
    end_dt = datetime.combine(filters.date_to, time.max) if filters.date_to else None
    return start_dt, end_dt


def _query_cases(user: User, filters: ReportFilters) -> list[Case]:
    query = scope_cases_query(user, Case.query)
    if filters.case_number:
        query = query.filter(
            func.lower(Case.case_number) == filters.case_number.strip().lower()
        )
    if filters.case_status:
        query = query.filter(Case.status == filters.case_status)
    if filters.investigator_id:
        query = query.filter(Case.assigned_investigator_id == filters.investigator_id)
    start_dt, end_dt = _date_bounds(filters)
    if start_dt:
        query = query.filter(Case.created_at >= start_dt)
    if end_dt:
        query = query.filter(Case.created_at <= end_dt)
    return query.order_by(Case.created_at.desc(), Case.id.desc()).all()


def _query_evidence(user: User, filters: ReportFilters) -> list[Evidence]:
    query = scope_evidence_query(user, Evidence.query).filter(
        Evidence.is_archived.is_(False)
    )
    if filters.case_number or filters.case_status or filters.investigator_id:
        query = query.join(Case, Evidence.case_id == Case.id, isouter=False) if user.role != "investigator" else query
        if filters.case_number:
            query = query.filter(
                func.lower(Case.case_number) == filters.case_number.strip().lower()
            )
        if filters.case_status:
            query = query.filter(Case.status == filters.case_status)
        if filters.investigator_id:
            query = query.filter(Case.assigned_investigator_id == filters.investigator_id)

    if filters.evidence_type:
        query = query.filter(Evidence.evidence_type == filters.evidence_type)
    if filters.custody_status:
        query = query.filter(Evidence.custody_status == filters.custody_status)
    if filters.evidence_code:
        query = query.filter(
            func.lower(Evidence.evidence_code) == filters.evidence_code.strip().lower()
        )
    start_dt, end_dt = _date_bounds(filters)
    if start_dt:
        query = query.filter(Evidence.uploaded_at >= start_dt)
    if end_dt:
        query = query.filter(Evidence.uploaded_at <= end_dt)
    return query.order_by(Evidence.uploaded_at.desc(), Evidence.id.desc()).all()


def _query_suspects(user: User, filters: ReportFilters) -> list[Suspect]:
    query = scope_suspects_query(user, Suspect.query).filter(
        Suspect.is_archived.is_(False)
    )
    if filters.case_number or filters.case_status or filters.investigator_id:
        if user.role != "investigator":
            query = query.join(Case, Suspect.case_id == Case.id)
        if filters.case_number:
            query = query.filter(
                func.lower(Case.case_number) == filters.case_number.strip().lower()
            )
        if filters.case_status:
            query = query.filter(Case.status == filters.case_status)
        if filters.investigator_id:
            query = query.filter(Case.assigned_investigator_id == filters.investigator_id)
    start_dt, end_dt = _date_bounds(filters)
    if start_dt:
        query = query.filter(Suspect.created_at >= start_dt)
    if end_dt:
        query = query.filter(Suspect.created_at <= end_dt)
    return query.order_by(Suspect.created_at.desc(), Suspect.id.desc()).all()


def _build_csv(headers: list[str], rows: list[list]) -> bytes:
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\r\n")
    writer.writerow([sanitize_csv_cell(h) for h in headers])
    for row in rows:
        writer.writerow([sanitize_csv_cell(cell) for cell in row])
    return buf.getvalue().encode("utf-8-sig")


def _build_pdf(
    *,
    title: str,
    report_ref: str,
    generated_at: datetime,
    actor: User,
    filters: ReportFilters,
    sections: list[dict],
) -> bytes:
    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=landscape(letter),
        leftMargin=0.45 * inch,
        rightMargin=0.45 * inch,
        topMargin=0.45 * inch,
        bottomMargin=0.6 * inch,
        title=title,
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "LockerReportTitle",
        parent=styles["Heading1"],
        fontSize=15,
        textColor=colors.HexColor("#0f1e36"),
        spaceAfter=4,
    )
    subtitle_style = ParagraphStyle(
        "LockerReportSub",
        parent=styles["Normal"],
        fontSize=9,
        textColor=colors.HexColor("#444444"),
        spaceAfter=8,
    )
    section_heading_style = ParagraphStyle(
        "LockerSectionHeading",
        parent=styles["Heading2"],
        fontSize=11,
        textColor=colors.HexColor("#1d3557"),
        spaceBefore=8,
        spaceAfter=4,
    )
    header_cell_style = ParagraphStyle(
        "LockerHeaderCell",
        parent=styles["Normal"],
        fontName="Helvetica-Bold",
        fontSize=8,
        textColor=colors.white,
        leading=10,
    )
    body_cell_style = ParagraphStyle(
        "LockerBodyCell",
        parent=styles["Normal"],
        fontSize=7.5,
        leading=9.5,
        wordWrap="CJK",
    )

    elements = [
        Paragraph(
            "Digital Crime Evidence Protection Locker System", subtitle_style
        ),
        Paragraph(_safe_pdf_text(title), title_style),
        Paragraph(
            f"<b>Report Reference:</b> {_safe_pdf_text(report_ref)} &nbsp;&bull;&nbsp; "
            f"<b>Generated:</b> {_safe_pdf_text(_fmt_dt(generated_at))} &nbsp;&bull;&nbsp; "
            f"<b>Generated By:</b> {_safe_pdf_text(actor.username)} ({_safe_pdf_text(actor.role_label)})",
            subtitle_style,
        ),
    ]

    filter_parts = []
    if filters.case_number:
        filter_parts.append(f"Case={filters.case_number}")
    if filters.case_status:
        filter_parts.append(f"Case Status={filters.case_status}")
    if filters.evidence_code:
        filter_parts.append(f"Evidence={filters.evidence_code}")
    if filters.evidence_type:
        filter_parts.append(f"Type={filters.evidence_type}")
    if filters.custody_status:
        filter_parts.append(f"Custody={filters.custody_status}")
    if filters.date_from or filters.date_to:
        filter_parts.append(
            f"Date Range={filters.date_from or '*'} to {filters.date_to or '*'}"
        )
    if filter_parts:
        elements.append(
            Paragraph(
                f"<b>Active Filters:</b> {_safe_pdf_text(' | '.join(filter_parts))}",
                subtitle_style,
            )
        )

    elements.append(Spacer(1, 0.08 * inch))

    for sec in sections:
        if sec.get("heading"):
            elements.append(Paragraph(_safe_pdf_text(sec["heading"]), section_heading_style))
        if sec.get("notice"):
            notice_color = "#842029" if sec.get("notice_is_alert") else "#1d3557"
            notice_style = ParagraphStyle(
                "LockerNotice",
                parent=styles["Normal"],
                fontSize=8.5,
                textColor=colors.HexColor(notice_color),
                spaceAfter=4,
            )
            elements.append(Paragraph(_safe_pdf_text(sec["notice"]), notice_style))

        rows = sec.get("rows", [])
        headers = sec.get("headers", [])
        col_widths = sec.get("col_widths")

        if not rows:
            elements.append(
                Paragraph(
                    "No records matched the selected report criteria.",
                    subtitle_style,
                )
            )
            continue

        table_data = [
            [Paragraph(_safe_pdf_text(h), header_cell_style) for h in headers]
        ]
        for row in rows:
            table_data.append(
                [Paragraph(_safe_pdf_text(cell), body_cell_style) for cell in row]
            )

        table = Table(table_data, colWidths=col_widths, repeatRows=1)
        table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1d3557")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
                    (
                        "ROWBACKGROUNDS",
                        (0, 1),
                        (-1, -1),
                        [colors.white, colors.HexColor("#f8fafc")],
                    ),
                    ("LEFTPADDING", (0, 0), (-1, -1), 4),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 4),
                    ("TOPPADDING", (0, 0), (-1, -1), 4),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ]
            )
        )
        elements.append(table)
        elements.append(Spacer(1, 0.14 * inch))

    doc.build(elements, canvasmaker=_NumberedCanvas)
    return buf.getvalue()


def _prepare_case_summary_data(user: User, filters: ReportFilters):
    cases = _query_cases(user, filters)
    headers = [
        "Case Number",
        "Title",
        "Category",
        "Status",
        "Priority",
        "Incident Date",
        "Incident Location",
        "Police Station",
        "Assigned Investigator",
        "Description",
        "Suspects",
        "Evidence",
        "Created / Updated",
    ]
    rows = []
    for c in cases:
        suspect_count = c.suspects.filter(Suspect.is_archived.is_(False)).count()
        evidence_count = c.evidence_items.filter(Evidence.is_archived.is_(False)).count()
        inv_text = (
            f"{c.assigned_investigator.full_name} ({c.assigned_investigator.username})"
            if c.assigned_investigator
            else "Unassigned"
        )
        rows.append(
            [
                c.case_number,
                c.title,
                c.crime_type,
                c.status_label,
                c.priority,
                _fmt_dt(c.incident_date),
                c.location,
                c.police_station,
                inv_text,
                c.description,
                suspect_count,
                evidence_count,
                f"Created: {_fmt_dt(c.created_at)}\nUpdated: {_fmt_dt(c.updated_at)}",
            ]
        )
    col_widths = [
        0.75 * inch,
        1.0 * inch,
        0.7 * inch,
        0.75 * inch,
        0.55 * inch,
        0.8 * inch,
        0.75 * inch,
        0.7 * inch,
        0.95 * inch,
        1.25 * inch,
        0.48 * inch,
        0.48 * inch,
        0.99 * inch,
    ]
    return headers, rows, col_widths, len(cases)


def _prepare_evidence_inventory_data(user: User, filters: ReportFilters):
    items = _query_evidence(user, filters)
    headers = [
        "Evidence Code",
        "Original Filename",
        "Type",
        "Case Number",
        "Collection Time & By",
        "Uploaded By",
        "SHA-256 Hash",
        "Custody Status",
        "Current Custodian",
        "Storage Location",
        "Integrity",
        "Registered",
    ]
    rows = []
    for ev in items:
        storage_str = (
            f"{ev.current_storage_location} ({ev.current_locker_reference or '-'})"
            if ev.current_storage_location
            else "Unassigned"
        )
        custodian_str = (
            f"{ev.current_custodian.full_name} ({ev.current_custodian.username})"
            if ev.current_custodian
            else "Unassigned"
        )
        rows.append(
            [
                ev.evidence_code,
                ev.original_filename,
                ev.evidence_type_label,
                ev.case.case_number,
                f"{_fmt_dt(ev.collection_datetime)} | {ev.collected_by_name}",
                f"{ev.uploaded_by_username_snapshot} ({ev.uploaded_by_role_snapshot})",
                ev.sha256_hash,
                ev.custody_status_label,
                custodian_str,
                storage_str,
                ev.integrity_status,
                _fmt_dt(ev.uploaded_at),
            ]
        )
    col_widths = [
        0.75 * inch,
        0.95 * inch,
        0.7 * inch,
        0.75 * inch,
        0.95 * inch,
        0.85 * inch,
        1.25 * inch,
        0.7 * inch,
        0.85 * inch,
        0.85 * inch,
        0.7 * inch,
        0.8 * inch,
    ]
    return headers, rows, col_widths, len(items)


def _prepare_custody_report_data(user: User, filters: ReportFilters):
    items = _query_evidence(user, filters)
    headers = [
        "Evidence Code",
        "Event ID",
        "Event Type",
        "Event Date/Time",
        "Performed By",
        "From User",
        "To User",
        "From / To Location",
        "Storage / Locker",
        "Notes",
        "Integrity Hash",
        "Previous Event Hash",
        "Chain Status",
    ]
    flat_rows = []
    pdf_sections = []

    for ev in items:
        events = (
            ChainOfCustody.query.filter_by(evidence_id=ev.id)
            .order_by(ChainOfCustody.event_datetime.asc(), ChainOfCustody.id.asc())
            .all()
        )
        chain_check = verify_custody_chain(ev.id)
        chain_flag = "VERIFIED" if chain_check.valid else f"FAILED: {chain_check.message}"

        ev_rows = []
        for row in events:
            storage_val = (
                f"{row.storage_location or '-'} / {row.locker_reference or '-'}"
                if (row.storage_location or row.locker_reference)
                else "-"
            )
            loc_val = f"From: {row.from_location or '-'} | To: {row.to_location or '-'}"
            record_row = [
                ev.evidence_code,
                row.id,
                row.event_type,
                _fmt_dt(row.event_datetime),
                row.performed_by.username,
                row.from_user.username if row.from_user else "-",
                row.to_user.username if row.to_user else "-",
                loc_val,
                storage_val,
                row.notes,
                row.integrity_hash,
                row.previous_event_hash or "GENESIS",
                chain_flag,
            ]
            flat_rows.append(record_row)
            ev_rows.append(record_row)

        pdf_sections.append(
            {
                "heading": f"Evidence {ev.evidence_code} ({ev.evidence_title}) — Case {ev.case.case_number}",
                "notice": (
                    f"Chain Integrity Verification: VERIFIED ({chain_check.event_count} events)"
                    if chain_check.valid
                    else f"CHAIN VERIFICATION FAILED: {chain_check.message}"
                ),
                "notice_is_alert": not chain_check.valid,
                "headers": headers,
                "rows": ev_rows,
                "col_widths": [
                    0.7 * inch,
                    0.42 * inch,
                    0.75 * inch,
                    0.85 * inch,
                    0.65 * inch,
                    0.6 * inch,
                    0.6 * inch,
                    0.95 * inch,
                    0.75 * inch,
                    1.1 * inch,
                    1.25 * inch,
                    1.0 * inch,
                    0.48 * inch,
                ],
            }
        )

    if not pdf_sections:
        pdf_sections.append(
            {
                "heading": "Chain-of-Custody History",
                "headers": headers,
                "rows": [],
            }
        )

    return headers, flat_rows, pdf_sections, len(items)


def _prepare_suspect_summary_data(user: User, filters: ReportFilters):
    suspects = _query_suspects(user, filters)
    headers = [
        "Suspect Code",
        "Associated Case",
        "Full Name",
        "Alias",
        "Status",
        "Gender",
        "Identification Ref",
        "Contact Info",
        "Address",
        "Evidence Count",
        "Registered",
    ]
    rows = []
    for s in suspects:
        allow_sensitive = can_view_suspect_sensitive_fields(user, s)
        ev_count = s.evidence_items.filter(Evidence.is_archived.is_(False)).count()
        rows.append(
            [
                s.suspect_code,
                f"{s.case.case_number} ({s.case.title})",
                s.full_name,
                s.alias or "-",
                s.status_label,
                s.gender or "-",
                s.national_id_or_ref or "-",
                (s.contact_info or "-") if allow_sensitive else "Restricted",
                (s.address or "-") if allow_sensitive else "Restricted",
                ev_count,
                _fmt_dt(s.created_at),
            ]
        )
    col_widths = [
        0.85 * inch,
        1.15 * inch,
        1.05 * inch,
        0.75 * inch,
        0.9 * inch,
        0.6 * inch,
        0.9 * inch,
        1.0 * inch,
        1.25 * inch,
        0.65 * inch,
        1.0 * inch,
    ]
    return headers, rows, col_widths, len(suspects)


def generate_report(*, user: User, filters: ReportFilters) -> GeneratedReport:
    """Authorize, query, render PDF/CSV in memory, and record an audit event."""
    ok, msg, code = _validate_filters(user, filters)
    if not ok:
        if code == 403:
            record_audit(
                action="ACCESS_DENIED",
                outcome="DENIED",
                user=user,
                target_type="REPORT",
                target_id=filters.report_type,
                details=f"Denied {filters.report_type} ({filters.export_format}) export: {msg}",
                commit=True,
            )
            send_security_alert(
                event_type="UNAUTHORIZED_ACCESS",
                target_ref=user.username,
                details=f"Denied {filters.report_type} ({filters.export_format}) report export.",
            )
        return GeneratedReport(False, msg, code)

    now = utc_now()
    report_ref = f"RPT-{now:%Y%m%d}-{uuid4().hex[:8].upper()}"
    title = REPORT_TYPE_LABELS[filters.report_type]

    if filters.report_type == REPORT_CASE_SUMMARY:
        headers, rows, col_widths, item_count = _prepare_case_summary_data(user, filters)
        pdf_sections = [{"heading": title, "headers": headers, "rows": rows, "col_widths": col_widths}]
        csv_rows = rows
    elif filters.report_type == REPORT_EVIDENCE_INVENTORY:
        headers, rows, col_widths, item_count = _prepare_evidence_inventory_data(user, filters)
        pdf_sections = [{"heading": title, "headers": headers, "rows": rows, "col_widths": col_widths}]
        csv_rows = rows
    elif filters.report_type == REPORT_CHAIN_OF_CUSTODY:
        headers, csv_rows, pdf_sections, item_count = _prepare_custody_report_data(user, filters)
    else:
        headers, rows, col_widths, item_count = _prepare_suspect_summary_data(user, filters)
        pdf_sections = [{"heading": title, "headers": headers, "rows": rows, "col_widths": col_widths}]
        csv_rows = rows

    if filters.export_format == "pdf":
        payload = _build_pdf(
            title=title,
            report_ref=report_ref,
            generated_at=now,
            actor=user,
            filters=filters,
            sections=pdf_sections,
        )
        mimetype = "application/pdf"
        ext = "pdf"
    else:
        payload = _build_csv(headers, csv_rows)
        mimetype = "text/csv; charset=utf-8"
        ext = "csv"

    ref_hint_parts = []
    if filters.case_number:
        ref_hint_parts.append(f"case={filters.case_number}")
    if filters.evidence_code:
        ref_hint_parts.append(f"evidence={filters.evidence_code}")
    ref_summary = ", ".join(ref_hint_parts) if ref_hint_parts else "scoped_query"

    record_audit(
        action="REPORT_EXPORTED",
        outcome="SUCCESS",
        user=user,
        target_type="REPORT",
        target_id=report_ref,
        details=(
            f"Exported {filters.report_type} as {ext.upper()} "
            f"(records={item_count}, filter_ref={ref_summary})."
        ),
    )
    db.session.commit()

    filename = f"{filters.report_type}_{now:%Y%m%d_%H%M%S}_{report_ref}.{ext}"
    return GeneratedReport(
        success=True,
        message="Report generated successfully.",
        status_code=200,
        report_ref=report_ref,
        filename=filename,
        mimetype=mimetype,
        payload=payload,
    )
