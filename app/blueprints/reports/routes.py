"""Routes for role-scoped PDF and CSV report generation."""

import io

from flask import abort, flash, make_response, render_template, send_file
from flask_login import current_user
from wtforms.fields.choices import SelectChoice

from app.blueprints.reports import reports_bp
from app.blueprints.reports.forms import ReportExportForm
from app.models.case import Case
from app.models.evidence import Evidence
from app.models.user import ROLE_INVESTIGATOR
from app.security.decorators import active_user_required
from app.security.permissions import (
    get_allowed_report_types,
    scope_cases_query,
    scope_evidence_query,
)
from app.services.case_service import list_active_investigators
from app.services.report_service import (
    REPORT_TYPE_LABELS,
    ReportFilters,
    generate_report,
)


def _populate_dashboard_form_choices(form: ReportExportForm, *, restrict_report_types: bool) -> None:
    if restrict_report_types:
        allowed_types = get_allowed_report_types(current_user)
        form.report_type.choices = [
            SelectChoice(rt, REPORT_TYPE_LABELS[rt]) for rt in allowed_types
        ]

    if current_user.role == ROLE_INVESTIGATOR:
        form.investigator_id.choices = [
            SelectChoice(0, "Assigned to Me"),
            SelectChoice(current_user.id, f"{current_user.full_name} (Assigned to Me)"),
        ]
    else:
        invs = list_active_investigators()
        form.investigator_id.choices = [SelectChoice(0, "All Investigators")] + [
            SelectChoice(i.id, f"{i.full_name} ({i.username})") for i in invs
        ]


def _dashboard_context(form: ReportExportForm) -> dict:
    accessible_cases = (
        scope_cases_query(current_user, Case.query)
        .order_by(Case.case_number.asc())
        .all()
    )
    accessible_evidence = (
        scope_evidence_query(current_user, Evidence.query)
        .filter(Evidence.is_archived.is_(False))
        .order_by(Evidence.evidence_code.asc())
        .all()
    )
    allowed_types = get_allowed_report_types(current_user)
    return {
        "form": form,
        "allowed_report_types": allowed_types,
        "report_type_labels": REPORT_TYPE_LABELS,
        "accessible_cases": accessible_cases,
        "accessible_evidence": accessible_evidence,
    }


@reports_bp.route("", methods=["GET"])
@active_user_required
def reports_dashboard():
    """Display the role-scoped Reports & Export dashboard."""
    form = ReportExportForm()
    _populate_dashboard_form_choices(form, restrict_report_types=True)
    return render_template("reports/reports_dashboard.html", **_dashboard_context(form))


@reports_bp.route("/export", methods=["POST"])
@active_user_required
def reports_export():
    """Validate filters, enforce RBAC & object scoping, and stream PDF/CSV report."""
    form = ReportExportForm()
    _populate_dashboard_form_choices(form, restrict_report_types=False)

    if not form.validate_on_submit():
        for field_errors in form.errors.values():
            for err in field_errors:
                flash(err, "danger")
        _populate_dashboard_form_choices(form, restrict_report_types=True)
        return (
            render_template("reports/reports_dashboard.html", **_dashboard_context(form)),
            400,
        )

    filters = ReportFilters(
        report_type=form.report_type.data,
        export_format=form.export_format.data,
        case_number=(form.case_number.data or "").strip(),
        case_status=(form.case_status.data or "").strip(),
        evidence_type=(form.evidence_type.data or "").strip(),
        custody_status=(form.custody_status.data or "").strip(),
        evidence_code=(form.evidence_code.data or "").strip(),
        investigator_id=(form.investigator_id.data or None)
        if current_user.role != ROLE_INVESTIGATOR
        else current_user.id,
        date_from=form.date_from.data,
        date_to=form.date_to.data,
    )

    result = generate_report(user=current_user, filters=filters)
    if not result.success:
        if result.status_code == 403:
            abort(403)
        flash(result.message, "danger")
        _populate_dashboard_form_choices(form, restrict_report_types=True)
        return (
            render_template("reports/reports_dashboard.html", **_dashboard_context(form)),
            result.status_code,
        )

    response = make_response(
        send_file(
            io.BytesIO(result.payload),
            mimetype=result.mimetype,
            as_attachment=True,
            download_name=result.filename,
            conditional=False,
        )
    )
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, private"
    response.headers["X-Report-Reference"] = result.report_ref
    return response
