"""Routes for Case management with role- and object-level enforcement."""

from flask import flash, redirect, render_template, request, url_for
from flask_login import current_user
from wtforms.fields.choices import SelectChoice

from app.blueprints.cases import cases_bp
from app.blueprints.cases.forms import (
    AssignInvestigatorForm,
    CaseStatusForm,
    CreateCaseForm,
    EditCaseForm,
)
from app.models.case import (
    ALLOWED_CASE_TRANSITIONS,
    CASE_STATUS_LABELS,
    VALID_CASE_STATUSES,
    Suspect,
)
from app.models.evidence import Evidence
from app.models.user import ROLE_POLICE_STAFF
from app.security.decorators import active_user_required, roles_required
from app.security.permissions import authorize_case_view_or_403
from app.services.case_service import (
    assign_investigator,
    change_case_status,
    create_case,
    get_case_or_404,
    get_distinct_crime_types,
    list_active_investigators,
    list_cases,
    update_case,
)


def _investigator_choices() -> list[SelectChoice]:
    choices = [SelectChoice(0, "-- Unassigned --")]
    for inv in list_active_investigators():
        choices.append(
            SelectChoice(inv.id, f"{inv.full_name} ({inv.username} / {inv.badge_or_staff_id})")
        )
    return choices


@cases_bp.route("", methods=["GET"])
@active_user_required
def cases_list():
    """List cases visible to the current user with search, filters, and pagination."""
    search = request.args.get("q", "").strip()
    status = request.args.get("status", "").strip()
    crime_type = request.args.get("crime_type", "").strip()
    investigator_id = request.args.get("investigator_id", type=int)
    page = request.args.get("page", 1, type=int)

    pagination = list_cases(
        current_user,
        search=search,
        status=status,
        crime_type=crime_type,
        investigator_id=investigator_id,
        page=page,
    )
    return render_template(
        "cases/cases_list.html",
        pagination=pagination,
        cases=pagination.items,
        search=search,
        selected_status=status,
        selected_crime_type=crime_type,
        selected_investigator_id=investigator_id,
        valid_statuses=VALID_CASE_STATUSES,
        status_labels=CASE_STATUS_LABELS,
        crime_types=get_distinct_crime_types(current_user),
        investigators=list_active_investigators(),
    )


@cases_bp.route("/create", methods=["GET", "POST"])
@roles_required(ROLE_POLICE_STAFF)
def cases_create():
    """Register a new crime case (Police Station Staff only)."""
    form = CreateCaseForm()
    form.assigned_investigator_id.choices = _investigator_choices()

    if form.validate_on_submit():
        inv_id = form.assigned_investigator_id.data or None
        result = create_case(
            case_number=form.case_number.data,
            title=form.title.data,
            description=form.description.data,
            crime_type=form.crime_type.data,
            incident_date=form.incident_date.data,
            location=form.location.data,
            police_station=form.police_station.data,
            priority=form.priority.data,
            assigned_investigator_id=inv_id,
            actor=current_user,
        )
        if result.success and result.case is not None:
            flash(result.message, "success")
            return redirect(url_for("cases.cases_detail", case_id=result.case.id))
        for err in result.errors:
            flash(err, "danger")

    return render_template("cases/case_create.html", form=form)


@cases_bp.route("/<int:case_id>", methods=["GET"])
@active_user_required
def cases_detail(case_id: int):
    """Display case details, investigator assignment, and linked suspects."""
    case = get_case_or_404(case_id)
    authorize_case_view_or_403(current_user, case)

    suspects = (
        case.suspects.filter(Suspect.is_archived.is_(False))
        .order_by(Suspect.created_at.desc(), Suspect.id.desc())
        .all()
    )
    evidence_items = (
        case.evidence_items.filter(Evidence.is_archived.is_(False))
        .order_by(Evidence.uploaded_at.desc(), Evidence.id.desc())
        .all()
    )

    assign_form = AssignInvestigatorForm(
        investigator_id=case.assigned_investigator_id or 0
    )
    assign_form.investigator_id.choices = _investigator_choices()

    allowed_next = sorted(ALLOWED_CASE_TRANSITIONS.get(case.status, set()))
    status_form = CaseStatusForm()
    status_form.status.choices = [
        SelectChoice(s, CASE_STATUS_LABELS[s]) for s in allowed_next
    ]

    return render_template(
        "cases/case_detail.html",
        case=case,
        suspects=suspects,
        evidence_items=evidence_items,
        assign_form=assign_form,
        status_form=status_form,
        allowed_next_statuses=allowed_next,
    )


@cases_bp.route("/<int:case_id>/edit", methods=["GET", "POST"])
@roles_required(ROLE_POLICE_STAFF)
def cases_edit(case_id: int):
    """Edit case intake metadata (Police Station Staff only)."""
    case = get_case_or_404(case_id)
    form = EditCaseForm(obj=case)

    if form.validate_on_submit():
        result = update_case(
            case=case,
            title=form.title.data,
            description=form.description.data,
            crime_type=form.crime_type.data,
            incident_date=form.incident_date.data,
            location=form.location.data,
            police_station=form.police_station.data,
            priority=form.priority.data,
            actor=current_user,
        )
        if result.success:
            flash(result.message, "success")
            return redirect(url_for("cases.cases_detail", case_id=case.id))
        for err in result.errors:
            flash(err, "danger")

    return render_template("cases/case_edit.html", form=form, case=case)


@cases_bp.route("/<int:case_id>/assign", methods=["POST"])
@roles_required(ROLE_POLICE_STAFF)
def cases_assign(case_id: int):
    """Assign or reassign an active investigator to a case."""
    case = get_case_or_404(case_id)
    raw_inv = request.form.get("investigator_id", "").strip()
    try:
        inv_id = int(raw_inv) if raw_inv and raw_inv != "0" else None
    except ValueError:
        flash("Invalid investigator identifier.", "danger")
        return redirect(url_for("cases.cases_detail", case_id=case.id))

    result = assign_investigator(case=case, investigator_id=inv_id, actor=current_user)
    flash(result.message, "success" if result.success else "danger")
    return redirect(url_for("cases.cases_detail", case_id=case.id))


@cases_bp.route("/<int:case_id>/status", methods=["POST"])
@roles_required(ROLE_POLICE_STAFF)
def cases_change_status(case_id: int):
    """Update case status using backend-validated lifecycle transitions."""
    case = get_case_or_404(case_id)
    new_status = (request.form.get("status") or "").strip()
    result = change_case_status(case=case, new_status=new_status, actor=current_user)
    flash(result.message, "success" if result.success else "danger")
    return redirect(url_for("cases.cases_detail", case_id=case.id))
