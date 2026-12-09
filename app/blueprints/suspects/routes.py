"""Routes for Suspect registration, listing, viewing, and editing."""

from flask import flash, redirect, render_template, request, url_for
from flask_login import current_user
from wtforms.fields.choices import SelectChoice

from app.blueprints.suspects import suspects_bp
from app.blueprints.suspects.forms import CreateSuspectForm, EditSuspectForm
from app.models.case import (
    CASE_STATUS_ARCHIVED,
    SUSPECT_STATUS_LABELS,
    VALID_SUSPECT_STATUSES,
    Case,
)
from app.models.user import ROLE_POLICE_STAFF
from app.security.decorators import active_user_required, roles_required
from app.security.permissions import (
    authorize_suspect_view_or_403,
    can_view_suspect_sensitive_fields,
    scope_cases_query,
)
from app.services.suspect_service import (
    create_suspect,
    get_suspect_or_404,
    list_suspects,
    update_suspect,
)


def _selectable_case_choices() -> list[SelectChoice]:
    cases = (
        Case.query.filter(Case.status != CASE_STATUS_ARCHIVED)
        .order_by(Case.created_at.desc(), Case.id.desc())
        .all()
    )
    return [SelectChoice(c.id, f"{c.case_number} — {c.title}") for c in cases]


@suspects_bp.route("/suspects", methods=["GET"])
@active_user_required
def suspects_list():
    """List suspects visible to the current user with search, case filter, and pagination."""
    search = request.args.get("q", "").strip()
    case_id = request.args.get("case_id", type=int)
    status = request.args.get("status", "").strip()
    include_archived = request.args.get("archived", "") == "1"
    page = request.args.get("page", 1, type=int)

    pagination = list_suspects(
        current_user,
        search=search,
        case_id=case_id,
        status=status,
        include_archived=include_archived,
        page=page,
    )
    accessible_cases = (
        scope_cases_query(current_user, Case.query)
        .order_by(Case.created_at.desc(), Case.id.desc())
        .all()
    )
    return render_template(
        "suspects/suspects_list.html",
        pagination=pagination,
        suspects=pagination.items,
        search=search,
        selected_case_id=case_id,
        selected_status=status,
        include_archived=include_archived,
        accessible_cases=accessible_cases,
        valid_statuses=VALID_SUSPECT_STATUSES,
        status_labels=SUSPECT_STATUS_LABELS,
    )


@suspects_bp.route("/suspects/create", methods=["GET", "POST"])
@suspects_bp.route("/cases/<int:case_id>/suspects/create", methods=["GET", "POST"])
@roles_required(ROLE_POLICE_STAFF)
def suspects_create(case_id: int | None = None):
    """Register a suspect linked to an existing case (Police Station Staff only)."""
    preselected_case_id = case_id or request.args.get("case_id", type=int)
    form = CreateSuspectForm()
    form.case_id.choices = _selectable_case_choices()

    if request.method == "GET" and preselected_case_id:
        form.case_id.data = preselected_case_id

    if form.validate_on_submit():
        result = create_suspect(
            suspect_code=form.suspect_code.data,
            case_id=form.case_id.data,
            full_name=form.full_name.data,
            alias=form.alias.data,
            date_of_birth=form.date_of_birth.data,
            gender=form.gender.data,
            contact_info=form.contact_info.data,
            address=form.address.data,
            national_id_or_ref=form.national_id_or_ref.data,
            description=form.description.data,
            status=form.status.data,
            notes=form.notes.data,
            actor=current_user,
        )
        if result.success and result.suspect is not None:
            flash(result.message, "success")
            return redirect(
                url_for("suspects.suspects_detail", suspect_id=result.suspect.id)
            )
        for err in result.errors:
            flash(err, "danger")

    return render_template(
        "suspects/suspect_create.html",
        form=form,
        has_cases=bool(form.case_id.choices),
    )


@suspects_bp.route("/suspects/<int:suspect_id>", methods=["GET"])
@active_user_required
def suspects_detail(suspect_id: int):
    """Display suspect details subject to case assignment and sensitive-field rules."""
    suspect = get_suspect_or_404(suspect_id)
    authorize_suspect_view_or_403(current_user, suspect)

    show_sensitive = can_view_suspect_sensitive_fields(current_user, suspect)
    return render_template(
        "suspects/suspect_detail.html",
        suspect=suspect,
        show_sensitive=show_sensitive,
    )


@suspects_bp.route("/suspects/<int:suspect_id>/edit", methods=["GET", "POST"])
@roles_required(ROLE_POLICE_STAFF)
def suspects_edit(suspect_id: int):
    """Edit suspect information within the same associated case."""
    suspect = get_suspect_or_404(suspect_id)
    form = EditSuspectForm(obj=suspect)

    if form.validate_on_submit():
        result = update_suspect(
            suspect=suspect,
            full_name=form.full_name.data,
            alias=form.alias.data,
            date_of_birth=form.date_of_birth.data,
            gender=form.gender.data,
            contact_info=form.contact_info.data,
            address=form.address.data,
            national_id_or_ref=form.national_id_or_ref.data,
            description=form.description.data,
            status=form.status.data,
            notes=form.notes.data,
            is_archived=form.is_archived.data,
            actor=current_user,
        )
        if result.success:
            flash(result.message, "success")
            return redirect(url_for("suspects.suspects_detail", suspect_id=suspect.id))
        for err in result.errors:
            flash(err, "danger")

    return render_template("suspects/suspect_edit.html", form=form, suspect=suspect)
