"""Routes for digital evidence registration, listing, inspection, archival, and download."""

from datetime import date

from flask import flash, jsonify, redirect, render_template, request, send_file, url_for
from flask_login import current_user
from wtforms.fields.choices import SelectChoice

from app.blueprints.evidence import evidence_bp
from app.blueprints.evidence.forms import RegisterEvidenceForm
from app.extensions import db
from app.models.case import CASE_STATUS_ARCHIVED, Case, Suspect
from app.models.evidence import (
    CUSTODY_STATUS_LABELS,
    EVIDENCE_TYPE_LABELS,
    VALID_CUSTODY_STATUSES,
    VALID_EVIDENCE_TYPES,
)
from app.models.user import ROLE_ADMIN, ROLE_POLICE_STAFF, User
from app.security.decorators import active_user_required, roles_required
from app.security.permissions import (
    authorize_evidence_view_or_403,
    scope_cases_query,
    scope_suspects_query,
)
from app.security.validators import ALLOWED_EVIDENCE_EXTENSIONS
from app.services.evidence_service import (
    archive_evidence,
    get_evidence_or_404,
    list_evidence,
    prepare_evidence_download,
    register_evidence,
)


def _selectable_cases() -> list[SelectChoice]:
    cases = (
        Case.query.filter(Case.status != CASE_STATUS_ARCHIVED)
        .order_by(Case.created_at.desc(), Case.id.desc())
        .all()
    )
    return [SelectChoice(c.id, f"{c.case_number} — {c.title}") for c in cases]


def _selectable_suspects(case_id: int | None = None) -> list[SelectChoice]:
    choices = [SelectChoice(0, "-- None / General Case Evidence --")]
    query = Suspect.query.filter(Suspect.is_archived.is_(False))
    if case_id:
        query = query.filter(Suspect.case_id == case_id)
    for s in query.order_by(Suspect.full_name.asc()).all():
        choices.append(SelectChoice(s.id, f"{s.suspect_code} — {s.full_name}"))
    return choices


def _selectable_collectors() -> list[SelectChoice]:
    choices = [SelectChoice(0, "-- External / Not Listed --")]
    users = (
        User.query.filter(User.is_active.is_(True))
        .order_by(User.full_name.asc())
        .all()
    )
    for u in users:
        choices.append(SelectChoice(u.id, f"{u.full_name} ({u.role_label})"))
    return choices


@evidence_bp.route("", methods=["GET"])
@active_user_required
def evidence_list():
    """List digital evidence items visible to the user with search and filters."""
    search = request.args.get("q", "").strip()
    case_id = request.args.get("case_id", type=int)
    suspect_id = request.args.get("suspect_id", type=int)
    evidence_type = request.args.get("evidence_type", "").strip()
    uploader_id = request.args.get("uploader_id", type=int)
    custody_status = request.args.get("custody_status", "").strip()
    include_archived = request.args.get("archived", "") == "1"
    raw_date = request.args.get("collection_date", "").strip()
    page = request.args.get("page", 1, type=int)

    parsed_date = None
    if raw_date:
        try:
            parsed_date = date.fromisoformat(raw_date)
        except ValueError:
            flash("Invalid collection date filter ignored.", "warning")

    pagination = list_evidence(
        current_user,
        search=search,
        case_id=case_id,
        suspect_id=suspect_id,
        evidence_type=evidence_type,
        collection_date=parsed_date,
        uploader_id=uploader_id,
        custody_status=custody_status,
        include_archived=include_archived,
        page=page,
    )

    accessible_cases = (
        scope_cases_query(current_user, Case.query)
        .order_by(Case.case_number.asc())
        .all()
    )
    accessible_suspects = (
        scope_suspects_query(current_user, Suspect.query)
        .filter(Suspect.is_archived.is_(False))
        .order_by(Suspect.full_name.asc())
        .all()
    )
    uploaders = User.query.order_by(User.full_name.asc()).all()

    return render_template(
        "evidence/evidence_list.html",
        pagination=pagination,
        evidence_items=pagination.items,
        search=search,
        selected_case_id=case_id,
        selected_suspect_id=suspect_id,
        selected_evidence_type=evidence_type,
        selected_collection_date=raw_date,
        selected_uploader_id=uploader_id,
        selected_custody_status=custody_status,
        include_archived=include_archived,
        accessible_cases=accessible_cases,
        accessible_suspects=accessible_suspects,
        uploaders=uploaders,
        valid_evidence_types=VALID_EVIDENCE_TYPES,
        evidence_type_labels=EVIDENCE_TYPE_LABELS,
        valid_custody_statuses=VALID_CUSTODY_STATUSES,
        custody_status_labels=CUSTODY_STATUS_LABELS,
    )


@evidence_bp.route("/register", methods=["GET", "POST"])
@roles_required(ROLE_POLICE_STAFF)
def evidence_register():
    """Register digital evidence metadata and upload the evidence file (Police Staff only)."""
    form = RegisterEvidenceForm()
    form.case_id.choices = _selectable_cases()
    form.collected_by_id.choices = _selectable_collectors()

    preselected_case_id = request.args.get("case_id", type=int)
    if request.method == "GET" and preselected_case_id:
        form.case_id.data = preselected_case_id

    # On GET filter suspects for the preselected case; on POST let service enforce cross-case rule
    active_case_id = (
        (form.case_id.data or preselected_case_id)
        if request.method == "GET"
        else None
    )
    form.suspect_id.choices = _selectable_suspects(active_case_id)

    if form.validate_on_submit():
        result = register_evidence(
            evidence_code=form.evidence_code.data,
            case_id=form.case_id.data,
            suspect_id=form.suspect_id.data or None,
            evidence_type=form.evidence_type.data,
            evidence_title=form.evidence_title.data,
            description=form.description.data,
            collected_by_name=form.collected_by_name.data,
            collected_by_id=form.collected_by_id.data or None,
            collection_datetime=form.collection_datetime.data,
            collection_location=form.collection_location.data,
            collection_method=form.collection_method.data,
            file_storage=form.evidence_file.data,
            actor=current_user,
        )
        if result.success and result.evidence is not None:
            flash(result.message, "success")
            return redirect(
                url_for("evidence.evidence_detail", evidence_id=result.evidence.id)
            )
        for err in result.errors:
            flash(err, "danger")

    return render_template(
        "evidence/evidence_register.html",
        form=form,
        has_cases=bool(form.case_id.choices),
        allowed_formats=", ".join(ext.upper() for ext in ALLOWED_EVIDENCE_EXTENSIONS),
    )


@evidence_bp.route("/<int:evidence_id>", methods=["GET"])
@active_user_required
def evidence_detail(evidence_id: int):
    """Display registered evidence metadata, collection info, snapshots, and SHA-256."""
    evidence = get_evidence_or_404(evidence_id)
    authorize_evidence_view_or_403(current_user, evidence)
    return render_template("evidence/evidence_detail.html", evidence=evidence)


@evidence_bp.route("/<int:evidence_id>/download", methods=["GET"])
@active_user_required
def evidence_download(evidence_id: int):
    """Verify permissions and SHA-256 integrity, audit access, and stream original file."""
    evidence = get_evidence_or_404(evidence_id)
    authorize_evidence_view_or_403(current_user, evidence)

    check = prepare_evidence_download(evidence, actor=current_user)
    if not check.allowed or check.file_path is None:
        flash(check.message, "danger")
        return render_template("evidence/evidence_detail.html", evidence=evidence), check.status_code

    return send_file(
        check.file_path,
        mimetype=evidence.mime_type,
        as_attachment=True,
        download_name=evidence.original_filename,
        conditional=False,
    )


@evidence_bp.route("/<int:evidence_id>/archive", methods=["POST"])
@roles_required(ROLE_ADMIN)
def evidence_archive(evidence_id: int):
    """Controlled administrative archival without modifying file or snapshots."""
    evidence = get_evidence_or_404(evidence_id)
    result = archive_evidence(evidence, actor=current_user)
    flash(result.message, "success" if result.success else "warning")
    return redirect(url_for("evidence.evidence_detail", evidence_id=evidence.id))


@evidence_bp.route("/api/cases/<int:case_id>/suspects", methods=["GET"])
@roles_required(ROLE_POLICE_STAFF)
def api_case_suspects(case_id: int):
    """Return suspects belonging to the selected case for the registration dropdown."""
    case = db.session.get(Case, case_id)
    if case is None:
        return jsonify({"suspects": []}), 404
    suspects = (
        Suspect.query.filter(
            Suspect.case_id == case.id,
            Suspect.is_archived.is_(False),
        )
        .order_by(Suspect.full_name.asc())
        .all()
    )
    return jsonify(
        {
            "suspects": [
                {"id": s.id, "label": f"{s.suspect_code} — {s.full_name}"}
                for s in suspects
            ]
        }
    )
