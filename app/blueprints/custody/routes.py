"""Routes for append-only Chain-of-Custody operations and timeline views."""

from uuid import uuid4

from flask import flash, redirect, render_template, request, url_for
from flask_login import current_user
from wtforms.fields.choices import SelectChoice

from app.blueprints.custody import custody_bp
from app.blueprints.custody.forms import (
    ReceiveEvidenceForm,
    RetrieveEvidenceForm,
    ReturnEvidenceForm,
    StoreEvidenceForm,
    TransferEvidenceForm,
)
from app.models.user import ROLE_ADMIN, ROLE_EVIDENCE_STAFF, ROLE_INVESTIGATOR
from app.security.decorators import active_user_required, roles_required
from app.security.permissions import authorize_evidence_view_or_403
from app.services.custody_service import (
    ALLOWED_CUSTODY_TRANSITIONS,
    get_custody_history,
    get_evidence_download_audits,
    list_active_evidence_room_staff,
    list_authorized_transfer_recipients,
    list_awaiting_storage,
    list_pending_receipts,
    list_recent_custody_events,
    receive_evidence,
    retrieve_evidence,
    return_evidence,
    store_evidence,
    transfer_evidence,
    verify_custody_chain,
    verify_evidence_integrity,
)
from app.services.evidence_service import get_evidence_or_404


@custody_bp.route("", methods=["GET"])
@roles_required(ROLE_ADMIN, ROLE_EVIDENCE_STAFF)
def custody_overview():
    """Overview of recent chain-of-custody events across authorized evidence."""
    events = list_recent_custody_events(current_user, limit=40)
    pending = list_pending_receipts()
    awaiting_storage = list_awaiting_storage()
    return render_template(
        "custody/custody_overview.html",
        events=events,
        pending_count=len(pending),
        awaiting_storage_count=len(awaiting_storage),
    )


@custody_bp.route("/pending", methods=["GET"])
@roles_required(ROLE_EVIDENCE_STAFF)
def pending_receipts():
    """Queue of registered evidence awaiting receipt or locker storage."""
    pending = list_pending_receipts()
    awaiting_storage = list_awaiting_storage()
    return render_template(
        "custody/pending_receipts.html",
        pending_items=pending,
        awaiting_storage_items=awaiting_storage,
    )


@custody_bp.route("/evidence/<int:evidence_id>", methods=["GET"])
@active_user_required
def custody_history(evidence_id: int):
    """Chronological append-only custody timeline and hash-chain verification status."""
    evidence = get_evidence_or_404(evidence_id)
    authorize_evidence_view_or_403(current_user, evidence)

    events = get_custody_history(evidence.id)
    chain_check = verify_custody_chain(evidence.id)
    download_audits = get_evidence_download_audits(evidence.id)
    allowed_next = ALLOWED_CUSTODY_TRANSITIONS.get(evidence.custody_status, set())

    return render_template(
        "custody/custody_history.html",
        evidence=evidence,
        events=events,
        chain_check=chain_check,
        download_audits=download_audits,
        allowed_next=allowed_next,
    )


@custody_bp.route("/evidence/<int:evidence_id>/receive", methods=["GET", "POST"])
@roles_required(ROLE_EVIDENCE_STAFF)
def custody_receive(evidence_id: int):
    """Evidence Room Staff confirms receipt of registered evidence."""
    evidence = get_evidence_or_404(evidence_id)
    form = ReceiveEvidenceForm()
    if request.method == "GET":
        form.submission_token.data = uuid4().hex

    if form.validate_on_submit():
        result = receive_evidence(
            evidence=evidence,
            actor=current_user,
            from_location=form.from_location.data,
            to_location=form.to_location.data,
            notes=form.notes.data,
            idempotency_key=form.submission_token.data or None,
        )
        if result.success:
            flash(result.message, "success")
            return redirect(url_for("custody.custody_history", evidence_id=evidence.id))
        flash(result.message, "danger")

    return render_template("custody/custody_receive.html", evidence=evidence, form=form)


@custody_bp.route("/evidence/<int:evidence_id>/storage", methods=["GET", "POST"])
@roles_required(ROLE_EVIDENCE_STAFF)
def custody_storage(evidence_id: int):
    """Evidence Room Staff records storage location and locker reference."""
    evidence = get_evidence_or_404(evidence_id)
    form = StoreEvidenceForm()
    if request.method == "GET":
        form.submission_token.data = uuid4().hex
        if evidence.current_storage_location:
            form.storage_location.data = evidence.current_storage_location
        if evidence.current_locker_reference:
            form.locker_reference.data = evidence.current_locker_reference

    if form.validate_on_submit():
        result = store_evidence(
            evidence=evidence,
            actor=current_user,
            storage_location=form.storage_location.data,
            locker_reference=form.locker_reference.data,
            notes=form.notes.data,
            idempotency_key=form.submission_token.data or None,
        )
        if result.success:
            flash(result.message, "success")
            return redirect(url_for("custody.custody_history", evidence_id=evidence.id))
        flash(result.message, "danger")

    return render_template("custody/custody_storage.html", evidence=evidence, form=form)


@custody_bp.route("/evidence/<int:evidence_id>/transfer", methods=["GET", "POST"])
@roles_required(ROLE_EVIDENCE_STAFF)
def custody_transfer(evidence_id: int):
    """Evidence Room Staff transfers custody to an authorized active recipient."""
    evidence = get_evidence_or_404(evidence_id)
    form = TransferEvidenceForm()

    recipients = list_authorized_transfer_recipients(evidence, current_user)
    form.to_user_id.choices = [SelectChoice(0, "-- Select Recipient --")] + [
        SelectChoice(u.id, f"{u.full_name} ({u.role_label})") for u in recipients
    ]

    if request.method == "GET":
        form.submission_token.data = uuid4().hex
        form.from_location.data = evidence.current_storage_location or "Evidence Room"

    if form.validate_on_submit():
        result = transfer_evidence(
            evidence=evidence,
            actor=current_user,
            to_user_id=form.to_user_id.data,
            from_location=form.from_location.data,
            to_location=form.to_location.data,
            notes=form.notes.data,
            idempotency_key=form.submission_token.data or None,
        )
        if result.success:
            flash(result.message, "success")
            return redirect(url_for("custody.custody_history", evidence_id=evidence.id))
        flash(result.message, "danger")

    return render_template("custody/custody_transfer.html", evidence=evidence, form=form)


@custody_bp.route("/evidence/<int:evidence_id>/retrieve", methods=["GET", "POST"])
@roles_required(ROLE_EVIDENCE_STAFF, ROLE_INVESTIGATOR)
def custody_retrieve(evidence_id: int):
    """Explicit POST custody retrieval for assigned Investigator or Evidence Room Staff."""
    evidence = get_evidence_or_404(evidence_id)
    authorize_evidence_view_or_403(current_user, evidence)

    form = RetrieveEvidenceForm()
    if current_user.role == ROLE_INVESTIGATOR:
        form.recipient_id.choices = [
            SelectChoice(current_user.id, f"{current_user.full_name} (Assigned Investigator)")
        ]
    else:
        choices = [SelectChoice(current_user.id, f"{current_user.full_name} (Self / Evidence Room)")]
        if (
            evidence.case is not None
            and evidence.case.assigned_investigator is not None
            and evidence.case.assigned_investigator.is_active
        ):
            inv = evidence.case.assigned_investigator
            choices.append(SelectChoice(inv.id, f"{inv.full_name} (Assigned Investigator)"))
        form.recipient_id.choices = choices

    if request.method == "GET":
        form.submission_token.data = uuid4().hex
        form.recipient_id.data = current_user.id

    if form.validate_on_submit():
        result = retrieve_evidence(
            evidence=evidence,
            actor=current_user,
            recipient_id=form.recipient_id.data or None,
            to_location=form.to_location.data,
            purpose=form.purpose.data,
            idempotency_key=form.submission_token.data or None,
        )
        if result.success:
            flash(result.message, "success")
            return redirect(url_for("custody.custody_history", evidence_id=evidence.id))
        flash(result.message, "danger")

    return render_template("custody/custody_retrieve.html", evidence=evidence, form=form)


@custody_bp.route("/evidence/<int:evidence_id>/return", methods=["GET", "POST"])
@roles_required(ROLE_EVIDENCE_STAFF, ROLE_INVESTIGATOR)
def custody_return(evidence_id: int):
    """Explicit evidence return back to Evidence Room custody."""
    evidence = get_evidence_or_404(evidence_id)
    authorize_evidence_view_or_403(current_user, evidence)

    form = ReturnEvidenceForm()
    ev_staff = list_active_evidence_room_staff()
    form.receiving_user_id.choices = [
        SelectChoice(u.id, f"{u.full_name} ({u.username})") for u in ev_staff
    ]

    if request.method == "GET":
        form.submission_token.data = uuid4().hex
        if current_user.role == ROLE_EVIDENCE_STAFF:
            form.receiving_user_id.data = current_user.id
        elif ev_staff:
            form.receiving_user_id.data = ev_staff[0].id

    if form.validate_on_submit():
        result = return_evidence(
            evidence=evidence,
            actor=current_user,
            receiving_user_id=form.receiving_user_id.data or None,
            to_location=form.to_location.data,
            notes=form.notes.data,
            idempotency_key=form.submission_token.data or None,
        )
        if result.success:
            flash(result.message, "success")
            return redirect(url_for("custody.custody_history", evidence_id=evidence.id))
        flash(result.message, "danger")

    return render_template("custody/custody_return.html", evidence=evidence, form=form)


@custody_bp.route("/evidence/<int:evidence_id>/verify-integrity", methods=["POST"])
@roles_required(ROLE_ADMIN, ROLE_EVIDENCE_STAFF, ROLE_INVESTIGATOR)
def custody_verify_integrity(evidence_id: int):
    """Explicit SHA-256 verification creating INTEGRITY_VERIFIED or INTEGRITY_FAILED event."""
    evidence = get_evidence_or_404(evidence_id)
    authorize_evidence_view_or_403(current_user, evidence)

    notes = (request.form.get("notes") or "Explicit SHA-256 integrity verification.").strip()
    token = (request.form.get("submission_token") or "").strip() or None
    result = verify_evidence_integrity(
        evidence=evidence,
        actor=current_user,
        notes=notes,
        idempotency_key=token,
    )
    flash(result.message, "success" if result.success else "danger")
    return redirect(url_for("custody.custody_history", evidence_id=evidence.id))
