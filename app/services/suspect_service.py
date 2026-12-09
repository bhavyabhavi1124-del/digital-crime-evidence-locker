"""Suspect registration, validation, and audit logging service."""

from dataclasses import dataclass
from datetime import date

from sqlalchemy import func, or_

from app.extensions import db
from app.models.case import (
    CASE_STATUS_ARCHIVED,
    VALID_SUSPECT_STATUSES,
    Case,
    Suspect,
)
from app.models.user import ROLE_POLICE_STAFF, User
from app.security.permissions import scope_suspects_query
from app.services.audit_service import record_audit


@dataclass(frozen=True)
class SuspectServiceResult:
    success: bool
    message: str
    errors: tuple[str, ...] = ()
    suspect: Suspect | None = None


def list_suspects(
    user: User,
    *,
    search: str | None = None,
    case_id: int | None = None,
    status: str | None = None,
    include_archived: bool = False,
    page: int = 1,
    per_page: int = 12,
):
    """Return paginated suspects scoped to cases visible to the user."""
    query = scope_suspects_query(user, Suspect.query)

    if not include_archived:
        query = query.filter(Suspect.is_archived.is_(False))

    clean_search = (search or "").strip()
    if clean_search:
        pattern = f"%{clean_search}%"
        query = query.filter(
            or_(
                Suspect.suspect_code.ilike(pattern),
                Suspect.full_name.ilike(pattern),
                Suspect.alias.ilike(pattern),
                Suspect.national_id_or_ref.ilike(pattern),
            )
        )

    if case_id:
        query = query.filter(Suspect.case_id == case_id)

    if status and status in VALID_SUSPECT_STATUSES:
        query = query.filter(Suspect.status == status)

    return query.order_by(Suspect.created_at.desc(), Suspect.id.desc()).paginate(
        page=page, per_page=per_page, error_out=False
    )


def get_suspect_or_404(suspect_id: int) -> Suspect:
    return db.get_or_404(Suspect, suspect_id)


def create_suspect(
    *,
    suspect_code: str,
    case_id: int,
    full_name: str,
    alias: str | None,
    date_of_birth: date | None,
    gender: str | None,
    contact_info: str | None,
    address: str | None,
    national_id_or_ref: str | None,
    description: str,
    status: str,
    notes: str | None,
    actor: User,
) -> SuspectServiceResult:
    """Register a suspect linked to an existing non-archived case."""
    if actor.role != ROLE_POLICE_STAFF:
        return SuspectServiceResult(
            False, "Only Police Station Staff may register suspects."
        )

    target_case = db.session.get(Case, case_id) if case_id else None
    if target_case is None:
        msg = "Associated case does not exist."
        return SuspectServiceResult(False, msg, (msg,))

    if target_case.status == CASE_STATUS_ARCHIVED:
        msg = "Cannot register suspects for an archived case."
        return SuspectServiceResult(False, msg, (msg,))

    if status not in VALID_SUSPECT_STATUSES:
        return SuspectServiceResult(
            False, "Invalid suspect status.", ("Invalid suspect status.",)
        )

    clean_code = (suspect_code or "").strip()
    clean_name = (full_name or "").strip()
    clean_ref = (national_id_or_ref or "").strip() or None

    if Suspect.query.filter(
        func.lower(Suspect.suspect_code) == clean_code.lower()
    ).first():
        msg = f"Suspect ID '{clean_code}' is already registered."
        return SuspectServiceResult(False, msg, (msg,))

    if clean_ref:
        dup_ref = Suspect.query.filter(
            Suspect.case_id == target_case.id,
            Suspect.is_archived.is_(False),
            func.lower(Suspect.national_id_or_ref) == clean_ref.lower(),
        ).first()
        if dup_ref is not None:
            msg = (
                f"A suspect with identification reference '{clean_ref}' is already "
                f"registered on case {target_case.case_number}."
            )
            return SuspectServiceResult(False, msg, (msg,))

    suspect = Suspect(
        suspect_code=clean_code,
        case_id=target_case.id,
        full_name=clean_name,
        alias=(alias or "").strip() or None,
        date_of_birth=date_of_birth,
        gender=(gender or "").strip() or None,
        contact_info=(contact_info or "").strip() or None,
        address=(address or "").strip() or None,
        national_id_or_ref=clean_ref,
        description=(description or "").strip(),
        status=status,
        notes=(notes or "").strip() or None,
        recorded_by_id=actor.id,
    )
    db.session.add(suspect)
    db.session.flush()

    record_audit(
        action="SUSPECT_CREATED",
        outcome="SUCCESS",
        user=actor,
        target_type="SUSPECT",
        target_id=str(suspect.id),
        details=(
            f"Registered suspect {suspect.suspect_code} linked to "
            f"case {target_case.case_number} (case_id={target_case.id})."
        ),
    )
    db.session.commit()
    return SuspectServiceResult(
        True,
        f"Suspect '{suspect.suspect_code}' registered for case '{target_case.case_number}'.",
        suspect=suspect,
    )


def update_suspect(
    *,
    suspect: Suspect,
    full_name: str,
    alias: str | None,
    date_of_birth: date | None,
    gender: str | None,
    contact_info: str | None,
    address: str | None,
    national_id_or_ref: str | None,
    description: str,
    status: str,
    notes: str | None,
    is_archived: bool,
    actor: User,
) -> SuspectServiceResult:
    """Update suspect details within the same associated case (no cross-case moves)."""
    if actor.role != ROLE_POLICE_STAFF:
        return SuspectServiceResult(
            False, "Only Police Station Staff may update suspect records."
        )

    if suspect.case is not None and suspect.case.status == CASE_STATUS_ARCHIVED:
        msg = "Cannot modify suspects belonging to an archived case."
        return SuspectServiceResult(False, msg, (msg,))

    if status not in VALID_SUSPECT_STATUSES:
        return SuspectServiceResult(
            False, "Invalid suspect status.", ("Invalid suspect status.",)
        )

    clean_ref = (national_id_or_ref or "").strip() or None
    if clean_ref:
        dup_ref = Suspect.query.filter(
            Suspect.case_id == suspect.case_id,
            Suspect.id != suspect.id,
            Suspect.is_archived.is_(False),
            func.lower(Suspect.national_id_or_ref) == clean_ref.lower(),
        ).first()
        if dup_ref is not None:
            msg = (
                f"Another suspect on this case already uses identification reference '{clean_ref}'."
            )
            return SuspectServiceResult(False, msg, (msg,))

    suspect.full_name = (full_name or "").strip()
    suspect.alias = (alias or "").strip() or None
    suspect.date_of_birth = date_of_birth
    suspect.gender = (gender or "").strip() or None
    suspect.contact_info = (contact_info or "").strip() or None
    suspect.address = (address or "").strip() or None
    suspect.national_id_or_ref = clean_ref
    suspect.description = (description or "").strip()
    suspect.status = status
    suspect.notes = (notes or "").strip() or None
    suspect.is_archived = bool(is_archived)

    record_audit(
        action="SUSPECT_UPDATED",
        outcome="SUCCESS",
        user=actor,
        target_type="SUSPECT",
        target_id=str(suspect.id),
        details=(
            f"Updated suspect {suspect.suspect_code} "
            f"(case_id={suspect.case_id}, archived={suspect.is_archived})."
        ),
    )
    db.session.commit()
    return SuspectServiceResult(
        True, f"Suspect '{suspect.suspect_code}' updated successfully.", suspect=suspect
    )
