"""Case management business logic, validation, and audit logging."""

from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import func, or_

from app.extensions import db
from app.models.case import (
    ALLOWED_CASE_TRANSITIONS,
    CASE_STATUS_ARCHIVED,
    CASE_STATUS_CLOSED,
    CASE_STATUS_OPEN,
    CASE_STATUS_UNDER_INVESTIGATION,
    VALID_CASE_PRIORITIES,
    VALID_CASE_STATUSES,
    Case,
    Suspect,
)
from app.models.user import ROLE_INVESTIGATOR, ROLE_POLICE_STAFF, User
from app.security.permissions import scope_cases_query, scope_suspects_query
from app.services.audit_service import record_audit


@dataclass(frozen=True)
class CaseServiceResult:
    success: bool
    message: str
    errors: tuple[str, ...] = ()
    case: Case | None = None


def list_cases(
    user: User,
    *,
    search: str | None = None,
    status: str | None = None,
    crime_type: str | None = None,
    investigator_id: int | None = None,
    page: int = 1,
    per_page: int = 12,
):
    """Return paginated cases scoped by user role and filtered by search parameters."""
    query = scope_cases_query(user, Case.query)

    clean_search = (search or "").strip()
    if clean_search:
        pattern = f"%{clean_search}%"
        query = query.filter(
            or_(
                Case.case_number.ilike(pattern),
                Case.title.ilike(pattern),
            )
        )

    if status and status in VALID_CASE_STATUSES:
        query = query.filter(Case.status == status)

    clean_crime_type = (crime_type or "").strip()
    if clean_crime_type:
        query = query.filter(func.lower(Case.crime_type) == clean_crime_type.lower())

    if investigator_id:
        query = query.filter(Case.assigned_investigator_id == investigator_id)

    return query.order_by(Case.created_at.desc(), Case.id.desc()).paginate(
        page=page, per_page=per_page, error_out=False
    )


def get_case_or_404(case_id: int) -> Case:
    return db.get_or_404(Case, case_id)


def list_active_investigators() -> list[User]:
    """Return active users holding the Investigation Staff role."""
    return (
        User.query.filter(
            User.role == ROLE_INVESTIGATOR,
            User.is_active.is_(True),
        )
        .order_by(User.full_name.asc(), User.username.asc())
        .all()
    )


def get_distinct_crime_types(user: User) -> list[str]:
    """Return distinct crime categories visible to the current user."""
    query = scope_cases_query(user, db.session.query(Case.crime_type)).distinct()
    return sorted([row[0] for row in query.all() if row[0]])


def validate_investigator_assignment(
    investigator_id: int | None,
) -> tuple[bool, User | None, str | None]:
    """Verify target investigator exists, is active, and holds the investigator role."""
    if investigator_id is None:
        return True, None, None

    investigator = db.session.get(User, investigator_id)
    if investigator is None:
        return False, None, "Selected investigator account does not exist."
    if not investigator.is_active:
        return False, None, "Inactive user accounts cannot be assigned to cases."
    if investigator.role != ROLE_INVESTIGATOR:
        return (
            False,
            None,
            "Only active users with the Investigation Staff role can be assigned.",
        )
    return True, investigator, None


def create_case(
    *,
    case_number: str,
    title: str,
    description: str,
    crime_type: str,
    incident_date: datetime,
    location: str,
    police_station: str,
    priority: str,
    assigned_investigator_id: int | None,
    actor: User,
) -> CaseServiceResult:
    """Register a new crime case with backend validation and audit trail."""
    if actor.role != ROLE_POLICE_STAFF:
        return CaseServiceResult(False, "Only Police Station Staff may register cases.")

    clean_number = (case_number or "").strip()
    clean_title = (title or "").strip()
    clean_desc = (description or "").strip()
    clean_crime_type = (crime_type or "").strip()
    clean_location = (location or "").strip()
    clean_station = (police_station or "").strip()

    if priority not in VALID_CASE_PRIORITIES:
        return CaseServiceResult(False, "Invalid case priority.", ("Invalid case priority.",))

    if Case.query.filter(func.lower(Case.case_number) == clean_number.lower()).first():
        msg = f"Case number '{clean_number}' is already registered."
        return CaseServiceResult(False, msg, (msg,))

    ok_inv, investigator, inv_err = validate_investigator_assignment(
        assigned_investigator_id
    )
    if not ok_inv:
        return CaseServiceResult(False, inv_err or "Invalid investigator.", (inv_err or "Invalid investigator.",))

    case = Case(
        case_number=clean_number,
        title=clean_title,
        description=clean_desc,
        crime_type=clean_crime_type,
        incident_date=incident_date,
        location=clean_location,
        police_station=clean_station,
        status=CASE_STATUS_OPEN,
        priority=priority,
        created_by_id=actor.id,
        assigned_investigator_id=investigator.id if investigator else None,
    )
    db.session.add(case)
    db.session.flush()

    record_audit(
        action="CASE_CREATED",
        outcome="SUCCESS",
        user=actor,
        target_type="CASE",
        target_id=str(case.id),
        details=f"Registered case {case.case_number} ('{case.title}').",
    )

    if investigator is not None:
        record_audit(
            action="CASE_ASSIGNED",
            outcome="SUCCESS",
            user=actor,
            target_type="CASE",
            target_id=str(case.id),
            details=(
                f"Assigned case {case.case_number} to investigator "
                f"'{investigator.username}' (id={investigator.id})."
            ),
        )

    db.session.commit()
    return CaseServiceResult(
        True, f"Case '{case.case_number}' registered successfully.", case=case
    )


def update_case(
    *,
    case: Case,
    title: str,
    description: str,
    crime_type: str,
    incident_date: datetime,
    location: str,
    police_station: str,
    priority: str,
    actor: User,
) -> CaseServiceResult:
    """Update editable case intake information."""
    if actor.role != ROLE_POLICE_STAFF:
        return CaseServiceResult(False, "Only Police Station Staff may edit cases.")

    if case.status == CASE_STATUS_ARCHIVED:
        msg = "Archived cases are read-only and cannot be modified."
        return CaseServiceResult(False, msg, (msg,))

    if priority not in VALID_CASE_PRIORITIES:
        return CaseServiceResult(False, "Invalid case priority.", ("Invalid case priority.",))

    case.title = (title or "").strip()
    case.description = (description or "").strip()
    case.crime_type = (crime_type or "").strip()
    case.incident_date = incident_date
    case.location = (location or "").strip()
    case.police_station = (police_station or "").strip()
    case.priority = priority

    record_audit(
        action="CASE_UPDATED",
        outcome="SUCCESS",
        user=actor,
        target_type="CASE",
        target_id=str(case.id),
        details=f"Updated metadata for case {case.case_number}.",
    )
    db.session.commit()
    return CaseServiceResult(
        True, f"Case '{case.case_number}' updated successfully.", case=case
    )


def assign_investigator(
    *,
    case: Case,
    investigator_id: int | None,
    actor: User,
) -> CaseServiceResult:
    """Assign or reassign an active investigator to a case."""
    if actor.role != ROLE_POLICE_STAFF:
        return CaseServiceResult(False, "Only Police Station Staff may assign investigators.")

    if case.status == CASE_STATUS_ARCHIVED:
        msg = "Archived cases cannot be reassigned."
        return CaseServiceResult(False, msg, (msg,))

    ok_inv, investigator, inv_err = validate_investigator_assignment(investigator_id)
    if not ok_inv:
        record_audit(
            action="CASE_ASSIGNMENT_REJECTED",
            outcome="FAILURE",
            user=actor,
            target_type="CASE",
            target_id=str(case.id),
            details=f"Rejected assignment on {case.case_number}: {inv_err}",
            commit=True,
        )
        return CaseServiceResult(False, inv_err or "Invalid investigator.", (inv_err or "Invalid investigator.",))

    previous_id = case.assigned_investigator_id
    new_id = investigator.id if investigator else None
    if previous_id == new_id:
        return CaseServiceResult(
            True, "Investigator assignment unchanged.", case=case
        )

    case.assigned_investigator_id = new_id
    action = "CASE_ASSIGNED" if previous_id is None else "CASE_REASSIGNED"

    if investigator is not None:
        details = (
            f"Assigned case {case.case_number} to investigator "
            f"'{investigator.username}' (id={investigator.id}, prev_id={previous_id})."
        )
        msg = f"Case '{case.case_number}' assigned to {investigator.full_name}."
    else:
        details = f"Cleared investigator assignment on case {case.case_number} (prev_id={previous_id})."
        msg = f"Investigator unassigned from case '{case.case_number}'."

    record_audit(
        action=action,
        outcome="SUCCESS",
        user=actor,
        target_type="CASE",
        target_id=str(case.id),
        details=details,
    )
    db.session.commit()
    return CaseServiceResult(True, msg, case=case)


def change_case_status(
    *,
    case: Case,
    new_status: str,
    actor: User,
) -> CaseServiceResult:
    """Validate and apply a case status transition."""
    if actor.role != ROLE_POLICE_STAFF:
        return CaseServiceResult(False, "Only Police Station Staff may change case status.")

    if new_status not in VALID_CASE_STATUSES:
        return CaseServiceResult(False, "Invalid case status.", ("Invalid case status.",))

    if new_status == case.status:
        return CaseServiceResult(False, f"Case is already '{case.status}'.")

    allowed_next = ALLOWED_CASE_TRANSITIONS.get(case.status, set())
    if new_status not in allowed_next:
        msg = f"Invalid status transition from {case.status} to {new_status}."
        record_audit(
            action="CASE_STATUS_TRANSITION_REJECTED",
            outcome="FAILURE",
            user=actor,
            target_type="CASE",
            target_id=str(case.id),
            details=f"Rejected status transition on {case.case_number}: {case.status}->{new_status}.",
            commit=True,
        )
        return CaseServiceResult(False, msg, (msg,))

    old_status = case.status
    case.status = new_status
    record_audit(
        action="CASE_STATUS_CHANGED",
        outcome="SUCCESS",
        user=actor,
        target_type="CASE",
        target_id=str(case.id),
        details=f"Case {case.case_number} status changed {old_status}->{new_status}.",
    )
    db.session.commit()
    return CaseServiceResult(
        True, f"Case '{case.case_number}' status updated to {case.status_label}.", case=case
    )


def get_case_dashboard_metrics(user: User) -> dict:
    """Compute real database-backed case and suspect counts for the user's role dashboard."""
    visible_cases = scope_cases_query(user, Case.query)
    visible_suspects = scope_suspects_query(user, Suspect.query).filter(
        Suspect.is_archived.is_(False)
    )

    total_cases = visible_cases.count()
    open_cases = visible_cases.filter(Case.status == CASE_STATUS_OPEN).count()
    under_investigation_cases = visible_cases.filter(
        Case.status == CASE_STATUS_UNDER_INVESTIGATION
    ).count()
    closed_cases = visible_cases.filter(Case.status == CASE_STATUS_CLOSED).count()
    total_suspects = visible_suspects.count()
    recent_cases = (
        visible_cases.order_by(Case.created_at.desc(), Case.id.desc()).limit(5).all()
    )

    my_registered_cases = 0
    if user.role == ROLE_POLICE_STAFF:
        my_registered_cases = Case.query.filter(Case.created_by_id == user.id).count()

    return {
        "total_cases": total_cases,
        "open_cases": open_cases,
        "under_investigation_cases": under_investigation_cases,
        "closed_cases": closed_cases,
        "total_suspects": total_suspects,
        "recent_cases": recent_cases,
        "my_registered_cases": my_registered_cases,
    }
