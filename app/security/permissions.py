"""Object-level authorization helpers for Cases and Suspects."""

from flask import abort, request

from app.models.case import Case, Suspect
from app.models.evidence import Evidence
from app.models.user import (
    ROLE_ADMIN,
    ROLE_EVIDENCE_STAFF,
    ROLE_INVESTIGATOR,
    ROLE_POLICE_STAFF,
    User,
)
from app.services.audit_service import record_audit
from app.services.email_service import send_security_alert


def can_view_case(user: User, case: Case) -> bool:
    """Return True if the user is authorized to inspect the given case."""
    if user.role in (ROLE_ADMIN, ROLE_POLICE_STAFF, ROLE_EVIDENCE_STAFF):
        return True
    if user.role == ROLE_INVESTIGATOR:
        return case.assigned_investigator_id == user.id
    return False


def can_modify_case(user: User, case: Case) -> bool:
    """Only Police Station Staff may modify operational case records."""
    return user.role == ROLE_POLICE_STAFF


def can_view_suspect(user: User, suspect: Suspect) -> bool:
    """Return True if the user is authorized to view the given suspect."""
    if user.role in (ROLE_ADMIN, ROLE_POLICE_STAFF, ROLE_EVIDENCE_STAFF):
        return True
    if user.role == ROLE_INVESTIGATOR:
        return (
            suspect.case is not None
            and suspect.case.assigned_investigator_id == user.id
        )
    return False


def can_modify_suspect(user: User, suspect: Suspect) -> bool:
    """Only Police Station Staff may create or update suspect records."""
    return user.role == ROLE_POLICE_STAFF


def can_view_suspect_sensitive_fields(user: User, suspect: Suspect) -> bool:
    """Restrict personal contact_info and address from Evidence Room Staff."""
    if user.role in (ROLE_ADMIN, ROLE_POLICE_STAFF):
        return True
    if user.role == ROLE_INVESTIGATOR:
        return (
            suspect.case is not None
            and suspect.case.assigned_investigator_id == user.id
        )
    return False


def scope_cases_query(user: User, query):
    """Filter Case query to records visible to the given user."""
    if user.role == ROLE_INVESTIGATOR:
        return query.filter(Case.assigned_investigator_id == user.id)
    if user.role in (ROLE_ADMIN, ROLE_POLICE_STAFF, ROLE_EVIDENCE_STAFF):
        return query
    return query.filter(False)


def scope_suspects_query(user: User, query):
    """Filter Suspect query to records belonging to cases visible to the user."""
    if user.role == ROLE_INVESTIGATOR:
        return query.join(Case, Suspect.case_id == Case.id).filter(
            Case.assigned_investigator_id == user.id
        )
    if user.role in (ROLE_ADMIN, ROLE_POLICE_STAFF, ROLE_EVIDENCE_STAFF):
        return query
    return query.filter(False)


def authorize_case_view_or_403(user: User, case: Case) -> None:
    """Enforce case read permission and record ACCESS_DENIED audit on failure."""
    if not can_view_case(user, case):
        record_audit(
            action="ACCESS_DENIED",
            outcome="DENIED",
            user=user,
            target_type="CASE",
            target_id=str(case.id),
            details=(
                f"User '{user.username}' ({user.role}) denied access to "
                f"Case {case.case_number} via {request.path}."
            ),
            commit=True,
        )
        send_security_alert(
            event_type="UNAUTHORIZED_ACCESS",
            target_ref=user.username,
            details=f"Denied access to Case {case.case_number} via {request.path}.",
        )
        abort(403)


def authorize_suspect_view_or_403(user: User, suspect: Suspect) -> None:
    """Enforce suspect read permission and record ACCESS_DENIED audit on failure."""
    if not can_view_suspect(user, suspect):
        record_audit(
            action="ACCESS_DENIED",
            outcome="DENIED",
            user=user,
            target_type="SUSPECT",
            target_id=str(suspect.id),
            details=(
                f"User '{user.username}' ({user.role}) denied access to "
                f"Suspect {suspect.suspect_code} via {request.path}."
            ),
            commit=True,
        )
        send_security_alert(
            event_type="UNAUTHORIZED_ACCESS",
            target_ref=user.username,
            details=f"Denied access to Suspect {suspect.suspect_code} via {request.path}.",
        )
        abort(403)


def can_view_evidence(user: User, evidence: Evidence) -> bool:
    """Return True if the user may view/download the given evidence item."""
    if user.role in (ROLE_ADMIN, ROLE_POLICE_STAFF, ROLE_EVIDENCE_STAFF):
        return True
    if user.role == ROLE_INVESTIGATOR:
        return (
            evidence.case is not None
            and evidence.case.assigned_investigator_id == user.id
        )
    return False


def scope_evidence_query(user: User, query):
    """Filter Evidence query to items associated with cases visible to the user."""
    if user.role == ROLE_INVESTIGATOR:
        return query.join(Case, Evidence.case_id == Case.id).filter(
            Case.assigned_investigator_id == user.id
        )
    if user.role in (ROLE_ADMIN, ROLE_POLICE_STAFF, ROLE_EVIDENCE_STAFF):
        return query
    return query.filter(False)


def authorize_evidence_view_or_403(user: User, evidence: Evidence) -> None:
    """Enforce evidence read/download permission and audit denied attempts."""
    if not can_view_evidence(user, evidence):
        record_audit(
            action="ACCESS_DENIED",
            outcome="DENIED",
            user=user,
            target_type="EVIDENCE",
            target_id=str(evidence.id),
            details=(
                f"User '{user.username}' ({user.role}) denied access to "
                f"Evidence {evidence.evidence_code} via {request.path}."
            ),
            commit=True,
        )
        send_security_alert(
            event_type="UNAUTHORIZED_ACCESS",
            target_ref=user.username,
            details=f"Denied access to Evidence {evidence.evidence_code} via {request.path}.",
        )
        abort(403)


REPORT_CASE_SUMMARY = "case_summary"
REPORT_EVIDENCE_INVENTORY = "evidence_inventory"
REPORT_CHAIN_OF_CUSTODY = "chain_of_custody"
REPORT_SUSPECT_SUMMARY = "suspect_summary"

VALID_REPORT_TYPES = (
    REPORT_CASE_SUMMARY,
    REPORT_EVIDENCE_INVENTORY,
    REPORT_CHAIN_OF_CUSTODY,
    REPORT_SUSPECT_SUMMARY,
)

ALLOWED_REPORT_TYPES_BY_ROLE: dict[str, tuple[str, ...]] = {
    ROLE_ADMIN: (
        REPORT_CASE_SUMMARY,
        REPORT_EVIDENCE_INVENTORY,
        REPORT_CHAIN_OF_CUSTODY,
        REPORT_SUSPECT_SUMMARY,
    ),
    ROLE_POLICE_STAFF: (
        REPORT_CASE_SUMMARY,
        REPORT_EVIDENCE_INVENTORY,
        REPORT_CHAIN_OF_CUSTODY,
        REPORT_SUSPECT_SUMMARY,
    ),
    ROLE_EVIDENCE_STAFF: (
        REPORT_EVIDENCE_INVENTORY,
        REPORT_CHAIN_OF_CUSTODY,
    ),
    ROLE_INVESTIGATOR: (
        REPORT_CASE_SUMMARY,
        REPORT_EVIDENCE_INVENTORY,
        REPORT_CHAIN_OF_CUSTODY,
        REPORT_SUSPECT_SUMMARY,
    ),
}


def get_allowed_report_types(user: User) -> tuple[str, ...]:
    """Return report types permitted for the given user's role."""
    return ALLOWED_REPORT_TYPES_BY_ROLE.get(user.role, ())


def can_generate_report_type(user: User, report_type: str) -> bool:
    """Return True if the user's role is permitted to generate report_type."""
    return report_type in get_allowed_report_types(user)
