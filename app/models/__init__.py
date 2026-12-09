"""Database models package and UTC timestamp helper."""

from datetime import datetime, timezone


def utc_now() -> datetime:
    """Return current UTC timestamp as a naive datetime for consistent SQLite storage."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


from app.models.audit import AuditLog  # noqa: E402, F401
from app.models.custody import (  # noqa: E402, F401
    CUSTODY_EVENT_LABELS,
    EVENT_COLLECTED,
    EVENT_INTEGRITY_FAILED,
    EVENT_INTEGRITY_VERIFIED,
    EVENT_RECEIVED,
    EVENT_REGISTERED,
    EVENT_RETRIEVED,
    EVENT_RETURNED,
    EVENT_STORED,
    EVENT_TRANSFERRED,
    VALID_CUSTODY_EVENTS,
    ChainOfCustody,
)
from app.models.case import (  # noqa: E402, F401
    ALLOWED_CASE_TRANSITIONS,
    CASE_STATUS_ARCHIVED,
    CASE_STATUS_CLOSED,
    CASE_STATUS_LABELS,
    CASE_STATUS_OPEN,
    CASE_STATUS_PENDING_REVIEW,
    CASE_STATUS_UNDER_INVESTIGATION,
    SUSPECT_STATUS_LABELS,
    VALID_CASE_PRIORITIES,
    VALID_CASE_STATUSES,
    VALID_SUSPECT_STATUSES,
    Case,
    Suspect,
)
from app.models.evidence import (  # noqa: E402, F401
    CUSTODY_STATUS_LABELS,
    CUSTODY_STATUS_RECEIVED,
    CUSTODY_STATUS_REGISTERED,
    CUSTODY_STATUS_RETRIEVED,
    CUSTODY_STATUS_RETURNED,
    CUSTODY_STATUS_STORED,
    CUSTODY_STATUS_TRANSFERRED,
    EVIDENCE_TYPE_LABELS,
    INTEGRITY_STATUS_MISSING,
    INTEGRITY_STATUS_TAMPER_ALERT,
    INTEGRITY_STATUS_VERIFIED,
    VALID_CUSTODY_STATUSES,
    VALID_EVIDENCE_TYPES,
    VALID_INTEGRITY_STATUSES,
    Evidence,
)
from app.models.user import (  # noqa: E402, F401
    ROLE_ADMIN,
    ROLE_EVIDENCE_STAFF,
    ROLE_INVESTIGATOR,
    ROLE_LABELS,
    ROLE_POLICE_STAFF,
    VALID_ROLES,
    LoginAttempt,
    User,
)
