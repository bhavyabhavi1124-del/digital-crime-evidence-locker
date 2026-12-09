"""Chain-of-Custody state machine, append-only ledger, hash chaining, and concurrency controls."""

from dataclasses import dataclass
from datetime import datetime
import hashlib
import hmac
import json
from pathlib import Path

from flask import current_app
from sqlalchemy import update

from app.extensions import db
from app.models import utc_now
from app.models.audit import AuditLog
from app.models.custody import (
    EVENT_COLLECTED,
    EVENT_INTEGRITY_FAILED,
    EVENT_INTEGRITY_VERIFIED,
    EVENT_RECEIVED,
    EVENT_REGISTERED,
    EVENT_RETRIEVED,
    EVENT_RETURNED,
    EVENT_STORED,
    EVENT_TRANSFERRED,
    ChainOfCustody,
)
from app.models.evidence import (
    CUSTODY_STATUS_RECEIVED,
    CUSTODY_STATUS_REGISTERED,
    CUSTODY_STATUS_RETRIEVED,
    CUSTODY_STATUS_RETURNED,
    CUSTODY_STATUS_STORED,
    CUSTODY_STATUS_TRANSFERRED,
    INTEGRITY_STATUS_MISSING,
    INTEGRITY_STATUS_TAMPER_ALERT,
    INTEGRITY_STATUS_VERIFIED,
    Evidence,
)
from app.models.user import (
    ROLE_ADMIN,
    ROLE_EVIDENCE_STAFF,
    ROLE_INVESTIGATOR,
    User,
)
from app.security.hashing import compute_file_sha256, resolve_safe_storage_path
from app.security.permissions import can_view_evidence, scope_evidence_query
from app.services.audit_service import record_audit
from app.services.email_service import send_security_alert


ALLOWED_CUSTODY_TRANSITIONS: dict[str, set[str]] = {
    CUSTODY_STATUS_REGISTERED: {CUSTODY_STATUS_RECEIVED},
    CUSTODY_STATUS_RECEIVED: {CUSTODY_STATUS_STORED, CUSTODY_STATUS_TRANSFERRED},
    CUSTODY_STATUS_STORED: {CUSTODY_STATUS_RETRIEVED, CUSTODY_STATUS_TRANSFERRED},
    CUSTODY_STATUS_TRANSFERRED: {
        CUSTODY_STATUS_STORED,
        CUSTODY_STATUS_RETRIEVED,
        CUSTODY_STATUS_RETURNED,
    },
    CUSTODY_STATUS_RETRIEVED: {CUSTODY_STATUS_RETURNED, CUSTODY_STATUS_TRANSFERRED},
    CUSTODY_STATUS_RETURNED: {
        CUSTODY_STATUS_STORED,
        CUSTODY_STATUS_RETRIEVED,
        CUSTODY_STATUS_TRANSFERRED,
    },
}


@dataclass(frozen=True)
class CustodyServiceResult:
    success: bool
    message: str
    errors: tuple[str, ...] = ()
    event: ChainOfCustody | None = None
    duplicate: bool = False


@dataclass(frozen=True)
class ChainVerificationResult:
    valid: bool
    event_count: int
    broken_event_id: int | None
    message: str


def validate_custody_transition(
    current_status: str, target_status: str
) -> tuple[bool, str | None]:
    """Validate whether custody_status may transition from current_status to target_status."""
    if current_status not in ALLOWED_CUSTODY_TRANSITIONS:
        return False, f"Unknown current custody status '{current_status}'."
    allowed = ALLOWED_CUSTODY_TRANSITIONS[current_status]
    if target_status not in allowed:
        allowed_str = ", ".join(sorted(allowed)) or "none"
        return (
            False,
            f"Invalid custody transition from {current_status} to {target_status}. "
            f"Allowed next states: {allowed_str}.",
        )
    return True, None


def compute_custody_event_hash(
    *,
    evidence_id: int,
    event_type: str,
    from_user_id: int | None,
    to_user_id: int | None,
    performed_by_id: int,
    event_datetime: datetime,
    from_location: str | None,
    to_location: str | None,
    storage_location: str | None,
    locker_reference: str | None,
    notes: str,
    expected_hash: str | None,
    file_sha256_at_event: str | None,
    verification_result: str | None,
    previous_event_hash: str | None,
) -> str:
    """Deterministically hash canonical custody event data linked to previous_event_hash."""
    payload = {
        "evidence_id": evidence_id,
        "event_type": event_type,
        "from_user_id": from_user_id,
        "to_user_id": to_user_id,
        "performed_by_id": performed_by_id,
        "event_datetime": event_datetime.isoformat(timespec="microseconds"),
        "from_location": from_location or "",
        "to_location": to_location or "",
        "storage_location": storage_location or "",
        "locker_reference": locker_reference or "",
        "notes": notes,
        "expected_hash": expected_hash or "",
        "file_sha256_at_event": file_sha256_at_event or "",
        "verification_result": verification_result or "",
        "previous_event_hash": previous_event_hash or "",
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _hash_for_row(row: ChainOfCustody) -> str:
    return compute_custody_event_hash(
        evidence_id=row.evidence_id,
        event_type=row.event_type,
        from_user_id=row.from_user_id,
        to_user_id=row.to_user_id,
        performed_by_id=row.performed_by_id,
        event_datetime=row.event_datetime,
        from_location=row.from_location,
        to_location=row.to_location,
        storage_location=row.storage_location,
        locker_reference=row.locker_reference,
        notes=row.notes,
        expected_hash=row.expected_hash,
        file_sha256_at_event=row.file_sha256_at_event,
        verification_result=row.verification_result,
        previous_event_hash=row.previous_event_hash,
    )


def _latest_custody_event(evidence_id: int) -> ChainOfCustody | None:
    return (
        ChainOfCustody.query.filter_by(evidence_id=evidence_id)
        .order_by(ChainOfCustody.id.desc())
        .first()
    )


def _append_custody_event(
    *,
    evidence_id: int,
    event_type: str,
    from_user_id: int | None,
    to_user_id: int | None,
    performed_by_id: int,
    event_datetime: datetime,
    notes: str,
    from_location: str | None = None,
    to_location: str | None = None,
    storage_location: str | None = None,
    locker_reference: str | None = None,
    expected_hash: str | None = None,
    file_sha256_at_event: str | None = None,
    verification_result: str | None = None,
    idempotency_key: str | None = None,
) -> ChainOfCustody:
    latest = _latest_custody_event(evidence_id)
    prev_hash = latest.integrity_hash if latest is not None else None
    event_hash = compute_custody_event_hash(
        evidence_id=evidence_id,
        event_type=event_type,
        from_user_id=from_user_id,
        to_user_id=to_user_id,
        performed_by_id=performed_by_id,
        event_datetime=event_datetime,
        from_location=from_location,
        to_location=to_location,
        storage_location=storage_location,
        locker_reference=locker_reference,
        notes=notes,
        expected_hash=expected_hash,
        file_sha256_at_event=file_sha256_at_event,
        verification_result=verification_result,
        previous_event_hash=prev_hash,
    )
    row = ChainOfCustody(
        evidence_id=evidence_id,
        event_type=event_type,
        from_user_id=from_user_id,
        to_user_id=to_user_id,
        performed_by_id=performed_by_id,
        event_datetime=event_datetime,
        from_location=from_location,
        to_location=to_location,
        storage_location=storage_location,
        locker_reference=locker_reference,
        notes=notes,
        expected_hash=expected_hash,
        file_sha256_at_event=file_sha256_at_event,
        verification_result=verification_result,
        previous_event_hash=prev_hash,
        integrity_hash=event_hash,
        idempotency_key=idempotency_key,
    )
    db.session.add(row)
    db.session.flush()
    return row


def verify_custody_chain(evidence_id: int) -> ChainVerificationResult:
    """Validate chronological integrity and hash-chain linkage for an evidence item."""
    events = (
        ChainOfCustody.query.filter_by(evidence_id=evidence_id)
        .order_by(ChainOfCustody.id.asc())
        .all()
    )
    if not events:
        return ChainVerificationResult(
            valid=False,
            event_count=0,
            broken_event_id=None,
            message="No custody ledger events recorded for this evidence item.",
        )

    expected_prev: str | None = None
    prev_dt: datetime | None = None
    for row in events:
        if row.previous_event_hash != expected_prev:
            return ChainVerificationResult(
                valid=False,
                event_count=len(events),
                broken_event_id=row.id,
                message=f"Hash-chain linkage mismatch at custody event #{row.id}.",
            )
        recalculated = _hash_for_row(row)
        if not hmac.compare_digest(row.integrity_hash, recalculated):
            return ChainVerificationResult(
                valid=False,
                event_count=len(events),
                broken_event_id=row.id,
                message=f"Tampered event payload detected at custody event #{row.id}.",
            )
        if prev_dt is not None and row.event_datetime < prev_dt:
            return ChainVerificationResult(
                valid=False,
                event_count=len(events),
                broken_event_id=row.id,
                message=f"Chronological sequence anomaly at custody event #{row.id}.",
            )
        expected_prev = row.integrity_hash
        prev_dt = row.event_datetime

    return ChainVerificationResult(
        valid=True,
        event_count=len(events),
        broken_event_id=None,
        message=f"Verified {len(events)} hash-chained custody event(s).",
    )


def initialize_evidence_custody(
    evidence: Evidence,
    *,
    actor: User,
    commit: bool = False,
) -> list[ChainOfCustody]:
    """Create initial COLLECTED and REGISTERED custody events idempotently on registration."""
    existing_reg = ChainOfCustody.query.filter_by(
        evidence_id=evidence.id, event_type=EVENT_REGISTERED
    ).first()
    if existing_reg is not None:
        return []

    created: list[ChainOfCustody] = []
    if (
        evidence.collected_by_name
        and evidence.collection_datetime
        and evidence.collection_location
    ):
        collected_ts = min(evidence.collection_datetime, evidence.uploaded_at)
        collected_row = _append_custody_event(
            evidence_id=evidence.id,
            event_type=EVENT_COLLECTED,
            from_user_id=None,
            to_user_id=evidence.collected_by_id or actor.id,
            performed_by_id=evidence.collected_by_id or actor.id,
            event_datetime=collected_ts,
            to_location=evidence.collection_location,
            notes=(
                f"Initial collection by {evidence.collected_by_name} "
                f"({evidence.collection_method})."
            ),
            expected_hash=evidence.sha256_hash,
            file_sha256_at_event=evidence.sha256_hash,
        )
        created.append(collected_row)

    registered_row = _append_custody_event(
        evidence_id=evidence.id,
        event_type=EVENT_REGISTERED,
        from_user_id=evidence.collected_by_id,
        to_user_id=actor.id,
        performed_by_id=actor.id,
        event_datetime=evidence.uploaded_at,
        from_location=evidence.collection_location,
        to_location="Police Station Intake",
        notes=(
            f"Digital evidence registered and SHA-256 hashed by "
            f"{evidence.uploaded_by_username_snapshot} ({evidence.uploaded_by_role_snapshot})."
        ),
        expected_hash=evidence.sha256_hash,
        file_sha256_at_event=evidence.sha256_hash,
        verification_result="MATCHED",
    )
    created.append(registered_row)

    if commit:
        db.session.commit()
    return created


def backfill_initial_custody_for_existing_evidence() -> dict[str, int]:
    """Idempotently initialize REGISTERED (and supported COLLECTED) rows for pre-Phase 5 evidence."""
    initialized_count = 0
    collected_created = 0
    skipped_count = 0

    all_evidence = Evidence.query.order_by(Evidence.uploaded_at.asc(), Evidence.id.asc()).all()
    for ev in all_evidence:
        existing_reg = ChainOfCustody.query.filter_by(
            evidence_id=ev.id, event_type=EVENT_REGISTERED
        ).first()
        if existing_reg is not None:
            skipped_count += 1
            continue

        missing_notes: list[str] = []
        has_full_collector_attribution = bool(
            ev.collected_by_id
            and ev.collected_by_name
            and ev.collection_datetime
            and ev.collection_location
        )

        if has_full_collector_attribution and ev.collection_datetime <= ev.uploaded_at:
            _append_custody_event(
                evidence_id=ev.id,
                event_type=EVENT_COLLECTED,
                from_user_id=None,
                to_user_id=ev.collected_by_id,
                performed_by_id=ev.collected_by_id,
                event_datetime=ev.collection_datetime,
                to_location=ev.collection_location,
                notes=(
                    f"Historical collection by {ev.collected_by_name} "
                    f"({ev.collection_method})."
                ),
                expected_hash=ev.sha256_hash,
                file_sha256_at_event=ev.sha256_hash,
            )
            collected_created += 1
        else:
            if not ev.collected_by_id:
                missing_notes.append("internal collector user ID not recorded")
            elif ev.collection_datetime > ev.uploaded_at:
                missing_notes.append("collection timestamp post-dated upload timestamp")

        note_suffix = (
            f" Historical COLLECTED event omitted ({'; '.join(missing_notes)})."
            if missing_notes
            else ""
        )
        _append_custody_event(
            evidence_id=ev.id,
            event_type=EVENT_REGISTERED,
            from_user_id=ev.collected_by_id,
            to_user_id=ev.uploaded_by_id,
            performed_by_id=ev.uploaded_by_id,
            event_datetime=ev.uploaded_at,
            from_location=ev.collection_location,
            to_location="Police Station Intake",
            notes=(
                f"Historical registration backfilled from uploader snapshot "
                f"{ev.uploaded_by_username_snapshot} ({ev.uploaded_by_role_snapshot})."
                f"{note_suffix}"
            ),
            expected_hash=ev.sha256_hash,
            file_sha256_at_event=ev.sha256_hash,
        )
        record_audit(
            action="CUSTODY_HISTORY_INITIALIZED",
            outcome="SUCCESS",
            user=None,
            username_snapshot="system",
            role_snapshot="system",
            target_type="EVIDENCE",
            target_id=str(ev.id),
            details=f"Backfilled initial custody history for {ev.evidence_code}.",
        )
        initialized_count += 1

    db.session.commit()
    return {
        "initialized_evidence": initialized_count,
        "collected_events_created": collected_created,
        "skipped_already_initialized": skipped_count,
    }


def _check_duplicate_submission(
    evidence_id: int, idempotency_key: str | None
) -> CustodyServiceResult | None:
    if not idempotency_key:
        return None
    existing = ChainOfCustody.query.filter_by(
        evidence_id=evidence_id, idempotency_key=idempotency_key
    ).first()
    if existing is not None:
        return CustodyServiceResult(
            False,
            "Duplicate submission detected; this custody operation was already recorded.",
            ("Duplicate submission detected; this custody operation was already recorded.",),
            event=existing,
            duplicate=True,
        )
    return None


def _atomic_transition_evidence(
    *,
    evidence: Evidence,
    expected_status: str,
    new_status: str,
    new_custodian_id: int | None,
    storage_location: str | None = None,
    locker_reference: str | None = None,
) -> bool:
    """Execute a compare-and-set status update on Evidence to prevent race conflicts."""
    values: dict = {
        "custody_status": new_status,
        "current_custodian_id": new_custodian_id,
        "updated_at": utc_now(),
    }
    if storage_location is not None:
        values["current_storage_location"] = storage_location
    if locker_reference is not None:
        values["current_locker_reference"] = locker_reference

    stmt = (
        update(Evidence)
        .where(
            Evidence.id == evidence.id,
            Evidence.custody_status == expected_status,
            Evidence.is_archived.is_(False),
        )
        .values(**values)
    )
    res = db.session.execute(stmt)
    return res.rowcount == 1


def receive_evidence(
    *,
    evidence: Evidence,
    actor: User,
    from_location: str | None = None,
    to_location: str = "Evidence Room Intake",
    notes: str,
    idempotency_key: str | None = None,
) -> CustodyServiceResult:
    """Evidence Room Staff receives REGISTERED evidence from current custodian."""
    if not actor.is_active or actor.role != ROLE_EVIDENCE_STAFF:
        return CustodyServiceResult(
            False, "Only active Evidence Room Staff may receive evidence."
        )
    if evidence.is_archived:
        return CustodyServiceResult(False, "Archived evidence cannot be received.")

    dup = _check_duplicate_submission(evidence.id, idempotency_key)
    if dup is not None:
        return dup

    expected_status = evidence.custody_status
    ok, err = validate_custody_transition(expected_status, CUSTODY_STATUS_RECEIVED)
    if not ok:
        return CustodyServiceResult(False, err or "Invalid transition.", (err or "Invalid transition.",))

    previous_custodian_id = evidence.current_custodian_id or evidence.uploaded_by_id
    now = utc_now()

    if not _atomic_transition_evidence(
        evidence=evidence,
        expected_status=expected_status,
        new_status=CUSTODY_STATUS_RECEIVED,
        new_custodian_id=actor.id,
    ):
        db.session.rollback()
        msg = "Custody state changed concurrently; please refresh and retry."
        return CustodyServiceResult(False, msg, (msg,))

    row = _append_custody_event(
        evidence_id=evidence.id,
        event_type=EVENT_RECEIVED,
        from_user_id=previous_custodian_id,
        to_user_id=actor.id,
        performed_by_id=actor.id,
        event_datetime=now,
        from_location=(from_location or "Police Station Intake").strip(),
        to_location=(to_location or "Evidence Room Intake").strip(),
        notes=(notes or "").strip(),
        expected_hash=evidence.sha256_hash,
        file_sha256_at_event=evidence.sha256_hash,
        idempotency_key=idempotency_key,
    )
    record_audit(
        action="CUSTODY_RECEIVED",
        outcome="SUCCESS",
        user=actor,
        target_type="EVIDENCE",
        target_id=str(evidence.id),
        details=f"Evidence {evidence.evidence_code} received by {actor.username}.",
    )
    db.session.commit()
    if evidence in db.session:
        db.session.refresh(evidence)
    return CustodyServiceResult(
        True,
        f"Evidence '{evidence.evidence_code}' marked as Received.",
        event=row,
    )


def store_evidence(
    *,
    evidence: Evidence,
    actor: User,
    storage_location: str,
    locker_reference: str,
    notes: str,
    idempotency_key: str | None = None,
) -> CustodyServiceResult:
    """Evidence Room Staff assigns storage/locker details and records STORED event."""
    if not actor.is_active or actor.role != ROLE_EVIDENCE_STAFF:
        return CustodyServiceResult(
            False, "Only active Evidence Room Staff may store evidence."
        )
    if evidence.is_archived:
        return CustodyServiceResult(False, "Archived evidence cannot be modified.")

    clean_storage = (storage_location or "").strip()
    clean_locker = (locker_reference or "").strip()
    if not clean_storage or not clean_locker:
        msg = "Both storage location and locker reference are required."
        return CustodyServiceResult(False, msg, (msg,))

    dup = _check_duplicate_submission(evidence.id, idempotency_key)
    if dup is not None:
        return dup

    expected_status = evidence.custody_status
    ok, err = validate_custody_transition(expected_status, CUSTODY_STATUS_STORED)
    if not ok:
        return CustodyServiceResult(False, err or "Invalid transition.", (err or "Invalid transition.",))

    previous_custodian_id = evidence.current_custodian_id
    now = utc_now()

    if not _atomic_transition_evidence(
        evidence=evidence,
        expected_status=expected_status,
        new_status=CUSTODY_STATUS_STORED,
        new_custodian_id=actor.id,
        storage_location=clean_storage,
        locker_reference=clean_locker,
    ):
        db.session.rollback()
        msg = "Custody state changed concurrently; please refresh and retry."
        return CustodyServiceResult(False, msg, (msg,))

    row = _append_custody_event(
        evidence_id=evidence.id,
        event_type=EVENT_STORED,
        from_user_id=previous_custodian_id,
        to_user_id=actor.id,
        performed_by_id=actor.id,
        event_datetime=now,
        from_location="Evidence Room Intake",
        to_location=clean_storage,
        storage_location=clean_storage,
        locker_reference=clean_locker,
        notes=(notes or "").strip(),
        idempotency_key=idempotency_key,
    )
    record_audit(
        action="CUSTODY_STORED",
        outcome="SUCCESS",
        user=actor,
        target_type="EVIDENCE",
        target_id=str(evidence.id),
        details=(
            f"Stored {evidence.evidence_code} at {clean_storage} "
            f"(locker={clean_locker})."
        ),
    )
    db.session.commit()
    if evidence in db.session:
        db.session.refresh(evidence)
    return CustodyServiceResult(
        True,
        f"Evidence '{evidence.evidence_code}' stored in locker '{clean_locker}'.",
        event=row,
    )


def retrieve_evidence(
    *,
    evidence: Evidence,
    actor: User,
    recipient_id: int | None,
    to_location: str,
    purpose: str,
    idempotency_key: str | None = None,
) -> CustodyServiceResult:
    """Explicit POST retrieval by assigned Investigator or Evidence Room Staff."""
    if not actor.is_active:
        return CustodyServiceResult(False, "Inactive accounts cannot retrieve evidence.")
    if evidence.is_archived:
        return CustodyServiceResult(False, "Archived evidence cannot be retrieved.")

    if actor.role == ROLE_INVESTIGATOR:
        if (
            evidence.case is None
            or evidence.case.assigned_investigator_id != actor.id
        ):
            return CustodyServiceResult(
                False,
                "Investigators may only retrieve evidence belonging to their assigned cases.",
            )
        if recipient_id and recipient_id != actor.id:
            return CustodyServiceResult(
                False,
                "Investigators cannot retrieve evidence on behalf of another user.",
            )
        target_recipient = actor
    elif actor.role == ROLE_EVIDENCE_STAFF:
        resolved_id = recipient_id or actor.id
        target_recipient = db.session.get(User, resolved_id)
        if target_recipient is None or not target_recipient.is_active:
            msg = "Selected retrieval recipient must be an active user account."
            return CustodyServiceResult(False, msg, (msg,))
        if target_recipient.role == ROLE_INVESTIGATOR:
            if (
                evidence.case is None
                or evidence.case.assigned_investigator_id != target_recipient.id
            ):
                msg = "Target investigator is not assigned to this evidence item's case."
                return CustodyServiceResult(False, msg, (msg,))
        elif target_recipient.role != ROLE_EVIDENCE_STAFF:
            msg = "Operational retrieval is restricted to Evidence Room Staff or the assigned investigator."
            return CustodyServiceResult(False, msg, (msg,))
    else:
        return CustodyServiceResult(
            False, "Your role is not authorized to perform custody retrieval."
        )

    dup = _check_duplicate_submission(evidence.id, idempotency_key)
    if dup is not None:
        return dup

    expected_status = evidence.custody_status
    ok, err = validate_custody_transition(expected_status, CUSTODY_STATUS_RETRIEVED)
    if not ok:
        return CustodyServiceResult(False, err or "Invalid transition.", (err or "Invalid transition.",))

    previous_custodian_id = evidence.current_custodian_id
    now = utc_now()

    if not _atomic_transition_evidence(
        evidence=evidence,
        expected_status=expected_status,
        new_status=CUSTODY_STATUS_RETRIEVED,
        new_custodian_id=target_recipient.id,
    ):
        db.session.rollback()
        msg = "Custody state changed concurrently; please refresh and retry."
        return CustodyServiceResult(False, msg, (msg,))

    row = _append_custody_event(
        evidence_id=evidence.id,
        event_type=EVENT_RETRIEVED,
        from_user_id=previous_custodian_id,
        to_user_id=target_recipient.id,
        performed_by_id=actor.id,
        event_datetime=now,
        from_location=evidence.current_storage_location or "Evidence Room",
        to_location=(to_location or "Investigation Workspace").strip(),
        storage_location=evidence.current_storage_location,
        locker_reference=evidence.current_locker_reference,
        notes=(purpose or "").strip(),
        idempotency_key=idempotency_key,
    )
    record_audit(
        action="CUSTODY_RETRIEVED",
        outcome="SUCCESS",
        user=actor,
        target_type="EVIDENCE",
        target_id=str(evidence.id),
        details=(
            f"Evidence {evidence.evidence_code} explicitly retrieved to "
            f"{target_recipient.username} ({target_recipient.role})."
        ),
    )
    db.session.commit()
    if evidence in db.session:
        db.session.refresh(evidence)
    return CustodyServiceResult(
        True,
        f"Evidence '{evidence.evidence_code}' retrieved by {target_recipient.full_name}.",
        event=row,
    )


def return_evidence(
    *,
    evidence: Evidence,
    actor: User,
    receiving_user_id: int | None,
    to_location: str,
    notes: str,
    idempotency_key: str | None = None,
) -> CustodyServiceResult:
    """Return retrieved/transferred evidence back to Evidence Room custody."""
    if not actor.is_active:
        return CustodyServiceResult(False, "Inactive accounts cannot return evidence.")
    if evidence.is_archived:
        return CustodyServiceResult(False, "Archived evidence cannot be returned.")

    if actor.role == ROLE_INVESTIGATOR:
        if (
            evidence.case is None
            or evidence.case.assigned_investigator_id != actor.id
        ):
            return CustodyServiceResult(
                False,
                "Investigators may only return evidence belonging to their assigned cases.",
            )
        if evidence.current_custodian_id != actor.id:
            return CustodyServiceResult(
                False,
                "You cannot return evidence currently held by another custodian.",
            )
        if not receiving_user_id:
            return CustodyServiceResult(
                False,
                "An active Evidence Room Staff recipient must be selected.",
            )
        receiver = db.session.get(User, receiving_user_id)
        if receiver is None or not receiver.is_active or receiver.role != ROLE_EVIDENCE_STAFF:
            return CustodyServiceResult(
                False,
                "Receiving custodian must be an active Evidence Room Staff member.",
            )
        returning_user_id = actor.id
    elif actor.role == ROLE_EVIDENCE_STAFF:
        resolved_receiver_id = receiving_user_id or actor.id
        receiver = db.session.get(User, resolved_receiver_id)
        if receiver is None or not receiver.is_active or receiver.role != ROLE_EVIDENCE_STAFF:
            return CustodyServiceResult(
                False,
                "Receiving custodian must be an active Evidence Room Staff member.",
            )
        returning_user_id = evidence.current_custodian_id
    else:
        return CustodyServiceResult(
            False, "Your role is not authorized to perform evidence returns."
        )

    dup = _check_duplicate_submission(evidence.id, idempotency_key)
    if dup is not None:
        return dup

    expected_status = evidence.custody_status
    ok, err = validate_custody_transition(expected_status, CUSTODY_STATUS_RETURNED)
    if not ok:
        return CustodyServiceResult(False, err or "Invalid transition.", (err or "Invalid transition.",))

    now = utc_now()
    if not _atomic_transition_evidence(
        evidence=evidence,
        expected_status=expected_status,
        new_status=CUSTODY_STATUS_RETURNED,
        new_custodian_id=receiver.id,
    ):
        db.session.rollback()
        msg = "Custody state changed concurrently; please refresh and retry."
        return CustodyServiceResult(False, msg, (msg,))

    row = _append_custody_event(
        evidence_id=evidence.id,
        event_type=EVENT_RETURNED,
        from_user_id=returning_user_id,
        to_user_id=receiver.id,
        performed_by_id=actor.id,
        event_datetime=now,
        from_location="Custodian Possession",
        to_location=(to_location or "Evidence Room Intake").strip(),
        storage_location=evidence.current_storage_location,
        locker_reference=evidence.current_locker_reference,
        notes=(notes or "").strip(),
        idempotency_key=idempotency_key,
    )
    record_audit(
        action="CUSTODY_RETURNED",
        outcome="SUCCESS",
        user=actor,
        target_type="EVIDENCE",
        target_id=str(evidence.id),
        details=(
            f"Evidence {evidence.evidence_code} returned to "
            f"{receiver.username} ({receiver.role})."
        ),
    )
    db.session.commit()
    if evidence in db.session:
        db.session.refresh(evidence)
    return CustodyServiceResult(
        True,
        f"Evidence '{evidence.evidence_code}' returned to {receiver.full_name}.",
        event=row,
    )


def transfer_evidence(
    *,
    evidence: Evidence,
    actor: User,
    to_user_id: int,
    from_location: str | None,
    to_location: str,
    notes: str,
    idempotency_key: str | None = None,
) -> CustodyServiceResult:
    """Evidence Room Staff transfers custody to an authorized active recipient."""
    if not actor.is_active or actor.role != ROLE_EVIDENCE_STAFF:
        return CustodyServiceResult(
            False, "Only active Evidence Room Staff may transfer custody."
        )
    if evidence.is_archived:
        return CustodyServiceResult(False, "Archived evidence cannot be transferred.")

    recipient = db.session.get(User, to_user_id) if to_user_id else None
    if recipient is None:
        msg = "Selected receiving user does not exist."
        return CustodyServiceResult(False, msg, (msg,))
    if not recipient.is_active:
        msg = "Inactive user accounts cannot receive evidence custody."
        return CustodyServiceResult(False, msg, (msg,))

    if recipient.id == actor.id or recipient.id == evidence.current_custodian_id:
        msg = "Self-transfers are not permitted; select a different authorized recipient."
        return CustodyServiceResult(False, msg, (msg,))

    if recipient.role == ROLE_INVESTIGATOR:
        if (
            evidence.case is None
            or evidence.case.assigned_investigator_id != recipient.id
        ):
            msg = "Recipient investigator is not assigned to this evidence item's case."
            return CustodyServiceResult(False, msg, (msg,))
    elif recipient.role != ROLE_EVIDENCE_STAFF:
        msg = "Custody transfers are permitted only to Evidence Room Staff or the assigned investigator."
        return CustodyServiceResult(False, msg, (msg,))

    dup = _check_duplicate_submission(evidence.id, idempotency_key)
    if dup is not None:
        return dup

    expected_status = evidence.custody_status
    ok, err = validate_custody_transition(expected_status, CUSTODY_STATUS_TRANSFERRED)
    if not ok:
        return CustodyServiceResult(False, err or "Invalid transition.", (err or "Invalid transition.",))

    previous_custodian_id = evidence.current_custodian_id
    now = utc_now()

    if not _atomic_transition_evidence(
        evidence=evidence,
        expected_status=expected_status,
        new_status=CUSTODY_STATUS_TRANSFERRED,
        new_custodian_id=recipient.id,
    ):
        db.session.rollback()
        msg = "Custody state changed concurrently; please refresh and retry."
        return CustodyServiceResult(False, msg, (msg,))

    row = _append_custody_event(
        evidence_id=evidence.id,
        event_type=EVENT_TRANSFERRED,
        from_user_id=previous_custodian_id,
        to_user_id=recipient.id,
        performed_by_id=actor.id,
        event_datetime=now,
        from_location=(
            from_location or evidence.current_storage_location or "Evidence Room"
        ).strip(),
        to_location=(to_location or "Recipient Custody").strip(),
        notes=(notes or "").strip(),
        idempotency_key=idempotency_key,
    )
    record_audit(
        action="CUSTODY_TRANSFERRED",
        outcome="SUCCESS",
        user=actor,
        target_type="EVIDENCE",
        target_id=str(evidence.id),
        details=(
            f"Transferred {evidence.evidence_code} from user_id={previous_custodian_id} "
            f"to '{recipient.username}' (id={recipient.id})."
        ),
    )
    db.session.commit()
    if evidence in db.session:
        db.session.refresh(evidence)
    return CustodyServiceResult(
        True,
        f"Evidence '{evidence.evidence_code}' transferred to {recipient.full_name}.",
        event=row,
    )


def verify_evidence_integrity(
    *,
    evidence: Evidence,
    actor: User,
    notes: str = "Explicit SHA-256 integrity verification.",
    idempotency_key: str | None = None,
) -> CustodyServiceResult:
    """Explicitly recompute SHA-256 and record INTEGRITY_VERIFIED or INTEGRITY_FAILED.

    Never changes evidence.custody_status or evidence.current_custodian_id.
    """
    if not actor.is_active:
        return CustodyServiceResult(False, "Inactive accounts cannot verify integrity.")
    if actor.role not in (ROLE_ADMIN, ROLE_EVIDENCE_STAFF, ROLE_INVESTIGATOR):
        return CustodyServiceResult(
            False, "Your role is not authorized to perform integrity verification."
        )
    if not can_view_evidence(actor, evidence):
        return CustodyServiceResult(False, "Access denied for this evidence item.")

    dup = _check_duplicate_submission(evidence.id, idempotency_key)
    if dup is not None:
        return dup

    storage_root = Path(current_app.config["EVIDENCE_STORAGE_DIR"]).resolve()
    now = utc_now()

    try:
        resolved_path = resolve_safe_storage_path(storage_root, evidence.storage_path)
    except ValueError:
        resolved_path = None

    if resolved_path is None or not resolved_path.is_file():
        evidence.integrity_status = INTEGRITY_STATUS_MISSING
        evidence.last_verified_at = now
        row = _append_custody_event(
            evidence_id=evidence.id,
            event_type=EVENT_INTEGRITY_FAILED,
            from_user_id=evidence.current_custodian_id,
            to_user_id=evidence.current_custodian_id,
            performed_by_id=actor.id,
            event_datetime=now,
            notes=f"{notes.strip()} Result: stored file missing.",
            expected_hash=evidence.sha256_hash,
            file_sha256_at_event=None,
            verification_result="MISSING",
            idempotency_key=idempotency_key,
        )
        record_audit(
            action="EVIDENCE_INTEGRITY_FAILURE",
            outcome="FAILURE",
            user=actor,
            target_type="EVIDENCE",
            target_id=str(evidence.id),
            details=f"Explicit integrity check failed for {evidence.evidence_code}: file missing.",
        )
        db.session.commit()
        send_security_alert(
            event_type="EVIDENCE_INTEGRITY_FAILURE",
            target_ref=evidence.evidence_code,
            details=f"Explicit integrity check failed by '{actor.username}': stored file missing.",
        )
        return CustodyServiceResult(
            False,
            f"Integrity check failed: stored file for '{evidence.evidence_code}' is missing.",
            ("Stored evidence file missing.",),
            event=row,
        )

    calculated_hash = compute_file_sha256(resolved_path)
    if hmac.compare_digest(calculated_hash, evidence.sha256_hash):
        evidence.integrity_status = INTEGRITY_STATUS_VERIFIED
        evidence.last_verified_at = now
        row = _append_custody_event(
            evidence_id=evidence.id,
            event_type=EVENT_INTEGRITY_VERIFIED,
            from_user_id=evidence.current_custodian_id,
            to_user_id=evidence.current_custodian_id,
            performed_by_id=actor.id,
            event_datetime=now,
            notes=f"{notes.strip()} Result: SHA-256 matched.",
            expected_hash=evidence.sha256_hash,
            file_sha256_at_event=calculated_hash,
            verification_result="MATCHED",
            idempotency_key=idempotency_key,
        )
        record_audit(
            action="EVIDENCE_INTEGRITY_VERIFIED",
            outcome="SUCCESS",
            user=actor,
            target_type="EVIDENCE",
            target_id=str(evidence.id),
            details=f"Explicit SHA-256 verification passed for {evidence.evidence_code}.",
        )
        db.session.commit()
        send_security_alert(
            event_type="EVIDENCE_INTEGRITY_FAILURE",
            target_ref=evidence.evidence_code,
            details=f"Explicit integrity check failed by '{actor.username}': stored file missing.",
        )
        return CustodyServiceResult(
            True,
            f"Integrity verified for '{evidence.evidence_code}' (SHA-256 matched).",
            event=row,
        )

    evidence.integrity_status = INTEGRITY_STATUS_TAMPER_ALERT
    evidence.last_verified_at = now
    row = _append_custody_event(
        evidence_id=evidence.id,
        event_type=EVENT_INTEGRITY_FAILED,
        from_user_id=evidence.current_custodian_id,
        to_user_id=evidence.current_custodian_id,
        performed_by_id=actor.id,
        event_datetime=now,
        notes=f"{notes.strip()} Result: SHA-256 mismatch detected.",
        expected_hash=evidence.sha256_hash,
        file_sha256_at_event=calculated_hash,
        verification_result="MISMATCH",
        idempotency_key=idempotency_key,
    )
    record_audit(
        action="EVIDENCE_INTEGRITY_FAILURE",
        outcome="FAILURE",
        user=actor,
        target_type="EVIDENCE",
        target_id=str(evidence.id),
        details=(
            f"Explicit SHA-256 verification failed for {evidence.evidence_code}: "
            f"expected={evidence.sha256_hash}, actual={calculated_hash}."
        ),
    )
    db.session.commit()
    send_security_alert(
        event_type="EVIDENCE_INTEGRITY_FAILURE",
        target_ref=evidence.evidence_code,
        details=f"Explicit integrity check failed by '{actor.username}': SHA-256 mismatch.",
    )
    return CustodyServiceResult(
        False,
        f"Integrity alert: SHA-256 mismatch detected for '{evidence.evidence_code}'.",
        ("SHA-256 hash mismatch detected.",),
        event=row,
    )


def get_custody_history(evidence_id: int) -> list[ChainOfCustody]:
    """Return chronological custody events for an evidence item."""
    return (
        ChainOfCustody.query.filter_by(evidence_id=evidence_id)
        .order_by(ChainOfCustody.event_datetime.asc(), ChainOfCustody.id.asc())
        .all()
    )


def get_evidence_download_audits(evidence_id: int, limit: int = 20) -> list[AuditLog]:
    """Return file download audit activity separately from the custody ledger."""
    return (
        AuditLog.query.filter(
            AuditLog.target_type == "EVIDENCE",
            AuditLog.target_id == str(evidence_id),
            AuditLog.action.in_(
                ("EVIDENCE_DOWNLOADED", "ADMIN_EVIDENCE_ACCESSED", "EVIDENCE_INTEGRITY_FAILURE")
            ),
        )
        .order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
        .limit(limit)
        .all()
    )


def get_current_custodian(evidence: Evidence) -> User | None:
    if not evidence.current_custodian_id:
        return None
    return db.session.get(User, evidence.current_custodian_id)


def list_pending_receipts() -> list[Evidence]:
    """Return non-archived evidence currently in REGISTERED state awaiting receipt."""
    return (
        Evidence.query.filter(
            Evidence.is_archived.is_(False),
            Evidence.custody_status == CUSTODY_STATUS_REGISTERED,
        )
        .order_by(Evidence.uploaded_at.asc(), Evidence.id.asc())
        .all()
    )


def list_awaiting_storage() -> list[Evidence]:
    """Return non-archived evidence in RECEIVED or RETURNED state awaiting locker storage."""
    return (
        Evidence.query.filter(
            Evidence.is_archived.is_(False),
            Evidence.custody_status.in_((CUSTODY_STATUS_RECEIVED, CUSTODY_STATUS_RETURNED)),
        )
        .order_by(Evidence.updated_at.asc(), Evidence.id.asc())
        .all()
    )


def list_recent_custody_events(user: User, limit: int = 25) -> list[ChainOfCustody]:
    """Return recent custody events scoped by role visibility."""
    visible_ev_ids = scope_evidence_query(user, db.session.query(Evidence.id))
    return (
        ChainOfCustody.query.filter(ChainOfCustody.evidence_id.in_(visible_ev_ids))
        .order_by(ChainOfCustody.event_datetime.desc(), ChainOfCustody.id.desc())
        .limit(limit)
        .all()
    )


def list_authorized_transfer_recipients(evidence: Evidence, actor: User) -> list[User]:
    """Return active users eligible to receive a custody transfer for this evidence."""
    candidates = (
        User.query.filter(
            User.is_active.is_(True),
            User.id != actor.id,
            User.id != (evidence.current_custodian_id or -1),
        )
        .order_by(User.full_name.asc())
        .all()
    )
    assigned_inv_id = evidence.case.assigned_investigator_id if evidence.case else None
    eligible: list[User] = []
    for u in candidates:
        if u.role == ROLE_EVIDENCE_STAFF:
            eligible.append(u)
        elif u.role == ROLE_INVESTIGATOR and assigned_inv_id == u.id:
            eligible.append(u)
    return eligible


def list_active_evidence_room_staff() -> list[User]:
    return (
        User.query.filter(
            User.is_active.is_(True),
            User.role == ROLE_EVIDENCE_STAFF,
        )
        .order_by(User.full_name.asc())
        .all()
    )


def get_custody_dashboard_metrics(user: User) -> dict:
    """Compute real database-backed custody metrics for dashboards."""
    visible = scope_evidence_query(user, Evidence.query).filter(
        Evidence.is_archived.is_(False)
    )
    pending_receipt_count = visible.filter(
        Evidence.custody_status == CUSTODY_STATUS_REGISTERED
    ).count()
    received_awaiting_storage_count = visible.filter(
        Evidence.custody_status.in_((CUSTODY_STATUS_RECEIVED, CUSTODY_STATUS_RETURNED))
    ).count()
    stored_count = visible.filter(
        Evidence.custody_status == CUSTODY_STATUS_STORED
    ).count()
    retrieved_count = visible.filter(
        Evidence.custody_status == CUSTODY_STATUS_RETRIEVED
    ).count()
    transferred_count = visible.filter(
        Evidence.custody_status == CUSTODY_STATUS_TRANSFERRED
    ).count()
    recent_events = list_recent_custody_events(user, limit=6)

    return {
        "pending_receipt_count": pending_receipt_count,
        "awaiting_storage_count": received_awaiting_storage_count,
        "stored_count": stored_count,
        "retrieved_count": retrieved_count,
        "transferred_count": transferred_count,
        "recent_custody_events": recent_events,
    }
