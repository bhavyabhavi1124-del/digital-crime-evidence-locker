"""Evidence registration, secure file storage, SHA-256 verification, and retrieval service."""

from dataclasses import dataclass
from datetime import date, datetime
import hashlib
import hmac
from pathlib import Path
from uuid import uuid4

from flask import current_app
from sqlalchemy import func, or_

from app.extensions import db
from app.models import utc_now
from app.models.case import CASE_STATUS_ARCHIVED, Case, Suspect
from app.models.evidence import (
    CUSTODY_STATUS_REGISTERED,
    INTEGRITY_STATUS_MISSING,
    INTEGRITY_STATUS_TAMPER_ALERT,
    INTEGRITY_STATUS_VERIFIED,
    VALID_CUSTODY_STATUSES,
    VALID_EVIDENCE_TYPES,
    Evidence,
)
from app.models.user import ROLE_ADMIN, ROLE_POLICE_STAFF, User
from app.security.hashing import CHUNK_SIZE, compute_file_sha256, resolve_safe_storage_path
from app.security.permissions import can_view_evidence, scope_evidence_query
from app.security.validators import validate_evidence_filename, validate_evidence_signature
from app.services.audit_service import record_audit
from app.services.custody_service import initialize_evidence_custody
from app.services.email_service import send_security_alert


@dataclass(frozen=True)
class EvidenceServiceResult:
    success: bool
    message: str
    errors: tuple[str, ...] = ()
    evidence: Evidence | None = None


@dataclass(frozen=True)
class DownloadCheckResult:
    allowed: bool
    file_path: Path | None
    message: str
    status_code: int


def get_evidence_or_404(evidence_id: int) -> Evidence:
    return db.get_or_404(Evidence, evidence_id)


def list_evidence(
    user: User,
    *,
    search: str | None = None,
    case_id: int | None = None,
    suspect_id: int | None = None,
    evidence_type: str | None = None,
    collection_date: date | None = None,
    uploader_id: int | None = None,
    custody_status: str | None = None,
    include_archived: bool = False,
    page: int = 1,
    per_page: int = 12,
):
    """Return paginated evidence items scoped by role and filtered by criteria."""
    query = scope_evidence_query(user, Evidence.query)

    if not include_archived:
        query = query.filter(Evidence.is_archived.is_(False))

    clean_search = (search or "").strip()
    if clean_search:
        pattern = f"%{clean_search}%"
        query = query.filter(
            or_(
                Evidence.evidence_code.ilike(pattern),
                Evidence.evidence_title.ilike(pattern),
                Evidence.original_filename.ilike(pattern),
                Evidence.sha256_hash.ilike(pattern),
            )
        )

    if case_id:
        query = query.filter(Evidence.case_id == case_id)

    if suspect_id:
        query = query.filter(Evidence.suspect_id == suspect_id)

    if evidence_type and evidence_type in VALID_EVIDENCE_TYPES:
        query = query.filter(Evidence.evidence_type == evidence_type)

    if collection_date is not None:
        query = query.filter(func.date(Evidence.collection_datetime) == collection_date.isoformat())

    if uploader_id:
        query = query.filter(Evidence.uploaded_by_id == uploader_id)

    if custody_status and custody_status in VALID_CUSTODY_STATUSES:
        query = query.filter(Evidence.custody_status == custody_status)

    return query.order_by(Evidence.uploaded_at.desc(), Evidence.id.desc()).paginate(
        page=page, per_page=per_page, error_out=False
    )


def _max_upload_bytes() -> int:
    configured = current_app.config.get("MAX_CONTENT_LENGTH")
    if configured:
        return int(configured)
    mb = int(current_app.config.get("MAX_EVIDENCE_FILE_SIZE_MB", 50))
    return mb * 1024 * 1024


def register_evidence(
    *,
    evidence_code: str,
    case_id: int,
    suspect_id: int | None,
    evidence_type: str,
    evidence_title: str,
    description: str,
    collected_by_name: str,
    collected_by_id: int | None,
    collection_datetime: datetime,
    collection_location: str,
    collection_method: str,
    file_storage,
    actor: User,
) -> EvidenceServiceResult:
    """Validate metadata & file signature, stream to private UUID storage with SHA-256, and commit."""
    if not actor.is_active:
        return EvidenceServiceResult(False, "Inactive accounts cannot register evidence.")

    if actor.role != ROLE_POLICE_STAFF:
        return EvidenceServiceResult(
            False, "Only Police Station Staff may register initial digital evidence."
        )

    target_case = db.session.get(Case, case_id) if case_id else None
    if target_case is None:
        msg = "Selected case does not exist."
        return EvidenceServiceResult(False, msg, (msg,))

    if target_case.status == CASE_STATUS_ARCHIVED:
        msg = "Evidence cannot be registered against an archived case."
        return EvidenceServiceResult(False, msg, (msg,))

    target_suspect = None
    if suspect_id:
        target_suspect = db.session.get(Suspect, suspect_id)
        if target_suspect is None:
            msg = "Selected suspect does not exist."
            return EvidenceServiceResult(False, msg, (msg,))
        if target_suspect.case_id != target_case.id:
            msg = "Selected suspect does not belong to the selected case."
            return EvidenceServiceResult(False, msg, (msg,))

    if collected_by_id:
        collector_user = db.session.get(User, collected_by_id)
        if collector_user is None:
            msg = "Selected collecting officer account does not exist."
            return EvidenceServiceResult(False, msg, (msg,))

    if evidence_type not in VALID_EVIDENCE_TYPES:
        return EvidenceServiceResult(
            False, "Invalid evidence type.", ("Invalid evidence type.",)
        )

    clean_code = (evidence_code or "").strip()
    if Evidence.query.filter(func.lower(Evidence.evidence_code) == clean_code.lower()).first():
        msg = f"Evidence code '{clean_code}' is already registered."
        return EvidenceServiceResult(False, msg, (msg,))

    if file_storage is None:
        msg = "An evidence file must be selected for upload."
        return EvidenceServiceResult(False, msg, (msg,))

    ok_name, safe_original_name, ext, name_err = validate_evidence_filename(
        getattr(file_storage, "filename", None)
    )
    if not ok_name:
        return EvidenceServiceResult(False, name_err or "Invalid filename.", (name_err or "Invalid filename.",))

    stream = file_storage.stream
    header_bytes = stream.read(8192)
    ok_sig, canonical_mime, sig_err = validate_evidence_signature(header_bytes, ext)
    if not ok_sig:
        return EvidenceServiceResult(False, sig_err or "Invalid file signature.", (sig_err or "Invalid file signature.",))

    now = utc_now()
    storage_root = Path(current_app.config["EVIDENCE_STORAGE_DIR"]).resolve()
    stored_filename = f"{uuid4().hex}.{ext}"
    rel_path = f"{now:%Y}/{now:%m}/{stored_filename}"

    try:
        target_path = resolve_safe_storage_path(storage_root, rel_path)
    except ValueError as exc:
        return EvidenceServiceResult(False, str(exc), (str(exc),))

    target_path.parent.mkdir(parents=True, exist_ok=True)
    max_bytes = _max_upload_bytes()

    hasher = hashlib.sha256()
    total_bytes = 0
    file_written = False

    try:
        with target_path.open("xb") as out_file:
            file_written = True
            total_bytes += len(header_bytes)
            if total_bytes > max_bytes:
                raise ValueError(
                    f"Uploaded file exceeds maximum allowed size of {max_bytes // (1024 * 1024)} MB."
                )
            hasher.update(header_bytes)
            out_file.write(header_bytes)

            while True:
                chunk = stream.read(CHUNK_SIZE)
                if not chunk:
                    break
                total_bytes += len(chunk)
                if total_bytes > max_bytes:
                    raise ValueError(
                        f"Uploaded file exceeds maximum allowed size of {max_bytes // (1024 * 1024)} MB."
                    )
                hasher.update(chunk)
                out_file.write(chunk)

        if total_bytes <= 0:
            raise ValueError("Uploaded evidence file is empty.")

        sha256_hex = hasher.hexdigest()

        evidence = Evidence(
            evidence_code=clean_code,
            case_id=target_case.id,
            suspect_id=target_suspect.id if target_suspect else None,
            evidence_type=evidence_type,
            evidence_title=(evidence_title or "").strip(),
            description=(description or "").strip(),
            collected_by_name=(collected_by_name or "").strip(),
            collected_by_id=collected_by_id or None,
            collection_datetime=collection_datetime,
            collection_location=(collection_location or "").strip(),
            collection_method=(collection_method or "").strip(),
            uploaded_by_id=actor.id,
            uploaded_by_username_snapshot=actor.username,
            uploaded_by_role_snapshot=actor.role,
            original_filename=safe_original_name,
            stored_filename=stored_filename,
            storage_path=rel_path,
            file_extension=ext,
            mime_type=canonical_mime,
            file_size=total_bytes,
            sha256_hash=sha256_hex,
            custody_status=CUSTODY_STATUS_REGISTERED,
            integrity_status=INTEGRITY_STATUS_VERIFIED,
            current_custodian_id=actor.id,
            uploaded_at=now,
            last_verified_at=now,
        )
        db.session.add(evidence)
        db.session.flush()

        initialize_evidence_custody(evidence, actor=actor, commit=False)

        record_audit(
            action="EVIDENCE_REGISTERED",
            outcome="SUCCESS",
            user=actor,
            target_type="EVIDENCE",
            target_id=str(evidence.id),
            details=(
                f"Registered evidence {evidence.evidence_code} for case {target_case.case_number} "
                f"(file={safe_original_name}, size={total_bytes}, sha256={sha256_hex[:16]}...)."
            ),
        )
        db.session.commit()
        return EvidenceServiceResult(
            True,
            f"Evidence '{evidence.evidence_code}' registered and hashed (SHA-256 verified).",
            evidence=evidence,
        )
    except ValueError as val_err:
        db.session.rollback()
        if file_written:
            target_path.unlink(missing_ok=True)
        msg = str(val_err)
        return EvidenceServiceResult(False, msg, (msg,))
    except Exception:
        db.session.rollback()
        if file_written:
            target_path.unlink(missing_ok=True)
        raise


def prepare_evidence_download(
    evidence: Evidence,
    *,
    actor: User,
) -> DownloadCheckResult:
    """Verify permission, safe storage path, and SHA-256 integrity before streaming.

    Strictly read-only with respect to custody_status, current_custodian_id,
    and CHAIN_OF_CUSTODY (never creates custody transitions on download).
    """
    if not can_view_evidence(actor, evidence):
        return DownloadCheckResult(False, None, "Access denied.", 403)

    storage_root = Path(current_app.config["EVIDENCE_STORAGE_DIR"]).resolve()
    try:
        resolved_path = resolve_safe_storage_path(storage_root, evidence.storage_path)
    except ValueError:
        record_audit(
            action="EVIDENCE_INTEGRITY_FAILURE",
            outcome="FAILURE",
            user=actor,
            target_type="EVIDENCE",
            target_id=str(evidence.id),
            details=f"Unsafe storage path detected for evidence {evidence.evidence_code}.",
            commit=True,
        )
        return DownloadCheckResult(False, None, "Invalid storage path configuration.", 500)

    now = utc_now()
    if not resolved_path.is_file():
        evidence.integrity_status = INTEGRITY_STATUS_MISSING
        evidence.last_verified_at = now
        record_audit(
            action="EVIDENCE_INTEGRITY_FAILURE",
            outcome="FAILURE",
            user=actor,
            target_type="EVIDENCE",
            target_id=str(evidence.id),
            details=f"Stored file missing for evidence {evidence.evidence_code}.",
        )
        db.session.commit()
        send_security_alert(
            event_type="EVIDENCE_INTEGRITY_FAILURE",
            target_ref=evidence.evidence_code,
            details=f"Stored file missing during download attempt by '{actor.username}'.",
        )
        return DownloadCheckResult(
            False,
            None,
            f"Evidence file for '{evidence.evidence_code}' is missing from storage.",
            404,
        )

    actual_hash = compute_file_sha256(resolved_path)
    if not hmac.compare_digest(actual_hash, evidence.sha256_hash):
        evidence.integrity_status = INTEGRITY_STATUS_TAMPER_ALERT
        evidence.last_verified_at = now
        record_audit(
            action="EVIDENCE_INTEGRITY_FAILURE",
            outcome="FAILURE",
            user=actor,
            target_type="EVIDENCE",
            target_id=str(evidence.id),
            details=(
                f"SHA-256 mismatch on download for {evidence.evidence_code}: "
                f"expected={evidence.sha256_hash}, actual={actual_hash}."
            ),
        )
        db.session.commit()
        send_security_alert(
            event_type="EVIDENCE_INTEGRITY_FAILURE",
            target_ref=evidence.evidence_code,
            details=f"SHA-256 mismatch detected during download attempt by '{actor.username}'.",
        )
        return DownloadCheckResult(
            False,
            None,
            "Download blocked: file SHA-256 integrity verification failed (possible tampering).",
            409,
        )

    evidence.integrity_status = INTEGRITY_STATUS_VERIFIED
    evidence.last_verified_at = now
    audit_action = (
        "ADMIN_EVIDENCE_ACCESSED"
        if actor.role == ROLE_ADMIN
        else "EVIDENCE_DOWNLOADED"
    )
    record_audit(
        action=audit_action,
        outcome="SUCCESS",
        user=actor,
        target_type="EVIDENCE",
        target_id=str(evidence.id),
        details=(
            f"Verified SHA-256 ({actual_hash[:16]}...) and downloaded "
            f"{evidence.evidence_code} ({evidence.original_filename})."
        ),
    )
    db.session.commit()
    return DownloadCheckResult(True, resolved_path, "OK", 200)


def archive_evidence(evidence: Evidence, *, actor: User) -> EvidenceServiceResult:
    """Controlled administrative archival preserving all metadata, snapshots, and file."""
    if actor.role != ROLE_ADMIN:
        return EvidenceServiceResult(
            False, "Only a System Administrator may archive evidence records."
        )
    if evidence.is_archived:
        return EvidenceServiceResult(
            False, f"Evidence '{evidence.evidence_code}' is already archived."
        )

    evidence.is_archived = True
    record_audit(
        action="EVIDENCE_ARCHIVED",
        outcome="SUCCESS",
        user=actor,
        target_type="EVIDENCE",
        target_id=str(evidence.id),
        details=f"Administrator archived evidence record {evidence.evidence_code}.",
    )
    db.session.commit()
    return EvidenceServiceResult(
        True,
        f"Evidence '{evidence.evidence_code}' archived (file and snapshots preserved).",
        evidence=evidence,
    )


def get_evidence_dashboard_metrics(user: User) -> dict:
    """Compute real database-backed evidence metrics for role dashboards."""
    visible = scope_evidence_query(user, Evidence.query).filter(
        Evidence.is_archived.is_(False)
    )
    total_evidence = visible.count()
    registered_evidence = visible.filter(
        Evidence.custody_status == CUSTODY_STATUS_REGISTERED
    ).count()
    integrity_alerts = visible.filter(
        Evidence.integrity_status != INTEGRITY_STATUS_VERIFIED
    ).count()
    recent_evidence = (
        visible.order_by(Evidence.uploaded_at.desc(), Evidence.id.desc())
        .limit(5)
        .all()
    )

    my_uploaded_evidence = 0
    if user.role == ROLE_POLICE_STAFF:
        my_uploaded_evidence = Evidence.query.filter(
            Evidence.uploaded_by_id == user.id,
            Evidence.is_archived.is_(False),
        ).count()

    return {
        "total_evidence": total_evidence,
        "registered_evidence": registered_evidence,
        "integrity_alerts": integrity_alerts,
        "recent_evidence": recent_evidence,
        "my_uploaded_evidence": my_uploaded_evidence,
    }
