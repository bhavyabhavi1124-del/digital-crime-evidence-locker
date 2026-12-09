"""Evidence ORM model with uploader identity snapshots, SHA-256 hash, and archival flag."""

from app.extensions import db
from app.models import utc_now


CUSTODY_STATUS_REGISTERED = "REGISTERED"
CUSTODY_STATUS_RECEIVED = "RECEIVED"
CUSTODY_STATUS_STORED = "STORED"
CUSTODY_STATUS_TRANSFERRED = "TRANSFERRED"
CUSTODY_STATUS_RETRIEVED = "RETRIEVED"
CUSTODY_STATUS_RETURNED = "RETURNED"

VALID_CUSTODY_STATUSES = (
    CUSTODY_STATUS_REGISTERED,
    CUSTODY_STATUS_RECEIVED,
    CUSTODY_STATUS_STORED,
    CUSTODY_STATUS_TRANSFERRED,
    CUSTODY_STATUS_RETRIEVED,
    CUSTODY_STATUS_RETURNED,
)

CUSTODY_STATUS_LABELS = {
    CUSTODY_STATUS_REGISTERED: "Registered",
    CUSTODY_STATUS_RECEIVED: "Received",
    CUSTODY_STATUS_STORED: "Stored in Locker",
    CUSTODY_STATUS_TRANSFERRED: "Transferred",
    CUSTODY_STATUS_RETRIEVED: "Retrieved",
    CUSTODY_STATUS_RETURNED: "Returned",
}

INTEGRITY_STATUS_VERIFIED = "VERIFIED"
INTEGRITY_STATUS_TAMPER_ALERT = "TAMPER_ALERT"
INTEGRITY_STATUS_MISSING = "MISSING"

VALID_INTEGRITY_STATUSES = (
    INTEGRITY_STATUS_VERIFIED,
    INTEGRITY_STATUS_TAMPER_ALERT,
    INTEGRITY_STATUS_MISSING,
)

VALID_EVIDENCE_TYPES = (
    "IMAGE",
    "DOCUMENT",
    "VIDEO",
    "AUDIO",
    "LOG_TEXT",
    "DATA_EXPORT",
)

EVIDENCE_TYPE_LABELS = {
    "IMAGE": "Image / Photograph",
    "DOCUMENT": "Document (PDF)",
    "VIDEO": "Video Recording",
    "AUDIO": "Audio Recording",
    "LOG_TEXT": "Text / Log File",
    "DATA_EXPORT": "Structured Data (CSV)",
}


class Evidence(db.Model):
    """Registered digital evidence item with immutable uploader snapshots and SHA-256 hash."""

    __tablename__ = "evidence"
    __table_args__ = (
        db.CheckConstraint(
            "custody_status IN ('REGISTERED', 'RECEIVED', 'STORED', 'TRANSFERRED', 'RETRIEVED', 'RETURNED')",
            name="ck_evidence_valid_custody_status",
        ),
        db.CheckConstraint(
            "integrity_status IN ('VERIFIED', 'TAMPER_ALERT', 'MISSING')",
            name="ck_evidence_valid_integrity_status",
        ),
        db.CheckConstraint(
            "file_size > 0",
            name="ck_evidence_positive_file_size",
        ),
        db.Index("ix_evidence_collected_by_id", "collected_by_id"),
    )

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    evidence_code = db.Column(db.String(60), unique=True, nullable=False, index=True)
    case_id = db.Column(
        db.Integer,
        db.ForeignKey("cases.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    suspect_id = db.Column(
        db.Integer,
        db.ForeignKey("suspects.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    evidence_type = db.Column(db.String(60), nullable=False, index=True)
    evidence_title = db.Column(db.String(200), nullable=False)
    description = db.Column(db.Text, nullable=False)

    # Collection information
    collected_by_name = db.Column(db.String(120), nullable=False)
    collected_by_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=True,
    )
    collection_datetime = db.Column(db.DateTime, nullable=False, index=True)
    collection_location = db.Column(db.String(255), nullable=False)
    collection_method = db.Column(db.String(150), nullable=False)

    # Uploader attribution & immutable snapshots
    uploaded_by_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    uploaded_by_username_snapshot = db.Column(db.String(64), nullable=False)
    uploaded_by_role_snapshot = db.Column(db.String(30), nullable=False)

    # File & cryptographic metadata
    original_filename = db.Column(db.String(255), nullable=False)
    stored_filename = db.Column(db.String(128), unique=True, nullable=False)
    storage_path = db.Column(db.String(255), nullable=False)
    file_extension = db.Column(db.String(16), nullable=False)
    mime_type = db.Column(db.String(120), nullable=False)
    file_size = db.Column(db.Integer, nullable=False)
    sha256_hash = db.Column(db.String(64), nullable=False, index=True)

    # Evidence management
    custody_status = db.Column(
        db.String(30), nullable=False, default=CUSTODY_STATUS_REGISTERED, index=True
    )
    integrity_status = db.Column(
        db.String(30), nullable=False, default=INTEGRITY_STATUS_VERIFIED
    )
    current_custodian_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=True,
        index=True,
    )
    current_storage_location = db.Column(db.String(255), nullable=True)
    current_locker_reference = db.Column(db.String(100), nullable=True)
    uploaded_at = db.Column(db.DateTime, nullable=False, default=utc_now, index=True)
    updated_at = db.Column(
        db.DateTime, nullable=False, default=utc_now, onupdate=utc_now
    )
    last_verified_at = db.Column(db.DateTime, nullable=True)
    is_archived = db.Column(db.Boolean, nullable=False, default=False, index=True)

    case = db.relationship(
        "Case",
        backref=db.backref("evidence_items", lazy="dynamic", cascade="save-update, merge"),
    )
    suspect = db.relationship(
        "Suspect",
        backref=db.backref("evidence_items", lazy="dynamic", cascade="save-update, merge"),
    )
    collected_by = db.relationship("User", foreign_keys=[collected_by_id])
    uploaded_by = db.relationship("User", foreign_keys=[uploaded_by_id])
    current_custodian = db.relationship("User", foreign_keys=[current_custodian_id])

    @property
    def custody_status_label(self) -> str:
        return CUSTODY_STATUS_LABELS.get(self.custody_status, self.custody_status)

    @property
    def evidence_type_label(self) -> str:
        return EVIDENCE_TYPE_LABELS.get(self.evidence_type, self.evidence_type)

    def __repr__(self) -> str:
        return (
            f"<Evidence {self.evidence_code!r} case_id={self.case_id} "
            f"status={self.custody_status!r}>"
        )
