"""Append-only ChainOfCustody ORM model with deterministic hash chaining."""

from app.extensions import db
from app.models import utc_now


EVENT_COLLECTED = "COLLECTED"
EVENT_REGISTERED = "REGISTERED"
EVENT_RECEIVED = "RECEIVED"
EVENT_STORED = "STORED"
EVENT_TRANSFERRED = "TRANSFERRED"
EVENT_RETRIEVED = "RETRIEVED"
EVENT_RETURNED = "RETURNED"
EVENT_INTEGRITY_VERIFIED = "INTEGRITY_VERIFIED"
EVENT_INTEGRITY_FAILED = "INTEGRITY_FAILED"

VALID_CUSTODY_EVENTS = (
    EVENT_COLLECTED,
    EVENT_REGISTERED,
    EVENT_RECEIVED,
    EVENT_STORED,
    EVENT_TRANSFERRED,
    EVENT_RETRIEVED,
    EVENT_RETURNED,
    EVENT_INTEGRITY_VERIFIED,
    EVENT_INTEGRITY_FAILED,
)

CUSTODY_EVENT_LABELS = {
    EVENT_COLLECTED: "Collected",
    EVENT_REGISTERED: "Registered",
    EVENT_RECEIVED: "Received by Evidence Room",
    EVENT_STORED: "Stored in Locker",
    EVENT_TRANSFERRED: "Transferred",
    EVENT_RETRIEVED: "Retrieved",
    EVENT_RETURNED: "Returned",
    EVENT_INTEGRITY_VERIFIED: "Integrity Verified",
    EVENT_INTEGRITY_FAILED: "Integrity Failed",
}


class ChainOfCustody(db.Model):
    """Append-only, hash-chained chronological custody and integrity event ledger."""

    __tablename__ = "chain_of_custody"
    __table_args__ = (
        db.CheckConstraint(
            "event_type IN ('COLLECTED', 'REGISTERED', 'RECEIVED', 'STORED', "
            "'TRANSFERRED', 'RETRIEVED', 'RETURNED', 'INTEGRITY_VERIFIED', 'INTEGRITY_FAILED')",
            name="ck_custody_valid_event_type",
        ),
        db.Index("ix_custody_evidence_event_time", "evidence_id", "event_datetime", "id"),
    )

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    evidence_id = db.Column(
        db.Integer,
        db.ForeignKey("evidence.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    event_type = db.Column(db.String(30), nullable=False, index=True)
    from_user_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=True,
        index=True,
    )
    to_user_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=True,
        index=True,
    )
    performed_by_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    event_datetime = db.Column(db.DateTime, nullable=False, default=utc_now, index=True)
    from_location = db.Column(db.String(255), nullable=True)
    to_location = db.Column(db.String(255), nullable=True)
    storage_location = db.Column(db.String(255), nullable=True)
    locker_reference = db.Column(db.String(100), nullable=True)
    notes = db.Column(db.Text, nullable=False)

    # File integrity verification metadata at event time
    expected_hash = db.Column(db.String(64), nullable=True)
    file_sha256_at_event = db.Column(db.String(64), nullable=True)
    verification_result = db.Column(db.String(30), nullable=True)

    # Hash-chained event ledger fields
    previous_event_hash = db.Column(db.String(64), nullable=True)
    integrity_hash = db.Column(db.String(64), nullable=False)
    idempotency_key = db.Column(db.String(64), nullable=True, index=True)

    created_at = db.Column(db.DateTime, nullable=False, default=utc_now)

    evidence = db.relationship(
        "Evidence",
        backref=db.backref(
            "custody_events",
            lazy="dynamic",
            order_by="ChainOfCustody.event_datetime.asc(), ChainOfCustody.id.asc()",
            cascade="save-update, merge",
        ),
    )
    from_user = db.relationship("User", foreign_keys=[from_user_id])
    to_user = db.relationship("User", foreign_keys=[to_user_id])
    performed_by = db.relationship("User", foreign_keys=[performed_by_id])

    @property
    def event_type_label(self) -> str:
        return CUSTODY_EVENT_LABELS.get(self.event_type, self.event_type)

    def __repr__(self) -> str:
        return (
            f"<ChainOfCustody id={self.id} evidence_id={self.evidence_id} "
            f"event={self.event_type!r}>"
        )
