"""Case and Suspect ORM models with forensic constraints and indexes."""

from app.extensions import db
from app.models import utc_now


CASE_STATUS_OPEN = "OPEN"
CASE_STATUS_UNDER_INVESTIGATION = "UNDER_INVESTIGATION"
CASE_STATUS_PENDING_REVIEW = "PENDING_REVIEW"
CASE_STATUS_CLOSED = "CLOSED"
CASE_STATUS_ARCHIVED = "ARCHIVED"

VALID_CASE_STATUSES = (
    CASE_STATUS_OPEN,
    CASE_STATUS_UNDER_INVESTIGATION,
    CASE_STATUS_PENDING_REVIEW,
    CASE_STATUS_CLOSED,
    CASE_STATUS_ARCHIVED,
)

CASE_STATUS_LABELS = {
    CASE_STATUS_OPEN: "Open",
    CASE_STATUS_UNDER_INVESTIGATION: "Under Investigation",
    CASE_STATUS_PENDING_REVIEW: "Pending Review",
    CASE_STATUS_CLOSED: "Closed",
    CASE_STATUS_ARCHIVED: "Archived",
}

ALLOWED_CASE_TRANSITIONS = {
    CASE_STATUS_OPEN: {
        CASE_STATUS_UNDER_INVESTIGATION,
        CASE_STATUS_PENDING_REVIEW,
        CASE_STATUS_CLOSED,
        CASE_STATUS_ARCHIVED,
    },
    CASE_STATUS_UNDER_INVESTIGATION: {
        CASE_STATUS_PENDING_REVIEW,
        CASE_STATUS_CLOSED,
        CASE_STATUS_OPEN,
        CASE_STATUS_ARCHIVED,
    },
    CASE_STATUS_PENDING_REVIEW: {
        CASE_STATUS_UNDER_INVESTIGATION,
        CASE_STATUS_CLOSED,
        CASE_STATUS_ARCHIVED,
    },
    CASE_STATUS_CLOSED: {
        CASE_STATUS_UNDER_INVESTIGATION,
        CASE_STATUS_ARCHIVED,
    },
    CASE_STATUS_ARCHIVED: set(),
}

VALID_CASE_PRIORITIES = ("LOW", "MEDIUM", "HIGH", "CRITICAL")

SUSPECT_STATUS_POI = "PERSON_OF_INTEREST"
SUSPECT_STATUS_DETAINED = "DETAINED"
SUSPECT_STATUS_CHARGED = "CHARGED"
SUSPECT_STATUS_CLEARED = "CLEARED"
SUSPECT_STATUS_AT_LARGE = "AT_LARGE"

VALID_SUSPECT_STATUSES = (
    SUSPECT_STATUS_POI,
    SUSPECT_STATUS_DETAINED,
    SUSPECT_STATUS_CHARGED,
    SUSPECT_STATUS_CLEARED,
    SUSPECT_STATUS_AT_LARGE,
)

SUSPECT_STATUS_LABELS = {
    SUSPECT_STATUS_POI: "Person of Interest",
    SUSPECT_STATUS_DETAINED: "Detained",
    SUSPECT_STATUS_CHARGED: "Charged",
    SUSPECT_STATUS_CLEARED: "Cleared",
    SUSPECT_STATUS_AT_LARGE: "At Large",
}


class Case(db.Model):
    """Registered crime case with single assigned investigator and lifecycle status."""

    __tablename__ = "cases"
    __table_args__ = (
        db.CheckConstraint(
            "status IN ('OPEN', 'UNDER_INVESTIGATION', 'PENDING_REVIEW', 'CLOSED', 'ARCHIVED')",
            name="ck_cases_valid_status",
        ),
        db.CheckConstraint(
            "priority IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')",
            name="ck_cases_valid_priority",
        ),
    )

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    case_number = db.Column(db.String(50), unique=True, nullable=False, index=True)
    title = db.Column(db.String(200), nullable=False)
    description = db.Column(db.Text, nullable=False)
    crime_type = db.Column(db.String(100), nullable=False, index=True)
    incident_date = db.Column(db.DateTime, nullable=False)
    location = db.Column(db.String(255), nullable=False)
    police_station = db.Column(db.String(150), nullable=False)
    status = db.Column(
        db.String(30), nullable=False, default=CASE_STATUS_OPEN, index=True
    )
    priority = db.Column(db.String(20), nullable=False, default="MEDIUM")

    created_by_id = db.Column(
        db.Integer, db.ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    assigned_investigator_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    created_at = db.Column(db.DateTime, nullable=False, default=utc_now)
    updated_at = db.Column(
        db.DateTime, nullable=False, default=utc_now, onupdate=utc_now
    )

    created_by = db.relationship(
        "User", foreign_keys=[created_by_id], backref="created_cases"
    )
    assigned_investigator = db.relationship(
        "User", foreign_keys=[assigned_investigator_id], backref="assigned_cases"
    )
    suspects = db.relationship(
        "Suspect",
        back_populates="case",
        lazy="dynamic",
        cascade="save-update, merge",
    )

    @property
    def status_label(self) -> str:
        return CASE_STATUS_LABELS.get(self.status, self.status)

    def __repr__(self) -> str:
        return f"<Case {self.case_number!r} status={self.status!r}>"


class Suspect(db.Model):
    """Suspect linked to an existing crime case."""

    __tablename__ = "suspects"
    __table_args__ = (
        db.CheckConstraint(
            "status IN ('PERSON_OF_INTEREST', 'DETAINED', 'CHARGED', 'CLEARED', 'AT_LARGE')",
            name="ck_suspects_valid_status",
        ),
    )

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    suspect_code = db.Column(db.String(50), unique=True, nullable=False, index=True)
    case_id = db.Column(
        db.Integer,
        db.ForeignKey("cases.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    full_name = db.Column(db.String(120), nullable=False, index=True)
    alias = db.Column(db.String(100), nullable=True)
    date_of_birth = db.Column(db.Date, nullable=True)
    gender = db.Column(db.String(30), nullable=True)
    contact_info = db.Column(db.String(150), nullable=True)
    address = db.Column(db.Text, nullable=True)
    national_id_or_ref = db.Column(db.String(80), nullable=True)
    description = db.Column(db.Text, nullable=False)
    status = db.Column(
        db.String(30), nullable=False, default=SUSPECT_STATUS_POI
    )
    notes = db.Column(db.Text, nullable=True)
    is_archived = db.Column(db.Boolean, nullable=False, default=False)

    recorded_by_id = db.Column(
        db.Integer, db.ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    created_at = db.Column(db.DateTime, nullable=False, default=utc_now)
    updated_at = db.Column(
        db.DateTime, nullable=False, default=utc_now, onupdate=utc_now
    )

    case = db.relationship("Case", back_populates="suspects")
    recorded_by = db.relationship("User", foreign_keys=[recorded_by_id])

    @property
    def status_label(self) -> str:
        return SUSPECT_STATUS_LABELS.get(self.status, self.status)

    def __repr__(self) -> str:
        return f"<Suspect {self.suspect_code!r} name={self.full_name!r} case_id={self.case_id}>"
