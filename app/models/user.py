"""User and LoginAttempt ORM models."""

from flask_login import UserMixin
from werkzeug.security import check_password_hash, generate_password_hash

from app.extensions import db
from app.models import utc_now


ROLE_ADMIN = "admin"
ROLE_POLICE_STAFF = "police_staff"
ROLE_EVIDENCE_STAFF = "evidence_staff"
ROLE_INVESTIGATOR = "investigator"

VALID_ROLES = (
    ROLE_ADMIN,
    ROLE_POLICE_STAFF,
    ROLE_EVIDENCE_STAFF,
    ROLE_INVESTIGATOR,
)

ROLE_LABELS = {
    ROLE_ADMIN: "System Administrator",
    ROLE_POLICE_STAFF: "Police Station Staff",
    ROLE_EVIDENCE_STAFF: "Evidence Room Staff",
    ROLE_INVESTIGATOR: "Investigation Staff",
}

ROLE_DASHBOARD_ENDPOINTS = {
    ROLE_ADMIN: "dashboards.admin_dashboard",
    ROLE_POLICE_STAFF: "dashboards.police_dashboard",
    ROLE_EVIDENCE_STAFF: "dashboards.evidence_room_dashboard",
    ROLE_INVESTIGATOR: "dashboards.investigation_dashboard",
}


class User(db.Model, UserMixin):
    """System user account with database-enforced role and lockout state."""

    __tablename__ = "users"
    __table_args__ = (
        db.CheckConstraint(
            "role IN ('admin', 'police_staff', 'evidence_staff', 'investigator')",
            name="ck_users_valid_role",
        ),
    )

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    username = db.Column(db.String(64), unique=True, nullable=False, index=True)
    email = db.Column(db.String(120), unique=True, nullable=False)
    full_name = db.Column(db.String(120), nullable=False)
    badge_or_staff_id = db.Column(db.String(50), unique=True, nullable=False)
    role = db.Column(db.String(30), nullable=False, index=True)
    password_hash = db.Column(db.String(255), nullable=False)

    is_active = db.Column(db.Boolean, nullable=False, default=True, index=True)
    failed_login_count = db.Column(db.Integer, nullable=False, default=0)
    locked_until = db.Column(db.DateTime, nullable=True)
    lockout_alert_sent = db.Column(db.Boolean, nullable=False, default=False)
    last_login_at = db.Column(db.DateTime, nullable=True)

    created_by_id = db.Column(
        db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_at = db.Column(db.DateTime, nullable=False, default=utc_now)
    updated_at = db.Column(
        db.DateTime, nullable=False, default=utc_now, onupdate=utc_now
    )

    def set_password(self, raw_password: str) -> None:
        """Hash and store password using Werkzeug's salted scrypt hash."""
        self.password_hash = generate_password_hash(raw_password)

    def check_password(self, raw_password: str) -> bool:
        """Verify plaintext password against stored hash."""
        return check_password_hash(self.password_hash, raw_password)

    def is_locked(self, now=None) -> bool:
        """Return True when temporary account lockout is still active."""
        current = now or utc_now()
        return self.locked_until is not None and self.locked_until > current

    @property
    def role_label(self) -> str:
        return ROLE_LABELS.get(self.role, self.role)

    @property
    def dashboard_endpoint(self) -> str:
        return ROLE_DASHBOARD_ENDPOINTS[self.role]

    def __repr__(self) -> str:
        return f"<User {self.username!r} role={self.role!r} active={self.is_active}>"


class LoginAttempt(db.Model):
    """Security log of every authentication attempt."""

    __tablename__ = "login_attempts"
    __table_args__ = (
        db.Index(
            "ix_login_attempts_user_time", "username_attempted", "attempted_at"
        ),
        db.Index("ix_login_attempts_ip_time", "ip_address", "attempted_at"),
    )

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    user_id = db.Column(
        db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    username_attempted = db.Column(db.String(64), nullable=False)
    ip_address = db.Column(db.String(45), nullable=True)
    user_agent = db.Column(db.String(255), nullable=True)
    success = db.Column(db.Boolean, nullable=False)
    failure_reason = db.Column(db.String(100), nullable=True)
    triggered_lockout = db.Column(db.Boolean, nullable=False, default=False)
    alert_sent = db.Column(db.Boolean, nullable=False, default=False)
    attempted_at = db.Column(db.DateTime, nullable=False, default=utc_now)

    def __repr__(self) -> str:
        return (
            f"<LoginAttempt user={self.username_attempted!r} "
            f"success={self.success} at={self.attempted_at}>"
        )
