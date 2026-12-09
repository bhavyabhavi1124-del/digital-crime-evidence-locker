"""Immutable operational and security AuditLog ORM model."""

from app.extensions import db
from app.models import utc_now


class AuditLog(db.Model):
    """Append-only security and operational audit record."""

    __tablename__ = "audit_logs"
    __table_args__ = (
        db.CheckConstraint(
            "outcome IN ('SUCCESS', 'FAILURE', 'DENIED')",
            name="ck_audit_logs_valid_outcome",
        ),
    )

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    user_id = db.Column(
        db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    username_snapshot = db.Column(db.String(64), nullable=True)
    role_snapshot = db.Column(db.String(30), nullable=True)
    action = db.Column(db.String(80), nullable=False, index=True)
    target_type = db.Column(db.String(50), nullable=True)
    target_id = db.Column(db.String(64), nullable=True)
    outcome = db.Column(db.String(20), nullable=False, index=True)
    ip_address = db.Column(db.String(45), nullable=True)
    user_agent = db.Column(db.String(255), nullable=True)
    details = db.Column(db.Text, nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utc_now, index=True)

    def __repr__(self) -> str:
        return f"<AuditLog {self.action!r} outcome={self.outcome!r} at={self.created_at}>"
