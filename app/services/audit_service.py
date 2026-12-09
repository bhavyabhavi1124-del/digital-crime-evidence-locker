"""Audit logging service, login-attempt queries, and security overview metrics."""

from datetime import date, datetime, time, timedelta

from flask import has_request_context, request
from sqlalchemy import or_

from app.extensions import db
from app.models import utc_now
from app.models.audit import AuditLog
from app.models.user import LoginAttempt, User


VALID_AUDIT_OUTCOMES = ("SUCCESS", "FAILURE", "DENIED")


def _request_metadata() -> tuple[str | None, str | None]:
    if not has_request_context():
        return None, None
    ip_address = request.remote_addr
    user_agent = (request.headers.get("User-Agent") or "")[:255] or None
    return ip_address, user_agent


def record_audit(
    action: str,
    outcome: str,
    *,
    user=None,
    username_snapshot: str | None = None,
    role_snapshot: str | None = None,
    target_type: str | None = None,
    target_id: str | None = None,
    details: str | None = None,
    commit: bool = False,
) -> AuditLog:
    """Create an AuditLog entry capturing actor snapshots and request context."""
    ip_address, user_agent = _request_metadata()

    resolved_user_id = getattr(user, "id", None) if user is not None else None
    resolved_username = (
        getattr(user, "username", None) if user is not None else username_snapshot
    )
    resolved_role = getattr(user, "role", None) if user is not None else role_snapshot

    entry = AuditLog(
        user_id=resolved_user_id,
        username_snapshot=resolved_username,
        role_snapshot=resolved_role,
        action=action,
        target_type=target_type,
        target_id=target_id,
        outcome=outcome,
        ip_address=ip_address,
        user_agent=user_agent,
        details=details,
    )
    db.session.add(entry)
    if commit:
        db.session.commit()
    return entry


def get_distinct_audit_actions() -> list[str]:
    """Return sorted distinct action names recorded in audit_logs."""
    rows = db.session.query(AuditLog.action).distinct().order_by(AuditLog.action.asc()).all()
    return [r[0] for r in rows if r[0]]


def list_audit_logs(
    *,
    username: str | None = None,
    action: str | None = None,
    outcome: str | None = None,
    reference: str | None = None,
    date_from: date | None = None,
    date_to: date | None = None,
    page: int = 1,
    per_page: int = 20,
):
    """Return paginated audit log records ordered newest first."""
    query = AuditLog.query

    clean_user = (username or "").strip()
    if clean_user:
        query = query.filter(AuditLog.username_snapshot.ilike(f"%{clean_user}%"))

    clean_action = (action or "").strip()
    if clean_action:
        query = query.filter(AuditLog.action == clean_action)

    clean_outcome = (outcome or "").strip()
    if clean_outcome and clean_outcome in VALID_AUDIT_OUTCOMES:
        query = query.filter(AuditLog.outcome == clean_outcome)

    clean_ref = (reference or "").strip()
    if clean_ref:
        pattern = f"%{clean_ref}%"
        query = query.filter(
            or_(
                AuditLog.target_id.ilike(pattern),
                AuditLog.target_type.ilike(pattern),
                AuditLog.details.ilike(pattern),
            )
        )

    if date_from is not None:
        query = query.filter(AuditLog.created_at >= datetime.combine(date_from, time.min))
    if date_to is not None:
        query = query.filter(AuditLog.created_at <= datetime.combine(date_to, time.max))

    return query.order_by(AuditLog.created_at.desc(), AuditLog.id.desc()).paginate(
        page=page, per_page=per_page, error_out=False
    )


def list_login_attempts(
    *,
    username: str | None = None,
    status: str | None = None,
    date_from: date | None = None,
    date_to: date | None = None,
    page: int = 1,
    per_page: int = 20,
):
    """Return paginated login attempt records ordered newest first."""
    query = LoginAttempt.query
    now = utc_now()

    clean_user = (username or "").strip()
    if clean_user:
        query = query.filter(LoginAttempt.username_attempted.ilike(f"%{clean_user}%"))

    if status == "success":
        query = query.filter(LoginAttempt.success.is_(True))
    elif status == "failed":
        query = query.filter(LoginAttempt.success.is_(False))
    elif status == "lockout_triggered":
        query = query.filter(LoginAttempt.triggered_lockout.is_(True))
    elif status == "locked_accounts":
        locked_user_ids = [
            u.id
            for u in User.query.filter(
                User.locked_until.is_not(None), User.locked_until > now
            ).all()
        ]
        if locked_user_ids:
            query = query.filter(LoginAttempt.user_id.in_(locked_user_ids))
        else:
            query = query.filter(False)

    if date_from is not None:
        query = query.filter(
            LoginAttempt.attempted_at >= datetime.combine(date_from, time.min)
        )
    if date_to is not None:
        query = query.filter(
            LoginAttempt.attempted_at <= datetime.combine(date_to, time.max)
        )

    return query.order_by(
        LoginAttempt.attempted_at.desc(), LoginAttempt.id.desc()
    ).paginate(page=page, per_page=per_page, error_out=False)


def get_security_overview_metrics() -> dict:
    """Compute time-windowed (24h and 7d) and live security metrics from existing DB records."""
    now = utc_now()
    since_24h = now - timedelta(hours=24)
    since_7d = now - timedelta(days=7)

    locked_accounts = (
        User.query.filter(User.locked_until.is_not(None), User.locked_until > now)
        .order_by(User.locked_until.desc())
        .all()
    )

    total_audit_events = AuditLog.query.count()
    audit_events_24h = AuditLog.query.filter(AuditLog.created_at >= since_24h).count()
    audit_events_7d = AuditLog.query.filter(AuditLog.created_at >= since_7d).count()

    failed_logins_24h = LoginAttempt.query.filter(
        LoginAttempt.success.is_(False), LoginAttempt.attempted_at >= since_24h
    ).count()
    failed_logins_7d = LoginAttempt.query.filter(
        LoginAttempt.success.is_(False), LoginAttempt.attempted_at >= since_7d
    ).count()
    successful_logins_24h = LoginAttempt.query.filter(
        LoginAttempt.success.is_(True), LoginAttempt.attempted_at >= since_24h
    ).count()
    successful_logins_7d = LoginAttempt.query.filter(
        LoginAttempt.success.is_(True), LoginAttempt.attempted_at >= since_7d
    ).count()

    recent_account_changes = (
        AuditLog.query.filter(
            AuditLog.action.in_(
                ("USER_ACTIVATED", "USER_DEACTIVATED", "USER_UNLOCKED", "ADMIN_PASSWORD_RESET")
            ),
            AuditLog.created_at >= since_7d,
        )
        .order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
        .limit(6)
        .all()
    )
    unauthorized_24h = AuditLog.query.filter(
        AuditLog.action == "ACCESS_DENIED", AuditLog.created_at >= since_24h
    ).count()
    unauthorized_7d = AuditLog.query.filter(
        AuditLog.action == "ACCESS_DENIED", AuditLog.created_at >= since_7d
    ).count()
    recent_unauthorized = (
        AuditLog.query.filter(AuditLog.action == "ACCESS_DENIED")
        .order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
        .limit(6)
        .all()
    )

    integrity_failures_24h = AuditLog.query.filter(
        AuditLog.action == "EVIDENCE_INTEGRITY_FAILURE",
        AuditLog.created_at >= since_24h,
    ).count()
    integrity_failures_7d = AuditLog.query.filter(
        AuditLog.action == "EVIDENCE_INTEGRITY_FAILURE",
        AuditLog.created_at >= since_7d,
    ).count()
    recent_integrity_failures = (
        AuditLog.query.filter(AuditLog.action == "EVIDENCE_INTEGRITY_FAILURE")
        .order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
        .limit(6)
        .all()
    )

    report_exports_24h = AuditLog.query.filter(
        AuditLog.action == "REPORT_EXPORTED", AuditLog.created_at >= since_24h
    ).count()
    report_exports_7d = AuditLog.query.filter(
        AuditLog.action == "REPORT_EXPORTED", AuditLog.created_at >= since_7d
    ).count()
    recent_report_exports = (
        AuditLog.query.filter(AuditLog.action == "REPORT_EXPORTED")
        .order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
        .limit(6)
        .all()
    )

    return {
        "now_utc": now,
        "locked_accounts": locked_accounts,
        "locked_accounts_count": len(locked_accounts),
        "total_audit_events": total_audit_events,
        "audit_events_24h": audit_events_24h,
        "audit_events_7d": audit_events_7d,
        "failed_logins_24h": failed_logins_24h,
        "failed_logins_7d": failed_logins_7d,
        "successful_logins_24h": successful_logins_24h,
        "successful_logins_7d": successful_logins_7d,
        "unauthorized_24h": unauthorized_24h,
        "unauthorized_7d": unauthorized_7d,
        "integrity_failures_24h": integrity_failures_24h,
        "integrity_failures_7d": integrity_failures_7d,
        "report_exports_24h": report_exports_24h,
        "report_exports_7d": report_exports_7d,
        "recent_account_changes": recent_account_changes,
        "recent_unauthorized": recent_unauthorized,
        "recent_integrity_failures": recent_integrity_failures,
        "recent_report_exports": recent_report_exports,
    }
