"""User lifecycle management and dashboard metrics service."""

from dataclasses import dataclass

from sqlalchemy import func, or_

from app.extensions import db
from app.models import utc_now
from app.models.audit import AuditLog
from app.models.user import ROLE_ADMIN, VALID_ROLES, LoginAttempt, User
from app.security.validators import validate_password_strength
from app.services.audit_service import record_audit
from app.services.email_service import send_security_alert


@dataclass(frozen=True)
class ServiceResult:
    success: bool
    message: str
    errors: tuple[str, ...] = ()
    user: User | None = None


def list_users(
    *,
    search: str | None = None,
    role: str | None = None,
    status: str | None = None,
) -> list[User]:
    """Return users filtered by optional search term, role, or account status."""
    query = User.query

    clean_search = (search or "").strip()
    if clean_search:
        pattern = f"%{clean_search}%"
        query = query.filter(
            or_(
                User.username.ilike(pattern),
                User.full_name.ilike(pattern),
                User.email.ilike(pattern),
                User.badge_or_staff_id.ilike(pattern),
            )
        )

    if role and role in VALID_ROLES:
        query = query.filter(User.role == role)

    now = utc_now()
    if status == "active":
        query = query.filter(User.is_active.is_(True))
    elif status == "inactive":
        query = query.filter(User.is_active.is_(False))
    elif status == "locked":
        query = query.filter(User.locked_until.is_not(None), User.locked_until > now)

    return query.order_by(User.created_at.desc(), User.id.desc()).all()


def get_user_or_404(user_id: int) -> User:
    """Fetch a user by primary key or abort with 404."""
    return db.get_or_404(User, user_id)


def create_user(
    *,
    username: str,
    email: str,
    full_name: str,
    badge_or_staff_id: str,
    role: str,
    password: str,
    is_active: bool,
    actor: User,
) -> ServiceResult:
    """Validate and create a new staff user with hashed password and audit log."""
    clean_username = (username or "").strip()
    clean_email = (email or "").strip().lower()
    clean_full_name = (full_name or "").strip()
    clean_badge = (badge_or_staff_id or "").strip()

    if role not in VALID_ROLES:
        return ServiceResult(False, "Invalid role selected.", ("Invalid role selected.",))

    pw_errors = validate_password_strength(password)
    if pw_errors:
        return ServiceResult(False, pw_errors[0], tuple(pw_errors))

    dup_errors: list[str] = []
    if User.query.filter(func.lower(User.username) == clean_username.lower()).first():
        dup_errors.append("Username is already in use.")
    if User.query.filter(func.lower(User.email) == clean_email).first():
        dup_errors.append("Email address is already in use.")
    if User.query.filter(
        func.lower(User.badge_or_staff_id) == clean_badge.lower()
    ).first():
        dup_errors.append("Badge / Staff ID is already in use.")

    if dup_errors:
        return ServiceResult(False, dup_errors[0], tuple(dup_errors))

    user = User(
        username=clean_username,
        email=clean_email,
        full_name=clean_full_name,
        badge_or_staff_id=clean_badge,
        role=role,
        is_active=bool(is_active),
        created_by_id=actor.id,
    )
    user.set_password(password)
    db.session.add(user)
    db.session.flush()

    record_audit(
        action="USER_CREATED",
        outcome="SUCCESS",
        user=actor,
        target_type="USER",
        target_id=str(user.id),
        details=(
            f"Created user '{user.username}' (role={user.role}, "
            f"active={user.is_active}, badge={user.badge_or_staff_id})."
        ),
    )
    db.session.commit()
    send_security_alert(
        event_type="ADMIN_ACCOUNT_CHANGE",
        target_ref=f"USER_CREATED:{user.username}",
        details=f"Admin '{actor.username}' created account '{user.username}' (role={user.role}).",
    )
    return ServiceResult(True, f"User '{user.username}' created successfully.", user=user)


def update_user(
    *,
    target_user: User,
    email: str,
    full_name: str,
    badge_or_staff_id: str,
    role: str,
    is_active: bool,
    actor: User,
) -> ServiceResult:
    """Update user profile, role, and active flag while protecting admin self-lockout."""
    clean_email = (email or "").strip().lower()
    clean_full_name = (full_name or "").strip()
    clean_badge = (badge_or_staff_id or "").strip()

    if role not in VALID_ROLES:
        return ServiceResult(False, "Invalid role selected.", ("Invalid role selected.",))

    if target_user.id == actor.id and role != ROLE_ADMIN:
        msg = "You cannot remove your own System Administrator role."
        return ServiceResult(False, msg, (msg,))

    if target_user.id == actor.id and not is_active:
        msg = "You cannot deactivate your own active administrator account."
        return ServiceResult(False, msg, (msg,))

    dup_errors: list[str] = []
    if User.query.filter(
        func.lower(User.email) == clean_email, User.id != target_user.id
    ).first():
        dup_errors.append("Email address is already assigned to another user.")
    if User.query.filter(
        func.lower(User.badge_or_staff_id) == clean_badge.lower(),
        User.id != target_user.id,
    ).first():
        dup_errors.append("Badge / Staff ID is already assigned to another user.")

    if dup_errors:
        return ServiceResult(False, dup_errors[0], tuple(dup_errors))

    old_role = target_user.role
    old_active = target_user.is_active

    target_user.email = clean_email
    target_user.full_name = clean_full_name
    target_user.badge_or_staff_id = clean_badge
    target_user.role = role
    target_user.is_active = bool(is_active)

    record_audit(
        action="USER_UPDATED",
        outcome="SUCCESS",
        user=actor,
        target_type="USER",
        target_id=str(target_user.id),
        details=(
            f"Updated user '{target_user.username}': role {old_role}->{role}, "
            f"active {old_active}->{target_user.is_active}."
        ),
    )
    db.session.commit()
    if old_role != role or old_active != target_user.is_active:
        send_security_alert(
            event_type="ADMIN_ACCOUNT_CHANGE",
            target_ref=f"USER_UPDATED:{target_user.username}",
            details=(
                f"Admin '{actor.username}' updated '{target_user.username}': "
                f"role {old_role}->{role}, active {old_active}->{target_user.is_active}."
            ),
        )
    return ServiceResult(
        True, f"User '{target_user.username}' updated successfully.", user=target_user
    )


def toggle_user_active(*, target_user: User, actor: User) -> ServiceResult:
    """Activate or deactivate a target user account."""
    if target_user.id == actor.id:
        msg = "You cannot deactivate your own account."
        record_audit(
            action="USER_SELF_DEACTIVATE_BLOCKED",
            outcome="DENIED",
            user=actor,
            target_type="USER",
            target_id=str(target_user.id),
            details=msg,
            commit=True,
        )
        return ServiceResult(False, msg, (msg,))

    target_user.is_active = not target_user.is_active
    action = "USER_ACTIVATED" if target_user.is_active else "USER_DEACTIVATED"
    state_word = "activated" if target_user.is_active else "deactivated"

    record_audit(
        action=action,
        outcome="SUCCESS",
        user=actor,
        target_type="USER",
        target_id=str(target_user.id),
        details=f"Account '{target_user.username}' {state_word}.",
    )
    db.session.commit()
    send_security_alert(
        event_type="ADMIN_ACCOUNT_CHANGE",
        target_ref=f"{action}:{target_user.username}",
        details=f"Admin '{actor.username}' {state_word} account '{target_user.username}'.",
    )
    return ServiceResult(
        True, f"Account '{target_user.username}' has been {state_word}.", user=target_user
    )


def unlock_user_account(*, target_user: User, actor: User) -> ServiceResult:
    """Clear temporary lockout and consecutive failed login counters."""
    target_user.failed_login_count = 0
    target_user.locked_until = None
    target_user.lockout_alert_sent = False

    record_audit(
        action="USER_UNLOCKED",
        outcome="SUCCESS",
        user=actor,
        target_type="USER",
        target_id=str(target_user.id),
        details=f"Cleared lockout and failure counters for '{target_user.username}'.",
    )
    db.session.commit()
    send_security_alert(
        event_type="ADMIN_ACCOUNT_CHANGE",
        target_ref=f"USER_UNLOCKED:{target_user.username}",
        details=f"Admin '{actor.username}' unlocked account '{target_user.username}'.",
    )
    return ServiceResult(
        True,
        f"Account '{target_user.username}' unlocked and failed attempt count reset.",
        user=target_user,
    )


def reset_user_password(
    *, target_user: User, new_password: str, actor: User
) -> ServiceResult:
    """Administrative password reset enforcing password complexity policy."""
    pw_errors = validate_password_strength(new_password)
    if pw_errors:
        return ServiceResult(False, pw_errors[0], tuple(pw_errors))

    target_user.set_password(new_password)
    record_audit(
        action="ADMIN_PASSWORD_RESET",
        outcome="SUCCESS",
        user=actor,
        target_type="USER",
        target_id=str(target_user.id),
        details=f"Administrator reset password for '{target_user.username}'.",
    )
    db.session.commit()
    send_security_alert(
        event_type="ADMIN_ACCOUNT_CHANGE",
        target_ref=f"ADMIN_PASSWORD_RESET:{target_user.username}",
        details=f"Admin '{actor.username}' reset password for '{target_user.username}'.",
    )
    return ServiceResult(
        True,
        f"Password for '{target_user.username}' has been reset.",
        user=target_user,
    )


def get_admin_dashboard_summary() -> dict:
    """Aggregate real user and security metrics for the System Administrator dashboard."""
    now = utc_now()
    total_users = User.query.count()
    active_users = User.query.filter(User.is_active.is_(True)).count()
    inactive_users = total_users - active_users
    locked_users = User.query.filter(
        User.locked_until.is_not(None), User.locked_until > now
    ).count()

    role_counts = {
        role: count
        for role, count in db.session.query(User.role, func.count(User.id))
        .group_by(User.role)
        .all()
    }
    recent_audits = AuditLog.query.order_by(AuditLog.created_at.desc(), AuditLog.id.desc()).limit(8).all()
    recent_failed_attempts = (
        LoginAttempt.query.filter(LoginAttempt.success.is_(False))
        .order_by(LoginAttempt.attempted_at.desc(), LoginAttempt.id.desc())
        .limit(5)
        .all()
    )

    return {
        "total_users": total_users,
        "active_users": active_users,
        "inactive_users": inactive_users,
        "locked_users": locked_users,
        "role_counts": role_counts,
        "recent_audits": recent_audits,
        "recent_failed_attempts": recent_failed_attempts,
    }


def get_personal_recent_activity(user_id: int, limit: int = 6) -> list[AuditLog]:
    """Return recent audit events performed by the given user."""
    return (
        AuditLog.query.filter(AuditLog.user_id == user_id)
        .order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
        .limit(limit)
        .all()
    )
