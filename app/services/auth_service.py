"""Authentication, failed-login lockout, and password management service."""

from dataclasses import dataclass
from datetime import timedelta

from flask import current_app, has_request_context, request
from werkzeug.security import check_password_hash, generate_password_hash

from app.extensions import db
from app.models import utc_now
from app.models.user import LoginAttempt, User
from app.security.validators import validate_password_strength
from app.services.audit_service import record_audit
from app.services.email_service import send_lockout_alert


# Dummy hash used when username does not exist to keep verification timing consistent.
_DUMMY_HASH = generate_password_hash("dummy-timing-guard-password")


@dataclass(frozen=True)
class AuthResult:
    success: bool
    user: User | None
    message: str
    locked: bool = False


def _client_info() -> tuple[str | None, str | None]:
    if not has_request_context():
        return None, None
    ip_address = request.remote_addr
    user_agent = (request.headers.get("User-Agent") or "")[:255] or None
    return ip_address, user_agent


def authenticate_user(username: str, raw_password: str) -> AuthResult:
    """Validate credentials, track attempts, enforce 3-strike lockout, and audit."""
    clean_username = (username or "").strip()
    now = utc_now()
    ip_address, user_agent = _client_info()

    user = User.query.filter_by(username=clean_username).first()
    if user is None:
        check_password_hash(_DUMMY_HASH, raw_password or "")
        db.session.add(
            LoginAttempt(
                user_id=None,
                username_attempted=clean_username,
                ip_address=ip_address,
                user_agent=user_agent,
                success=False,
                failure_reason="USER_NOT_FOUND",
            )
        )
        record_audit(
            action="LOGIN_FAILED",
            outcome="FAILURE",
            username_snapshot=clean_username,
            target_type="USER",
            target_id=clean_username,
            details="Login failed: unknown username.",
        )
        db.session.commit()
        return AuthResult(False, None, "Invalid username or password.")

    if not user.is_active:
        db.session.add(
            LoginAttempt(
                user_id=user.id,
                username_attempted=clean_username,
                ip_address=ip_address,
                user_agent=user_agent,
                success=False,
                failure_reason="ACCOUNT_INACTIVE",
            )
        )
        record_audit(
            action="LOGIN_FAILED",
            outcome="DENIED",
            user=user,
            target_type="USER",
            target_id=str(user.id),
            details="Login denied: account is deactivated.",
        )
        db.session.commit()
        return AuthResult(
            False,
            None,
            "This account is deactivated. Please contact a System Administrator.",
        )

    if user.is_locked(now):
        db.session.add(
            LoginAttempt(
                user_id=user.id,
                username_attempted=clean_username,
                ip_address=ip_address,
                user_agent=user_agent,
                success=False,
                failure_reason="ACCOUNT_LOCKED",
                triggered_lockout=False,
                alert_sent=False,
            )
        )
        record_audit(
            action="LOGIN_BLOCKED_LOCKED",
            outcome="DENIED",
            user=user,
            target_type="USER",
            target_id=str(user.id),
            details=f"Login blocked: account locked until {user.locked_until.isoformat()}Z.",
        )
        db.session.commit()
        return AuthResult(
            False,
            None,
            "Account is temporarily locked due to repeated failed login attempts. "
            "Please wait or contact a System Administrator.",
            locked=True,
        )

    # Clear expired lockout counters before evaluating this new attempt.
    if user.locked_until is not None and user.locked_until <= now:
        user.failed_login_count = 0
        user.locked_until = None
        user.lockout_alert_sent = False

    if not user.check_password(raw_password or ""):
        max_attempts = int(current_app.config.get("MAX_FAILED_LOGIN_ATTEMPTS", 3))
        lockout_minutes = int(current_app.config.get("ACCOUNT_LOCKOUT_MINUTES", 15))

        user.failed_login_count += 1
        triggered_lockout = False
        alert_sent = False
        alert_note = ""

        if user.failed_login_count >= max_attempts:
            triggered_lockout = True
            user.locked_until = now + timedelta(minutes=lockout_minutes)
            if not user.lockout_alert_sent:
                alert_sent, alert_note = send_lockout_alert(
                    username=user.username,
                    user_email=user.email,
                    attempt_count=user.failed_login_count,
                    lockout_minutes=lockout_minutes,
                    ip_address=ip_address,
                )
                user.lockout_alert_sent = True

        db.session.add(
            LoginAttempt(
                user_id=user.id,
                username_attempted=clean_username,
                ip_address=ip_address,
                user_agent=user_agent,
                success=False,
                failure_reason="INVALID_PASSWORD",
                triggered_lockout=triggered_lockout,
                alert_sent=alert_sent,
            )
        )
        record_audit(
            action="ACCOUNT_LOCKED" if triggered_lockout else "LOGIN_FAILED",
            outcome="DENIED" if triggered_lockout else "FAILURE",
            user=user,
            target_type="USER",
            target_id=str(user.id),
            details=(
                f"Account locked for {lockout_minutes}m after {user.failed_login_count} "
                f"consecutive failed attempts. {alert_note}".strip()
                if triggered_lockout
                else f"Invalid password (consecutive failures: {user.failed_login_count})."
            ),
        )
        db.session.commit()

        if triggered_lockout:
            return AuthResult(
                False,
                None,
                f"Account locked for {lockout_minutes} minutes after "
                f"{max_attempts} consecutive failed login attempts.",
                locked=True,
            )
        return AuthResult(False, None, "Invalid username or password.")

    # Successful authentication resets failure counters and lockout state.
    user.failed_login_count = 0
    user.locked_until = None
    user.lockout_alert_sent = False
    user.last_login_at = now

    db.session.add(
        LoginAttempt(
            user_id=user.id,
            username_attempted=clean_username,
            ip_address=ip_address,
            user_agent=user_agent,
            success=True,
        )
    )
    record_audit(
        action="LOGIN_SUCCESS",
        outcome="SUCCESS",
        user=user,
        target_type="USER",
        target_id=str(user.id),
        details="User authenticated successfully.",
    )
    db.session.commit()
    return AuthResult(True, user, "Signed in successfully.")


def record_logout_event(user: User) -> None:
    """Write an audit record for explicit user logout."""
    record_audit(
        action="LOGOUT",
        outcome="SUCCESS",
        user=user,
        target_type="USER",
        target_id=str(user.id),
        details="User logged out.",
        commit=True,
    )


def change_user_password(
    user: User, current_password: str, new_password: str
) -> tuple[bool, list[str]]:
    """Verify current password, enforce strength policy, and update hash."""
    if not user.check_password(current_password or ""):
        record_audit(
            action="PASSWORD_CHANGE_FAILED",
            outcome="FAILURE",
            user=user,
            target_type="USER",
            target_id=str(user.id),
            details="Incorrect current password provided.",
            commit=True,
        )
        return False, ["Current password is incorrect."]

    if current_password == new_password:
        return False, ["New password must be different from the current password."]

    policy_errors = validate_password_strength(new_password)
    if policy_errors:
        return False, policy_errors

    user.set_password(new_password)
    record_audit(
        action="PASSWORD_CHANGED",
        outcome="SUCCESS",
        user=user,
        target_type="USER",
        target_id=str(user.id),
        details="User updated their password.",
    )
    db.session.commit()
    return True, []
