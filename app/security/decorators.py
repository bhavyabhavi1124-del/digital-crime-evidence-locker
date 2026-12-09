"""Backend role-based and active-account authorization decorators."""

from functools import wraps

from flask import abort, flash, redirect, request, url_for
from flask_login import current_user, logout_user

from app.extensions import login_manager
from app.services.audit_service import record_audit
from app.services.email_service import send_security_alert


def _enforce_active_unlocked_session():
    """Ensure the currently authenticated user is active and not locked."""
    if not current_user.is_authenticated:
        return login_manager.unauthorized()

    if not current_user.is_active:
        record_audit(
            action="INACTIVE_SESSION_TERMINATED",
            outcome="DENIED",
            user=current_user,
            target_type="USER",
            target_id=str(current_user.id),
            details=f"Inactive account attempted access to {request.path}",
            commit=True,
        )
        logout_user()
        flash("Your account has been deactivated. Contact a System Administrator.", "danger")
        return redirect(url_for("auth.login"))

    if current_user.is_locked():
        record_audit(
            action="LOCKED_SESSION_TERMINATED",
            outcome="DENIED",
            user=current_user,
            target_type="USER",
            target_id=str(current_user.id),
            details=f"Locked account attempted access to {request.path}",
            commit=True,
        )
        logout_user()
        flash("Your account is temporarily locked.", "danger")
        return redirect(url_for("auth.login"))

    return None


def active_user_required(view_func):
    """Require an authenticated, active, and unlocked user account."""

    @wraps(view_func)
    def wrapped(*args, **kwargs):
        guard_response = _enforce_active_unlocked_session()
        if guard_response is not None:
            return guard_response
        return view_func(*args, **kwargs)

    return wrapped


def roles_required(*allowed_roles: str):
    """Require an authenticated, active user whose DB role is in allowed_roles."""

    def decorator(view_func):
        @wraps(view_func)
        def wrapped(*args, **kwargs):
            guard_response = _enforce_active_unlocked_session()
            if guard_response is not None:
                return guard_response

            if current_user.role not in allowed_roles:
                record_audit(
                    action="ACCESS_DENIED",
                    outcome="DENIED",
                    user=current_user,
                    target_type="ROUTE",
                    target_id=request.path,
                    details=(
                        f"Role '{current_user.role}' denied access to "
                        f"{request.method} {request.path}; required={allowed_roles}"
                    ),
                    commit=True,
                )
                send_security_alert(
                    event_type="UNAUTHORIZED_ACCESS",
                    target_ref=current_user.username,
                    details=(
                        f"Role '{current_user.role}' denied access to "
                        f"{request.method} {request.path}."
                    ),
                )
                abort(403)

            return view_func(*args, **kwargs)

        return wrapped

    return decorator
