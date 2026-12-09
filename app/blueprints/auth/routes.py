"""Authentication routes: login, POST-only logout, and password change."""

from urllib.parse import urlsplit

from flask import flash, redirect, render_template, request, session, url_for
from flask_login import current_user, login_user, logout_user

from app.blueprints.auth import auth_bp
from app.blueprints.auth.forms import ChangePasswordForm, LoginForm
from app.security.decorators import active_user_required
from app.services.auth_service import (
    authenticate_user,
    change_user_password,
    record_logout_event,
)


def _is_safe_redirect(target: str | None) -> bool:
    if not target:
        return False
    parsed = urlsplit(target)
    return not parsed.scheme and not parsed.netloc and target.startswith("/")


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    """Render login page and authenticate user credentials."""
    if current_user.is_authenticated:
        return redirect(url_for(current_user.dashboard_endpoint))

    form = LoginForm()
    if form.validate_on_submit():
        result = authenticate_user(form.username.data, form.password.data)
        if result.success and result.user is not None:
            next_url = request.args.get("next")
            session.clear()
            login_user(result.user, remember=False)
            session.permanent = True
            flash(result.message, "success")
            if _is_safe_redirect(next_url):
                return redirect(next_url)
            return redirect(url_for(result.user.dashboard_endpoint))

        flash(result.message, "danger")

    return render_template("auth/login.html", form=form)


@auth_bp.route("/logout", methods=["POST"])
def logout():
    """Terminate authenticated session via CSRF-protected POST request."""
    if current_user.is_authenticated:
        record_logout_event(current_user)
        logout_user()
    session.clear()
    flash("You have been signed out.", "info")
    return redirect(url_for("auth.login"))


@auth_bp.route("/change-password", methods=["GET", "POST"])
@active_user_required
def change_password():
    """Allow an authenticated, active user to change their own password."""
    form = ChangePasswordForm()
    if form.validate_on_submit():
        ok, errors = change_user_password(
            current_user,
            form.current_password.data,
            form.new_password.data,
        )
        if ok:
            flash("Your password has been updated successfully.", "success")
            return redirect(url_for(current_user.dashboard_endpoint))
        for err in errors:
            flash(err, "danger")

    return render_template("auth/change_password.html", form=form)
