"""System Administrator user management routes."""

from flask import flash, redirect, render_template, request, url_for
from flask_login import current_user

from app.blueprints.admin import admin_bp
from app.blueprints.admin.forms import CreateUserForm, EditUserForm, ResetPasswordForm
from app.models import utc_now
from app.models.user import ROLE_ADMIN, ROLE_LABELS, VALID_ROLES
from app.security.decorators import roles_required
from app.services.user_service import (
    create_user,
    get_user_or_404,
    list_users,
    reset_user_password,
    toggle_user_active,
    unlock_user_account,
    update_user,
)


@admin_bp.route("/users", methods=["GET"])
@roles_required(ROLE_ADMIN)
def users_list():
    """List and filter system user accounts."""
    search = request.args.get("q", "").strip()
    role = request.args.get("role", "").strip()
    status = request.args.get("status", "").strip()

    users = list_users(search=search, role=role, status=status)
    return render_template(
        "admin/users_list.html",
        users=users,
        search=search,
        selected_role=role,
        selected_status=status,
        valid_roles=VALID_ROLES,
        role_labels=ROLE_LABELS,
        now_utc=utc_now(),
    )


@admin_bp.route("/users/create", methods=["GET", "POST"])
@roles_required(ROLE_ADMIN)
def users_create():
    """Create a new staff user account."""
    form = CreateUserForm()
    if form.validate_on_submit():
        result = create_user(
            username=form.username.data,
            email=form.email.data,
            full_name=form.full_name.data,
            badge_or_staff_id=form.badge_or_staff_id.data,
            role=form.role.data,
            password=form.password.data,
            is_active=form.is_active.data,
            actor=current_user,
        )
        if result.success:
            flash(result.message, "success")
            return redirect(url_for("admin.users_list"))
        for err in result.errors:
            flash(err, "danger")

    return render_template("admin/user_create.html", form=form)


@admin_bp.route("/users/<int:user_id>/edit", methods=["GET", "POST"])
@roles_required(ROLE_ADMIN)
def users_edit(user_id: int):
    """Edit an existing user's profile, role, and active state."""
    target = get_user_or_404(user_id)
    form = EditUserForm(obj=target)
    if form.validate_on_submit():
        result = update_user(
            target_user=target,
            email=form.email.data,
            full_name=form.full_name.data,
            badge_or_staff_id=form.badge_or_staff_id.data,
            role=form.role.data,
            is_active=form.is_active.data,
            actor=current_user,
        )
        if result.success:
            flash(result.message, "success")
            return redirect(url_for("admin.users_list"))
        for err in result.errors:
            flash(err, "danger")

    return render_template(
        "admin/user_edit.html",
        form=form,
        target_user=target,
        now_utc=utc_now(),
    )


@admin_bp.route("/users/<int:user_id>/toggle-active", methods=["POST"])
@roles_required(ROLE_ADMIN)
def users_toggle_active(user_id: int):
    """Activate or deactivate a user account."""
    target = get_user_or_404(user_id)
    result = toggle_user_active(target_user=target, actor=current_user)
    flash(result.message, "success" if result.success else "danger")
    return redirect(url_for("admin.users_list"))


@admin_bp.route("/users/<int:user_id>/unlock", methods=["POST"])
@roles_required(ROLE_ADMIN)
def users_unlock(user_id: int):
    """Unlock a temporarily locked account and reset its failure counter."""
    target = get_user_or_404(user_id)
    result = unlock_user_account(target_user=target, actor=current_user)
    flash(result.message, "success" if result.success else "danger")
    return redirect(url_for("admin.users_list"))


@admin_bp.route("/users/<int:user_id>/reset-password", methods=["GET", "POST"])
@roles_required(ROLE_ADMIN)
def users_reset_password(user_id: int):
    """Allow System Administrator to reset a user's password."""
    target = get_user_or_404(user_id)
    form = ResetPasswordForm()
    if form.validate_on_submit():
        result = reset_user_password(
            target_user=target,
            new_password=form.new_password.data,
            actor=current_user,
        )
        if result.success:
            flash(result.message, "success")
            return redirect(url_for("admin.users_list"))
        for err in result.errors:
            flash(err, "danger")

    return render_template(
        "admin/user_reset_password.html",
        form=form,
        target_user=target,
    )
