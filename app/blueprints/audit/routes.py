"""Administrator-only routes for Audit Logs, Login Attempts, Security Overview, and SMTP verification."""

from flask import flash, redirect, render_template, request, url_for
from flask_login import current_user
from wtforms.fields.choices import SelectChoice

from app.blueprints.audit import audit_bp
from app.blueprints.audit.forms import AuditFilterForm, LoginAttemptFilterForm
from app.models.user import ROLE_ADMIN
from app.security.decorators import roles_required
from app.services.audit_service import (
    get_distinct_audit_actions,
    get_security_overview_metrics,
    list_audit_logs,
    list_login_attempts,
)
from app.services.email_service import get_smtp_status, send_test_security_alert


@audit_bp.route("/security", methods=["GET"])
@roles_required(ROLE_ADMIN)
def security_overview():
    """System Administrator Security Overview Dashboard."""
    metrics = get_security_overview_metrics()
    smtp_status = get_smtp_status()
    return render_template(
        "audit/security_overview.html",
        metrics=metrics,
        smtp_status=smtp_status,
    )


@audit_bp.route("/logs", methods=["GET"])
@roles_required(ROLE_ADMIN)
def audit_logs():
    """Administrator-only paginated, filterable read-only Audit Log viewer."""
    form = AuditFilterForm(request.args)
    actions = get_distinct_audit_actions()
    form.action.choices = [SelectChoice("", "All Event Types")] + [
        SelectChoice(a, a) for a in actions
    ]
    page = request.args.get("page", 1, type=int)

    date_from = None
    date_to = None
    username = ""
    action = ""
    outcome = ""
    reference = ""

    if form.validate():
        username = (form.username.data or "").strip()
        action = (form.action.data or "").strip()
        outcome = (form.outcome.data or "").strip()
        reference = (form.reference.data or "").strip()
        date_from = form.date_from.data
        date_to = form.date_to.data
        if date_from and date_to and date_from > date_to:
            flash("Invalid date range: start date cannot be later than end date.", "danger")
            date_from = None
            date_to = None
    else:
        for errs in form.errors.values():
            for err in errs:
                flash(err, "warning")

    pagination = list_audit_logs(
        username=username,
        action=action,
        outcome=outcome,
        reference=reference,
        date_from=date_from,
        date_to=date_to,
        page=page,
    )
    return render_template(
        "audit/audit_logs.html",
        form=form,
        pagination=pagination,
        logs=pagination.items,
        selected_username=username,
        selected_action=action,
        selected_outcome=outcome,
        selected_reference=reference,
        selected_date_from=date_from.isoformat() if date_from else "",
        selected_date_to=date_to.isoformat() if date_to else "",
    )


@audit_bp.route("/login-attempts", methods=["GET"])
@roles_required(ROLE_ADMIN)
def login_attempts():
    """Administrator-only paginated Failed Login & Login Attempt viewer."""
    form = LoginAttemptFilterForm(request.args)
    page = request.args.get("page", 1, type=int)

    username = ""
    status = ""
    date_from = None
    date_to = None

    if form.validate():
        username = (form.username.data or "").strip()
        status = (form.status.data or "").strip()
        date_from = form.date_from.data
        date_to = form.date_to.data
        if date_from and date_to and date_from > date_to:
            flash("Invalid date range: start date cannot be later than end date.", "danger")
            date_from = None
            date_to = None
    else:
        for errs in form.errors.values():
            for err in errs:
                flash(err, "warning")

    pagination = list_login_attempts(
        username=username,
        status=status,
        date_from=date_from,
        date_to=date_to,
        page=page,
    )
    metrics = get_security_overview_metrics()
    return render_template(
        "audit/login_attempts.html",
        form=form,
        pagination=pagination,
        attempts=pagination.items,
        locked_accounts=metrics["locked_accounts"],
        selected_username=username,
        selected_status=status,
        selected_date_from=date_from.isoformat() if date_from else "",
        selected_date_to=date_to.isoformat() if date_to else "",
    )


@audit_bp.route("/smtp", methods=["GET"])
@roles_required(ROLE_ADMIN)
def smtp_status():
    """Display non-sensitive SMTP configuration status and test trigger."""
    status = get_smtp_status()
    return render_template("audit/smtp_status.html", smtp_status=status)


@audit_bp.route("/smtp/test", methods=["POST"])
@roles_required(ROLE_ADMIN)
def smtp_test():
    """Trigger a test security alert email to SECURITY_ALERT_RECIPIENT."""
    ok, msg = send_test_security_alert(actor=current_user)
    flash(msg, "success" if ok else "warning")
    return redirect(url_for("audit.smtp_status"))
