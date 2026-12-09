"""Role-protected dashboard entry routes."""

from flask import jsonify, redirect, render_template, url_for
from flask_login import current_user
from sqlalchemy import text

from app.blueprints.dashboards import dashboards_bp
from app.extensions import db
from app.models.user import (
    ROLE_ADMIN,
    ROLE_EVIDENCE_STAFF,
    ROLE_INVESTIGATOR,
    ROLE_LABELS,
    ROLE_POLICE_STAFF,
)
from app.security.decorators import roles_required
from app.services.case_service import get_case_dashboard_metrics
from app.services.custody_service import get_custody_dashboard_metrics
from app.services.evidence_service import get_evidence_dashboard_metrics
from app.services.user_service import (
    get_admin_dashboard_summary,
    get_personal_recent_activity,
)


@dashboards_bp.route("/")
def index():
    """Redirect authenticated users to their role dashboard, or to login."""
    if current_user.is_authenticated:
        return redirect(url_for(current_user.dashboard_endpoint))
    return redirect(url_for("auth.login"))


@dashboards_bp.route("/health", methods=["GET"])
def health():
    """Lightweight health check endpoint for Render platform readiness probes."""
    try:
        db.session.execute(text("SELECT 1;"))
        return jsonify({"status": "ok"}), 200
    except Exception:
        db.session.rollback()
        return jsonify({"status": "unavailable"}), 503


@dashboards_bp.route("/admin/dashboard")
@roles_required(ROLE_ADMIN)
def admin_dashboard():
    """System Administrator dashboard with live user, case, suspect, evidence, custody, and audit summaries."""
    summary = get_admin_dashboard_summary()
    case_metrics = get_case_dashboard_metrics(current_user)
    evidence_metrics = get_evidence_dashboard_metrics(current_user)
    custody_metrics = get_custody_dashboard_metrics(current_user)
    return render_template(
        "dashboards/admin_dashboard.html",
        summary=summary,
        case_metrics=case_metrics,
        evidence_metrics=evidence_metrics,
        custody_metrics=custody_metrics,
        role_labels=ROLE_LABELS,
    )


@dashboards_bp.route("/police/dashboard")
@roles_required(ROLE_POLICE_STAFF)
def police_dashboard():
    """Police Station Staff operational dashboard."""
    recent_activity = get_personal_recent_activity(current_user.id)
    case_metrics = get_case_dashboard_metrics(current_user)
    evidence_metrics = get_evidence_dashboard_metrics(current_user)
    return render_template(
        "dashboards/police_dashboard.html",
        recent_activity=recent_activity,
        case_metrics=case_metrics,
        evidence_metrics=evidence_metrics,
    )


@dashboards_bp.route("/evidence-room/dashboard")
@roles_required(ROLE_EVIDENCE_STAFF)
def evidence_room_dashboard():
    """Evidence Room Staff operational dashboard."""
    recent_activity = get_personal_recent_activity(current_user.id)
    case_metrics = get_case_dashboard_metrics(current_user)
    evidence_metrics = get_evidence_dashboard_metrics(current_user)
    custody_metrics = get_custody_dashboard_metrics(current_user)
    return render_template(
        "dashboards/evidence_room_dashboard.html",
        recent_activity=recent_activity,
        case_metrics=case_metrics,
        evidence_metrics=evidence_metrics,
        custody_metrics=custody_metrics,
    )


@dashboards_bp.route("/investigation/dashboard")
@roles_required(ROLE_INVESTIGATOR)
def investigation_dashboard():
    """Investigation Staff operational dashboard."""
    recent_activity = get_personal_recent_activity(current_user.id)
    case_metrics = get_case_dashboard_metrics(current_user)
    evidence_metrics = get_evidence_dashboard_metrics(current_user)
    custody_metrics = get_custody_dashboard_metrics(current_user)
    return render_template(
        "dashboards/investigation_dashboard.html",
        recent_activity=recent_activity,
        case_metrics=case_metrics,
        evidence_metrics=evidence_metrics,
        custody_metrics=custody_metrics,
    )
