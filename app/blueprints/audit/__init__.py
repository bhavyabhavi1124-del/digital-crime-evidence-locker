"""Administrator-only Audit Logs, Login Security, and SMTP Alerts blueprint."""

from flask import Blueprint

audit_bp = Blueprint("audit", __name__, url_prefix="/audit")

from app.blueprints.audit import routes  # noqa: E402, F401
