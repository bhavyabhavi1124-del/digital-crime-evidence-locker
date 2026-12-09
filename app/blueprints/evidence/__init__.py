"""Evidence blueprint."""

from flask import Blueprint

evidence_bp = Blueprint("evidence", __name__, url_prefix="/evidence")

from app.blueprints.evidence import routes  # noqa: E402, F401
