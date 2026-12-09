"""Role-segregated dashboards blueprint."""

from flask import Blueprint

dashboards_bp = Blueprint("dashboards", __name__)

from app.blueprints.dashboards import routes  # noqa: E402, F401
