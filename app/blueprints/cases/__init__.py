"""Cases blueprint."""

from flask import Blueprint

cases_bp = Blueprint("cases", __name__, url_prefix="/cases")

from app.blueprints.cases import routes  # noqa: E402, F401
