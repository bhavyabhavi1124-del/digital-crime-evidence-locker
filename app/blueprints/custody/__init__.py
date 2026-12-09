"""Chain-of-Custody blueprint."""

from flask import Blueprint

custody_bp = Blueprint("custody", __name__, url_prefix="/custody")

from app.blueprints.custody import routes  # noqa: E402, F401
