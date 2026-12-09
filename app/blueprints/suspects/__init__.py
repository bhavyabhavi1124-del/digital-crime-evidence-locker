"""Suspects blueprint."""

from flask import Blueprint

suspects_bp = Blueprint("suspects", __name__)

from app.blueprints.suspects import routes  # noqa: E402, F401
