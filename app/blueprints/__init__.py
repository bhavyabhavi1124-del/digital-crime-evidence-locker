"""Blueprint registration."""

from flask import Flask


def register_blueprints(app: Flask) -> None:
    """Register active application blueprints."""
    from app.blueprints.admin import admin_bp
    from app.blueprints.audit import audit_bp
    from app.blueprints.auth import auth_bp
    from app.blueprints.cases import cases_bp
    from app.blueprints.custody import custody_bp
    from app.blueprints.dashboards import dashboards_bp
    from app.blueprints.evidence import evidence_bp
    from app.blueprints.reports import reports_bp
    from app.blueprints.suspects import suspects_bp

    app.register_blueprint(admin_bp)
    app.register_blueprint(audit_bp)
    app.register_blueprint(auth_bp)
    app.register_blueprint(cases_bp)
    app.register_blueprint(custody_bp)
    app.register_blueprint(dashboards_bp)
    app.register_blueprint(evidence_bp)
    app.register_blueprint(reports_bp)
    app.register_blueprint(suspects_bp)
