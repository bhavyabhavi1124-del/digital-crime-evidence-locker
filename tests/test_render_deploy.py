"""Tests for Render Free demo deployment entrypoint, config, /health, and isolation."""

import hashlib
import os
from pathlib import Path
import subprocess
import sys

import pytest
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.test import Client as WsgiClient

from app.extensions import db
from app.models.case import Case, Suspect
from app.models.custody import ChainOfCustody
from app.models.evidence import Evidence
from app.models.user import User
import render_start
from scripts.seed_demo_data import PROD_DEV_DB


PROJECT_ROOT = Path(__file__).resolve().parent.parent


def test_render_port_parsing_and_missing_secret_key(monkeypatch, tmp_path):
    """Render entrypoint reads PORT, validates bounds, and rejects missing SECRET_KEY safely."""
    monkeypatch.delenv("PORT", raising=False)
    assert render_start._parse_port() == 10000

    monkeypatch.setenv("PORT", "8765")
    assert render_start._parse_port() == 8765

    for bad_port in ("not_a_number", "0", "65536"):
        monkeypatch.setenv("PORT", bad_port)
        with pytest.raises(RuntimeError, match="PORT"):
            render_start._parse_port()

    # Missing SECRET_KEY fails cleanly in subprocess without Traceback
    env = os.environ.copy()
    env["PORT"] = "10000"
    env["SECRET_KEY"] = ""
    env["DEMO_DATABASE_PATH"] = str(tmp_path / "missing_secret.db")
    env["DEMO_EVIDENCE_STORAGE_DIR"] = str(tmp_path / "missing_secret_locker")
    res = subprocess.run(
        [sys.executable, "render_start.py"],
        cwd=str(PROJECT_ROOT),
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=15,
    )
    assert res.returncode == 1
    assert "SECRET_KEY" in res.stderr
    assert "Traceback" not in res.stderr


def test_render_blocks_primary_dev_database(monkeypatch, tmp_path):
    """Render startup refuses to run if pointed at instance/locker.db."""
    monkeypatch.setenv("SECRET_KEY", "render-test-secret-0123456789abcdef")
    monkeypatch.setenv("DEMO_DATABASE_PATH", str(PROD_DEV_DB))
    monkeypatch.setenv("DEMO_EVIDENCE_STORAGE_DIR", str(tmp_path / "safe_locker"))

    with pytest.raises(RuntimeError, match="Safety block"):
        render_start.prepare_render_demo_app()


def test_render_startup_binds_zero_quad_seeds_idempotently_and_serves_health(
    monkeypatch, tmp_path
):
    """render_start prepares production DEBUG=False app, verifies SHA-256 & chains, and binds 0.0.0.0."""
    prod_hash_before = (
        hashlib.sha256(PROD_DEV_DB.read_bytes()).hexdigest()
        if PROD_DEV_DB.is_file()
        else None
    )

    demo_db = tmp_path / "render_demo.db"
    demo_locker = tmp_path / "render_locker"
    monkeypatch.setenv("SECRET_KEY", "render-deploy-test-key-0123456789abcdef")
    monkeypatch.setenv("PORT", "9876")
    monkeypatch.setenv("DEMO_DATABASE_PATH", str(demo_db))
    monkeypatch.setenv("DEMO_EVIDENCE_STORAGE_DIR", str(demo_locker))
    monkeypatch.setenv("DEMO_ADMIN_PASSWORD", "RenderAdm!2026Strong")
    monkeypatch.setenv("DEMO_STAFF_PASSWORD", "RenderStf!2026Strong")
    monkeypatch.delenv("SMTP_ENABLED", raising=False)
    monkeypatch.delenv("SESSION_COOKIE_SECURE", raising=False)

    captured_serve: dict = {}

    def _fake_serve(app_obj, *, host, port, threads):
        captured_serve["app"] = app_obj
        captured_serve["host"] = host
        captured_serve["port"] = port
        captured_serve["threads"] = threads

    monkeypatch.setattr(render_start, "serve", _fake_serve)

    # First startup
    assert render_start.main() == 0
    assert captured_serve["host"] == "0.0.0.0"
    assert captured_serve["port"] == 9876

    app1 = captured_serve["app"]
    assert app1.debug is False
    assert app1.config["DEBUG"] is False
    assert app1.config["WTF_CSRF_ENABLED"] is True
    assert app1.config["SESSION_COOKIE_SECURE"] is True
    assert app1.config["SMTP_ENABLED"] is False
    assert isinstance(app1.wsgi_app, ProxyFix)

    # Probe /health and /auth/login through WSGI
    wsgi_client = WsgiClient(app1)
    health_resp = wsgi_client.get("/health")
    assert health_resp.status_code == 200
    assert b'"status"' in health_resp.data
    assert b"ok" in health_resp.data

    login_resp = wsgi_client.get(
        "/auth/login", headers={"X-Forwarded-Proto": "https"}
    )
    assert login_resp.status_code == 200
    assert b"Sign In" in login_resp.data or b"Evidence Protection Locker" in login_resp.data

    with app1.app_context():
        assert User.query.count() == 6
        assert Case.query.count() == 8
        assert Suspect.query.count() == 12
        assert Evidence.query.count() == 20
        assert ChainOfCustody.query.count() == 99
        db.session.remove()
        db.engine.dispose()

    # Second startup on same DB is idempotent (no duplicate records)
    app2, summary2 = render_start.prepare_render_demo_app()
    assert summary2.users_created == 0
    assert summary2.cases_created == 0
    assert summary2.suspects_created == 0
    assert summary2.evidence_created == 0
    assert summary2.custody_events_created == 0
    assert summary2.evidence_files_verified == 20
    assert summary2.custody_chains_verified == 20
    with app2.app_context():
        db.session.remove()
        db.engine.dispose()

    if prod_hash_before is not None:
        assert hashlib.sha256(PROD_DEV_DB.read_bytes()).hexdigest() == prod_hash_before


def test_render_yaml_and_no_committed_secrets():
    """Verify render.yaml settings and ensure no demo secrets are hardcoded."""
    render_yaml = (PROJECT_ROOT / "render.yaml").read_text(encoding="utf-8")
    assert "plan: free" in render_yaml
    assert "pip install -r requirements.txt" in render_yaml
    assert "python render_start.py" in render_yaml
    assert "healthCheckPath: /health" in render_yaml
    assert "generateValue: true" in render_yaml
    assert "sync: false" in render_yaml

    render_py = (PROJECT_ROOT / "render_start.py").read_text(encoding="utf-8")
    assert "RenderAdm!" not in render_py
    assert "RenderStf!" not in render_py
