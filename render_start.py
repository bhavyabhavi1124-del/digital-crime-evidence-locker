"""Render Free deployment entrypoint for the isolated judge demonstration server.

Reads PORT from the environment, binds Waitress to 0.0.0.0 with DEBUG=False,
requires SECRET_KEY, idempotently initializes & seeds an isolated demo database
and evidence locker, verifies evidence SHA-256 digests and custody hash chains,
and serves a single hardened production WSGI instance.
"""

from __future__ import annotations

import os
from pathlib import Path
import sys

from waitress import serve
from werkzeug.middleware.proxy_fix import ProxyFix


PROJECT_ROOT = Path(__file__).resolve().parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

DEFAULT_RENDER_DEMO_DB = PROJECT_ROOT / "instance" / "render_demo_locker.db"
DEFAULT_RENDER_DEMO_STORAGE = PROJECT_ROOT / "instance" / "render_demo_evidence_locker"


def _resolve_path(raw: str | None, default_path: Path) -> Path:
    value = (raw or "").strip()
    if not value:
        return default_path.resolve()
    p = Path(value)
    if not p.is_absolute():
        p = PROJECT_ROOT / p
    return p.resolve()


def _parse_port() -> int:
    raw_port = (os.environ.get("PORT") or "10000").strip()
    try:
        port = int(raw_port)
    except ValueError as exc:
        raise RuntimeError("PORT environment variable must be a valid integer.") from exc
    if not (1 <= port <= 65535):
        raise RuntimeError("PORT environment variable must be between 1 and 65535.")
    return port


def _parse_threads() -> int:
    raw = (os.environ.get("WAITRESS_THREADS") or "4").strip()
    try:
        threads = int(raw)
    except ValueError as exc:
        raise RuntimeError("WAITRESS_THREADS must be a valid integer.") from exc
    if threads < 1:
        raise RuntimeError("WAITRESS_THREADS must be >= 1.")
    return threads


def prepare_render_demo_app():
    """Validate configuration, initialize isolated demo data, and build WSGI app."""
    secret_key = (os.environ.get("SECRET_KEY") or "").strip()
    if not secret_key:
        raise RuntimeError(
            "SECRET_KEY environment variable is required for Render deployment."
        )

    demo_db_path = _resolve_path(
        os.environ.get("DEMO_DATABASE_PATH"), DEFAULT_RENDER_DEMO_DB
    )
    demo_storage_dir = _resolve_path(
        os.environ.get("DEMO_EVIDENCE_STORAGE_DIR"), DEFAULT_RENDER_DEMO_STORAGE
    )
    demo_db_uri = f"sqlite:///{demo_db_path.as_posix()}"

    from scripts.seed_demo_data import _assert_safe_demo_targets, seed_demo_environment

    _assert_safe_demo_targets(demo_db_uri, demo_storage_dir)

    admin_pw = (os.environ.get("DEMO_ADMIN_PASSWORD") or "").strip() or None
    staff_pw = (os.environ.get("DEMO_STAFF_PASSWORD") or "").strip() or None

    summary = seed_demo_environment(
        db_path=demo_db_path,
        storage_dir=demo_storage_dir,
        admin_password=admin_pw,
        staff_password=staff_pw,
        verify_evidence_files=True,
        load_env=False,
    )

    from app import create_app

    os.environ["FLASK_ENV"] = "production"
    os.environ["DATABASE_URL"] = demo_db_uri
    os.environ["EVIDENCE_STORAGE_DIR"] = str(demo_storage_dir)

    secure_cookie_raw = os.environ.get("SESSION_COOKIE_SECURE")
    secure_cookie = (
        True
        if secure_cookie_raw is None
        else secure_cookie_raw.strip().lower() in {"1", "true", "yes", "on"}
    )
    smtp_enabled_raw = os.environ.get("SMTP_ENABLED")
    smtp_enabled = (
        False
        if smtp_enabled_raw is None
        else smtp_enabled_raw.strip().lower() in {"1", "true", "yes", "on"}
    )

    application = create_app(
        "production",
        test_config={
            "SECRET_KEY": secret_key,
            "SQLALCHEMY_DATABASE_URI": demo_db_uri,
            "EVIDENCE_STORAGE_DIR": str(demo_storage_dir),
            "DEBUG": False,
            "TESTING": False,
            "WTF_CSRF_ENABLED": True,
            "SESSION_COOKIE_SECURE": secure_cookie,
            "SMTP_ENABLED": smtp_enabled,
        },
    )
    application.debug = False
    application.config["DEBUG"] = False

    trust_proxy_raw = os.environ.get("TRUST_PROXY_HEADERS")
    trust_proxy = (
        True
        if trust_proxy_raw is None
        else trust_proxy_raw.strip().lower() in {"1", "true", "yes", "on"}
    )
    if trust_proxy:
        application.wsgi_app = ProxyFix(  # type: ignore[assignment]
            application.wsgi_app, x_for=1, x_proto=1, x_host=1
        )

    return application, summary


def main() -> int:
    """Initialize isolated demo environment cleanly and start Waitress on 0.0.0.0:$PORT."""
    try:
        application, summary = prepare_render_demo_app()
        port = _parse_port()
        threads = _parse_threads()
    except RuntimeError as exc:
        print(f"Render startup configuration error: {exc}", file=sys.stderr)
        return 1
    except Exception:
        print(
            "Render startup failure: unable to initialize isolated demo application.",
            file=sys.stderr,
        )
        return 1

    print("============================================================")
    print(" Digital Crime Evidence Protection Locker - Render Demo Mode")
    print(" Environment : production (DEBUG=False)")
    print(f" Bind        : 0.0.0.0:{port} (threads={threads})")
    print(f" Demo DB     : {summary.database_path}")
    print(f" Evidence    : {summary.evidence_files_verified} files SHA-256 verified")
    print(f" Custody     : {summary.custody_chains_verified} chains hash-verified")
    print(" Notice      : Ephemeral filesystem; demo edits reset on restart.")
    print("============================================================")

    serve(application, host="0.0.0.0", port=port, threads=threads)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
