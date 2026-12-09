"""Production WSGI entry point using Waitress (disabled debug, localhost default)."""

import os
from pathlib import Path
import sys

from dotenv import load_dotenv
from waitress import serve


PROJECT_ROOT = Path(__file__).resolve().parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))


def _load_env_file() -> None:
    env_path = PROJECT_ROOT / ".env"
    if env_path.is_file():
        load_dotenv(env_path, override=False)


def create_wsgi_app():
    """Build a hardened non-debug Flask WSGI application for Waitress."""
    _load_env_file()
    os.environ.setdefault("FLASK_ENV", "production")

    from app import create_app

    env_name = (os.environ.get("FLASK_ENV") or "production").strip().lower()
    if env_name == "testing":
        env_name = "production"

    overrides = {}
    if os.environ.get("SECRET_KEY"):
        overrides["SECRET_KEY"] = os.environ["SECRET_KEY"]
    if os.environ.get("DATABASE_URL"):
        overrides["SQLALCHEMY_DATABASE_URI"] = os.environ["DATABASE_URL"]
    if os.environ.get("EVIDENCE_STORAGE_DIR"):
        overrides["EVIDENCE_STORAGE_DIR"] = os.environ["EVIDENCE_STORAGE_DIR"]

    application = create_app(env_name, test_config=overrides or None)
    application.debug = False
    application.config["DEBUG"] = False
    return application


def _parse_server_settings() -> tuple[str, int, int]:
    host = (os.environ.get("HOST") or "127.0.0.1").strip() or "127.0.0.1"
    try:
        port = int((os.environ.get("PORT") or "8000").strip())
        threads = int((os.environ.get("WAITRESS_THREADS") or "4").strip())
    except ValueError as exc:
        raise RuntimeError("PORT and WAITRESS_THREADS must be valid integers.") from exc

    if not (1 <= port <= 65535):
        raise RuntimeError("PORT must be between 1 and 65535.")
    if threads < 1:
        raise RuntimeError("WAITRESS_THREADS must be >= 1.")
    return host, port, threads


def main() -> int:
    """Validate configuration and start the Waitress WSGI server."""
    _load_env_file()
    try:
        application = create_wsgi_app()
        host, port, threads = _parse_server_settings()
    except RuntimeError as exc:
        print(f"Startup configuration error: {exc}", file=sys.stderr)
        return 1
    except Exception:
        print(
            "Startup error: unable to initialize the application. "
            "Check .env, database path, and file permissions.",
            file=sys.stderr,
        )
        return 1

    print("============================================================")
    print(" Digital Crime Evidence Protection Locker (Waitress WSGI)")
    print(f" Environment : {os.environ.get('FLASK_ENV', 'production')}")
    print(f" Debug Mode  : {application.debug}")
    print(f" Listening   : http://{host}:{port}")
    print(f" Storage Dir : {application.config['EVIDENCE_STORAGE_DIR']}")
    print(" Press Ctrl+C to stop the server.")
    print("============================================================")

    serve(application, host=host, port=port, threads=threads)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
