"""Application configuration classes loaded from environment variables."""

from datetime import timedelta
import os
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent.parent


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    return int(raw.strip())


class BaseConfig:
    """Shared defaults across environments; secrets must come from env vars."""

    SECRET_KEY = os.environ.get("SECRET_KEY")

    SQLALCHEMY_TRACK_MODIFICATIONS = False
    SQLALCHEMY_DATABASE_URI = os.environ.get("DATABASE_URL") or (
        f"sqlite:///{(BASE_DIR / 'instance' / 'locker.db').as_posix()}"
    )

    EVIDENCE_STORAGE_DIR = os.environ.get(
        "EVIDENCE_STORAGE_DIR", str(BASE_DIR / "instance" / "evidence_locker")
    )
    MAX_EVIDENCE_FILE_SIZE_MB = _env_int("MAX_EVIDENCE_FILE_SIZE_MB", 50)
    MAX_CONTENT_LENGTH = _env_int(
        "MAX_CONTENT_LENGTH", MAX_EVIDENCE_FILE_SIZE_MB * 1024 * 1024
    )

    # Session & CSRF
    WTF_CSRF_ENABLED = True
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = _env_bool("SESSION_COOKIE_SECURE", False)
    REMEMBER_COOKIE_HTTPONLY = True
    REMEMBER_COOKIE_SAMESITE = "Lax"
    PERMANENT_SESSION_LIFETIME = timedelta(
        minutes=_env_int("SESSION_LIFETIME_MINUTES", 30)
    )

    # Lockout & security policy
    MAX_FAILED_LOGIN_ATTEMPTS = _env_int("MAX_FAILED_LOGIN_ATTEMPTS", 3)
    ACCOUNT_LOCKOUT_MINUTES = _env_int("ACCOUNT_LOCKOUT_MINUTES", 15)

    # SMTP alerts
    SMTP_ENABLED = _env_bool("SMTP_ENABLED", False)
    SMTP_HOST = os.environ.get("SMTP_HOST", "")
    SMTP_PORT = _env_int("SMTP_PORT", 587)
    SMTP_USE_TLS = _env_bool("SMTP_USE_TLS", True)
    SMTP_USE_SSL = _env_bool("SMTP_USE_SSL", False)
    SMTP_TIMEOUT_SECONDS = _env_int("SMTP_TIMEOUT_SECONDS", 5)
    SMTP_USERNAME = os.environ.get("SMTP_USERNAME", "")
    SMTP_PASSWORD = os.environ.get("SMTP_PASSWORD", "")
    MAIL_DEFAULT_SENDER = (
        os.environ.get("MAIL_DEFAULT_SENDER")
        or os.environ.get("SMTP_FROM_EMAIL", "")
    )
    SMTP_FROM_EMAIL = MAIL_DEFAULT_SENDER
    SECURITY_ALERT_RECIPIENT = os.environ.get("SECURITY_ALERT_RECIPIENT", "")
    SECURITY_ALERT_THROTTLE_SECONDS = _env_int("SECURITY_ALERT_THROTTLE_SECONDS", 300)


class DevelopmentConfig(BaseConfig):
    """Local development configuration."""

    DEBUG = True


class TestingConfig(BaseConfig):
    """Isolated automated testing configuration."""

    TESTING = True
    DEBUG = False
    SQLALCHEMY_DATABASE_URI = "sqlite:///:memory:"
    SMTP_ENABLED = False
    SESSION_COOKIE_SECURE = False


class ProductionConfig(BaseConfig):
    """Hardened production configuration."""

    DEBUG = False
    SESSION_COOKIE_SECURE = _env_bool("SESSION_COOKIE_SECURE", True)
    TRUST_PROXY_HEADERS = _env_bool("TRUST_PROXY_HEADERS", False)


CONFIG_MAP = {
    "development": DevelopmentConfig,
    "testing": TestingConfig,
    "production": ProductionConfig,
}
