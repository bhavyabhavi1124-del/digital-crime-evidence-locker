"""Shared Pytest fixtures for Digital Crime Evidence Locker tests."""

import re

import pytest

from app import create_app
from app.extensions import db as _db
from app.models.user import (
    ROLE_ADMIN,
    ROLE_EVIDENCE_STAFF,
    ROLE_INVESTIGATOR,
    ROLE_POLICE_STAFF,
    User,
)


CSRF_INPUT_RE = re.compile(
    r'name=["\']csrf_token["\'][^>]*value=["\']([^"\']+)["\']'
)


def extract_csrf_token(html_bytes: bytes) -> str:
    """Extract the Flask-WTF CSRF token from a rendered HTML response."""
    html = html_bytes.decode("utf-8", errors="replace")
    match = CSRF_INPUT_RE.search(html)
    assert match is not None, "CSRF token input not found in rendered HTML."
    return match.group(1)


@pytest.fixture()
def app(tmp_path):
    """Create a fresh Flask application backed by an isolated temporary SQLite DB."""
    db_file = tmp_path / "test_locker.db"
    evidence_dir = tmp_path / "evidence_locker"
    evidence_dir.mkdir(parents=True, exist_ok=True)

    test_app = create_app(
        "testing",
        test_config={
            "SQLALCHEMY_DATABASE_URI": f"sqlite:///{db_file.as_posix()}",
            "EVIDENCE_STORAGE_DIR": str(evidence_dir),
            "WTF_CSRF_ENABLED": True,
            "MAX_FAILED_LOGIN_ATTEMPTS": 3,
            "ACCOUNT_LOCKOUT_MINUTES": 15,
        },
    )

    with test_app.app_context():
        _db.create_all()

    yield test_app

    with test_app.app_context():
        _db.session.remove()
        _db.drop_all()
        _db.engine.dispose()


@pytest.fixture()
def client(app):
    """Flask test client."""
    return app.test_client()


@pytest.fixture()
def create_user(app):
    """Factory fixture to insert test users with hashed passwords."""

    def _create(
        *,
        username: str,
        role: str,
        password: str = "StrongPass!2026",
        email: str | None = None,
        full_name: str | None = None,
        badge_or_staff_id: str | None = None,
        is_active: bool = True,
    ) -> User:
        with app.app_context():
            user = User(
                username=username,
                email=email or f"{username}@example.gov",
                full_name=full_name or f"Test {username}",
                badge_or_staff_id=badge_or_staff_id or f"ID-{username.upper()}",
                role=role,
                is_active=is_active,
            )
            user.set_password(password)
            _db.session.add(user)
            _db.session.commit()
            _db.session.refresh(user)
            _db.session.expunge(user)
            return user

    return _create


@pytest.fixture()
def role_users(create_user):
    """Create one active user for each of the four system roles."""
    return {
        ROLE_ADMIN: create_user(username="sysadmin", role=ROLE_ADMIN),
        ROLE_POLICE_STAFF: create_user(username="officer_pat", role=ROLE_POLICE_STAFF),
        ROLE_EVIDENCE_STAFF: create_user(username="custodian_ev", role=ROLE_EVIDENCE_STAFF),
        ROLE_INVESTIGATOR: create_user(username="detective_inv", role=ROLE_INVESTIGATOR),
    }


def login_with_csrf(client, username: str, password: str, follow_redirects: bool = False):
    """Fetch login form, extract CSRF token, and submit credentials."""
    get_resp = client.get("/auth/login")
    token = extract_csrf_token(get_resp.data)
    return client.post(
        "/auth/login",
        data={
            "csrf_token": token,
            "username": username,
            "password": password,
        },
        follow_redirects=follow_redirects,
    )
