"""Phase 1 tests: foundation, SQLite PRAGMAs, admin CLI, auth, lockout, CSRF, and RBAC."""

from datetime import timedelta
import os
import subprocess
import sys

import pytest
from sqlalchemy import text

from app import create_app
from app.extensions import db
from app.models import utc_now
from app.models.audit import AuditLog
from app.models.user import (
    ROLE_ADMIN,
    ROLE_EVIDENCE_STAFF,
    ROLE_INVESTIGATOR,
    ROLE_POLICE_STAFF,
    LoginAttempt,
    User,
)
from tests.conftest import extract_csrf_token, login_with_csrf


DASHBOARD_URLS = {
    ROLE_ADMIN: "/admin/dashboard",
    ROLE_POLICE_STAFF: "/police/dashboard",
    ROLE_EVIDENCE_STAFF: "/evidence-room/dashboard",
    ROLE_INVESTIGATOR: "/investigation/dashboard",
}


def test_app_requires_secret_key_outside_testing(monkeypatch):
    monkeypatch.delenv("SECRET_KEY", raising=False)
    with pytest.raises(RuntimeError, match="SECRET_KEY"):
        create_app("development", test_config={"SECRET_KEY": None})


def test_database_initializes_with_sqlite_pragmas(app):
    with app.app_context():
        fk_enabled = db.session.execute(text("PRAGMA foreign_keys;")).scalar()
        journal_mode = db.session.execute(text("PRAGMA journal_mode;")).scalar()
        tables = set(
            db.session.execute(
                text("SELECT name FROM sqlite_master WHERE type='table';")
            ).scalars()
        )
        assert fk_enabled == 1
        assert str(journal_mode).lower() == "wal"
        assert {"users", "login_attempts", "audit_logs"}.issubset(tables)


def test_init_db_script_initializes_sqlite_database(tmp_path):
    db_file = tmp_path / "init_only.db"
    env = os.environ.copy()
    env["SECRET_KEY"] = "test-init-secret-key-0123456789abcdef"
    env["DATABASE_URL"] = f"sqlite:///{db_file.as_posix()}"
    env["EVIDENCE_STORAGE_DIR"] = str(tmp_path / "locker")

    result = subprocess.run(
        [sys.executable, "scripts/init_db.py"],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert "foreign_keys=1" in result.stdout
    assert "journal_mode=wal" in result.stdout.lower()


def test_create_admin_script_bootstraps_hashed_admin(tmp_path):
    db_file = tmp_path / "cli_admin.db"
    env = os.environ.copy()
    env["SECRET_KEY"] = "test-cli-secret-key-0123456789abcdef"
    env["DATABASE_URL"] = f"sqlite:///{db_file.as_posix()}"
    env["EVIDENCE_STORAGE_DIR"] = str(tmp_path / "locker")
    env["ADMIN_INIT_PASSWORD"] = "AdminCli#Pass2026"

    result = subprocess.run(
        [
            sys.executable,
            "scripts/create_admin.py",
            "--username",
            "bootstrap_admin",
            "--email",
            "bootstrap@example.gov",
            "--full-name",
            "Bootstrap Admin",
            "--badge-id",
            "ADM-001",
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert "bootstrap_admin" in result.stdout

    verify_app = create_app(
        "testing",
        test_config={"SQLALCHEMY_DATABASE_URI": env["DATABASE_URL"]},
    )
    with verify_app.app_context():
        admin = User.query.filter_by(username="bootstrap_admin").first()
        assert admin is not None
        assert admin.role == ROLE_ADMIN
        assert admin.is_active is True
        assert admin.password_hash != "AdminCli#Pass2026"
        assert admin.password_hash.startswith("scrypt:")
        assert admin.check_password("AdminCli#Pass2026") is True
        audit = AuditLog.query.filter_by(action="ADMIN_BOOTSTRAPPED").first()
        assert audit is not None
        assert audit.outcome == "SUCCESS"


def test_successful_login_and_post_logout_invalidates_session(app, client, create_user):
    user = create_user(username="police_one", role=ROLE_POLICE_STAFF)

    resp = login_with_csrf(client, "police_one", "StrongPass!2026")
    assert resp.status_code == 302
    assert resp.headers["Location"].endswith("/police/dashboard")

    dash = client.get("/police/dashboard")
    assert dash.status_code == 200
    assert b"Police Station Staff Dashboard" in dash.data

    # GET logout must be rejected
    get_logout = client.get("/auth/logout")
    assert get_logout.status_code == 405

    # POST logout with CSRF token invalidates session
    token = extract_csrf_token(dash.data)
    logout_resp = client.post("/auth/logout", data={"csrf_token": token})
    assert logout_resp.status_code == 302
    assert logout_resp.headers["Location"].endswith("/auth/login")

    # Protected route now redirects back to login
    after_logout = client.get("/police/dashboard")
    assert after_logout.status_code == 302
    assert "/auth/login" in after_logout.headers["Location"]

    with app.app_context():
        assert LoginAttempt.query.filter_by(user_id=user.id, success=True).count() == 1
        assert AuditLog.query.filter_by(user_id=user.id, action="LOGIN_SUCCESS").count() == 1
        assert AuditLog.query.filter_by(user_id=user.id, action="LOGOUT").count() == 1


def test_invalid_login_rejected_and_csrf_enforced(client, create_user):
    create_user(username="ev_staff", role=ROLE_EVIDENCE_STAFF)

    # Missing CSRF token must fail with 400
    no_csrf = client.post(
        "/auth/login",
        data={"username": "ev_staff", "password": "StrongPass!2026"},
    )
    assert no_csrf.status_code == 400

    # Invalid password must be rejected
    bad_pw = login_with_csrf(client, "ev_staff", "WrongPassword123!")
    assert bad_pw.status_code == 200
    assert b"Invalid username or password." in bad_pw.data

    # Unknown user must be rejected with identical generic message
    unknown = login_with_csrf(client, "nonexistent_user", "WrongPassword123!")
    assert unknown.status_code == 200
    assert b"Invalid username or password." in unknown.data


def test_three_consecutive_failures_trigger_15_min_lockout_and_single_smtp_alert(
    app, client, create_user, monkeypatch
):
    sent_messages = []

    class FakeSMTP:
        def __init__(self, host, port, timeout=5):
            self.host = host
            self.port = port
            self.timeout = timeout

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

        def starttls(self, context=None):
            pass

        def login(self, user, password):
            pass

        def send_message(self, msg):
            sent_messages.append(msg)

    app.config.update(
        SMTP_ENABLED=True,
        SMTP_HOST="smtp.example.local",
        SMTP_PORT=587,
        SMTP_FROM_EMAIL="alerts@example.gov",
        SECURITY_ALERT_RECIPIENT="soc@example.gov",
    )
    monkeypatch.setattr("app.services.email_service.smtplib.SMTP", FakeSMTP)

    user = create_user(username="locked_user", role=ROLE_INVESTIGATOR)

    # Attempt 1 & 2: failed, not yet locked
    for _ in range(2):
        resp = login_with_csrf(client, "locked_user", "BadPass#1")
        assert resp.status_code == 200
        assert b"Invalid username or password." in resp.data

    with app.app_context():
        refreshed = db.session.get(User, user.id)
        assert refreshed.failed_login_count == 2
        assert refreshed.locked_until is None
        assert len(sent_messages) == 0

    # Attempt 3: triggers 15-minute lockout and exactly 1 SMTP alert
    resp3 = login_with_csrf(client, "locked_user", "BadPass#1")
    assert resp3.status_code == 200
    assert b"Account locked for 15 minutes" in resp3.data
    assert len(sent_messages) == 1
    assert "locked_user" in sent_messages[0]["Subject"]

    # Attempt 4 even with CORRECT password must remain blocked & NOT send duplicate SMTP alert
    resp4 = login_with_csrf(client, "locked_user", "StrongPass!2026")
    assert resp4.status_code == 200
    assert b"temporarily locked" in resp4.data
    assert len(sent_messages) == 1

    # Simulate 15-minute lockout expiry -> valid login succeeds and resets counters
    with app.app_context():
        refreshed = db.session.get(User, user.id)
        refreshed.locked_until = utc_now() - timedelta(seconds=1)
        db.session.commit()

    resp5 = login_with_csrf(client, "locked_user", "StrongPass!2026")
    assert resp5.status_code == 302
    assert resp5.headers["Location"].endswith("/investigation/dashboard")

    with app.app_context():
        refreshed = db.session.get(User, user.id)
        assert refreshed.failed_login_count == 0
        assert refreshed.locked_until is None
        assert refreshed.lockout_alert_sent is False


def test_all_four_roles_authenticate_and_unauthorized_dashboards_return_403(
    app, role_users
):
    for role, user in role_users.items():
        role_client = app.test_client()
        login_resp = login_with_csrf(role_client, user.username, "StrongPass!2026")
        assert login_resp.status_code == 302
        assert login_resp.headers["Location"].endswith(DASHBOARD_URLS[role])

        for target_role, target_url in DASHBOARD_URLS.items():
            resp = role_client.get(target_url)
            if target_role == role:
                assert resp.status_code == 200
            else:
                assert resp.status_code == 403

    with app.app_context():
        # 4 roles * 3 forbidden dashboards = 12 ACCESS_DENIED audit records
        denied_count = AuditLog.query.filter_by(
            action="ACCESS_DENIED", outcome="DENIED"
        ).count()
        assert denied_count == 12


def test_inactive_user_cannot_login_or_keep_active_session(app, client, create_user):
    user = create_user(username="deactivated_staff", role=ROLE_POLICE_STAFF, is_active=False)
    resp = login_with_csrf(client, "deactivated_staff", "StrongPass!2026")
    assert resp.status_code == 200
    assert b"deactivated" in resp.data

    # Reactivate, sign in, then deactivate mid-session
    with app.app_context():
        db_user = db.session.get(User, user.id)
        db_user.is_active = True
        db.session.commit()

    ok_login = login_with_csrf(client, "deactivated_staff", "StrongPass!2026")
    assert ok_login.status_code == 302

    with app.app_context():
        db_user = db.session.get(User, user.id)
        db_user.is_active = False
        db.session.commit()

    mid_session = client.get("/police/dashboard")
    assert mid_session.status_code == 302
    assert "/auth/login" in mid_session.headers["Location"]


def test_authenticated_user_can_change_password(app, client, create_user):
    create_user(username="pw_changer", role=ROLE_INVESTIGATOR)
    login_with_csrf(client, "pw_changer", "StrongPass!2026")

    page = client.get("/auth/change-password")
    assert page.status_code == 200
    token = extract_csrf_token(page.data)

    # Weak new password rejected
    weak_resp = client.post(
        "/auth/change-password",
        data={
            "csrf_token": token,
            "current_password": "StrongPass!2026",
            "new_password": "weakpassword",
            "confirm_password": "weakpassword",
        },
    )
    assert weak_resp.status_code == 200
    assert b"uppercase letter" in weak_resp.data

    # Valid password update succeeds
    token = extract_csrf_token(weak_resp.data)
    ok_resp = client.post(
        "/auth/change-password",
        data={
            "csrf_token": token,
            "current_password": "StrongPass!2026",
            "new_password": "UpdatedStrong#2026",
            "confirm_password": "UpdatedStrong#2026",
        },
    )
    assert ok_resp.status_code == 302

    with app.app_context():
        user = User.query.filter_by(username="pw_changer").first()
        assert user.check_password("UpdatedStrong#2026") is True
        assert AuditLog.query.filter_by(user_id=user.id, action="PASSWORD_CHANGED").count() == 1
