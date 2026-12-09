"""Phase 7 tests: Audit Log Viewer, Login Security, Security Overview & SMTP Alerts."""

from datetime import timedelta
import io
import smtplib

from app.extensions import db
from app.models import utc_now
from app.models.audit import AuditLog
from app.models.case import Case
from app.models.evidence import Evidence
from app.models.user import (
    ROLE_ADMIN,
    ROLE_EVIDENCE_STAFF,
    ROLE_INVESTIGATOR,
    ROLE_POLICE_STAFF,
    LoginAttempt,
    User,
)
from app.services.audit_service import get_security_overview_metrics, record_audit
from app.services.email_service import send_security_alert
from tests.conftest import extract_csrf_token, login_with_csrf


class _DummySMTPServer:
    """In-memory stand-in for smtplib.SMTP / smtplib.SMTP_SSL."""

    sent_messages: list[dict] = []
    init_calls: list[dict] = []
    raise_on_connect: Exception | None = None

    def __init__(self, host, port, timeout=5, context=None):
        type(self).init_calls.append(
            {"host": host, "port": port, "timeout": timeout, "ssl_context": context is not None}
        )
        if type(self).raise_on_connect is not None:
            raise type(self).raise_on_connect
        self.tls_started = False
        self.logged_in_user = None

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def starttls(self, context=None):
        self.tls_started = True

    def login(self, user, password):
        self.logged_in_user = user

    def send_message(self, msg):
        type(self).sent_messages.append(
            {
                "subject": msg["Subject"],
                "from": msg["From"],
                "to": msg["To"],
                "body": msg.get_content(),
                "tls_started": self.tls_started,
                "logged_in_user": self.logged_in_user,
            }
        )


def _reset_smtp_mock():
    _DummySMTPServer.sent_messages = []
    _DummySMTPServer.init_calls = []
    _DummySMTPServer.raise_on_connect = None


def _enable_smtp(app, *, use_ssl=False, use_tls=True, throttle_seconds=300):
    app.config.update(
        SMTP_ENABLED=True,
        SMTP_HOST="smtp.example.test",
        SMTP_PORT=465 if use_ssl else 587,
        SMTP_USE_SSL=use_ssl,
        SMTP_USE_TLS=use_tls,
        SMTP_USERNAME="alerts-bot@example.gov",
        SMTP_PASSWORD="UltraSecretSmtpPassword!999",
        MAIL_DEFAULT_SENDER="locker-alerts@example.gov",
        SECURITY_ALERT_RECIPIENT="secops@example.gov",
        SECURITY_ALERT_THROTTLE_SECONDS=throttle_seconds,
    )


def _seed_case_and_evidence(app, police_user_id: int, evidence_dir):
    """Create a sample case and tampered evidence file for Phase 7 alert tests."""
    with app.app_context():
        case = Case(
            case_number="CASE-2026-7001",
            title="Phase 7 Audit Evidence Case",
            description="Test case for audit & integrity alert workflows.",
            crime_type="Cyber Crime",
            incident_date=utc_now(),
            location="Lab 7",
            police_station="Central",
            status="OPEN",
            created_by_id=police_user_id,
        )
        db.session.add(case)
        db.session.flush()

        stored_name = "phase7_sample.txt"
        stored_path = evidence_dir / stored_name
        stored_path.write_bytes(b"original-evidence-bytes")

        ev = Evidence(
            evidence_code="EV-2026-7001",
            case_id=case.id,
            evidence_type="Digital Document",
            evidence_title="Tamper Check File",
            description="Sample text evidence",
            collected_by_name="Officer Pat",
            collected_by_id=police_user_id,
            collection_datetime=utc_now(),
            collection_location="Terminal A",
            collection_method="Logical Copy",
            uploaded_by_id=police_user_id,
            uploaded_by_username_snapshot="officer_pat",
            uploaded_by_role_snapshot=ROLE_POLICE_STAFF,
            original_filename="notes.txt",
            stored_filename=stored_name,
            storage_path=stored_name,
            file_extension="txt",
            mime_type="text/plain",
            file_size=23,
            sha256_hash="0" * 64,  # Deliberate mismatch vs stored bytes
            custody_status="REGISTERED",
            current_custodian_id=police_user_id,
        )
        db.session.add(ev)
        db.session.commit()
        return case.id, ev.id


def test_audit_routes_require_admin_and_deny_other_roles(client, role_users):
    """Only System Administrators can access /audit/* views (TC-10/TC-11 enforcement)."""
    routes = [
        "/audit/security",
        "/audit/logs",
        "/audit/login-attempts",
        "/audit/smtp",
    ]
    for route in routes:
        resp = client.get(route)
        assert resp.status_code == 302
        assert "/auth/login" in resp.location

    for role in (ROLE_POLICE_STAFF, ROLE_EVIDENCE_STAFF, ROLE_INVESTIGATOR):
        user = role_users[role]
        login_resp = login_with_csrf(client, user.username, "StrongPass!2026")
        assert login_resp.status_code == 302

        for route in routes:
            resp = client.get(route)
            assert resp.status_code == 403

        # Trigger logout via POST CSRF before switching user
        dash_resp = client.get("/auth/change-password")
        token = extract_csrf_token(dash_resp.data)
        client.post("/auth/logout", data={"csrf_token": token})

    # Admin can access all GET audit routes
    login_with_csrf(client, role_users[ROLE_ADMIN].username, "StrongPass!2026")
    for route in routes:
        resp = client.get(route)
        assert resp.status_code == 200


def test_audit_log_viewer_filters_pagination_ordering_and_readonly(app, client, role_users):
    """Audit Log Viewer sorts newest-first, supports filters/pagination, and has no edit/delete routes."""
    admin = role_users[ROLE_ADMIN]
    police = role_users[ROLE_POLICE_STAFF]

    with app.app_context():
        base_time = utc_now() - timedelta(hours=2)
        for idx in range(30):
            record_audit(
                action="CASE_VIEWED" if idx < 28 else "REPORT_EXPORTED",
                outcome="SUCCESS" if idx < 29 else "DENIED",
                user=police if idx % 2 == 0 else admin,
                target_type="CASE",
                target_id=f"CASE-REF-{idx:02d}",
                details=f"Synthetic audit entry #{idx}",
                commit=False,
            )
        db.session.commit()
        # Adjust timestamps deterministically so newest-first ordering is unambiguous
        logs = AuditLog.query.order_by(AuditLog.id.asc()).all()
        for i, row in enumerate(logs):
            row.created_at = base_time + timedelta(minutes=i)
        db.session.commit()
        target_id = logs[-1].id

    login_with_csrf(client, admin.username, "StrongPass!2026")

    # Page 1 and Page 2 pagination (25 rows per page)
    p1 = client.get("/audit/logs")
    assert p1.status_code == 200
    assert b"REPORT_EXPORTED" in p1.data
    assert b"CASE-REF-29" in p1.data
    assert b"pbkdf2:" not in p1.data

    p2 = client.get("/audit/logs?page=2")
    assert p2.status_code == 200
    assert b"CASE-REF-00" in p2.data

    # Filter by action, outcome, username, reference
    filtered = client.get(
        "/audit/logs?username=sysadmin&action=REPORT_EXPORTED&outcome=DENIED&reference=CASE-REF-29"
    )
    assert filtered.status_code == 200
    assert b"CASE-REF-29" in filtered.data
    assert b"CASE-REF-01" not in filtered.data

    # Invalid date range is rejected gracefully server-side
    bad_dates = client.get("/audit/logs?date_from=2026-12-10&date_to=2026-12-01")
    assert bad_dates.status_code == 200
    assert b"Invalid date range: start date cannot be later than end date." in bad_dates.data

    # No edit or delete operations exist on audit records
    assert client.post(f"/audit/logs/{target_id}/delete").status_code in (404, 405)
    assert client.post(f"/audit/logs/{target_id}/edit").status_code in (404, 405)


def test_login_attempt_viewer_filters_and_lockout_policy_preserved(app, client, role_users):
    """3 failed logins still lock account for 15 minutes; Login Attempt Viewer filters accurately."""
    admin = role_users[ROLE_ADMIN]
    investigator = role_users[ROLE_INVESTIGATOR]

    # Trigger 3 consecutive failed logins on investigator account
    for _ in range(3):
        resp = login_with_csrf(client, investigator.username, "WrongPass!999")
        assert resp.status_code == 200
        assert (
            b"Invalid username or password" in resp.data
            or b"locked" in resp.data.lower()
        )

    with app.app_context():
        inv_db = User.query.filter_by(username=investigator.username).first()
        assert inv_db.failed_login_count == 3
        assert inv_db.locked_until is not None
        assert inv_db.locked_until > utc_now()
        attempts = LoginAttempt.query.filter_by(username_attempted=investigator.username).all()
        assert len(attempts) == 3
        assert attempts[-1].triggered_lockout is True

    # Log in as Admin and inspect Login Attempt Viewer
    login_with_csrf(client, admin.username, "StrongPass!2026")
    resp = client.get("/audit/login-attempts")
    assert resp.status_code == 200
    assert investigator.username.encode("utf-8") in resp.data
    assert b"Currently Locked Accounts (1)" in resp.data
    assert b"WrongPass!999" not in resp.data
    assert b"pbkdf2:" not in resp.data

    # Filter: locked_accounts
    locked_resp = client.get("/audit/login-attempts?status=locked_accounts")
    assert locked_resp.status_code == 200
    assert investigator.username.encode("utf-8") in locked_resp.data

    # Filter: success
    success_resp = client.get(f"/audit/login-attempts?username={admin.username}&status=success")
    assert success_resp.status_code == 200
    assert admin.username.encode("utf-8") in success_resp.data

    # Filter: lockout_triggered
    trig_resp = client.get("/audit/login-attempts?status=lockout_triggered")
    assert trig_resp.status_code == 200
    assert b"Lockout Triggered" in trig_resp.data

    # Invalid date range check
    bad_dates = client.get("/audit/login-attempts?date_from=2026-12-20&date_to=2026-12-01")
    assert bad_dates.status_code == 200
    assert b"Invalid date range: start date cannot be later than end date." in bad_dates.data


def test_security_overview_metrics_accuracy(app, client, role_users):
    """Security overview calculates real 24h/7d metrics from AuditLog and LoginAttempt rows."""
    admin = role_users[ROLE_ADMIN]
    police = role_users[ROLE_POLICE_STAFF]

    with app.app_context():
        record_audit(
            action="ACCESS_DENIED",
            outcome="DENIED",
            user=police,
            target_type="ROUTE",
            target_id="/audit/logs",
            details="Denied access",
            commit=False,
        )
        record_audit(
            action="EVIDENCE_INTEGRITY_FAILURE",
            outcome="FAILURE",
            user=police,
            target_type="EVIDENCE",
            target_id="EV-2026-9999",
            details="Hash mismatch",
            commit=False,
        )
        record_audit(
            action="REPORT_EXPORTED",
            outcome="SUCCESS",
            user=admin,
            target_type="REPORT",
            target_id="case_summary",
            details="CSV exported",
            commit=False,
        )
        record_audit(
            action="USER_DEACTIVATED",
            outcome="SUCCESS",
            user=admin,
            target_type="USER",
            target_id="officer_pat",
            details="Deactivated account",
            commit=True,
        )

        metrics = get_security_overview_metrics()
        assert metrics["total_audit_events"] >= 4
        assert metrics["unauthorized_24h"] >= 1
        assert metrics["integrity_failures_7d"] >= 1
        assert metrics["report_exports_7d"] >= 1
        assert len(metrics["recent_account_changes"]) >= 1

    login_with_csrf(client, admin.username, "StrongPass!2026")
    resp = client.get("/audit/security")
    assert resp.status_code == 200
    assert b"Security Overview" in resp.data
    assert b"Hash mismatch" in resp.data
    assert b"USER_DEACTIVATED" in resp.data
    assert b"/audit/logs" in resp.data


def test_smtp_alerts_throttling_ssl_and_failure_resilience(app, client, role_users, monkeypatch):
    """Mocked SMTP sends throttled alerts, supports SSL, and never rolls back DB events on errors."""
    _reset_smtp_mock()
    monkeypatch.setattr(smtplib, "SMTP", _DummySMTPServer)
    monkeypatch.setattr(smtplib, "SMTP_SSL", _DummySMTPServer)

    admin = role_users[ROLE_ADMIN]
    police = role_users[ROLE_POLICE_STAFF]
    investigator = role_users[ROLE_INVESTIGATOR]
    evidence_dir = app.config["EVIDENCE_STORAGE_DIR"]
    from pathlib import Path

    _, ev_id = _seed_case_and_evidence(app, police.id, Path(evidence_dir))
    _enable_smtp(app, use_ssl=False, use_tls=True, throttle_seconds=300)

    # 1. Three consecutive failed logins send exactly ONE lockout alert
    for _ in range(3):
        login_with_csrf(client, investigator.username, "BadSecret!1")
    assert len(_DummySMTPServer.sent_messages) == 1
    lockout_mail = _DummySMTPServer.sent_messages[0]
    assert "Account Locked" in lockout_mail["subject"]
    assert investigator.username in lockout_mail["body"]
    assert "BadSecret!1" not in lockout_mail["body"]
    assert lockout_mail["tls_started"] is True

    # 2. Throttling prevents repeated email floods for identical event + target
    with app.app_context():
        sent1, _ = send_security_alert(
            event_type="UNAUTHORIZED_ACCESS",
            target_ref="route:/audit/logs:officer_pat",
            details="First denied request",
        )
        sent2, msg2 = send_security_alert(
            event_type="UNAUTHORIZED_ACCESS",
            target_ref="route:/audit/logs:officer_pat",
            details="Repeated denied request within throttle window",
        )
        assert sent1 is True
        assert sent2 is False
        assert "throttled" in msg2.lower()

    # 3. SSL mode uses SMTP_SSL when configured
    _enable_smtp(app, use_ssl=True, use_tls=False, throttle_seconds=300)
    with app.app_context():
        sent_ssl, _ = send_security_alert(
            event_type="ADMIN_ACCOUNT_CHANGE",
            target_ref="user:officer_pat",
            details="Role checked over SSL",
            bypass_throttle=True,
        )
        assert sent_ssl is True
        assert _DummySMTPServer.init_calls[-1]["ssl_context"] is True

    # 4. SMTP failure never undoes integrity failure audit or evidence protection
    _DummySMTPServer.raise_on_connect = OSError("Simulated SMTP connection timeout")
    login_with_csrf(client, admin.username, "StrongPass!2026")
    dl_resp = client.get(f"/evidence/{ev_id}/download")
    assert dl_resp.status_code == 409

    with app.app_context():
        integrity_audit = AuditLog.query.filter_by(
            action="EVIDENCE_INTEGRITY_FAILURE",
            target_id=str(ev_id),
        ).first()
        alert_fail_audit = AuditLog.query.filter_by(
            action="SECURITY_ALERT_FAILED",
        ).first()
        assert integrity_audit is not None
        assert alert_fail_audit is not None
        assert "UltraSecretSmtpPassword!999" not in (alert_fail_audit.details or "")


def test_smtp_status_hides_password_and_test_email_workflow(app, client, role_users, monkeypatch):
    """SMTP status page hides credentials; POST /audit/smtp/test is CSRF-protected and audited."""
    _reset_smtp_mock()
    monkeypatch.setattr(smtplib, "SMTP", _DummySMTPServer)
    _enable_smtp(app, use_ssl=False, use_tls=True, throttle_seconds=300)

    admin = role_users[ROLE_ADMIN]
    login_with_csrf(client, admin.username, "StrongPass!2026")

    status_resp = client.get("/audit/smtp")
    assert status_resp.status_code == 200
    assert b"smtp.example.test" in status_resp.data
    assert b"secops@example.gov" in status_resp.data
    assert b"UltraSecretSmtpPassword!999" not in status_resp.data
    assert b"(hidden)" in status_resp.data

    # Missing CSRF token is rejected
    no_csrf = client.post("/audit/smtp/test")
    assert no_csrf.status_code == 400

    # Valid CSRF test email triggers delivery and logs SMTP_TEST_SENT
    token = extract_csrf_token(status_resp.data)
    test_resp = client.post(
        "/audit/smtp/test",
        data={"csrf_token": token},
        follow_redirects=True,
    )
    assert test_resp.status_code == 200
    assert b"Security alert email delivered successfully." in test_resp.data
    assert len(_DummySMTPServer.sent_messages) == 1
    assert "[TEST]" in _DummySMTPServer.sent_messages[0]["subject"]

    # Simulated failure hides internal exception message from UI
    _DummySMTPServer.raise_on_connect = smtplib.SMTPException("RAW_SECRET_INTERNAL_EXC_TOKEN")
    status_resp2 = client.get("/audit/smtp")
    token2 = extract_csrf_token(status_resp2.data)
    fail_resp = client.post(
        "/audit/smtp/test",
        data={"csrf_token": token2},
        follow_redirects=True,
    )
    assert fail_resp.status_code == 200
    assert b"SMTP delivery failed." in fail_resp.data
    assert b"RAW_SECRET_INTERNAL_EXC_TOKEN" not in fail_resp.data
