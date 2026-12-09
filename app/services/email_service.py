"""SMTP security alert service with throttling, TLS/SSL support, and credential safety."""

from datetime import datetime, timedelta
from email.message import EmailMessage
import logging
import smtplib
import ssl

from flask import current_app

from app.extensions import db
from app.models import utc_now
from app.models.audit import AuditLog
from app.services.audit_service import record_audit


logger = logging.getLogger(__name__)


def _resolve_sender(cfg) -> str:
    return (
        cfg.get("MAIL_DEFAULT_SENDER") or cfg.get("SMTP_FROM_EMAIL") or ""
    ).strip()


def get_smtp_status() -> dict:
    """Return non-sensitive SMTP configuration status (never exposes SMTP_PASSWORD)."""
    cfg = current_app.config
    host = (cfg.get("SMTP_HOST") or "").strip()
    port = int(cfg.get("SMTP_PORT") or 587)
    sender = _resolve_sender(cfg)
    recipient = (cfg.get("SECURITY_ALERT_RECIPIENT") or "").strip()
    use_tls = bool(cfg.get("SMTP_USE_TLS", True))
    use_ssl = bool(cfg.get("SMTP_USE_SSL", False))
    enabled = bool(cfg.get("SMTP_ENABLED", False))
    configured = bool(host and sender and recipient)

    return {
        "smtp_enabled": enabled,
        "smtp_configured": configured,
        "smtp_host": host or "Not configured",
        "smtp_port": port,
        "smtp_use_tls": use_tls,
        "smtp_use_ssl": use_ssl,
        "sender_email": sender or "Not configured",
        "recipient_email": recipient or "Not configured",
        "has_username": bool((cfg.get("SMTP_USERNAME") or "").strip()),
        "has_password": bool(cfg.get("SMTP_PASSWORD") or ""),
        "throttle_seconds": int(cfg.get("SECURITY_ALERT_THROTTLE_SECONDS", 300)),
    }


def _deliver_email(*, subject: str, body: str) -> tuple[bool, str]:
    """Send an email using current_app SMTP config without leaking secrets or stack traces."""
    cfg = current_app.config
    if not cfg.get("SMTP_ENABLED"):
        return False, "SMTP notifications are disabled by configuration."

    host = (cfg.get("SMTP_HOST") or "").strip()
    port = int(cfg.get("SMTP_PORT") or 587)
    from_email = _resolve_sender(cfg)
    recipient = (cfg.get("SECURITY_ALERT_RECIPIENT") or "").strip()
    timeout = int(cfg.get("SMTP_TIMEOUT_SECONDS") or 5)
    use_ssl = bool(cfg.get("SMTP_USE_SSL", False))
    use_tls = bool(cfg.get("SMTP_USE_TLS", True))

    if not host or not from_email or not recipient:
        return False, "SMTP configuration is incomplete (host, sender, and recipient are required)."

    if use_ssl and use_tls:
        use_tls = False

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = from_email
    msg["To"] = recipient
    msg.set_content(body)

    try:
        if use_ssl:
            with smtplib.SMTP_SSL(
                host, port, timeout=timeout, context=ssl.create_default_context()
            ) as server:
                smtp_user = (cfg.get("SMTP_USERNAME") or "").strip()
                smtp_password = cfg.get("SMTP_PASSWORD") or ""
                if smtp_user:
                    server.login(smtp_user, smtp_password)
                server.send_message(msg)
        else:
            with smtplib.SMTP(host, port, timeout=timeout) as server:
                if use_tls:
                    server.starttls(context=ssl.create_default_context())
                smtp_user = (cfg.get("SMTP_USERNAME") or "").strip()
                smtp_password = cfg.get("SMTP_PASSWORD") or ""
                if smtp_user:
                    server.login(smtp_user, smtp_password)
                server.send_message(msg)

        logger.info("SMTP security notification delivered (subject=%s).", subject)
        return True, "Security alert email delivered successfully."
    except (OSError, smtplib.SMTPException) as exc:
        logger.error("SMTP delivery failed (subject=%s): %s", subject, type(exc).__name__)
        return False, "SMTP delivery failed. Verify SMTP host, port, TLS/SSL mode, and credentials."


def send_lockout_alert(
    *,
    username: str,
    user_email: str,
    attempt_count: int,
    lockout_minutes: int,
    ip_address: str | None,
) -> tuple[bool, str]:
    """Attempt to send one SMTP alert for a newly triggered account lockout."""
    timestamp_str = utc_now().strftime("%Y-%m-%d %H:%M:%S UTC")
    body = (
        "Digital Crime Evidence Protection Locker - Security Alert\n\n"
        "Event Type: ACCOUNT_LOCKED\n"
        f"Timestamp: {timestamp_str}\n"
        f"Username: {username}\n"
        f"User Email: {user_email}\n"
        f"Consecutive Failed Attempts: {attempt_count}\n"
        f"Lockout Duration: {lockout_minutes} minutes\n"
        f"Source IP: {ip_address or 'Unknown'}\n"
    )
    sent, status_msg = _deliver_email(
        subject=f"[SECURITY ALERT] Account Locked: {username}",
        body=body,
    )
    if not sent:
        logger.info("Lockout alert not sent for user=%s: %s", username, status_msg)
    return sent, status_msg


def send_security_alert(
    *,
    event_type: str,
    target_ref: str,
    details: str,
    event_time: datetime | None = None,
    throttle_seconds: int | None = None,
    bypass_throttle: bool = False,
) -> tuple[bool, str]:
    """Send a throttled, credential-safe security alert email and record outcome.

    Never raises or rolls back the caller's security record on SMTP errors.
    """
    cfg = current_app.config
    if not cfg.get("SMTP_ENABLED"):
        return False, "SMTP notifications are disabled."

    now = event_time or utc_now()
    dedup_key = f"{event_type}:{target_ref}"[:64]
    window = (
        int(cfg.get("SECURITY_ALERT_THROTTLE_SECONDS", 300))
        if throttle_seconds is None
        else int(throttle_seconds)
    )

    if not bypass_throttle and window > 0:
        cutoff = now - timedelta(seconds=window)
        recent = (
            AuditLog.query.filter(
                AuditLog.action == "SECURITY_ALERT_SENT",
                AuditLog.target_id == dedup_key,
                AuditLog.created_at >= cutoff,
            )
            .first()
        )
        if recent is not None:
            return False, "Alert throttled due to recent notification for this event."

    timestamp_str = now.strftime("%Y-%m-%d %H:%M:%S UTC")
    body = (
        "Digital Crime Evidence Protection Locker - Security Alert\n\n"
        f"Event Type: {event_type}\n"
        f"Timestamp: {timestamp_str}\n"
        f"Reference: {target_ref}\n"
        f"Summary: {details}\n"
    )
    sent, status_msg = _deliver_email(
        subject=f"[SECURITY ALERT] {event_type}: {target_ref}",
        body=body,
    )

    try:
        record_audit(
            action="SECURITY_ALERT_SENT" if sent else "SECURITY_ALERT_FAILED",
            outcome="SUCCESS" if sent else "FAILURE",
            username_snapshot="system",
            role_snapshot="system",
            target_type="ALERT",
            target_id=dedup_key,
            details=f"{event_type} ({target_ref}): {status_msg}",
            commit=True,
        )
    except Exception:
        db.session.rollback()
        logger.exception("Failed to record security alert audit entry.")

    return sent, status_msg


def send_test_security_alert(*, actor) -> tuple[bool, str]:
    """Send an administrator-triggered SMTP verification email."""
    now = utc_now()
    timestamp_str = now.strftime("%Y-%m-%d %H:%M:%S UTC")
    body = (
        "Digital Crime Evidence Protection Locker - SMTP Configuration Test\n\n"
        "Event Type: SMTP_CONFIGURATION_TEST\n"
        f"Timestamp: {timestamp_str}\n"
        f"Triggered By: {actor.username} ({actor.role_label})\n\n"
        "This test confirms SMTP alert delivery is operational.\n"
    )
    sent, status_msg = _deliver_email(
        subject="[TEST] Digital Crime Evidence Locker SMTP Alert Verification",
        body=body,
    )
    record_audit(
        action="SMTP_TEST_SENT" if sent else "SMTP_TEST_FAILED",
        outcome="SUCCESS" if sent else "FAILURE",
        user=actor,
        target_type="SMTP",
        target_id="SECURITY_ALERT_RECIPIENT",
        details=status_msg,
        commit=True,
    )
    return sent, status_msg
