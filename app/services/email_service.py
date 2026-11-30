import logging
import os
import smtplib
from email.message import EmailMessage

logger = logging.getLogger(__name__)


def _send_email(to_email: str, subject: str, body: str) -> None:
    """إرسال بريد إلكتروني عبر SMTP في الخلفية"""
    smtp_host = os.getenv("SMTP_HOST", "smtp.gmail.com").strip()
    smtp_port = int(os.getenv("SMTP_PORT", "587").strip())
    smtp_user = os.getenv("SMTP_USER", "").strip()
    smtp_password = os.getenv("SMTP_PASSWORD", "").strip()
    from_email = os.getenv("MAIL_FROM", smtp_user).strip()

    if not smtp_user or not smtp_password:
        logger.warning(
            "SMTP_USER or SMTP_PASSWORD not configured; skipping email (%s) to %s",
            subject,
            to_email,
        )
        return

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = from_email
    msg["To"] = to_email
    msg.set_content(body)

    try:
        with smtplib.SMTP(smtp_host, smtp_port, timeout=10) as server:
            server.starttls()
            server.login(smtp_user, smtp_password)
            server.send_message(msg)
        logger.info("Email '%s' sent successfully to %s", subject, to_email)
    except Exception as exc:
        logger.error("Failed to send email '%s' to %s: %s", subject, to_email, exc)


def send_approval_email(to_email: str, full_name: str, role: str) -> None:
    role_label = "Administrator (Admin)" if role == "admin" else "Standard User"
    _send_email(
        to_email=to_email,
        subject="SmartHome-PQC — Account Approved",
        body=(
            f"Hello {full_name},\n\n"
            f"Your registration request for SmartHome-PQC has been approved.\n"
            f"Assigned Role: {role_label}\n\n"
            f"You can now sign in using your email and password.\n\n"
            f"Best regards,\n"
            f"SmartHome-PQC Team"
        ),
    )


def send_rejection_email(to_email: str, full_name: str) -> None:
    _send_email(
        to_email=to_email,
        subject="SmartHome-PQC — Registration Request Rejected",
        body=(
            f"Hello {full_name},\n\n"
            f"We regret to inform you that your registration request for SmartHome-PQC has been rejected by the administrator.\n"
            f"If you believe this was a mistake, please contact the system administrator.\n\n"
            f"Best regards,\n"
            f"SmartHome-PQC Team"
        ),
    )


def send_deactivation_email(to_email: str, full_name: str) -> None:
    _send_email(
        to_email=to_email,
        subject="SmartHome-PQC — Account Deactivated",
        body=(
            f"Hello {full_name},\n\n"
            f"Your SmartHome-PQC account has been deactivated by an administrator.\n"
            f"You will not be able to sign in until your account is reactivated.\n\n"
            f"Best regards,\n"
            f"SmartHome-PQC Team"
        ),
    )


def send_reactivation_email(to_email: str, full_name: str) -> None:
    _send_email(
        to_email=to_email,
        subject="SmartHome-PQC — Account Reactivated",
        body=(
            f"Hello {full_name},\n\n"
            f"Your SmartHome-PQC account has been reactivated by an administrator.\n"
            f"You can now sign in again using your existing credentials.\n\n"
            f"Best regards,\n"
            f"SmartHome-PQC Team"
        ),
    )


def send_deletion_email(to_email: str, full_name: str) -> None:
    _send_email(
        to_email=to_email,
        subject="SmartHome-PQC — Account Deleted",
        body=(
            f"Hello {full_name},\n\n"
            f"Your SmartHome-PQC account has been permanently deleted by an administrator.\n"
            f"If you need access again in the future, you will need to submit a new registration request.\n\n"
            f"Best regards,\n"
            f"SmartHome-PQC Team"
        ),
    )


def send_password_changed_email(to_email: str, full_name: str, changed_at_utc: str) -> None:
    _send_email(
        to_email=to_email,
        subject="SmartHome-PQC — Security Alert: Password Changed",
        body=(
            f"Hello {full_name},\n\n"
            f"This is a security notification confirming that your SmartHome-PQC account password was changed on {changed_at_utc}.\n"
            f"If you did not make this change, please contact the system administrator immediately.\n\n"
            f"Best regards,\n"
            f"SmartHome-PQC Team"
        ),
    )