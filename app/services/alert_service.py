from datetime import datetime, timedelta, timezone
import json
import urllib.request
from urllib.error import HTTPError, URLError
from sqlalchemy.orm import Session

from app.core.config import (
    ALERT_COOLDOWN_MINUTES,
    ALERT_LED_GPIO,
    BREVO_API_KEY,
    BREVO_SENDER_EMAIL,
    BREVO_SENDER_NAME,
    HUMIDITY_ALERT_THRESHOLD,
    TEMP_ALERT_THRESHOLD,
)
from app.models import DeviceState, User
from app.services.audit_service import log_security_event
from app.services.notification_service import save_and_broadcast_notification
from app.services.ws_manager import ws_manager

_alert_tracker = {
    "is_active": False,
    "last_notified_at": None,
}


def _send_brevo_alert_emails(db: Session, subject: str, body: str) -> None:
    if not BREVO_API_KEY or not BREVO_SENDER_EMAIL:
        return

    recipients = (
        db.query(User.email)
        .filter(User.is_active.is_(True), User.status == "active")
        .all()
    )
    to_list = [{"email": row.email} for row in recipients if row.email]
    if not to_list:
        return

    payload = {
        "sender": {
            "name": BREVO_SENDER_NAME or "SmartHome-PQC Alert",
            "email": BREVO_SENDER_EMAIL,
        },
        "to": to_list,
        "subject": subject,
        "textContent": body,
    }

    req = urllib.request.Request(
        url="https://api.brevo.com/v3/smtp/email",
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "accept": "application/json",
            "api-key": BREVO_API_KEY,
            "content-type": "application/json",
        },
        method="POST",
    )

    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            resp.read()
    except (HTTPError, URLError, Exception):
        pass


def _persist_alert_led_state(
    db: Session,
    device_state: dict,
    new_led_state: bool,
    now: datetime,
) -> int:
    """حفظ حالة Alert LED في قاعدة البيانات وزيادة command_seq عند تغيّر الحالة."""
    now_iso = now.isoformat().replace("+00:00", "Z")
    row = db.query(DeviceState).order_by(DeviceState.id.asc()).first()

    if row is None:
        next_seq = int(device_state.get("command_seq", 0) or 0) + 1
        row = DeviceState(
            mode=device_state.get("mode", "AUTO"),
            light_state=bool(device_state.get("light_state", False)),
            actual_light_state=bool(device_state.get("actual_light_state", False)),
            alert_led_state=new_led_state,
            command_seq=next_seq,
            updated_at=now,
        )
        db.add(row)
        db.commit()
        db.refresh(row)
    else:
        state_changed = bool(row.alert_led_state) != bool(new_led_state)
        row.alert_led_state = new_led_state
        if state_changed:
            row.command_seq = int(row.command_seq or 0) + 1
        row.updated_at = now
        db.commit()
        db.refresh(row)

    device_state["mode"] = row.mode
    device_state["light_state"] = bool(row.light_state)
    device_state["actual_light_state"] = bool(row.actual_light_state)
    device_state["alert_led_state"] = bool(row.alert_led_state)
    device_state["command_seq"] = int(row.command_seq)
    device_state["updated_at"] = now_iso
    return int(row.command_seq)


def evaluate_and_handle_env_alerts(
    db: Session,
    temperature: float | None,
    humidity: float | None,
) -> dict:
    from app.routers.control import device_state

    breaches: list[str] = []
    if temperature is not None and temperature > TEMP_ALERT_THRESHOLD:
        breaches.append(
            f"Temperature ({temperature}°C) exceeded threshold ({TEMP_ALERT_THRESHOLD}°C)"
        )
    if humidity is not None and humidity > HUMIDITY_ALERT_THRESHOLD:
        breaches.append(
            f"Humidity ({humidity}%) exceeded threshold ({HUMIDITY_ALERT_THRESHOLD}%)"
        )

    now = datetime.now(timezone.utc)

    if breaches:
        current_seq = _persist_alert_led_state(
            db=db,
            device_state=device_state,
            new_led_state=True,
            now=now,
        )

        last_notified = _alert_tracker["last_notified_at"]
        in_cooldown = (
            last_notified is not None
            and (now - last_notified) < timedelta(minutes=ALERT_COOLDOWN_MINUTES)
        )

        if not in_cooldown:
            details_text = "; ".join(breaches)
            title = "Thermal & Humidity Early Warning"
            message = f"{details_text}. Warning LED on GPIO {ALERT_LED_GPIO} activated."

            save_and_broadcast_notification(
                db=db,
                event_type="ENVIRONMENTAL_ALERT",
                severity="WARNING",
                title=title,
                message=message,
                target_roles=None,
            )

            log_security_event(
                db=db,
                event_type="ENV_THRESHOLD_ALERT",
                severity="WARNING",
                actor="DHT22/GPIO",
                details=message,
            )

            ws_manager.broadcast_sync({
                "type": "environmental_alert",
                "data": {
                    "severity": "WARNING",
                    "title": title,
                    "message": message,
                    "temperature": temperature,
                    "humidity": humidity,
                    "breaches": breaches,
                    "alert_led_state": True,
                    "command_seq": current_seq,
                },
            })

            _send_brevo_alert_emails(
                db=db,
                subject=f"[SmartHome-PQC] {title}",
                body=f"{message}\nTimestamp (UTC): {now.isoformat().replace('+00:00', 'Z')}",
            )

            _alert_tracker["is_active"] = True
            _alert_tracker["last_notified_at"] = now

        return {
            "alert_triggered": True,
            "alert_led_state": True,
            "command_seq": current_seq,
            "breaches": breaches,
        }

    if _alert_tracker["is_active"] or device_state.get("alert_led_state"):
        current_seq = _persist_alert_led_state(
            db=db,
            device_state=device_state,
            new_led_state=False,
            now=now,
        )
        _alert_tracker["is_active"] = False

        ws_manager.broadcast_sync({
            "type": "alert_cleared",
            "data": {
                "message": "Environmental conditions returned to normal",
                "alert_led_state": False,
                "command_seq": current_seq,
                "temperature": temperature,
                "humidity": humidity,
            },
        })

    return {
        "alert_triggered": False,
        "alert_led_state": False,
        "breaches": [],
    }