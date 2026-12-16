
from datetime import datetime, timezone
from sqlalchemy.orm import Session

from app.models import Notification
from app.services.ws_manager import ws_manager


def save_and_broadcast_notification(
    db: Session,
    event_type: str,
    title: str,
    message: str,
    severity: str = "INFO",
    target_roles: list[str] | None = None,
) -> Notification:

    roles_str = (
        ",".join(target_roles)
        if target_roles
        else None
    )

    notif = Notification(
        event_type=event_type,
        severity=severity,
        title=title,
        message=message,
        target_roles=roles_str,
        is_read=False,
        created_at=datetime.now(timezone.utc),
    )

    db.add(notif)
    db.commit()
    db.refresh(notif)

    notification_data = {
        "id": notif.id,
        "event_type": notif.event_type,
        "severity": notif.severity,
        "title": notif.title,
        "message": notif.message,
        "is_read": notif.is_read,
        "created_at": notif.created_at.isoformat(),
    }

    ws_manager.broadcast_sync({
        "type": "notification",
        "data": notification_data,
    }, allowed_roles=set(target_roles) if target_roles else None)

    return notif
