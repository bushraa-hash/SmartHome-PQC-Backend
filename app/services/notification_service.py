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
    roles_str = ",".join(target_roles) if target_roles else None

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

    allowed_set = set(target_roles) if target_roles else None
    ws_manager.broadcast_sync(
        {
            "id": notif.id,
            "type": notif.event_type,
            "severity": notif.severity,
            "title": notif.title,
            "message": notif.message,
            "is_read": notif.is_read,
        },
        allowed_roles=allowed_set,
    )

    return notif