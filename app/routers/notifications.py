from datetime import datetime
from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, ConfigDict, field_serializer
from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.core.security import require_roles
from app.database import get_db
from app.models import Notification, User
from app.schemas import _format_utc_z

router = APIRouter(
    prefix="/api/notifications",
    tags=["Notifications"],
)


class NotificationResponse(BaseModel):
    id: int
    event_type: str
    severity: str
    title: str
    message: str
    is_read: bool
    created_at: datetime

    @field_serializer("created_at")
    def serialize_created_at(self, value: datetime) -> str:
        return _format_utc_z(value)

    model_config = ConfigDict(from_attributes=True)


def _role_filter(role: str):
    return or_(
        Notification.target_roles.is_(None),
        Notification.target_roles == role,
        Notification.target_roles.startswith(role + ","),
        Notification.target_roles.endswith("," + role),
        Notification.target_roles.contains("," + role + ","),
    )

# 1. GET /api/notifications - جلب الإشعارات
@router.get("", response_model=list[NotificationResponse])
def get_notifications(
    limit: int = Query(default=50, ge=1, le=200),
    unread_only: bool = Query(default=False),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("super_admin", "admin", "normal_user")),
):
    query = db.query(Notification).filter(_role_filter(current_user.role))
    if unread_only:
        query = query.filter(Notification.is_read.is_(False))
    return query.order_by(Notification.id.desc()).limit(limit).all()


# 2. GET /api/notifications/unread-count - عدد الإشعارات غير المقروءة
@router.get("/unread-count")
def get_unread_count(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("super_admin", "admin", "normal_user")),
):
    count = (
        db.query(Notification)
        .filter(
            _role_filter(current_user.role),
            Notification.is_read.is_(False),
        )
        .count()
    )
    return {"unread_count": count}


# 3. PATCH /api/notifications/{id}/read - تحديد إشعار كمقروء
@router.patch("/{notification_id}/read", response_model=NotificationResponse)
def mark_notification_as_read(
    notification_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("super_admin", "admin", "normal_user")),
):
    notif = (
        db.query(Notification)
        .filter(
            Notification.id == notification_id,
            _role_filter(current_user.role),
        )
        .first()
    )
    if notif is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Notification not found",
        )

    notif.is_read = True
    db.commit()
    db.refresh(notif)
    return notif


# 4. PATCH /api/notifications/read-all - تحديد الجميع كمقروء
@router.patch("/read-all")
def mark_all_notifications_as_read(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("super_admin", "admin", "normal_user")),
):
    updated_count = (
        db.query(Notification)
        .filter(
            _role_filter(current_user.role),
            Notification.is_read.is_(False),
        )
        .update({"is_read": True}, synchronize_session=False)
    )
    db.commit()
    return {"message": "All notifications marked as read", "updated": updated_count}