from fastapi import APIRouter, WebSocket, WebSocketDisconnect
import jwt
from jwt.exceptions import InvalidTokenError

from app.core.config import ALGORITHM, SECRET_KEY
from app.database import SessionLocal
from app.models import User
from app.services.ws_manager import ws_manager

router = APIRouter(tags=["WebSockets"])


def _get_role_from_token(token: str | None) -> str | None:
    if not token:
        return None
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        if payload.get("type") not in (None, "access"):
            return None
        user_id = payload.get("sub")
        if user_id is None:
            return None
        db = SessionLocal()
        try:
            user = db.query(User).filter(User.id == int(user_id)).first()
            if user and user.is_active:
                return user.role
            return None
        finally:
            db.close()
    except (InvalidTokenError, ValueError, TypeError):
        return None


@router.websocket("/ws/notifications")
async def notifications_websocket(websocket: WebSocket, token: str | None = None):
    role = _get_role_from_token(token)
    await ws_manager.connect(websocket, role=role)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        ws_manager.disconnect(websocket)