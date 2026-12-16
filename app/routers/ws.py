from fastapi import APIRouter, WebSocket, WebSocketDisconnect
import jwt
from jwt.exceptions import InvalidTokenError

from app.core.config import ALGORITHM, SECRET_KEY
from app.database import SessionLocal
from app.models import User
from app.services.ws_manager import ws_manager


router = APIRouter(tags=["WebSockets"])


def get_authenticated_user(token: str | None):

    if not token:
        return None

    try:
        payload = jwt.decode(
            token,
            SECRET_KEY,
            algorithms=[ALGORITHM],
        )

        if payload.get("type") not in (None, "access"):
            return None

        user_id = payload.get("sub")

        if user_id is None:
            return None

        db = SessionLocal()

        try:
            user = (
                db.query(User)
                .filter(User.id == int(user_id))
                .first()
            )

            if user and user.is_active and user.status == "active":
                return {
                    "id": user.id,
                    "role": user.role,
                }

            return None

        finally:
            db.close()

    except (InvalidTokenError, ValueError, TypeError):
        return None


@router.websocket("/ws")
@router.websocket("/ws/notifications")
async def websocket_endpoint(
    websocket: WebSocket,
    token: str | None = None,
):

    user = get_authenticated_user(token)

    if user is None:
        await websocket.close(code=1008)
        return

    await ws_manager.connect(
        websocket,
        role=user["role"],
    )

    try:

        while True:

            # استقبال رسائل الاتصال والمحافظة عليه
            message = await websocket.receive_text()

            if message == "ping":
                await websocket.send_json({
                    "type": "pong"
                })

    except WebSocketDisconnect:

        ws_manager.disconnect(websocket)

    except Exception:

        ws_manager.disconnect(websocket)
