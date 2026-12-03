import asyncio
from datetime import datetime, timezone
from typing import Any
from fastapi import WebSocket


class NotificationManager:
    def __init__(self) -> None:
        # كل اتصال بنخزن معه دور المستخدم حتى نتحكم مين يوصله أي إشعار
        self.active_connections: list[tuple[WebSocket, str | None]] = []

    async def connect(self, websocket: WebSocket, role: str | None = None) -> None:
        await websocket.accept()
        self.active_connections.append((websocket, role))

    def disconnect(self, websocket: WebSocket) -> None:
        self.active_connections = [
            (ws, r) for (ws, r) in self.active_connections if ws is not websocket
        ]

    async def broadcast(
        self,
        message: dict[str, Any],
        allowed_roles: set[str] | None = None,
    ) -> None:
        payload = {
            **message,
            "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        }
        disconnected: list[WebSocket] = []

        for connection, role in self.active_connections:
            if allowed_roles is not None and role not in allowed_roles:
                continue
            try:
                await connection.send_json(payload)
            except Exception:
                disconnected.append(connection)

        for conn in disconnected:
            self.disconnect(conn)

    def broadcast_sync(
        self,
        message: dict[str, Any],
        allowed_roles: set[str] | None = None,
    ) -> None:
        try:
            loop = asyncio.get_running_loop()
            loop.create_task(self.broadcast(message, allowed_roles=allowed_roles))
        except RuntimeError:
            asyncio.run(self.broadcast(message, allowed_roles=allowed_roles))


ws_manager = NotificationManager()