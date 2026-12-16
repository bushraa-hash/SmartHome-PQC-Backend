import asyncio
from datetime import datetime, timezone
from typing import Any

from fastapi import WebSocket


class NotificationManager:

    def __init__(self):
        self.active_connections: list[tuple[WebSocket, str]] = []
        self.main_loop: asyncio.AbstractEventLoop | None = None

    async def connect(self, websocket: WebSocket, role: str):
        await websocket.accept()

        self.main_loop = asyncio.get_running_loop()
        self.active_connections.append((websocket, role))

    def disconnect(self, websocket: WebSocket):
        self.active_connections = [
            (ws, role)
            for ws, role in self.active_connections
            if ws is not websocket
        ]

    async def broadcast(
        self,
        message: dict[str, Any],
        allowed_roles: set[str] | None = None,
    ):

        payload = {
            **message,
            "timestamp": datetime.now(timezone.utc)
            .isoformat()
            .replace("+00:00", "Z"),
        }

        disconnected = []

        for connection, role in list(self.active_connections):

            if allowed_roles is not None and role not in allowed_roles:
                continue

            try:
                await connection.send_json(payload)

            except Exception:
                disconnected.append(connection)

        for connection in disconnected:
            self.disconnect(connection)

    def broadcast_sync(
        self,
        message: dict[str, Any],
        allowed_roles: set[str] | None = None,
    ):
        """
        Safe broadcasting from synchronous FastAPI endpoints.
        """

        loop = self.main_loop

        if loop is None or loop.is_closed():
            return

        try:
            current_loop = asyncio.get_running_loop()

            if current_loop is loop:
                loop.create_task(
                    self.broadcast(message, allowed_roles)
                )
            else:
                asyncio.run_coroutine_threadsafe(
                    self.broadcast(message, allowed_roles),
                    loop,
                )

        except RuntimeError:
            asyncio.run_coroutine_threadsafe(
                self.broadcast(message, allowed_roles),
                loop,
            )


ws_manager = NotificationManager()
