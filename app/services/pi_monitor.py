import asyncio
from datetime import datetime, timezone

from app.database import SessionLocal
from app.models import SensorReading
from app.services.ws_manager import ws_manager

CHECK_INTERVAL = 5
OFFLINE_THRESHOLD = 50
_last_online_state: bool | None = None


def get_pi_connection_snapshot() -> dict:
    db = SessionLocal()
    try:
        reading = (
            db.query(SensorReading)
            .order_by(SensorReading.timestamp.desc(), SensorReading.id.desc())
            .first()
        )
        if not reading or not reading.timestamp:
            return {
                "status": "offline",
                "online": False,
                "last_seen": None,
                "seconds_since_last_reading": None,
            }

        ts = reading.timestamp
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        else:
            ts = ts.astimezone(timezone.utc)

        now = datetime.now(timezone.utc)
        seconds_since_last = round(max(0.0, (now - ts).total_seconds()), 1)
        online = seconds_since_last <= OFFLINE_THRESHOLD

        return {
            "status": "online" if online else "offline",
            "online": online,
            "last_seen": ts.isoformat().replace("+00:00", "Z"),
            "seconds_since_last_reading": seconds_since_last,
        }
    finally:
        db.close()


async def monitor_raspberry_pi() -> None:
    global _last_online_state

    while True:
        try:
            snapshot = get_pi_connection_snapshot()
            current_online = snapshot["online"]

            if _last_online_state is None:
                _last_online_state = current_online
            elif current_online != _last_online_state:
                _last_online_state = current_online
                event_type = "raspberry_pi_status" if current_online else "raspberry_pi_offline"
                ws_manager.broadcast_sync({
                    "type": event_type,
                    "data": snapshot,
                })
        except Exception:
            pass

        await asyncio.sleep(CHECK_INTERVAL)