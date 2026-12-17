from datetime import datetime, timezone
from typing import Literal, Optional
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.core.pqc import b64_encode
from app.core.pqc_manager import pqc_manager
from app.core.security import require_roles
from app.database import get_db
from app.models import DeviceState, SensorReading, User
from app.services import ws_manager
from app.services.audit_service import log_security_event
from app.services.pqc_trace_service import pqc_trace_store


router = APIRouter(
    prefix="/api/control",
    tags=["Control"]
)

PI_CONTROL_ONLINE_THRESHOLD_SECONDS = 50

device_state = {
    "mode": "AUTO",              # AUTO أو MANUAL
    "light_state": False,        # True = ON, False = OFF
    "actual_light_state": False, # الحالة الفعلية للريلاي القادمة من Raspberry Pi
    "alert_led_state": False,    # True = ON (تنبيه حرارة/رطوبة), False = OFF
    "command_seq": 0,            # رقم تسلسلي لأوامر التحكم محفوظ في قاعدة البيانات
    "updated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
}


class ControlCommand(BaseModel):
    mode: Optional[Literal["AUTO", "MANUAL"]] = None
    light_state: Optional[bool] = None


def _serialize_utc(dt: datetime | None) -> str:
    if dt is None:
        dt = datetime.now(timezone.utc)
    elif dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)
    return dt.isoformat().replace("+00:00", "Z")


def sync_device_state_from_db(db: Session) -> dict:
    row = db.query(DeviceState).order_by(DeviceState.id.asc()).first()
    if row is None:
        now = datetime.now(timezone.utc)
        row = DeviceState(
            mode=device_state["mode"],
            light_state=bool(device_state["light_state"]),
            actual_light_state=bool(device_state["actual_light_state"]),
            alert_led_state=bool(device_state["alert_led_state"]),
            command_seq=int(device_state.get("command_seq", 0)),
            updated_at=now,
        )
        db.add(row)
        db.commit()
        db.refresh(row)

    device_state["mode"] = row.mode
    device_state["light_state"] = bool(row.light_state)
    device_state["actual_light_state"] = bool(row.actual_light_state)
    device_state["alert_led_state"] = bool(row.alert_led_state)
    device_state["command_seq"] = int(row.command_seq or 0)
    device_state["updated_at"] = _serialize_utc(row.updated_at)
    return device_state


def persist_device_state(db: Session) -> dict:
    row = db.query(DeviceState).order_by(DeviceState.id.asc()).first()
    now = datetime.now(timezone.utc)
    if row is None:
        row = DeviceState(updated_at=now)
        db.add(row)

    row.mode = device_state["mode"]
    row.light_state = bool(device_state["light_state"])
    row.actual_light_state = bool(device_state["actual_light_state"])
    row.alert_led_state = bool(device_state["alert_led_state"])
    row.command_seq = int(device_state.get("command_seq", 0))
    row.updated_at = now
    db.commit()
    db.refresh(row)

    device_state["command_seq"] = int(row.command_seq or 0)
    device_state["updated_at"] = _serialize_utc(row.updated_at)
    return device_state


def _get_pi_connection_status(db: Session) -> tuple[bool, Optional[float], str]:
    latest_reading = (
        db.query(SensorReading)
        .order_by(SensorReading.timestamp.desc(), SensorReading.id.desc())
        .first()
    )

    if not latest_reading or not latest_reading.timestamp:
        return False, None, "Raspberry Pi is offline: no sensor reading received yet."

    ts = latest_reading.timestamp
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    else:
        ts = ts.astimezone(timezone.utc)

    now = datetime.now(timezone.utc)
    seconds_since_last = round(max(0.0, (now - ts).total_seconds()), 1)

    if seconds_since_last > PI_CONTROL_ONLINE_THRESHOLD_SECONDS:
        return (
            False,
            seconds_since_last,
            f"Raspberry Pi is offline (last reading {seconds_since_last}s ago). Control is disabled while offline.",
        )

    return True, seconds_since_last, "Raspberry Pi is online."


@router.get("/state")
def get_control_state(db: Session = Depends(get_db)):
    """الرازبيري والواجهة بيطلبوا هذا الرابط لمعرفة الوضع الحالي وحالة الضوء (موقّع بـ ML-DSA-65)"""
    sync_device_state_from_db(db)
    payload = {
        "mode": device_state["mode"],
        "light_state": device_state["light_state"],
        "alert_led_state": device_state["alert_led_state"],
        "command_seq": device_state["command_seq"],
    }
    signature = pqc_manager.sign_payload(payload)
    return {
        **device_state,
        "signature": signature,
    }


@router.post("/command")
def update_control_state(
    command: ControlCommand,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("super_admin", "admin", "normal_user")),
):
    """إرسال أمر لتغيير الوضع (AUTO/MANUAL) أو تشغيل/إطفاء الضوء (محمي بـ JWT ويشترط اتصال الرازبيري)"""
    sync_device_state_from_db(db)

    pi_online, seconds_since_last, status_msg = _get_pi_connection_status(db)
    if not pi_online:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={
                "error": "RASPBERRY_PI_OFFLINE",
                "message": status_msg,
                "raspberry_pi_online": False,
                "seconds_since_last_reading": seconds_since_last,
            },
        )

    if command.mode is None and command.light_state is None:
        raise HTTPException(
            status_code=400,
            detail="You must provide at least 'mode' or 'light_state'."
        )

    if command.mode is not None:
        device_state["mode"] = command.mode
        if command.mode == "AUTO":
            device_state["light_state"] = False
            device_state["actual_light_state"] = False

    if command.light_state is not None:
        if device_state["mode"] != "MANUAL":
            raise HTTPException(
                status_code=400,
                detail="Cannot manually control light while in AUTO mode. Switch to MANUAL first."
            )
        device_state["light_state"] = command.light_state

    device_state["command_seq"] = int(device_state.get("command_seq", 0)) + 1
    persist_device_state(db)

    actor_name = getattr(current_user, "email", None) or getattr(current_user, "username", "dashboard")

    signed_payload = {
        "mode": device_state["mode"],
        "light_state": device_state["light_state"],
        "alert_led_state": device_state["alert_led_state"],
        "command_seq": device_state["command_seq"],
    }
    signature = pqc_manager.sign_payload(signed_payload)

    pqc_trace_store.record_downlink(
        actor=actor_name,
        command_input={
            "mode": command.mode,
            "light_state": command.light_state,
        },
        updated_state=dict(device_state),
        signed_payload=signed_payload,
        signature=signature,
        server_dsa_public_key=b64_encode(pqc_manager.server_dsa_pk),
    )

    log_security_event(
        db=db,
        event_type="CONTROL_COMMAND",
        severity="INFO",
        actor=actor_name,
        details=(
            f"Mode={device_state['mode']}, "
            f"Light={'ON' if device_state['light_state'] else 'OFF'}, "
            f"Seq={device_state['command_seq']}"
        ),
    )

    broadcast_fn = getattr(ws_manager, "broadcast_sync", None)
    if callable(broadcast_fn):
        broadcast_fn({
            "type": "device_state_update",
            "data": {
                "mode": device_state["mode"],
                "light_state": device_state["light_state"],
                "actual_light_state": device_state["actual_light_state"],
                "alert_led_state": device_state["alert_led_state"],
                "command_seq": device_state["command_seq"],
                "updated_at": device_state["updated_at"],
            }
        })

    return {
        "message": "Command applied successfully",
        "raspberry_pi_online": True,
        "state": device_state
    }