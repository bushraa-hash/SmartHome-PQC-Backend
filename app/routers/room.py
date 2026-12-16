
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.core.security import require_roles
from app.database import get_db
from app.models import SensorReading, User
from app.core.config import (
    TEMP_COMFORT_MIN_THRESHOLD,
    TEMP_COMFORT_MAX_THRESHOLD,
    HUMIDITY_COMFORT_MIN_THRESHOLD,
    HUMIDITY_COMFORT_MAX_THRESHOLD,
)

router = APIRouter(
    tags=["Sensors & Room Comfort"],
)


def _evaluate_comfort(temp: float | None, humidity: float | None) -> dict:
    if temp is None or humidity is None:
        return {
            "status": "UNKNOWN",
            "label": "Incomplete Sensor Data",
            "color": "gray",
            "recommendation": "Waiting for valid temperature and humidity readings.",
        }

    if (
        temp > TEMP_COMFORT_MAX_THRESHOLD
        or humidity > HUMIDITY_COMFORT_MAX_THRESHOLD
    ):
        reasons = []

        if temp > TEMP_COMFORT_MAX_THRESHOLD:
            reasons.append(f"high temperature ({temp}°C)")

        if humidity > HUMIDITY_COMFORT_MAX_THRESHOLD:
            reasons.append(f"high humidity ({humidity}%)")

        return {
            "status": "WARM_OR_HUMID",
            "label": "Humid / Hot",
            "color": "red",
            "reasons": reasons,
            "recommendation": "Turn on cooling or ventilation and check room airflow.",
        }

    if (
        temp < TEMP_COMFORT_MIN_THRESHOLD
        or humidity < HUMIDITY_COMFORT_MIN_THRESHOLD
    ):
        reasons = []

        if temp < TEMP_COMFORT_MIN_THRESHOLD:
            reasons.append(f"low temperature ({temp}°C)")

        if humidity < HUMIDITY_COMFORT_MIN_THRESHOLD:
            reasons.append(f"low humidity ({humidity}%)")

        return {
            "status": "COOL_OR_DRY",
            "label": "Dry / Cold",
            "color": "blue",
            "reasons": reasons,
            "recommendation": "Adjust heating or humidity level for better comfort.",
        }

    return {
        "status": "COMFORTABLE",
        "label": "Comfortable",
        "color": "green",
        "reasons": [],
        "recommendation": "Temperature and humidity are within ideal comfort range.",
    }

@router.get("/api/room/comfort")
def get_room_comfort(
    db: Session = Depends(get_db),
    current_user: User = Depends(
        require_roles("super_admin", "admin", "normal_user")
    ),
):

    latest = (
        db.query(SensorReading)
        .order_by(
            SensorReading.timestamp.desc(),
            SensorReading.id.desc()
        )
        .first()
    )

    if latest is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No sensor readings available to evaluate room comfort",
        )

    comfort = _evaluate_comfort(
        latest.temperature,
        latest.humidity
    )

    return {
        "temperature": latest.temperature,
        "humidity": latest.humidity,
        "motion": latest.motion,
        "comfort": comfort,
    }
