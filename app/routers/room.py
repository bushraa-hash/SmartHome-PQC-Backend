from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.core.security import require_roles
from app.database import get_db
from app.models import SensorReading, User
from app.schemas import SensorReadingResponse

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

    if temp > 28.0 or humidity > 70.0:
        reasons = []
        if temp > 28.0:
            reasons.append(f"high temperature ({temp}°C)")
        if humidity > 70.0:
            reasons.append(f"high humidity ({humidity}%)")
        return {
            "status": "WARM_OR_HUMID",
            "label": "Humid / Hot",
            "color": "red",
            "reasons": reasons,
            "recommendation": "Turn on cooling or ventilation and check room airflow.",
        }

    if temp < 18.0 or humidity < 30.0:
        reasons = []
        if temp < 18.0:
            reasons.append(f"low temperature ({temp}°C)")
        if humidity < 30.0:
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


# 5. GET /api/sensors/latest - آخر قراءات الحساسات
@router.get("/api/sensors/latest", response_model=SensorReadingResponse)
def get_latest_sensor_reading(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("super_admin", "admin", "normal_user")),
):
    latest = db.query(SensorReading).order_by(SensorReading.id.desc()).first()
    if latest is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No sensor readings found yet",
        )
    return latest


# 6. GET /api/room/comfort - حالة راحة الغرفة (السيناريو 3)
@router.get("/api/room/comfort")
def get_room_comfort(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("super_admin", "admin", "normal_user")),
):
    latest = db.query(SensorReading).order_by(SensorReading.id.desc()).first()
    if latest is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No sensor readings available to evaluate room comfort",
        )

    comfort = _evaluate_comfort(latest.temperature, latest.humidity)
    return {
        "temperature": latest.temperature,
        "humidity": latest.humidity,
        "motion": latest.motion,
        "comfort": comfort,
    }