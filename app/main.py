import asyncio
import os
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import inspect, text

from app.core.security import hash_password
from app.database import Base, SessionLocal, engine
from app.models import Device, User
from app.routers import auth, control, devices, logs, notifications, pqc, room, sensors, ws
from app.services.pi_monitor import monitor_raspberry_pi

with engine.begin() as conn:
    if engine.dialect.name == "postgresql":
        inspector = inspect(conn)
        if inspector.has_table("users"):
            conn.execute(text("ALTER TABLE users ADD COLUMN IF NOT EXISTS last_login_at TIMESTAMPTZ NULL"))
            conn.execute(text("ALTER TABLE users ADD COLUMN IF NOT EXISTS session_expires_at TIMESTAMPTZ NULL"))
        if inspector.has_table("device_states"):
            conn.execute(
                text("ALTER TABLE device_states ADD COLUMN IF NOT EXISTS command_seq INTEGER NOT NULL DEFAULT 0")
            )


def seed_devices():
    db = SessionLocal()

    try:
        initial_devices = [
            {
                "component_name": "DHT22 Temperature and Humidity Sensor",
                "component_type": "sensor",
                "gpio_pin": 4,
            },
            {
                "component_name": "PIR Motion Sensor",
                "component_type": "sensor",
                "gpio_pin": 27,
            },
            {
                "component_name": "1-Channel Relay",
                "component_type": "actuator",
                "gpio_pin": 17,
            },
            {
                "component_name": "Smart Light LED",
                "component_type": "actuator",
                "gpio_pin": 17,
            },
            {
                "component_name": "Warning LED",
                "component_type": "actuator",
                "gpio_pin": 23,
            },
        ]

        for device_data in initial_devices:
            existing_device = (
                db.query(Device)
                .filter(
                    Device.component_name
                    == device_data["component_name"]
                )
                .first()
            )

            if existing_device:
                existing_device.component_type = (
                    device_data["component_type"]
                )
                existing_device.gpio_pin = (
                    device_data["gpio_pin"]
                )
            else:
                db.add(
                    Device(
                        **device_data,
                        status="ready"
                    )
                )

        db.commit()

    except Exception:
        db.rollback()
        raise

    finally:
        db.close()


def seed_admin():
    admin_email = os.getenv("ADMIN_EMAIL", "").strip().lower()
    admin_password = os.getenv("ADMIN_PASSWORD", "").strip()
    admin_name = os.getenv("ADMIN_FULL_NAME", "Admin").strip()

    if not admin_email or not admin_password:
        return

    db = SessionLocal()
    try:
        existing = db.query(User).filter(User.email == admin_email).first()
        if existing is not None:
            return

        admin_user = User(
            full_name=admin_name,
            email=admin_email,
            hashed_password=hash_password(admin_password),
            role="super_admin",
            status="active",
            is_active=True,
        )
        db.add(admin_user)
        db.commit()
    finally:
        db.close()


@asynccontextmanager
async def lifespan(app: FastAPI):
    Base.metadata.create_all(bind=engine)
    seed_devices()
    seed_admin()
    monitor_task = asyncio.create_task(monitor_raspberry_pi())
    try:
        yield
    finally:
        monitor_task.cancel()
        try:
            await monitor_task
        except asyncio.CancelledError:
            pass


app = FastAPI(
    title="SmartHome-PQC API",
    description="Backend API for a Raspberry Pi 5 Smart Home System",
    version="1.0.0",
    lifespan=lifespan,
)

# إعداد CORS
allowed_origins = [
    "http://127.0.0.1:5500",
    "http://localhost:5500",
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(control.router)
app.include_router(devices.router)
app.include_router(sensors.router)
app.include_router(auth.router)
app.include_router(pqc.router)
app.include_router(logs.router)
app.include_router(notifications.router)
app.include_router(ws.router)
app.include_router(room.router)


@app.get("/")
def root():
    return {
        "message": "SmartHome-PQC Backend is running"
    }


@app.api_route("/health", methods=["GET", "HEAD"])
def health_check():
    return {
        "status": "healthy"
    }