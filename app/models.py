from datetime import datetime, timezone

from sqlalchemy import (
    Column,
    Integer,
    String,
    Float,
    Boolean,
    DateTime,
)

from app.database import Base


class Device(Base):
    __tablename__ = "devices"

    id = Column(Integer, primary_key=True, index=True)
    component_name = Column(String(100), nullable=False)
    component_type = Column(String(50), nullable=False)
    gpio_pin = Column(Integer, nullable=True)
    status = Column(String(20), default="ready", nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow)


class SensorReading(Base):
    __tablename__ = "sensor_readings"

    id = Column(Integer, primary_key=True, index=True)
    temperature = Column(Float, nullable=True)
    humidity = Column(Float, nullable=True)
    motion = Column(Boolean, default=False, nullable=False)
    timestamp = Column(DateTime, default=datetime.utcnow)


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    full_name = Column(String(150), nullable=False)
    email = Column(
        String(255),
        unique=True,
        index=True,
        nullable=False
    )
    hashed_password = Column(String(255), nullable=False)
    role = Column(
        String(30),
        nullable=False,
        default="normal_user"
    )
    status = Column(
        String(20),
        nullable=False,
        default="active"
    )  # pending, active, disabled, rejected
    is_active = Column(
        Boolean,
        nullable=False,
        default=True
    )
    created_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc)
    )
    requested_at = Column(DateTime(timezone=True), nullable=True)
    approved_at = Column(DateTime(timezone=True), nullable=True)
    rejected_at = Column(DateTime(timezone=True), nullable=True)
    disabled_at = Column(DateTime(timezone=True), nullable=True)
    reactivated_at = Column(DateTime(timezone=True), nullable=True)
    last_login_at = Column(DateTime(timezone=True), nullable=True)
    session_expires_at = Column(DateTime(timezone=True), nullable=True)


class SecurityLog(Base):
    __tablename__ = "security_logs"

    id = Column(Integer, primary_key=True, index=True)
    event_type = Column(String(50), nullable=False, index=True)
    severity = Column(String(20), nullable=False, default="INFO")  # INFO, WARNING, CRITICAL
    actor = Column(String(150), nullable=True)                     # email or device_id
    details = Column(String(500), nullable=False)
    timestamp = Column(DateTime, default=datetime.utcnow, nullable=False)


class Notification(Base):
    __tablename__ = "notifications"

    id = Column(Integer, primary_key=True, index=True)
    event_type = Column(String(60), nullable=False, index=True)
    severity = Column(String(20), nullable=False, default="INFO")  # INFO, WARNING, CRITICAL
    title = Column(String(150), nullable=False)
    message = Column(String(500), nullable=False)
    target_roles = Column(String(120), nullable=True)  # مثال: "super_admin,admin" أو None للجميع
    is_read = Column(Boolean, default=False, nullable=False)
    created_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )


class DeviceState(Base):
    __tablename__ = "device_states"

    id = Column(Integer, primary_key=True, index=True)
    mode = Column(String(20), default="AUTO", nullable=False)
    light_state = Column(Boolean, default=False, nullable=False)
    actual_light_state = Column(Boolean, default=False, nullable=False)
    alert_led_state = Column(Boolean, default=False, nullable=False)
    command_seq = Column(Integer, default=0, nullable=False)
    updated_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )


class PQCDeviceSequence(Base):
    __tablename__ = "pqc_device_sequences"

    id = Column(Integer, primary_key=True, index=True)
    device_id = Column(String(120), unique=True, index=True, nullable=False)
    last_sequence_number = Column(Integer, default=0, nullable=False)
    updated_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )


class PQCTraceRecord(Base):
    __tablename__ = "pqc_traces"

    id = Column(Integer, primary_key=True, index=True)
    trace_key = Column(String(32), unique=True, index=True, nullable=False)
    trace_json = Column(String, nullable=False)
    keys_json = Column(String, nullable=True)
    updated_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )