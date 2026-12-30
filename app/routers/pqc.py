from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.core.config import ALLOWED_PQC_DEVICE_IDS
from app.core.pqc import b64_decode, b64_encode, decrypt_json, verify_signature
from app.core.pqc_manager import pqc_manager
from app.core.security import require_roles
from app.database import get_db
from app.models import DeviceState, PQCDeviceSequence, SensorReading, User
from app.schemas import ControlVerificationReport, SensorReadingResponse
from app.services.alert_service import evaluate_and_handle_env_alerts
from app.services.audit_service import log_security_event
from app.services.pqc_trace_service import pqc_trace_store
from app.services.ws_manager import ws_manager

router = APIRouter(
    prefix="/api/pqc",
    tags=["Post-Quantum Cryptography (PQC)"],
)

PI_ONLINE_THRESHOLD_SECONDS = 50


class HandshakeRequest(BaseModel):
    device_id: str
    kem_ciphertext: str
    device_dsa_public_key: str


class EncryptedSensorPayload(BaseModel):
    device_id: str
    nonce: str
    ciphertext: str
    signature: str


def _build_pi_status(db: Session) -> dict:
    latest_reading = (
        db.query(SensorReading)
        .order_by(SensorReading.timestamp.desc(), SensorReading.id.desc())
        .first()
    )

    pi_online = False
    last_seen = None
    seconds_since_last = None

    if latest_reading and latest_reading.timestamp:
        ts = latest_reading.timestamp
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        else:
            ts = ts.astimezone(timezone.utc)

        now = datetime.now(timezone.utc)
        seconds_since_last = round(max(0.0, (now - ts).total_seconds()), 1)
        pi_online = seconds_since_last <= PI_ONLINE_THRESHOLD_SECONDS
        last_seen = ts.isoformat().replace("+00:00", "Z")

    return {
        "status": "online" if pi_online else "offline",
        "online": pi_online,
        "last_seen": last_seen,
        "seconds_since_last_reading": seconds_since_last,
    }


def _sync_actual_light_state(db: Session, actual_light: object) -> dict:
    """تحديث الحالة الفعلية للضوء في device_state وقاعدة البيانات دون كسر وضع MANUAL."""
    if not isinstance(actual_light, bool):
        return {}

    synced = {"actual_light_state": actual_light}
    now = datetime.now(timezone.utc)
    now_iso = now.isoformat().replace("+00:00", "Z")

    try:
        from app.routers import control as control_router

        state = getattr(control_router, "device_state", None)
        row = db.query(DeviceState).order_by(DeviceState.id.asc()).first()
        if row is None:
            row = DeviceState(
                mode=state.get("mode", "AUTO") if isinstance(state, dict) else "AUTO",
                light_state=actual_light,
                actual_light_state=actual_light,
                alert_led_state=bool(state.get("alert_led_state", False)) if isinstance(state, dict) else False,
                updated_at=now,
            )
            db.add(row)
        else:
            row.actual_light_state = actual_light
            if row.mode == "AUTO":
                row.light_state = actual_light
            row.updated_at = now

        db.commit()
        db.refresh(row)

        if isinstance(state, dict):
            state["mode"] = row.mode
            state["actual_light_state"] = bool(row.actual_light_state)
            state["light_state"] = bool(row.light_state)
            state["alert_led_state"] = bool(row.alert_led_state)
            state["updated_at"] = now_iso

        synced["mode"] = row.mode
        synced["light_state"] = bool(row.light_state)
    except Exception:
        db.rollback()

    return synced


def _validate_and_advance_sequence(db: Session, device_id: str, seq_num: object) -> int:
    if isinstance(seq_num, bool) or not isinstance(seq_num, int) or seq_num <= 0:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Missing or invalid positive integer 'sequence_number' in encrypted payload.",
        )

    seq_row = (
        db.query(PQCDeviceSequence)
        .filter(PQCDeviceSequence.device_id == device_id)
        .first()
    )
    if seq_row is None:
        seq_row = PQCDeviceSequence(
            device_id=device_id,
            last_sequence_number=0,
            updated_at=datetime.now(timezone.utc),
        )
        db.add(seq_row)
        db.flush()

    if seq_num <= seq_row.last_sequence_number:
        log_security_event(
            db=db,
            event_type="PQC_REPLAY_ATTACK_DETECTED",
            severity="CRITICAL",
            actor=device_id,
            details=(
                f"Replay/stale packet blocked: received sequence_number={seq_num}, "
                f"expected > {seq_row.last_sequence_number}"
            ),
        )
        ws_manager.broadcast_sync(
            {
                "type": "security_alert",
                "data": {
                    "severity": "CRITICAL",
                    "event": "PQC_REPLAY_ATTACK_DETECTED",
                    "device_id": device_id,
                    "message": (
                        f"Replay attack blocked (seq={seq_num}, last_valid={seq_row.last_sequence_number})."
                    ),
                },
            },
            allowed_roles={"super_admin", "admin"},
        )
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={
                "error": "REPLAY_ATTACK_DETECTED",
                "message": (
                    f"Replay attack detected: sequence_number {seq_num} is not greater than "
                    f"last accepted sequence_number {seq_row.last_sequence_number}."
                ),
                "last_sequence_number": seq_row.last_sequence_number,
            },
        )

    seq_row.last_sequence_number = seq_num
    seq_row.updated_at = datetime.now(timezone.utc)
    return seq_num


def _broadcast_telemetry_ws(event_payload: dict) -> None:
    """بث التحديث الفوري عبر ws_manager."""
    ws_manager.broadcast_sync(event_payload)


@router.get("/status")
def get_pqc_and_device_status(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("super_admin", "admin", "normal_user")),
):
    """إرجاع حالة التشفير الكمي (PQC Active) وحالة اتصال Raspberry Pi (online/offline)"""
    pqc_info = pqc_manager.get_pqc_status()
    pi_status = _build_pi_status(db)

    return {
        **pqc_info,
        "raspberry_pi": pi_status,
    }


@router.get("/latest-trace")
def get_latest_pqc_trace(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("super_admin")),
):
    """إرجاع آخر مسار كامل لعمليات التشفير والتوقيع والتحكم (مخصص لـ super_admin فقط)"""
    trace_data = pqc_trace_store.get_full_trace()
    return {
        "role_allowed": "super_admin",
        "raspberry_pi": _build_pi_status(db),
        **trace_data,
    }


@router.post("/control/verification", status_code=status.HTTP_200_OK)
def receive_control_verification(
    report: ControlVerificationReport,
    db: Session = Depends(get_db),
):
    """استقبال تقرير التحقق من توقيع ML-DSA-65 و command_seq من بوابة الرازبيري وتحديث latest_downlink"""
    clean_device_id = (report.device_id or "").strip()
    if not clean_device_id or clean_device_id not in ALLOWED_PQC_DEVICE_IDS:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Device is not authorized to submit control verification reports",
        )

    session = pqc_manager.get_session(clean_device_id)
    if report.signature:
        if session is None or not session.get("device_dsa_pk"):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="No active PQC session for device signature verification",
            )

        canonical_target = {
            "device_id": clean_device_id,
            "command_seq": report.command_seq,
            "signature_valid": report.signature_valid,
            "sequence_valid": report.sequence_valid,
            "verified_at": report.verified_at,
            "detail": report.detail,
        }
        try:
            sig_ok = verify_signature(
                public_key=session["device_dsa_pk"],
                data=canonical_target,
                signature=b64_decode(report.signature),
            )
        except Exception:
            sig_ok = False

        if not sig_ok:
            log_security_event(
                db=db,
                event_type="PQC_VERIFICATION_REPORT_TAMPERED",
                severity="CRITICAL",
                actor=clean_device_id,
                details=f"Invalid ML-DSA-65 signature on control verification report (command_seq={report.command_seq})",
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Invalid ML-DSA-65 signature on verification report",
            )

    if not report.signature_valid:
        log_security_event(
            db=db,
            event_type="PQC_DOWNLINK_SIG_INVALID",
            severity="CRITICAL",
            actor=clean_device_id,
            details=report.detail or f"Gateway failed ML-DSA-65 verification for command_seq={report.command_seq}",
        )
        ws_manager.broadcast_sync(
            {
                "type": "security_alert",
                "data": {
                    "severity": "CRITICAL",
                    "event": "PQC_DOWNLINK_SIG_INVALID",
                    "device_id": clean_device_id,
                    "command_seq": report.command_seq,
                    "message": report.detail or "Gateway failed ML-DSA-65 signature check on control command.",
                },
            },
            allowed_roles={"super_admin", "admin"},
        )
    elif not report.sequence_valid:
        log_security_event(
            db=db,
            event_type="PQC_DOWNLINK_SEQ_REJECTED",
            severity="WARNING",
            actor=clean_device_id,
            details=report.detail or f"Gateway rejected command_seq={report.command_seq}",
        )

    updated_downlink = pqc_trace_store.record_downlink_verification(
        device_id=clean_device_id,
        command_seq=report.command_seq,
        signature_valid=report.signature_valid,
        sequence_valid=report.sequence_valid,
        verified_at=report.verified_at,
        detail=report.detail,
    )

    ws_manager.broadcast_sync(
        {
            "type": "downlink_verification_update",
            "data": updated_downlink.get("gateway_verification"),
        },
        allowed_roles={"super_admin"},
    )

    return {
        "status": "recorded",
        "gateway_verification": updated_downlink.get("gateway_verification"),
    }


@router.get("/public-keys")
def get_pqc_public_keys():
    """إرجاع مفاتيح السيرفر العامة (ML-KEM-768 و ML-DSA-65) لبدء الـ Handshake"""
    return pqc_manager.get_server_public_keys()


@router.post("/handshake")
def pqc_handshake(
    req: HandshakeRequest,
    db: Session = Depends(get_db),
):
    """إتمام تبادل المفاتيح (ML-KEM-768) وتسجيل مفتاح التوقيع العام للرازبيري"""
    clean_device_id = (req.device_id or "").strip()
    if not clean_device_id or clean_device_id not in ALLOWED_PQC_DEVICE_IDS:
        log_security_event(
            db=db,
            event_type="PQC_UNAUTHORIZED_DEVICE_HANDSHAKE",
            severity="WARNING",
            actor=req.device_id,
            details=f"Rejected PQC handshake from unauthorized device_id='{req.device_id}'",
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Device is not authorized for PQC handshake",
        )

    try:
        return pqc_manager.complete_handshake(
            device_id=clean_device_id,
            kem_ciphertext_b64=req.kem_ciphertext,
            device_dsa_public_key_b64=req.device_dsa_public_key,
        )
    except Exception as err:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"PQC Handshake failed: {err}",
        )


@router.post(
    "/sensors/readings",
    response_model=SensorReadingResponse,
    status_code=status.HTTP_201_CREATED,
)
def receive_encrypted_sensor_reading(
    payload: EncryptedSensorPayload,
    db: Session = Depends(get_db),
):
    """استقبال قراءات الحساسات مشفّرة (AES-256-GCM) وموقّعة (ML-DSA-65)"""
    session = pqc_manager.get_session(payload.device_id)
    if session is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="No active PQC session. Perform /api/pqc/handshake first.",
        )

    encrypted_envelope = {
        "nonce": payload.nonce,
        "ciphertext": payload.ciphertext,
    }

    # 1. التحقق من توقيع ML-DSA-65 قبل فك التشفير (Verify-then-Decrypt)
    is_valid = verify_signature(
        public_key=session["device_dsa_pk"],
        data=encrypted_envelope,
        signature=b64_decode(payload.signature),
    )
    if not is_valid:
        log_security_event(
            db=db,
            event_type="PQC_TAMPERING_DETECTED",
            severity="CRITICAL",
            actor=payload.device_id,
            details="Invalid ML-DSA-65 (Dilithium) signature — possible MITM tampering attack blocked!",
        )
        ws_manager.broadcast_sync(
            {
                "type": "security_alert",
                "data": {
                    "severity": "CRITICAL",
                    "event": "PQC_TAMPERING_DETECTED",
                    "device_id": payload.device_id,
                    "message": "Invalid ML-DSA-65 signature. Packet rejected.",
                },
            },
            allowed_roles={"super_admin", "admin"},
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid ML-DSA-65 (Dilithium) signature — possible tampering detected!",
        )

    # 2. فك التشفير باستخدام المفتاح المشترك (AES-256-GCM)
    try:
        data = decrypt_json(
            shared_key=session["shared_key"],
            nonce_b64=payload.nonce,
            ciphertext_b64=payload.ciphertext,
        )
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="AES-256-GCM decryption failed",
        )

    # 2b. التحقق من الرقم التسلسلي لمنع إعادة إرسال الحزم (Replay Attack)
    accepted_seq = _validate_and_advance_sequence(
        db=db,
        device_id=payload.device_id,
        seq_num=data.get("sequence_number"),
    )

    # 3. حفظ القراءة في قاعدة البيانات (Neon)
    reading = SensorReading(
        temperature=data.get("temperature"),
        humidity=data.get("humidity"),
        motion=bool(data.get("motion", False)),
    )
    db.add(reading)
    db.commit()
    db.refresh(reading)

    # 3b. مزامنة حالة الضوء الفعلية القادمة من الهاردوير (خصوصاً في وضع AUTO)
    synced_light = _sync_actual_light_state(db, data.get("light_state"))

    timestamp_iso = (
        reading.timestamp.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
        if getattr(reading, "timestamp", None) and reading.timestamp.tzinfo
        else (
            reading.timestamp.replace(tzinfo=timezone.utc).isoformat().replace("+00:00", "Z")
            if getattr(reading, "timestamp", None)
            else None
        )
    )

    # 4. تسجيل التتبع الكامل (قبل التشفير، بعد التشفير، بعد التوقيع، والحفظ)
    plaintext_trace = {
        "sequence_number": accepted_seq,
        "temperature": reading.temperature,
        "humidity": reading.humidity,
        "motion": reading.motion,
    }
    if "actual_light_state" in synced_light:
        plaintext_trace["light_state"] = synced_light["actual_light_state"]

    pqc_trace_store.record_uplink(
        device_id=payload.device_id,
        plaintext_payload=plaintext_trace,
        nonce=payload.nonce,
        ciphertext=payload.ciphertext,
        signature=payload.signature,
        signature_valid=True,
        saved_reading_id=reading.id,
        timestamp_iso=timestamp_iso,
        device_dsa_public_key=b64_encode(session["device_dsa_pk"]),
        shared_key=session["shared_key"],
    )

    # 5. بث التحديث الفوري للواجهة عبر WebSocket
    telemetry_data = {
        "device_id": payload.device_id,
        "sequence_number": accepted_seq,
        "reading_id": reading.id,
        "temperature": reading.temperature,
        "humidity": reading.humidity,
        "motion": reading.motion,
        "dht_available": data.get("dht_available"),
        "temperature_valid": data.get("temperature_valid"),
        "humidity_valid": data.get("humidity_valid"),
        "light_state": data.get("light_state"),
        "alert_led_state": data.get("alert_led_state"),
        "mode": data.get("mode"),
        **synced_light,
    }

    _broadcast_telemetry_ws({
        "type": "telemetry_update",
        "data": telemetry_data,
        **telemetry_data,
    })

    evaluate_and_handle_env_alerts(
        db=db,
        temperature=reading.temperature,
        humidity=reading.humidity,
    )

    return reading