from datetime import datetime, timezone
import hashlib
import json
from typing import Any, Optional

from app.database import SessionLocal
from app.models import PQCTraceRecord


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _truncate_preview(value: Optional[str], max_len: int = 90) -> Optional[str]:
    if not value:
        return value
    if len(value) <= max_len:
        return value
    return f"{value[:max_len]}... (len={len(value)})"


def _sha256_hex(data: bytes | str) -> str:
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return hashlib.sha256(raw).hexdigest()


def _canonical_json_str(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


class PQCPipelineTraceStore:
    """مخزن لآخر مسار Uplink (قراءة) وآخر مسار Downlink (تحكم) مع الحفظ في قاعدة البيانات"""

    def __init__(self) -> None:
        self.latest_uplink: Optional[dict[str, Any]] = None
        self.latest_downlink: Optional[dict[str, Any]] = None
        self.latest_keys_info: dict[str, Any] = {}

    def _persist_trace_record(self, trace_key: str, trace_obj: dict[str, Any]) -> None:
        db = SessionLocal()
        try:
            row = (
                db.query(PQCTraceRecord)
                .filter(PQCTraceRecord.trace_key == trace_key)
                .first()
            )
            now = datetime.now(timezone.utc)
            trace_str = json.dumps(trace_obj, ensure_ascii=False)
            keys_str = json.dumps(self.latest_keys_info, ensure_ascii=False)
            if row is None:
                row = PQCTraceRecord(
                    trace_key=trace_key,
                    trace_json=trace_str,
                    keys_json=keys_str,
                    updated_at=now,
                )
                db.add(row)
            else:
                row.trace_json = trace_str
                row.keys_json = keys_str
                row.updated_at = now
            db.commit()
        except Exception:
            db.rollback()
        finally:
            db.close()

    def _load_trace_record(self, trace_key: str) -> Optional[dict[str, Any]]:
        db = SessionLocal()
        try:
            row = (
                db.query(PQCTraceRecord)
                .filter(PQCTraceRecord.trace_key == trace_key)
                .first()
            )
            if row and row.trace_json:
                return json.loads(row.trace_json)
            return None
        except Exception:
            return None
        finally:
            db.close()

    def set_keys_context(
        self,
        *,
        server_kem_public_key: Optional[str] = None,
        server_dsa_public_key: Optional[str] = None,
        device_dsa_public_key: Optional[str] = None,
        shared_key: Optional[bytes] = None,
        handshake_at: Optional[str] = None,
    ) -> None:
        key_summary: dict[str, Any] = {
            "kem_algorithm": "ML-KEM-768 (NIST FIPS 203)",
            "dsa_algorithm": "ML-DSA-65 (NIST FIPS 204)",
            "symmetric_algorithm": "AES-256-GCM",
            "last_handshake_at": handshake_at,
        }
        if server_kem_public_key:
            key_summary["server_kem_public_key"] = server_kem_public_key
            key_summary["server_kem_public_key_preview"] = _truncate_preview(server_kem_public_key)
            key_summary["server_kem_public_key_sha256"] = _sha256_hex(server_kem_public_key)

        if server_dsa_public_key:
            key_summary["server_dsa_public_key"] = server_dsa_public_key
            key_summary["server_dsa_public_key_preview"] = _truncate_preview(server_dsa_public_key)
            key_summary["server_dsa_public_key_sha256"] = _sha256_hex(server_dsa_public_key)

        if device_dsa_public_key:
            key_summary["device_dsa_public_key"] = device_dsa_public_key
            key_summary["device_dsa_public_key_preview"] = _truncate_preview(device_dsa_public_key)
            key_summary["device_dsa_public_key_sha256"] = _sha256_hex(device_dsa_public_key)

        if shared_key:
            fp = _sha256_hex(shared_key)
            key_summary["aes_session_key_bytes"] = len(shared_key)
            key_summary["aes_session_key_sha256"] = fp
            key_summary["aes_session_key_fingerprint_preview"] = f"sha256:{fp[:16]}..."

        self.latest_keys_info = {**self.latest_keys_info, **key_summary}

    def record_uplink(
        self,
        *,
        device_id: str,
        plaintext_payload: dict[str, Any],
        nonce: str,
        ciphertext: str,
        signature: str,
        signature_valid: bool,
        saved_reading_id: int,
        timestamp_iso: Optional[str] = None,
        device_dsa_public_key: Optional[str] = None,
        shared_key: Optional[bytes] = None,
    ) -> dict[str, Any]:
        ts = timestamp_iso or _utc_now_iso()

        if device_dsa_public_key or shared_key:
            self.set_keys_context(
                device_dsa_public_key=device_dsa_public_key,
                shared_key=shared_key,
            )

        signed_envelope = {
            "nonce": nonce,
            "ciphertext": ciphertext,
        }
        canonical_signed_str = _canonical_json_str(signed_envelope)
        plaintext_canonical = _canonical_json_str(plaintext_payload)

        trace = {
            "direction": "uplink",
            "device_id": device_id,
            "timestamp": ts,
            "algorithms": {
                "kem": "ML-KEM-768",
                "encryption": "AES-256-GCM",
                "signature": "ML-DSA-65",
            },
            "keys": self.latest_keys_info,
            "steps": [
                {
                    "step": 1,
                    "stage": "PLAINTEXT_TELEMETRY",
                    "title_ar": "الرسالة قبل التشفير والتوقيع (Plaintext)",
                    "title_en": "Plaintext Telemetry Before Encryption & Signing",
                    "description_ar": "القراءة الأصلية القادمة من الحساسات قبل التشفير والتوقيع.",
                    "description_en": "Original sensor telemetry payload before encryption and signing.",
                    "data": {
                        "plaintext": plaintext_payload,
                        "plaintext_canonical": plaintext_canonical,
                        "plaintext_sha256": _sha256_hex(plaintext_canonical),
                    },
                },
                {
                    "step": 2,
                    "stage": "AES_256_GCM_ENCRYPTED",
                    "title_ar": "الرسالة بعد التشفير (AES-256-GCM)",
                    "title_en": "Encrypted Payload After AES-256-GCM",
                    "description_ar": "تم تشفير البيانات بمفتاح الجلسة المشترك لإنتاج nonce و ciphertext.",
                    "description_en": "Payload encrypted with the session key into nonce and ciphertext.",
                    "data": {
                        "nonce": nonce,
                        "ciphertext": ciphertext,
                        "ciphertext_preview": _truncate_preview(ciphertext),
                        "ciphertext_sha256": _sha256_hex(ciphertext),
                        "key_info": {
                            "symmetric_algorithm": "AES-256-GCM",
                            "aes_session_key_sha256": self.latest_keys_info.get("aes_session_key_sha256"),
                            "aes_session_key_fingerprint_preview": self.latest_keys_info.get("aes_session_key_fingerprint_preview"),
                        },
                    },
                },
                {
                    "step": 3,
                    "stage": "ML_DSA_65_SIGNED_AND_VERIFIED",
                    "title_ar": "البيانات قبل وبعد التوقيع الرقمي والتحقق (ML-DSA-65)",
                    "title_en": "Pre/Post Digital Signature & Server Verification (ML-DSA-65)",
                    "description_ar": "عرض البيانات قبل التوقيع ثم التوقيع الناتج والتحقق من صحته قبل فك التشفير.",
                    "description_en": "Shows data before signing, generated signature, and server verification before decryption.",
                    "data": {
                        "pre_signature_envelope": signed_envelope,
                        "pre_signature_canonical": canonical_signed_str,
                        "pre_signature_sha256": _sha256_hex(canonical_signed_str),
                        "signature": signature,
                        "signature_preview": _truncate_preview(signature),
                        "signature_sha256": _sha256_hex(signature),
                        "signature_valid": signature_valid,
                        "device_dsa_public_key_preview": self.latest_keys_info.get("device_dsa_public_key_preview"),
                        "device_dsa_public_key_sha256": self.latest_keys_info.get("device_dsa_public_key_sha256"),
                    },
                },
                {
                    "step": 4,
                    "stage": "DECRYPTED_AND_PERSISTED",
                    "title_ar": "فك التشفير وحفظ القراءة في قاعدة البيانات",
                    "title_en": "Decryption & Database Persistence",
                    "description_ar": "تم التحقق من التوقيع وفك التشفير وحفظ القراءة في قاعدة البيانات.",
                    "description_en": "Signature verified, payload decrypted, and saved to the database.",
                    "data": {
                        "reading_id": saved_reading_id,
                        "decrypted_payload": plaintext_payload,
                    },
                },
            ],
        }

        self.latest_uplink = trace
        self._persist_trace_record("latest_uplink", trace)
        return trace

    def record_downlink(
        self,
        *,
        actor: str,
        command_input: dict[str, Any],
        updated_state: dict[str, Any],
        signed_payload: dict[str, Any],
        signature: str,
        server_dsa_public_key: Optional[str] = None,
    ) -> dict[str, Any]:
        ts = _utc_now_iso()

        if server_dsa_public_key:
            self.set_keys_context(server_dsa_public_key=server_dsa_public_key)

        canonical_payload_str = _canonical_json_str(signed_payload)

        trace = {
            "direction": "downlink",
            "actor": actor,
            "timestamp": ts,
            "algorithms": {
                "signature": "ML-DSA-65",
                "transport": "HTTPS + MQTT",
            },
            "keys": self.latest_keys_info,
            "gateway_verification": {
                "status": "pending",
                "device_id": None,
                "command_seq": signed_payload.get("command_seq"),
                "signature_valid": None,
                "sequence_valid": None,
                "verified_at": None,
                "detail": "Waiting for Raspberry Pi gateway (pqc_mqtt_gateway.py) verification report.",
            },
            "steps": [
                {
                    "step": 1,
                    "stage": "COMMAND_RECEIVED_FROM_WEB",
                    "title_ar": "استلام أمر التحكم من الويب",
                    "title_en": "Control Command Received from Web",
                    "description_ar": "استقبال أمر التحكم الموثّق من لوحة الويب.",
                    "description_en": "Received authenticated control command from the web dashboard.",
                    "data": {
                        "requested_command": command_input,
                        "actor": actor,
                    },
                },
                {
                    "step": 2,
                    "stage": "STATE_UPDATED_AND_SIGNED",
                    "title_ar": "البيانات قبل وبعد التوقيع الرقمي (ML-DSA-65)",
                    "title_en": "Pre/Post Digital Signature on Control State (ML-DSA-65)",
                    "description_ar": "عرض الحمولة قبل التوقيع وتوقيع ML-DSA-65 الناتج عن السيرفر.",
                    "description_en": "Shows payload before signing and ML-DSA-65 signature generated by server.",
                    "data": {
                        "updated_state": updated_state,
                        "pre_signature_payload": signed_payload,
                        "pre_signature_canonical": canonical_payload_str,
                        "pre_signature_sha256": _sha256_hex(canonical_payload_str),
                        "signature": signature,
                        "signature_preview": _truncate_preview(signature),
                        "signature_sha256": _sha256_hex(signature),
                        "server_dsa_public_key_preview": self.latest_keys_info.get("server_dsa_public_key_preview"),
                        "server_dsa_public_key_sha256": self.latest_keys_info.get("server_dsa_public_key_sha256"),
                    },
                },
                {
                    "step": 3,
                    "stage": "READY_FOR_GATEWAY_MQTT_GPIO",
                    "title_ar": "جاهزة للنشر عبر MQTT والتنفيذ على GPIO",
                    "title_en": "Ready for MQTT Delivery & GPIO Execution",
                    "description_ar": "البوابة تجلب الحالة الموقّعة وتتحقق من التوقيع وتنشرها عبر MQTT.",
                    "description_en": "Gateway fetches signed state, verifies signature, and publishes over MQTT.",
                    "data": {
                        "mqtt_topic": "smarthome/actuators/control",
                        "actuators": {
                            "relay_light_gpio": 17,
                            "alert_led_gpio": 23,
                        },
                    },
                },
            ],
        }

        self.latest_downlink = trace
        self._persist_trace_record("latest_downlink", trace)
        return trace

    def record_downlink_verification(
        self,
        *,
        device_id: str,
        command_seq: int,
        signature_valid: bool,
        sequence_valid: bool = True,
        verified_at: Optional[str] = None,
        detail: Optional[str] = None,
    ) -> dict[str, Any]:
        if self.latest_downlink is None:
            self.latest_downlink = self._load_trace_record("latest_downlink")

        reported_at = verified_at or _utc_now_iso()
        overall_valid = bool(signature_valid and sequence_valid)
        status_label = "verified_valid" if overall_valid else "verification_failed"

        verification_obj = {
            "status": status_label,
            "device_id": device_id,
            "command_seq": command_seq,
            "signature_valid": bool(signature_valid),
            "sequence_valid": bool(sequence_valid),
            "verified_at": reported_at,
            "detail": detail
            or (
                "Gateway verified ML-DSA-65 signature and command_seq."
                if overall_valid
                else "Gateway rejected control command during PQC/sequence verification."
            ),
        }

        if self.latest_downlink is None:
            self.latest_downlink = {
                "direction": "downlink",
                "actor": device_id,
                "timestamp": reported_at,
                "algorithms": {
                    "signature": "ML-DSA-65",
                    "transport": "HTTPS + MQTT",
                },
                "keys": self.latest_keys_info,
                "gateway_verification": verification_obj,
                "steps": [],
            }
        else:
            self.latest_downlink["gateway_verification"] = verification_obj
            steps = list(self.latest_downlink.get("steps") or [])
            step_4 = {
                "step": 4,
                "stage": "GATEWAY_SIGNATURE_VERIFICATION",
                "title_ar": "نتيجة التحقق من التوقيع على بوابة الرازبيري (ML-DSA-65)",
                "title_en": "Raspberry Pi Gateway Signature & Sequence Verification",
                "description_ar": "تقرير التحقق الفعلي الوارد من pqc_mqtt_gateway.py على الرازبيري.",
                "description_en": "Verification report received from pqc_mqtt_gateway.py on Raspberry Pi.",
                "data": verification_obj,
            }
            replaced = False
            for idx, item in enumerate(steps):
                if isinstance(item, dict) and item.get("step") == 4:
                    steps[idx] = step_4
                    replaced = True
                    break
            if not replaced:
                steps.append(step_4)
            self.latest_downlink["steps"] = steps

        self._persist_trace_record("latest_downlink", self.latest_downlink)
        return self.latest_downlink

    def get_full_trace(self) -> dict[str, Any]:
        if self.latest_uplink is None:
            self.latest_uplink = self._load_trace_record("latest_uplink")
        if self.latest_downlink is None:
            self.latest_downlink = self._load_trace_record("latest_downlink")

        return {
            "keys": self.latest_keys_info,
            "latest_uplink": self.latest_uplink,
            "latest_downlink": self.latest_downlink,
        }


pqc_trace_store = PQCPipelineTraceStore()