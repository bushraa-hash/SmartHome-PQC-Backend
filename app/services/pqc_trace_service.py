from datetime import datetime, timezone
import hashlib
import json
from typing import Any, Optional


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
    """مخزن لآخر مسار Uplink (قراءة) وآخر مسار Downlink (تحكم) مع عرض المفاتيح والتوقيع والتشفير"""

    def __init__(self) -> None:
        self.latest_uplink: Optional[dict[str, Any]] = None
        self.latest_downlink: Optional[dict[str, Any]] = None
        self.latest_keys_info: dict[str, Any] = {}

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
                    "description_ar": "القراءة الأصلية القادمة من الحساسات قبل التشفير بـ AES-256-GCM والتوقيع بـ ML-DSA-65.",
                    "description_en": "Original sensor telemetry payload before AES-256-GCM encryption and ML-DSA-65 signing.",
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
                    "description_ar": "تم تشفير البيانات بمفتاح الجلسة المشترك الناتج عن ML-KEM-768 لإنتاج nonce و ciphertext.",
                    "description_en": "Payload encrypted with the ML-KEM-768 shared session key into nonce and ciphertext.",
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
                    "description_ar": "عرض الظرف الموقّع قبل التوقيع ثم التوقيع الناتج والتحقق من صحته على السيرفر قبل فك التشفير.",
                    "description_en": "Shows pre-signature envelope, generated ML-DSA-65 signature, and server verification result.",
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
                    "description_ar": "تم التحقق من التوقيع وفك التشفير وحفظ القراءة في قاعدة البيانات وفحص عتبات التنبيه.",
                    "description_en": "Signature verified, payload decrypted, persisted to database, and checked against alert thresholds.",
                    "data": {
                        "reading_id": saved_reading_id,
                        "decrypted_payload": plaintext_payload,
                    },
                },
            ],
        }

        self.latest_uplink = trace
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
            "steps": [
                {
                    "step": 1,
                    "stage": "COMMAND_RECEIVED_FROM_WEB",
                    "title_ar": "استلام أمر التحكم من الويب",
                    "title_en": "Control Command Received from Web",
                    "description_ar": "استقبال أمر التحكم الموثّق بـ JWT من لوحة الويب.",
                    "description_en": "Received JWT-authenticated control command from the web UI.",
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
                    "description_ar": "عرض الحمولة الموقّعة قبل التوقيع وتوقيع ML-DSA-65 الناتج عن السيرفر.",
                    "description_en": "Shows payload before signing and the ML-DSA-65 signature generated by the server.",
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
                    "description_ar": "بوابة الرازبيري تجلب الحالة الموقّعة، تتحقق من التوقيع، وتنشر الأمر عبر MQTT لتنفيذه على الهاردوير.",
                    "description_en": "Gateway fetches signed state, verifies ML-DSA-65 signature, and publishes over MQTT for GPIO execution.",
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
        return trace

    def get_full_trace(self) -> dict[str, Any]:
        return {
            "keys": self.latest_keys_info,
            "latest_uplink": self.latest_uplink,
            "latest_downlink": self.latest_downlink,
        }


pqc_trace_store = PQCPipelineTraceStore()