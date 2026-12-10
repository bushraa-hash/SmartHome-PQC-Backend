from datetime import datetime, timezone
from typing import Any, Optional


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _truncate_preview(value: Optional[str], max_len: int = 90) -> Optional[str]:
    """يرجع نص مختصر للعرض السريع بجانب القيمة الكاملة"""
    if not value:
        return value
    if len(value) <= max_len:
        return value
    return f"{value[:max_len]}... (len={len(value)})"


class PQCPipelineTraceStore:
    """مخزن خفيف في الذاكرة لآخر مسار Uplink (قراءة) وآخر مسار Downlink (تحكم)"""

    def __init__(self) -> None:
        self.latest_uplink: Optional[dict[str, Any]] = None
        self.latest_downlink: Optional[dict[str, Any]] = None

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
    ) -> dict[str, Any]:
        ts = timestamp_iso or _utc_now_iso()

        trace = {
            "direction": "uplink",
            "device_id": device_id,
            "timestamp": ts,
            "algorithms": {
                "kem": "ML-KEM-768",
                "encryption": "AES-256-GCM",
                "signature": "ML-DSA-65",
            },
            "steps": [
                {
                    "step": 1,
                    "stage": "PLAINTEXT_TELEMETRY",
                    "title_ar": "الرسالة قبل التشفير والتوقيع (Plaintext)",
                    "title_en": "Plaintext Telemetry Before Encryption & Signing",
                    "description_ar": "هذه هي القراءة الأصلية الخام القادمة من الحساسات قبل أي تشفير أو توقيع رقمي.",
                    "description_en": "Original sensor telemetry payload before AES-256-GCM encryption and ML-DSA-65 signing.",
                    "data": {
                        "plaintext": plaintext_payload,
                    },
                },
                {
                    "step": 2,
                    "stage": "AES_256_GCM_ENCRYPTED",
                    "title_ar": "الرسالة بعد التشفير (AES-256-GCM)",
                    "title_en": "Encrypted Payload After AES-256-GCM",
                    "description_ar": "تم تشفير الرسالة الأصلية باستخدام مفتاح الجلسة المشترك المشتق عبر ML-KEM-768 لإنتاج nonce و ciphertext.",
                    "description_en": "Plaintext was encrypted using the ML-KEM-768 derived AES-256-GCM session key into nonce and ciphertext.",
                    "data": {
                        "nonce": nonce,
                        "ciphertext": ciphertext,
                        "ciphertext_preview": _truncate_preview(ciphertext),
                    },
                },
                {
                    "step": 3,
                    "stage": "ML_DSA_65_SIGNED_AND_VERIFIED",
                    "title_ar": "التوقيع الرقمي والتحقق من السيرفر (ML-DSA-65)",
                    "title_en": "Digital Signature & Server Verification (ML-DSA-65)",
                    "description_ar": "تم توقيع الظرف المشفّر بمفتاح الجهاز وتحقق السيرفر من صحة التوقيع قبل فك التشفير لمنع أي تلاعب.",
                    "description_en": "Encrypted envelope was signed with device key; server verified ML-DSA-65 signature before decryption.",
                    "data": {
                        "signature": signature,
                        "signature_preview": _truncate_preview(signature),
                        "signature_valid": signature_valid,
                    },
                },
                {
                    "step": 4,
                    "stage": "DECRYPTED_AND_PERSISTED",
                    "title_ar": "فك التشفير وحفظ القراءة في قاعدة البيانات",
                    "title_en": "Decryption & Database Persistence",
                    "description_ar": "تم فك تشفير البيانات بنجاح وحفظ القراءة في قاعدة البيانات وفحص عتبات التنبيهات البيئية.",
                    "description_en": "Payload decrypted successfully, persisted to PostgreSQL, and checked against environmental alert thresholds.",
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
    ) -> dict[str, Any]:
        ts = _utc_now_iso()

        trace = {
            "direction": "downlink",
            "actor": actor,
            "timestamp": ts,
            "algorithms": {
                "signature": "ML-DSA-65",
                "transport": "HTTPS + MQTT",
            },
            "steps": [
                {
                    "step": 1,
                    "stage": "COMMAND_RECEIVED_FROM_WEB",
                    "title_ar": "استلام أمر التحكم من الويب",
                    "title_en": "Control Command Received from Web",
                    "description_ar": "استقبل السيرفر أمر التحكم الموثّق بـ JWT من لوحة الويب وتأكد من اتصال الرازبيري وصحة الحالة.",
                    "description_en": "Server received JWT-authenticated control command from the web UI after verifying gateway status and state rules.",
                    "data": {
                        "requested_command": command_input,
                        "actor": actor,
                    },
                },
                {
                    "step": 2,
                    "stage": "STATE_UPDATED_AND_SIGNED",
                    "title_ar": "تحديث الحالة وتوقيعها رقمياً (ML-DSA-65)",
                    "title_en": "State Updated & Digitally Signed (ML-DSA-65)",
                    "description_ar": "تم تحديث حالة التحكم في السيرفر وتوقيع الحمولة بـ ML-DSA-65 لضمان سلامتها قبل وصولها للرازبيري.",
                    "description_en": "Control state was updated on the server and signed with ML-DSA-65 to guarantee integrity before gateway delivery.",
                    "data": {
                        "updated_state": updated_state,
                        "signed_payload": signed_payload,
                        "signature": signature,
                        "signature_preview": _truncate_preview(signature),
                    },
                },
                {
                    "step": 3,
                    "stage": "READY_FOR_GATEWAY_MQTT_GPIO",
                    "title_ar": "جاهزة للنشر عبر MQTT والتنفيذ على GPIO",
                    "title_en": "Ready for MQTT Delivery & GPIO Execution",
                    "description_ar": "بوابة الرازبيري تجلب الحالة الموقّعة، تتحقق من توقيع ML-DSA-65، وتنشر الأمر عبر MQTT لتنفيذه على الهاردوير.",
                    "description_en": "Raspberry Pi gateway fetches the signed state, verifies ML-DSA-65 signature, and publishes via MQTT for GPIO execution.",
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
            "latest_uplink": self.latest_uplink,
            "latest_downlink": self.latest_downlink,
        }


pqc_trace_store = PQCPipelineTraceStore()