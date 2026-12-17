
import os
from dotenv import load_dotenv

load_dotenv()

SECRET_KEY = os.getenv("SECRET_KEY")

if not SECRET_KEY:
    raise RuntimeError(
        "SECRET_KEY is missing. Add it to your .env file."
    )

ALGORITHM = "HS256"

ACCESS_TOKEN_EXPIRE_MINUTES = 30
REFRESH_TOKEN_EXPIRE_DAYS = 7

TEMP_ALERT_THRESHOLD = float(os.getenv("TEMP_ALERT_THRESHOLD", "28.0"))
HUMIDITY_ALERT_THRESHOLD = float(os.getenv("HUMIDITY_ALERT_THRESHOLD", "70.0"))
TEMP_COMFORT_MIN_THRESHOLD = float(os.getenv("TEMP_COMFORT_MIN_THRESHOLD", "18.0"))
HUMIDITY_COMFORT_MIN_THRESHOLD = float(os.getenv("HUMIDITY_COMFORT_MIN_THRESHOLD", "30.0"))

TEMP_COMFORT_MAX_THRESHOLD = TEMP_ALERT_THRESHOLD
HUMIDITY_COMFORT_MAX_THRESHOLD = HUMIDITY_ALERT_THRESHOLD

ALERT_COOLDOWN_MINUTES = int(os.getenv("ALERT_COOLDOWN_MINUTES", "10"))
ALERT_LED_GPIO = int(os.getenv("ALERT_LED_GPIO", "23"))

BREVO_API_KEY = os.getenv("BREVO_API_KEY", "").strip()
BREVO_SENDER_EMAIL = os.getenv("BREVO_SENDER_EMAIL", "").strip()
BREVO_SENDER_NAME = os.getenv("BREVO_SENDER_NAME", "SmartHome-PQC Alert").strip()

_raw_allowed_devices = os.getenv("ALLOWED_PQC_DEVICE_IDS", "rpi5-smarthome-01")
ALLOWED_PQC_DEVICE_IDS: set[str] = {
    d.strip() for d in _raw_allowed_devices.split(",") if d.strip()
}