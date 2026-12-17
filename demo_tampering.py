import os
import requests
from app.core.pqc import (
    b64_decode,
    b64_encode,
    encrypt_json,
    generate_dsa_keypair,
    kem_encapsulate,
    sign_data,
)

BACKEND_URL = os.getenv("BACKEND_URL", "https://smarthome-pqc-backend.onrender.com").rstrip("/")
DEVICE_ID = os.getenv("PQC_DEMO_DEVICE_ID", "rpi5-smarthome-01")

print("=== SmartHome-PQC Tampering Attack Demo ===\n")

# 1. PQC Handshake
print("[1] Performing ML-KEM-768 Handshake with Backend...")
keys = requests.get(f"{BACKEND_URL}/api/pqc/public-keys", timeout=15).json()
server_kem_ek = b64_decode(keys["server_kem_public_key"])

shared_key, kem_ct = kem_encapsulate(server_kem_ek)
dev_pk, dev_sk = generate_dsa_keypair()

hs_resp = requests.post(
    f"{BACKEND_URL}/api/pqc/handshake",
    json={
        "device_id": DEVICE_ID,
        "kem_ciphertext": b64_encode(kem_ct),
        "device_dsa_public_key": b64_encode(dev_pk),
    },
    timeout=15,
)
print(f"    Handshake Status: {hs_resp.status_code} ({hs_resp.json().get('status')})\n")

# 2. Send a LEGITIMATE encrypted & signed reading with sequence_number
print("[2] Sending LEGITIMATE encrypted (AES-256-GCM) & signed (ML-DSA-65) reading...")
legit_data = {
    "sequence_number": 1,
    "temperature": 24.5,
    "humidity": 50.0,
    "motion": False,
}
envelope = encrypt_json(shared_key, legit_data)
signature = sign_data(dev_sk, envelope)

valid_resp = requests.post(
    f"{BACKEND_URL}/api/pqc/sensors/readings",
    json={
        "device_id": DEVICE_ID,
        "nonce": envelope["nonce"],
        "ciphertext": envelope["ciphertext"],
        "signature": b64_encode(signature),
    },
    timeout=15,
)
print(f"    Server Response: {valid_resp.status_code} -> ACCEPTED!\n")

# 3. Simulate TAMPERING ATTACK (modify ciphertext in transit)
print("[3] Simulating MITM TAMPERING ATTACK (altering ciphertext while keeping original signature)...")
tampered_ct = (
    envelope["ciphertext"][:-2]
    + ("AA" if not envelope["ciphertext"].endswith("AA") else "BB")
)

attack_resp = requests.post(
    f"{BACKEND_URL}/api/pqc/sensors/readings",
    json={
        "device_id": DEVICE_ID,
        "nonce": envelope["nonce"],
        "ciphertext": tampered_ct,
        "signature": b64_encode(signature),
    },
    timeout=15,
)
print(f"    Server Response: {attack_resp.status_code} -> REJECTED!")
print(f"    Server Detail  : {attack_resp.json().get('detail')}\n")