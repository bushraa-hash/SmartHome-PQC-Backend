# SmartHome-PQC Backend

## 1. Project Overview

**SmartHome-PQC** is a cloud-connected, Post-Quantum Cryptography (PQC) secured IoT Smart Home system built with a **Raspberry Pi 5** gateway, a **FastAPI** backend hosted on **Render**, and a **Neon Serverless PostgreSQL** database.

The system provides real-time environmental monitoring (temperature, humidity, motion), automated and manual actuator control (Relay/LED), early environmental warning alerts with a dedicated warning LED and Brevo email/WebSocket notifications, strict Role-Based Access Control (RBAC) with admin approval workflows, and end-to-end quantum-resistant communication using **NIST-standardized PQC algorithms**.

- **Production Base URL:** `https://smarthome-pqc-backend.onrender.com`
- **Interactive Swagger Docs:** `https://smarthome-pqc-backend.onrender.com/docs`

---

## 2. Architecture & Technologies Used

- **Backend Framework:** Python 3.14, FastAPI, Uvicorn, Pydantic
- **Database:** Neon Serverless PostgreSQL (SQLAlchemy + `psycopg`)
- **Cloud & Uptime:** Render (CI/CD Auto-Deploy) + UptimeRobot (`/health` `GET`/`HEAD` monitoring)
- **Authentication & Security:** JWT (`PyJWT`), Argon2 password hashing (`argon2-cffi` / `pwdlib`), RBAC
- **Post-Quantum Cryptography (Hybrid Architecture):**
  - **Key Encapsulation:** `ML-KEM-768` (Kyber-768 / NIST FIPS 203) via `kyber-py`
  - **Digital Signatures:** `ML-DSA-65` (Dilithium3 / NIST FIPS 204) via `dilithium-py`
  - **Symmetric Encryption:** `AES-256-GCM` via `cryptography`
- **Hardware Gateway:** Raspberry Pi 5, DHT22 Temperature & Humidity Sensor (GPIO4), PIR Motion Sensor (GPIO27), 1-Channel Relay & Smart Light LED (GPIO17), and Warning / Alert LED (GPIO23)

---

## 3. Project Structure

```text
SmartHome-PQC-Backend/
├── app/
│   ├── core/
│   │   ├── config.py            # Environment & threshold/GPIO/PQC settings
│   │   ├── pqc.py               # ML-KEM-768, ML-DSA-65, AES-256-GCM primitives
│   │   ├── pqc_manager.py       # Server PQC keypairs & device session management
│   │   └── security.py          # Argon2 hashing, JWT tokens, RBAC dependencies
│   ├── routers/
│   │   ├── auth.py              # Login, Pending Registration, Admin User Management
│   │   ├── control.py           # AUTO/MANUAL lighting & signed control state endpoints
│   │   ├── devices.py           # Hardware device registry
│   │   ├── logs.py              # Security & audit logs
│   │   ├── notifications.py     # Notifications retrieval & read state
│   │   ├── pqc.py               # PQC public keys, handshake, encrypted sensor ingestion
│   │   ├── room.py              # Room overview endpoints
│   │   ├── sensors.py           # Sensor readings retrieval
│   │   └── ws.py                # Authenticated WebSocket endpoint
│   ├── services/
│   │   ├── alert_service.py     # Environmental thresholds, Alert LED (GPIO23), Brevo alerts
│   │   ├── audit_service.py     # SecurityLog persistence helper
│   │   ├── auth_service.py      # User lookup & authentication logic
│   │   ├── email_service.py     # Account lifecycle emails (Brevo API + SMTP fallback)
│   │   ├── hardware_service.py  # Hardware service wrapper
│   │   ├── notification_service.py # Notification persistence & WebSocket broadcast
│   │   ├── pi_monitor.py        # Background Raspberry Pi online/offline monitor
│   │   ├── pqc_trace_service.py # Uplink/Downlink PQC trace & SHA-256 key fingerprints
│   │   └── ws_manager.py        # WebSocket connection & role-filtered broadcast manager
│   ├── database.py              # PostgreSQL / SQLite SQLAlchemy engine
│   ├── main.py                  # FastAPI app, CORS, lifespan, /health, router registration
│   ├── models.py                # SQLAlchemy ORM models
│   └── schemas.py               # Pydantic validation & password strength rules
├── demo_tampering.py            # Live MITM tampering attack demonstration script
├── requirements.txt
├── .env.example
└── README.md


4. Security & Authentication (JWT + RBAC)
The system enforces a Closed-System Security Model:

Pending Approval Workflow: New users submit a registration request (POST /api/auth/register), which creates an inactive pending account. An admin must explicitly approve the request (assigning admin or normal_user) or reject it.

Strict Password Policy: Minimum 8 characters, at least one uppercase letter, one lowercase letter, one number, and one special character.

Self-Lockout Protection: Admins cannot deactivate their own account or downgrade their own role.


Method,Endpoint,Access,Description
POST,/api/auth/register,Public,"Submit a new account request (role=""pending"")"
POST,/api/auth/login,Public,Authenticate and receive a JWT access token
GET,/api/auth/me,Authenticated,Retrieve current user profile
POST,/api/auth/change-password,Authenticated,Update own password
GET,/api/auth/users,Admin Only,List all registered and pending users
POST,/api/auth/users,Admin Only,Directly create an active user
PATCH,/api/auth/users/{user_id}/approve,Admin Only,Approve a pending user and assign role
DELETE,/api/auth/users/{user_id}/reject,Admin Only,Reject and delete a pending request
PATCH,/api/auth/users/{user_id}/role,Admin Only,Switch role (admin / normal_user)
PATCH,/api/auth/users/{user_id}/status,Admin Only,Activate or deactivate a user account

5. Post-Quantum Cryptography (PQC) Protocol
Communication between the Raspberry Pi 5 and the Render Backend uses a Verify-then-Decrypt Hybrid PQC pipeline (NIST Security Level 3):

Key Exchange (GET /api/pqc/public-keys & POST /api/pqc/handshake):
The Raspberry Pi encapsulates a 256-bit shared secret using the server's ML-KEM-768 public key, registers its own ML-DSA-65 public key, and verifies the server's ML-DSA-65 handshake signature.

Encrypted Ingestion & Replay Protection (POST /api/pqc/sensors/readings):
Sensor payloads include a monotonically increasing sequence_number, are encrypted with AES-256-GCM (unique 96-bit random nonce per packet), and are signed with ML-DSA-65 over Canonical JSON. The server verifies the signature before decrypting and enforces strictly increasing sequence numbers (409 Conflict on replay/stale packets); any tampered packet is rejected with 403 Forbidden.

Environmental Alerts & Warning LED (GPIO23):
When temperature or humidity exceeds configured thresholds, the backend activates the warning LED state (alert_led_state, persisted in DeviceState with incremented command_seq), broadcasts real-time updates over WebSocket, logs a security event, and sends email alerts via Brevo (respecting cooldown intervals).

Observed Performance on Raspberry Pi 5:

Full PQC Handshake (including cloud round-trip): ~1.1s (once at startup / key rotation)

Per-reading Encryption + Dilithium Signing: ~31ms – 77ms