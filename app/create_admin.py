from datetime import datetime, timezone
from getpass import getpass

from app.core.security import hash_password
from app.database import SessionLocal
from app.models import User

ALLOWED_ROLES = ("super_admin", "admin")


def _prompt_role() -> str:
    """اختيار دور الحساب الأولي (الافتراضي super_admin)."""
    raw_role = input("Role [super_admin / admin] (default: super_admin): ").strip().lower()
    if not raw_role:
        return "super_admin"
    if raw_role in ALLOWED_ROLES:
        return raw_role
    raise ValueError("Invalid role. Allowed values: super_admin, admin.")


def main() -> None:
    db = SessionLocal()

    try:
        email = input("Admin email: ").strip().lower()
        if not email:
            print("Email is required.")
            return

        existing = db.query(User).filter(User.email == email).first()
        if existing:
            print("This email already exists.")
            return

        full_name = input("Admin full name: ").strip()
        if not full_name:
            print("Full name is required.")
            return

        try:
            role = _prompt_role()
        except ValueError as err:
            print(err)
            return

        password = getpass("Password: ")
        confirm_password = getpass("Confirm password: ")

        if password != confirm_password:
            print("Passwords do not match.")
            return

        if len(password) < 8:
            print("Password must be at least 8 characters.")
            return

        now = datetime.now(timezone.utc)
        user = User(
            full_name=full_name,
            email=email,
            hashed_password=hash_password(password),
            role=role,
            status="active",
            is_active=True,
            approved_at=now,
        )

        db.add(user)
        db.commit()
        db.refresh(user)

        print(f"{role} account created successfully (id={user.id}, email={user.email}).")
    finally:
        db.close()


if __name__ == "__main__":
    main()