from datetime import datetime, timezone
from fastapi import (
    APIRouter,
    BackgroundTasks,
    Depends,
    HTTPException,
    status,
)
from sqlalchemy.orm import Session

from app.core.security import (
    create_access_token,
    get_current_user,
    hash_password,
    require_roles,
)
from app.database import get_db
from app.models import User
from app.schemas import (
    AdminCreateUser,
    PasswordChange,
    RoleUpdate,
    StatusUpdate,
    TokenResponse,
    UserLogin,
    UserRegister,
    UserResponse,
)
from app.services.audit_service import log_security_event
from app.services.auth_service import (
    authenticate_user,
    get_user_by_email,
)
from app.services.email_service import (
    send_approval_email,
    send_deactivation_email,
    send_deletion_email,
    send_password_changed_email,
    send_reactivation_email,
    send_rejection_email,
)

router = APIRouter(
    prefix="/api/auth",
    tags=["Authentication"],
)


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


@router.post(
    "/register",
    response_model=UserResponse,
    status_code=status.HTTP_201_CREATED,
)
def register_request(
    user_data: UserRegister,
    db: Session = Depends(get_db),
):
    normalized_email = user_data.email.strip().lower()
    existing_user = get_user_by_email(db, normalized_email)

    if existing_user:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Email already registered or pending approval",
        )

    now = _utc_now()
    user = User(
        full_name=user_data.full_name.strip(),
        email=normalized_email,
        hashed_password=hash_password(user_data.password),
        role="pending",
        status="pending",
        is_active=False,
        requested_at=now,
    )

    db.add(user)
    db.commit()
    db.refresh(user)

    return user


@router.post(
    "/login",
    response_model=TokenResponse,
)
def login(
    login_data: UserLogin,
    db: Session = Depends(get_db),
):
    user = authenticate_user(
        db,
        login_data.email,
        login_data.password,
    )

    if user is None:
        log_security_event(
            db=db,
            event_type="LOGIN_FAILED",
            severity="WARNING",
            actor=login_data.email,
            details="Failed login attempt (incorrect email or password)",
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect email or password",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if user.status == "pending" or user.role == "pending":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Your account is pending admin approval",
        )

    if user.status == "rejected":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Your registration request was rejected by the admin",
        )

    if user.status == "disabled" or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="This account is deactivated. Contact an admin.",
        )

    token = create_access_token(user.id)

    return {
        "access_token": token,
        "token_type": "bearer",
    }


@router.get(
    "/me",
    response_model=UserResponse,
)
def get_my_profile(
    current_user: User = Depends(get_current_user),
):
    return current_user


@router.post(
    "/change-password",
)
def change_my_password(
    password_data: PasswordChange,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    verified = authenticate_user(
        db,
        current_user.email,
        password_data.current_password,
    )

    if verified is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Current password is incorrect",
        )

    current_user.hashed_password = hash_password(password_data.new_password)
    db.commit()

    changed_at = _utc_now().isoformat().replace("+00:00", "Z")
    background_tasks.add_task(
        send_password_changed_email,
        to_email=current_user.email,
        full_name=current_user.full_name,
        changed_at_utc=changed_at,
    )

    return {"message": "Password updated successfully"}


@router.get(
    "/users",
    response_model=list[UserResponse],
)
def get_all_users(
    db: Session = Depends(get_db),
    current_admin: User = Depends(require_roles("admin")),
):
    return db.query(User).order_by(User.id).all()


@router.post(
    "/users",
    response_model=UserResponse,
    status_code=status.HTTP_201_CREATED,
)
def admin_create_user(
    user_data: AdminCreateUser,
    db: Session = Depends(get_db),
    current_admin: User = Depends(require_roles("admin")),
):
    normalized_email = user_data.email.strip().lower()
    existing_user = get_user_by_email(db, normalized_email)

    if existing_user:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Email already registered",
        )

    now = _utc_now()
    user = User(
        full_name=user_data.full_name.strip(),
        email=normalized_email,
        hashed_password=hash_password(user_data.password),
        role=user_data.role,
        status="active",
        is_active=True,
        requested_at=now,
        approved_at=now,
    )

    db.add(user)
    db.commit()
    db.refresh(user)

    return user


@router.patch(
    "/users/{user_id}/approve",
    response_model=UserResponse,
)
def approve_pending_user(
    user_id: int,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
    current_admin: User = Depends(require_roles("admin")),
):
    user = db.query(User).filter(User.id == user_id).first()

    if user is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found",
        )

    if user.status != "pending" and user.role != "pending":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Only pending requests can be approved",
        )

    now = _utc_now()
    if user.requested_at is None:
        user.requested_at = user.created_at or now

    user.role = "normal_user"
    user.status = "active"
    user.is_active = True
    user.approved_at = now
    db.commit()
    db.refresh(user)

    background_tasks.add_task(
        send_approval_email,
        to_email=user.email,
        full_name=user.full_name,
        role=user.role,
    )

    return user


@router.patch(
    "/users/{user_id}/reject",
    response_model=UserResponse,
)
def reject_pending_user(
    user_id: int,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
    current_admin: User = Depends(require_roles("admin")),
):
    user = db.query(User).filter(User.id == user_id).first()

    if user is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found",
        )

    if user.status != "pending" and user.role != "pending":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Only pending requests can be rejected",
        )

    now = _utc_now()
    if user.requested_at is None:
        user.requested_at = user.created_at or now

    user.role = "normal_user"
    user.status = "rejected"
    user.is_active = False
    user.rejected_at = now
    db.commit()
    db.refresh(user)

    background_tasks.add_task(
        send_rejection_email,
        to_email=user.email,
        full_name=user.full_name,
    )

    return user


@router.patch(
    "/users/{user_id}/role",
    response_model=UserResponse,
)
def update_user_role(
    user_id: int,
    role_data: RoleUpdate,
    db: Session = Depends(get_db),
    current_admin: User = Depends(require_roles("admin")),
):
    if user_id == current_admin.id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="You cannot change your own role",
        )

    user = db.query(User).filter(User.id == user_id).first()

    if user is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found",
        )

    if user.status in {"pending", "rejected"}:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot change role of a pending or rejected user",
        )

    user.role = role_data.role
    db.commit()
    db.refresh(user)

    return user


@router.patch(
    "/users/{user_id}/status",
    response_model=UserResponse,
)
def update_user_status(
    user_id: int,
    status_data: StatusUpdate,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
    current_admin: User = Depends(require_roles("admin")),
):
    if user_id == current_admin.id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="You cannot deactivate your own account",
        )

    user = db.query(User).filter(User.id == user_id).first()

    if user is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found",
        )

    if user.status in {"pending", "rejected"}:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot activate/deactivate a pending or rejected user",
        )

    now = _utc_now()
    was_disabled = user.status == "disabled" or not user.is_active
    was_active = user.status == "active" and user.is_active

    if status_data.is_active:
        if was_disabled:
            user.reactivated_at = now
        user.is_active = True
        user.status = "active"
        db.commit()
        db.refresh(user)

        if was_disabled:
            background_tasks.add_task(
                send_reactivation_email,
                to_email=user.email,
                full_name=user.full_name,
            )
    else:
        user.is_active = False
        user.status = "disabled"
        user.disabled_at = now
        db.commit()
        db.refresh(user)

        if was_active:
            background_tasks.add_task(
                send_deactivation_email,
                to_email=user.email,
                full_name=user.full_name,
            )

    return user


@router.delete(
    "/users/{user_id}",
)
def delete_user(
    user_id: int,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
    current_admin: User = Depends(require_roles("admin")),
):
    if user_id == current_admin.id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="You cannot delete your own account",
        )

    user = db.query(User).filter(User.id == user_id).first()

    if user is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found",
        )

    target_email = user.email
    target_name = user.full_name

    db.delete(user)
    db.commit()

    background_tasks.add_task(
        send_deletion_email,
        to_email=target_email,
        full_name=target_name,
    )

    return {"message": "User deleted successfully"}