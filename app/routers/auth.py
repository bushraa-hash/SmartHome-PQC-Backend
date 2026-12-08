from datetime import datetime, timezone , timedelta 
from app.core.config import REFRESH_TOKEN_EXPIRE_DAYS
from fastapi import (
    APIRouter,
    BackgroundTasks,
    Depends,
    HTTPException,
    Request,
    Response,
    status,
)
from sqlalchemy.orm import Session

from app.core.security import (
    create_access_token,
    create_refresh_token,
    get_current_user,
    hash_password,
    require_roles,
    verify_refresh_token,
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
from app.services.notification_service import save_and_broadcast_notification

router = APIRouter(
    prefix="/api/auth",
    tags=["Authentication"],
)

REFRESH_COOKIE_NAME = "refresh_token"
REFRESH_COOKIE_MAX_AGE = 60 * 60 * 24 * 7  # 7 days
USER_ADMIN_ROLES = ["super_admin", "admin"]


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _set_refresh_cookie(response: Response, refresh_token: str) -> None:
    response.set_cookie(
        key=REFRESH_COOKIE_NAME,
        value=refresh_token,
        httponly=True,
        secure=True,
        samesite="none",
        path="/api/auth",
        max_age=REFRESH_COOKIE_MAX_AGE,
    )


def _clear_refresh_cookie(response: Response) -> None:
    response.delete_cookie(
        key=REFRESH_COOKIE_NAME,
        path="/api/auth",
        secure=True,
        samesite="none",
    )


def _ensure_can_manage_target(actor: User, target: User, action: str) -> None:
    if actor.role == "super_admin":
        return

    if actor.role == "admin":
        if target.role in {"admin", "super_admin"}:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Admin cannot {action} an '{target.role}' account. Super Admin required.",
            )
        return

    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="Insufficient permissions",
    )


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

    save_and_broadcast_notification(
        db=db,
        event_type="USER_REGISTRATION",
        severity="INFO",
        title="New Registration Request",
        message=f"{user.full_name} ({user.email}) requested an account.",
        target_roles=USER_ADMIN_ROLES,
    )

    return user


@router.post(
    "/login",
    response_model=TokenResponse,
)
def login(
    login_data: UserLogin,
    response: Response,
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


    now = _utc_now()
    user.last_login_at = now
    user.session_expires_at = now + timedelta(days=REFRESH_TOKEN_EXPIRE_DAYS)
    db.commit()
    db.refresh(user)

    access_token = create_access_token(user.id)
    refresh_token = create_refresh_token(user.id)
    _set_refresh_cookie(response, refresh_token)

    return {
        "access_token": access_token,
        "token_type": "bearer",
    }


@router.post(
    "/refresh",
    response_model=TokenResponse,
)
def refresh_access_token(
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
):
    refresh_token = request.cookies.get(REFRESH_COOKIE_NAME)
    if not refresh_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Refresh token missing",
        )

    user_id = verify_refresh_token(refresh_token)
    user = db.query(User).filter(User.id == user_id).first()

    if user is None or user.status != "active" or not user.is_active:
        _clear_refresh_cookie(response)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Account is inactive or no longer exists",
        )

    user.session_expires_at = _utc_now() + timedelta(days=REFRESH_TOKEN_EXPIRE_DAYS)
    db.commit()

    new_access_token = create_access_token(user.id)
    new_refresh_token = create_refresh_token(user.id)
    _set_refresh_cookie(response, new_refresh_token)

    return {
        "access_token": new_access_token,
        "token_type": "bearer",
    }


@router.post("/logout")
def logout(response: Response):
    _clear_refresh_cookie(response)
    return {"message": "Logged out successfully"}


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
    current_admin: User = Depends(require_roles("super_admin", "admin")),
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
    current_admin: User = Depends(require_roles("super_admin", "admin")),
):
    if current_admin.role == "admin" and user_data.role != "normal_user":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admin can only create 'normal_user' accounts. Super Admin required.",
        )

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
    current_admin: User = Depends(require_roles("super_admin", "admin")),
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
    save_and_broadcast_notification(
        db=db,
        event_type="USER_APPROVED",
        severity="INFO",
        title="User Approved",
        message=f"{user.email} was approved by {current_admin.email}.",
        target_roles=USER_ADMIN_ROLES,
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
    current_admin: User = Depends(require_roles("super_admin", "admin")),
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
    current_admin: User = Depends(require_roles("super_admin")),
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

    log_security_event(
        db=db,
        event_type="ROLE_CHANGED",
        severity="INFO",
        actor=current_admin.email,
        details=f"Changed role of {user.email} to {user.role}",
    )
    save_and_broadcast_notification(
        db=db,
        event_type="ROLE_CHANGED",
        severity="INFO",
        title="User Role Updated",
        message=f"{user.email} role is now {user.role}.",
        target_roles=USER_ADMIN_ROLES,
    )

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
    current_admin: User = Depends(require_roles("super_admin", "admin")),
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

    _ensure_can_manage_target(current_admin, user, "change status of")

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
    current_admin: User = Depends(require_roles("super_admin", "admin")),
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

    _ensure_can_manage_target(current_admin, user, "delete")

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