import base64
import json
import os
import uuid
from datetime import UTC, datetime, timedelta

import jwt
from fastapi import (
    APIRouter,
    Depends,
    File,
    Header,
    HTTPException,
    Request,
    Response,
    UploadFile,
    status,
)
from fastapi.responses import FileResponse
from redis.asyncio import Redis
from sqlalchemy import exists, func, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.app_logger import get_logger
from app.core.config import settings
from app.core.database import get_db
from app.core.deps import get_current_user, get_redis
from app.core.limiter import limiter
from app.core.security import (
    create_access_token,
    create_refresh_token,
    dummy_verify,
    hash_password,
    verify_password,
)
from app.models.user import User
from app.models.user_oidc_identity import UserOidcIdentity
from app.schemas.auth import (
    ForgotPasswordRequest,
    LoginRequest,
    RegisterRequest,
    RegisterResponse,
    ResetPasswordRequest,
    TokenResponse,
    UserResponse,
    UserUpdateRequest,
)
from app.services import email_service, revenuecat_service
from app.services.account_deletion_service import require_canceled_billing

logger = get_logger(__name__)

router = APIRouter(prefix="/api/auth", tags=["auth"])

OIDC_COOKIE_PATH = "/api/auth/oidc"
_DEFAULT_INVITE_RESTORE_TTL = 3600
_FIRST_USER_ADMIN_LOCK_ID = 0x464C_0001  # "FL" + 1


def set_refresh_cookie(response: Response, refresh_token: str, ttl: int) -> None:
    response.set_cookie(
        "refresh_token",
        refresh_token,
        path="/",
        httponly=True,
        secure=settings.COOKIE_SECURE,
        samesite="lax",
        max_age=ttl,
    )


def clear_refresh_cookie(response: Response) -> None:
    response.delete_cookie(
        "refresh_token",
        path="/",
        httponly=True,
        secure=settings.COOKIE_SECURE,
        samesite="lax",
    )


def clear_oidc_cookie(response: Response, name: str) -> None:
    response.delete_cookie(
        name,
        path=OIDC_COOKIE_PATH,
        httponly=True,
        secure=settings.COOKIE_SECURE,
        samesite="lax",
    )


def _require_local_auth() -> None:
    if not settings.LOCAL_AUTH_ENABLED:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Local password authentication is disabled",
        )


async def ensure_retroactive_freemium_trial(db: AsyncSession, user: User) -> None:
    """Auto-activate the freemium trial once for eligible existing users (best-effort)."""
    try:
        if (
            settings.STRIPE_ENABLED
            and settings.FREEMIUM_TRIAL_ENABLED
            and user.freemium_trial_ends_at is None
            and not user.freemium_trial_used
            and user.subscription_status not in ("active", "trialing")
        ):
            user.freemium_trial_ends_at = datetime.now(UTC).replace(tzinfo=None) + timedelta(
                days=settings.FREEMIUM_TRIAL_DAYS
            )
            user.freemium_trial_used = True
            await db.commit()
    except Exception as exc:
        await db.rollback()
        await db.refresh(user)
        logger.warning("[auth] Freemium trial activation failed (%s)", type(exc).__name__)


def _check_email_domain_allowed(email: str) -> None:
    if settings.BLOCKED_EMAIL_DOMAINS:
        email_domain = email.split("@")[-1].lower()
        if email_domain in [d.lower() for d in settings.BLOCKED_EMAIL_DOMAINS]:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="Email domain not allowed",
            )


async def peek_invite(redis: Redis, invite_token: str) -> tuple[str, int] | None:
    """Return ``(invite_key, remaining_ttl)`` if the invite exists, without consuming it."""
    invite_key = f"invite:{invite_token}"
    if not await redis.get(invite_key):
        return None
    remaining_ttl = await redis.ttl(invite_key)
    ttl = (
        remaining_ttl
        if isinstance(remaining_ttl, int) and remaining_ttl > 0
        else _DEFAULT_INVITE_RESTORE_TTL
    )
    return invite_key, ttl


async def consume_invite(redis: Redis, invite_key: str) -> str | None:
    """Atomically consume a single-use invite key via Redis GETDEL."""
    return await redis.getdel(invite_key)


async def restore_invite(redis: Redis, invite_key: str, value: str, ttl: int) -> None:
    """Restore a previously consumed invite key after an uncommitted registration failure."""
    await redis.setex(invite_key, max(ttl, 1), value)


async def resolve_new_user_role(db: AsyncSession) -> str:
    """Assign admin to the first user only, serialized across concurrent PostgreSQL signups."""
    if not settings.FIRST_USER_IS_ADMIN:
        return "user"
    user_count = await db.scalar(select(func.count(User.id)))
    if user_count != 0:
        return "user"
    bind = db.get_bind()
    if bind is not None and bind.dialect.name == "postgresql":
        await db.execute(
            text("SELECT pg_advisory_xact_lock(:lock_id)"),
            {"lock_id": _FIRST_USER_ADMIN_LOCK_ID},
        )
        user_count = await db.scalar(select(func.count(User.id)))
    return "admin" if user_count == 0 else "user"


def build_verify_email_payload(user: User) -> str:
    """Bind an email-verification token to both user ID and normalized email address."""
    return json.dumps(
        {
            "user_id": user.id,
            "email": (user.email or "").strip().lower(),
        }
    )


async def _send_verification_email(redis: Redis, user: User) -> None:
    verify_token = str(uuid.uuid4())
    await redis.setex(
        f"verify_email:{verify_token}", 86400, build_verify_email_payload(user)
    )  # 24h
    await email_service.send_verification_email(
        user.email, user.display_name, verify_token, locale=user.native_language
    )


async def build_user_response(db: AsyncSession, user: User) -> UserResponse:
    oidc_linked = bool(await db.scalar(select(exists().where(UserOidcIdentity.user_id == user.id))))
    payload = UserResponse.model_validate(user)
    return payload.model_copy(
        update={
            "has_password": user.hashed_password is not None,
            "oidc_linked": oidc_linked,
        }
    )


@router.post("/register", response_model=RegisterResponse)
@limiter.limit("5/minute")
async def register(
    request: Request,
    data: RegisterRequest,
    response: Response,
    db: AsyncSession = Depends(get_db),
    redis: Redis = Depends(get_redis),
):
    _require_local_auth()
    invite_key: str | None = None
    invite_ttl = _DEFAULT_INVITE_RESTORE_TTL
    if not settings.ALLOW_REGISTRATION:
        if not data.invite_token:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN, detail="Registration is closed"
            )
        peeked = await peek_invite(redis, data.invite_token)
        if peeked is None:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Invalid or expired invite",
            )
        invite_key, invite_ttl = peeked

    normalized_email = data.email.strip().lower()
    _check_email_domain_allowed(normalized_email)

    existing = await db.execute(select(User).where(User.username == data.username))
    if existing.scalar_one_or_none():
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Username already taken")

    email_check = await db.execute(select(User).where(func.lower(User.email) == normalized_email))
    if email_check.scalars().first():
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Email already taken")

    role = await resolve_new_user_role(db)

    now = datetime.now(UTC).replace(tzinfo=None)
    freemium_trial_ends_at = None
    freemium_trial_used = False
    if settings.STRIPE_ENABLED and settings.FREEMIUM_TRIAL_ENABLED:
        freemium_trial_ends_at = now + timedelta(days=settings.FREEMIUM_TRIAL_DAYS)
        freemium_trial_used = True

    user = User(
        username=data.username,
        email=normalized_email,
        display_name=data.display_name or data.username,
        hashed_password=hash_password(data.password),
        native_language=data.native_language,
        target_language=data.target_language,
        role=role,
        is_active=True,
        is_verified=not settings.EMAIL_ENABLED,
        freemium_trial_ends_at=freemium_trial_ends_at,
        freemium_trial_used=freemium_trial_used,
    )
    db.add(user)
    try:
        await db.flush()
    except IntegrityError as exc:
        await db.rollback()
        username_taken = await db.scalar(select(User.id).where(User.username == data.username))
        if username_taken is not None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT, detail="Username already taken"
            ) from exc
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT, detail="Email already taken"
        ) from exc

    consumed_invite: str | None = None
    if invite_key is not None:
        consumed_invite = await consume_invite(redis, invite_key)
        if not consumed_invite:
            await db.rollback()
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Invalid or expired invite",
            )

    try:
        await db.commit()
    except Exception as exc:
        await db.rollback()
        if invite_key is not None and consumed_invite is not None:
            await restore_invite(redis, invite_key, consumed_invite, invite_ttl)
        if isinstance(exc, IntegrityError):
            username_taken = await db.scalar(select(User.id).where(User.username == data.username))
            if username_taken is not None:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT, detail="Username already taken"
                ) from exc
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT, detail="Email already taken"
            ) from exc
        raise
    await db.refresh(user)

    # UserLanguage is created during onboarding when the user picks a language.

    # Auto-login: issue tokens so the frontend can redirect to /onboarding
    access_token = create_access_token(user.id, user.role)
    refresh_token = create_refresh_token()

    ttl = settings.REFRESH_TOKEN_EXPIRE_DAYS * 86400
    await redis.setex(f"refresh:{refresh_token}", ttl, str(user.id))
    set_refresh_cookie(response, refresh_token, ttl)

    # Send verification email asynchronously (fire-and-forget style — errors are logged, not raised)
    if user.email and settings.EMAIL_ENABLED:
        await _send_verification_email(redis, user)
        await email_service.send_welcome_email(
            user.email, user.display_name, locale=user.native_language
        )

    return RegisterResponse(
        id=user.id,
        username=user.username,
        role=user.role,
        access_token=access_token,
    )


@router.post("/login", response_model=TokenResponse)
@limiter.limit("10/minute")
async def login(
    request: Request,
    data: LoginRequest,
    response: Response,
    db: AsyncSession = Depends(get_db),
    redis: Redis = Depends(get_redis),
):
    _require_local_auth()
    result = await db.execute(select(User).where(User.email == data.email))
    user = result.scalar_one_or_none()
    if user is None:
        ci_matches = (
            (
                await db.execute(
                    select(User).where(func.lower(User.email) == data.email.strip().lower())
                )
            )
            .scalars()
            .all()
        )
        if len(ci_matches) == 1:
            user = ci_matches[0]

    # Always run bcrypt to prevent timing-based user enumeration
    if user and user.hashed_password:
        password_ok = verify_password(data.password, user.hashed_password)
    else:
        dummy_verify()
        password_ok = False

    if not password_ok or not user or not user.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")

    user.last_login = datetime.now(UTC).replace(tzinfo=None)
    await db.commit()

    access_token = create_access_token(user.id, user.role)
    refresh_token = create_refresh_token()

    ttl = settings.REFRESH_TOKEN_EXPIRE_DAYS * 86400
    await redis.setex(f"refresh:{refresh_token}", ttl, str(user.id))
    set_refresh_cookie(response, refresh_token, ttl)
    return {"access_token": access_token, "token_type": "bearer"}


@router.post("/refresh", response_model=TokenResponse)
@limiter.limit("60/minute")
async def refresh(
    request: Request,
    response: Response,
    redis: Redis = Depends(get_redis),
    db: AsyncSession = Depends(get_db),
    expected_user_id: int | None = Header(
        default=None, alias="X-Expected-User-ID", ge=1, le=2_147_483_647
    ),
):
    token = request.cookies.get("refresh_token")
    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing refresh token"
        )

    user_id = await redis.get(f"refresh:{token}")
    if not user_id:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired refresh token",
        )

    # The shared cookie may have been replaced by a login in another tab. These
    # expectations only restrict renewal; the valid Redis cookie still authorizes it.
    authorization = request.headers.get("Authorization")
    if authorization is not None:
        scheme, _, previous_token = authorization.partition(" ")
        try:
            if scheme.lower() != "bearer" or not previous_token:
                raise jwt.InvalidTokenError("Invalid bearer context")
            previous = jwt.decode(
                previous_token,
                settings.SECRET_KEY,
                algorithms=["HS256"],
                options={"verify_exp": False, "require": ["sub", "exp"]},
            )
        except jwt.InvalidTokenError:
            raise HTTPException(status_code=401, detail="Invalid refresh context")
        if previous["sub"] != str(user_id):
            raise HTTPException(status_code=409, detail="auth_context_changed")
    if expected_user_id is not None and str(expected_user_id) != str(user_id):
        raise HTTPException(status_code=409, detail="auth_context_changed")

    await redis.delete(f"refresh:{token}")

    new_refresh = create_refresh_token()
    ttl = settings.REFRESH_TOKEN_EXPIRE_DAYS * 86400
    await redis.setex(f"refresh:{new_refresh}", ttl, user_id)
    set_refresh_cookie(response, new_refresh, ttl)

    user = await db.get(User, int(user_id))
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User not found")

    return {
        "access_token": create_access_token(user.id, user.role),
        "token_type": "bearer",
    }


@router.post("/logout")
@limiter.limit("60/minute")
async def logout(
    request: Request,
    response: Response,
    redis: Redis = Depends(get_redis),
):
    token = request.cookies.get("refresh_token")
    if token:
        await redis.delete(f"refresh:{token}")
    clear_refresh_cookie(response)
    clear_oidc_cookie(response, "oidc_tx")
    clear_oidc_cookie(response, "oidc_pending")
    return {"detail": "Logged out"}


@router.get("/me", response_model=UserResponse)
@limiter.limit("60/minute")
async def get_me(
    request: Request,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    await ensure_retroactive_freemium_trial(db, current_user)
    return await build_user_response(db, current_user)


@router.patch("/me", response_model=UserResponse)
@limiter.limit("60/minute")
async def update_me(
    request: Request,
    data: UserUpdateRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
    redis: Redis = Depends(get_redis),
):
    email_added = False
    if data.email is not None:
        # Lock and reload the user row so concurrent PATCHes on an email-less account
        # cannot both observe email is None and overwrite each other.
        locked_user = await db.scalar(
            select(User)
            .where(User.id == current_user.id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        if locked_user is None or not locked_user.is_active:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="User not found or inactive",
            )
        current_user = locked_user
        new_email = data.email.strip().lower()
        if current_user.email is None:
            # Accounts without an email (e.g. admin-created) may add one exactly once.
            # With email enabled it stays unverified until confirmed through the verification
            # flow; without email there is no verification gate, matching registration.
            _check_email_domain_allowed(new_email)
            email_taken = await db.scalar(
                select(exists().where(func.lower(User.email) == new_email))
            )
            if email_taken:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT, detail="Email already taken"
                )
            current_user.email = new_email
            current_user.is_verified = not settings.EMAIL_ENABLED
            email_added = True
        elif new_email != current_user.email.strip().lower():
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Email address cannot be changed",
            )
    if data.password is not None:
        if not settings.LOCAL_AUTH_ENABLED or current_user.hashed_password is None:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Password changes are not allowed for this account",
            )
        current_user.hashed_password = hash_password(data.password)
    if data.display_name is not None:
        current_user.display_name = data.display_name
    if data.native_language is not None:
        current_user.native_language = data.native_language
    if data.target_language is not None:
        current_user.target_language = data.target_language
        # Sync with user_languages: if the user already has this language, activate it.
        from app.services.user_language_service import (
            get_user_languages,
        )  # noqa: PLC0415

        user_langs = await get_user_languages(db, current_user.id)
        existing = next(
            (ul for ul in user_langs if ul.target_language == data.target_language),
            None,
        )
        if existing:
            from app.services.user_language_service import (
                switch_language,
            )  # noqa: PLC0415

            await switch_language(db, current_user.id, data.target_language)
        else:
            from app.services.user_language_service import (
                add_language,
            )  # noqa: PLC0415

            await add_language(db, current_user.id, data.target_language)
    if data.ui_locale is not None:
        current_user.ui_locale = data.ui_locale if data.ui_locale.strip() else None
    if data.conversation_max_duration is not None:
        current_user.conversation_max_duration = data.conversation_max_duration
    if data.conversation_inactivity_timeout is not None:
        current_user.conversation_inactivity_timeout = data.conversation_inactivity_timeout
    if data.conversation_speech_pause is not None:
        current_user.conversation_speech_pause = data.conversation_speech_pause
    if data.bio is not None:
        current_user.bio = data.bio if data.bio.strip() else None
    if data.learning_goals is not None:
        current_user.learning_goals = json.dumps(data.learning_goals)

    try:
        await db.commit()
    except IntegrityError as exc:
        await db.rollback()
        if email_added:
            # A concurrent request claimed the same email after the pre-check.
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT, detail="Email already taken"
            ) from exc
        raise
    await db.refresh(current_user)
    if email_added and settings.EMAIL_ENABLED:
        await _send_verification_email(redis, current_user)
    if (
        revenuecat_service.revenuecat_enabled()
        and {"display_name", "native_language"} & data.model_fields_set
    ):
        await revenuecat_service.sync_customer_attributes(db, current_user.id)
        await db.commit()
    request.state.preferences_saved = bool(data.model_fields_set)
    return await build_user_response(db, current_user)


_MAX_AVATAR_BYTES = 2 * 1024 * 1024  # 2 MB
_ALLOWED_AVATAR_TYPES = {"image/jpeg", "image/png"}
_AVATARS_DIR = "/app/avatars"


def _avatar_path_from_reference(avatar: str | None) -> str | None:
    if not avatar or not avatar.startswith("/api/avatars/"):
        return None
    filename = avatar.split("?")[0].split("/")[-1]
    if filename != os.path.basename(filename):
        return None
    return os.path.join(_AVATARS_DIR, filename)


def _validate_avatar_bytes(content_type: str | None, data: bytes) -> str:
    if content_type not in _ALLOWED_AVATAR_TYPES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Only JPEG and PNG images are allowed",
        )
    if content_type == "image/jpeg" and data.startswith(b"\xff\xd8\xff"):
        if len(data) < 4 or not data.endswith(b"\xff\xd9"):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid image file"
            )
        return "jpg"
    if content_type == "image/png" and data.startswith(b"\x89PNG\r\n\x1a\n"):
        if len(data) < 24 or data[12:16] != b"IHDR":
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid image file"
            )
        width = int.from_bytes(data[16:20], "big")
        height = int.from_bytes(data[20:24], "big")
        if width <= 0 or height <= 0:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid image file"
            )
        return "png"
    raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid image file")


@router.post("/me/avatar", response_model=UserResponse)
@limiter.limit("60/minute")
async def upload_avatar(
    request: Request,
    file: UploadFile = File(...),
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    data = await file.read(_MAX_AVATAR_BYTES + 1)
    if len(data) > _MAX_AVATAR_BYTES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="Image too large (max 2 MB)"
        )
    ext = _validate_avatar_bytes(file.content_type, data)

    # Delete the existing file if it was previously stored on disk
    old_path = _avatar_path_from_reference(current_user.avatar)
    if old_path and os.path.exists(old_path):
        os.remove(old_path)

    filename = f"{uuid.uuid4().hex}.{ext}"
    filepath = os.path.join(_AVATARS_DIR, filename)
    os.makedirs(_AVATARS_DIR, exist_ok=True)
    with open(filepath, "wb") as f:
        f.write(data)

    # Append a timestamp to bust the browser cache on re-upload
    ts = int(datetime.now(UTC).timestamp() * 1000)
    current_user.avatar = f"/api/avatars/{filename}?v={ts}"
    await db.commit()
    await db.refresh(current_user)
    return await build_user_response(db, current_user)


@router.get("/me/avatar-file", response_model=None)
@limiter.limit("60/minute")
async def get_avatar_file(
    request: Request,
    current_user: User = Depends(get_current_user),
) -> Response:
    if not current_user.avatar:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Avatar not found")

    if current_user.avatar.startswith("data:image/"):
        header, _, payload = current_user.avatar.partition(",")
        media_type = header.removeprefix("data:").split(";")[0]
        try:
            return Response(
                content=base64.b64decode(payload),
                media_type=media_type,
                headers={"Cache-Control": "private, no-store"},
            )
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="Avatar not found"
            ) from exc

    if not current_user.avatar.startswith("/api/avatars/"):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Avatar not found")

    path = _avatar_path_from_reference(current_user.avatar)
    if not path:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Avatar not found")
    if not os.path.exists(path):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Avatar not found")

    filename = os.path.basename(path)
    media_type = "image/jpeg" if filename.lower().endswith(".jpg") else "image/png"
    return FileResponse(path, media_type=media_type, headers={"Cache-Control": "private, no-store"})


@router.delete("/me/avatar", response_model=UserResponse)
@limiter.limit("60/minute")
async def delete_avatar(
    request: Request,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    old_path = _avatar_path_from_reference(current_user.avatar)
    if old_path and os.path.exists(old_path):
        os.remove(old_path)
    current_user.avatar = None
    await db.commit()
    await db.refresh(current_user)
    return await build_user_response(db, current_user)


@router.delete("/me", status_code=status.HTTP_204_NO_CONTENT)
@limiter.limit("5/minute")
async def delete_me(
    request: Request,
    response: Response,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
    redis: Redis = Depends(get_redis),
):
    if current_user.role == "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admin accounts cannot be self-deleted",
        )
    current_user = await require_canceled_billing(db, current_user.id)
    token = request.cookies.get("refresh_token")
    if token:
        await redis.delete(f"refresh:{token}")
    clear_refresh_cookie(response)
    clear_oidc_cookie(response, "oidc_tx")
    clear_oidc_cookie(response, "oidc_pending")
    # Clean up avatar file from disk before deleting the user record
    old_path = _avatar_path_from_reference(current_user.avatar)
    if old_path and os.path.exists(old_path):
        os.remove(old_path)
    user_email = current_user.email
    user_display_name = current_user.display_name
    user_locale = current_user.native_language
    await db.delete(current_user)
    await db.commit()
    try:
        await email_service.send_account_deleted_email(user_email, user_display_name, user_locale)
    except Exception:
        logger.warning("Failed to send account-deleted email to %s", user_email)


@router.get("/quota")
@limiter.limit("60/minute")
async def get_my_quota(
    request: Request,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
    redis: Redis = Depends(get_redis),
):
    """Return conversation quota status for the current user."""
    from app.services.quota_service import (  # noqa: PLC0415
        get_monthly_tokens_used,
        get_quota_status,
    )

    quota = await get_quota_status(
        redis,
        current_user.id,
        current_user.conversation_weekly_sessions,
        current_user.conversation_daily_minutes,
        current_user.conversation_weekly_minutes,
    )
    tokens_used = await get_monthly_tokens_used(db, current_user.id)
    quota["tokens_this_month"] = tokens_used
    quota["tokens_monthly_limit"] = current_user.monthly_tokens_limit
    quota["tokens_unlimited"] = current_user.monthly_tokens_limit == 0
    return quota


# ---------------------------------------------------------------------------
# Email verification
# ---------------------------------------------------------------------------


@router.get("/verify-email")
@limiter.limit("60/minute")
async def verify_email(
    request: Request,
    token: str,
    db: AsyncSession = Depends(get_db),
    redis: Redis = Depends(get_redis),
):
    raw_value = await redis.get(f"verify_email:{token}")
    if not raw_value:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid or expired verification token",
        )
    expected_email: str | None = None
    try:
        parsed = json.loads(raw_value)
    except ValueError, TypeError:
        parsed = None
    if isinstance(parsed, dict) and isinstance(parsed.get("user_id"), int):
        user_id = parsed["user_id"]
        raw_expected = parsed.get("email")
        expected_email = raw_expected.strip().lower() if isinstance(raw_expected, str) else ""
    else:
        try:
            user_id = int(raw_value)
        except ValueError, TypeError:
            await redis.delete(f"verify_email:{token}")
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid or expired verification token",
            ) from None

    user = await db.get(User, user_id)
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
    if expected_email is not None and (
        not user.email or user.email.strip().lower() != expected_email
    ):
        await redis.delete(f"verify_email:{token}")
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid or expired verification token",
        )
    user.is_verified = True
    await db.commit()
    await redis.delete(f"verify_email:{token}")
    return {"detail": "Email verified successfully"}


@router.post("/resend-verification")
@limiter.limit("3/minute")
async def resend_verification(
    request: Request,
    current_user: User = Depends(get_current_user),
    redis: Redis = Depends(get_redis),
):
    if current_user.is_verified:
        return {"detail": "Already verified"}
    if not current_user.email:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="No email address on file"
        )
    if not settings.EMAIL_ENABLED:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Email not configured",
        )
    await _send_verification_email(redis, current_user)
    return {"detail": "Verification email sent"}


# ---------------------------------------------------------------------------
# Password reset (public — no auth required)
# ---------------------------------------------------------------------------


@router.post("/forgot-password")
@limiter.limit("5/minute")
async def forgot_password(
    request: Request,
    data: ForgotPasswordRequest,
    db: AsyncSession = Depends(get_db),
    redis: Redis = Depends(get_redis),
):
    _require_local_auth()
    # Always return 200 to avoid user enumeration
    result = await db.execute(select(User).where(User.email == data.email))
    user = result.scalar_one_or_none()
    if user is None:
        ci_matches = (
            (
                await db.execute(
                    select(User).where(func.lower(User.email) == data.email.strip().lower())
                )
            )
            .scalars()
            .all()
        )
        if len(ci_matches) == 1:
            user = ci_matches[0]
    if user and user.hashed_password is not None and settings.EMAIL_ENABLED:
        reset_token = str(uuid.uuid4())
        await redis.setex(f"reset_password:{reset_token}", 3600, str(user.id))  # 1h
        await email_service.send_reset_password_email(
            user.email, user.display_name, reset_token, locale=user.native_language
        )
    return {"detail": "If that email is registered you will receive a reset link shortly"}


@router.post("/reset-password")
@limiter.limit("5/minute")
async def reset_password(
    request: Request,
    data: ResetPasswordRequest,
    db: AsyncSession = Depends(get_db),
    redis: Redis = Depends(get_redis),
):
    _require_local_auth()
    user_id_str = await redis.get(f"reset_password:{data.token}")
    if not user_id_str:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid or expired reset token",
        )
    user = await db.get(User, int(user_id_str))
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
    if user.hashed_password is None:
        await redis.delete(f"reset_password:{data.token}")
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid or expired reset token",
        )
    user.hashed_password = hash_password(data.new_password)
    await db.commit()
    await redis.delete(f"reset_password:{data.token}")
    return {"detail": "Password updated successfully"}
