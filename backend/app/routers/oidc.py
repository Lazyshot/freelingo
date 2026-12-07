"""Single-provider OpenID Connect login.

Authlib runs the Authorization Code flow with PKCE and validates the ID token (signature,
issuer, audience, nonce, expiry). This router only maps the verified claims to a FreeLingo
user and issues the regular access token and rotating refresh cookie.
"""

import re
import secrets
from datetime import UTC, datetime, timedelta

from authlib.integrations.starlette_client import OAuth
from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import RedirectResponse
from redis.asyncio import Redis
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.app_logger import get_logger
from app.core.config import settings
from app.core.database import get_db
from app.core.deps import get_redis
from app.core.limiter import limiter
from app.core.security import create_refresh_token
from app.models.user import User
from app.schemas.auth import SUPPORTED_LANGUAGES
from app.services import email_service

logger = get_logger(__name__)

router = APIRouter(prefix="/api/auth/oidc", tags=["auth"])

CALLBACK_PATH = "/api/auth/oidc/callback"

oauth = OAuth()
if settings.OIDC_ENABLED:
    oauth.register(
        name="oidc",
        server_metadata_url=(
            f"{settings.OIDC_ISSUER_URL.rstrip('/')}/.well-known/openid-configuration"
        ),
        client_id=settings.OIDC_CLIENT_ID,
        client_secret=settings.OIDC_CLIENT_SECRET,
        client_kwargs={"scope": settings.OIDC_SCOPES, "code_challenge_method": "S256"},
    )


class OidcLoginError(Exception):
    def __init__(self, code: str = "failed") -> None:
        self.code = code


def _require_oidc() -> None:
    if not settings.OIDC_ENABLED:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="OIDC is disabled")


def _login_error(code: str) -> RedirectResponse:
    return RedirectResponse(f"/login?oidc_error={code}", status_code=302)


async def _unique_username(db: AsyncSession, claims: dict) -> str:
    raw = claims.get("preferred_username") or str(claims["email"]).split("@")[0]
    base = re.sub(r"[^\w.-]", "", str(raw))[:40] or "user"
    if len(base) < 3:
        base = f"{base}user"
    candidate = base
    while await db.scalar(select(User.id).where(User.username == candidate)) is not None:
        candidate = f"{base}-{secrets.token_hex(3)}"
    return candidate


async def _create_user(db: AsyncSession, request: Request, claims: dict, email: str) -> User:
    if not settings.ALLOW_REGISTRATION:
        raise OidcLoginError("registration_closed")
    blocked = {d.lower() for d in settings.BLOCKED_EMAIL_DOMAINS}
    if email.split("@")[-1] in blocked:
        raise OidcLoginError()

    user_count = await db.scalar(select(func.count(User.id)))
    locale = request.cookies.get("NEXT_LOCALE")
    username = await _unique_username(db, claims)
    user = User(
        username=username,
        email=email,
        display_name=str(claims.get("name") or username)[:100],
        hashed_password=None,
        oidc_issuer=claims["iss"],
        oidc_subject=claims["sub"],
        native_language=locale if locale in SUPPORTED_LANGUAGES else "en",
        role="admin" if (user_count == 0 and settings.FIRST_USER_IS_ADMIN) else "user",
        is_active=True,
        is_verified=True,
    )
    if settings.STRIPE_ENABLED and settings.FREEMIUM_TRIAL_ENABLED:
        user.freemium_trial_ends_at = datetime.now(UTC).replace(tzinfo=None) + timedelta(
            days=settings.FREEMIUM_TRIAL_DAYS
        )
        user.freemium_trial_used = True
    db.add(user)
    await db.flush()
    if settings.EMAIL_ENABLED:
        await email_service.send_welcome_email(
            user.email, user.display_name, locale=user.native_language
        )
    return user


async def _resolve_user(db: AsyncSession, request: Request, claims: dict) -> User:
    """Find the user for verified claims: by identity, then by verified email, else create."""
    if not claims.get("sub") or not claims.get("iss"):
        raise OidcLoginError()
    user = await db.scalar(
        select(User).where(User.oidc_issuer == claims["iss"], User.oidc_subject == claims["sub"])
    )
    if user is not None:
        return user

    email = str(claims.get("email") or "").strip().lower()
    if not email or claims.get("email_verified") not in (True, "true"):
        raise OidcLoginError()

    user = (await db.execute(select(User).where(func.lower(User.email) == email))).scalars().first()
    if user is None:
        return await _create_user(db, request, claims, email)
    # Only link accounts whose email FreeLingo has verified, so an unverified local signup
    # cannot pre-claim another person's address and later share their SSO login.
    if user.oidc_subject is not None or not user.is_verified:
        raise OidcLoginError()
    user.oidc_issuer = claims["iss"]
    user.oidc_subject = claims["sub"]
    return user


@router.get("/login")
@limiter.limit("20/minute")
async def oidc_login(request: Request) -> RedirectResponse:
    _require_oidc()
    redirect_uri = f"{settings.APP_BASE_URL.rstrip('/')}{CALLBACK_PATH}"
    try:
        return await oauth.oidc.authorize_redirect(request, redirect_uri)
    except Exception as exc:
        logger.warning("[oidc] Authorization redirect failed (%s)", type(exc).__name__)
        return _login_error("failed")


@router.get("/callback")
@limiter.limit("20/minute")
async def oidc_callback(
    request: Request,
    db: AsyncSession = Depends(get_db),
    redis: Redis = Depends(get_redis),
) -> RedirectResponse:
    _require_oidc()
    try:
        token = await oauth.oidc.authorize_access_token(request)
        claims = dict(token.get("userinfo") or {})
        if not claims:
            raise OidcLoginError()
        if "email" not in claims:
            # Some providers expose email only through the userinfo endpoint. OIDC Core 5.3.2
            # requires its `sub` to match the ID token before any of its claims are used.
            userinfo = await oauth.oidc.userinfo(token=token)
            if userinfo.get("sub") != claims.get("sub"):
                raise OidcLoginError()
            claims = {**userinfo, **claims}
        user = await _resolve_user(db, request, claims)
        if not user.is_active:
            raise OidcLoginError()
    except OidcLoginError as exc:
        await db.rollback()
        return _login_error(exc.code)
    except Exception as exc:
        await db.rollback()
        logger.warning("[oidc] Callback failed (%s)", type(exc).__name__)
        return _login_error("failed")

    user.last_login = datetime.now(UTC).replace(tzinfo=None)
    await db.commit()

    refresh_token = create_refresh_token()
    ttl = settings.REFRESH_TOKEN_EXPIRE_DAYS * 86400
    await redis.setex(f"refresh:{refresh_token}", ttl, str(user.id))
    # The app layout restores the access token from this cookie through /api/auth/refresh.
    response = RedirectResponse("/dashboard", status_code=302)
    response.set_cookie(
        "refresh_token",
        refresh_token,
        httponly=True,
        secure=settings.COOKIE_SECURE,
        samesite="lax",
        max_age=ttl,
    )
    return response
