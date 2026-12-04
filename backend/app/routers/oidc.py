"""Generic OpenID Connect authentication endpoints."""

from __future__ import annotations

import json
import re
import secrets
import unicodedata
from datetime import UTC, datetime, timedelta
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from fastapi.responses import JSONResponse, RedirectResponse
from redis.asyncio import Redis
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.app_logger import get_logger
from app.core.config import settings
from app.core.database import get_db
from app.core.deps import get_current_user, get_redis
from app.core.limiter import limiter
from app.core.security import create_access_token, create_refresh_token
from app.models.user import User
from app.models.user_oidc_identity import UserOidcIdentity
from app.routers.auth import (
    OIDC_COOKIE_PATH,
    clear_oidc_cookie,
    consume_invite,
    ensure_retroactive_freemium_trial,
    peek_invite,
    resolve_new_user_role,
    restore_invite,
    set_refresh_cookie,
)
from app.schemas.auth import (
    OidcCompleteRegistrationRequest,
    OidcLinkStartResponse,
    OidcPendingResponse,
    RegisterResponse,
)
from app.services import email_service
from app.services.oidc_service import (
    OidcEmailError,
    OidcError,
    build_authorization_url,
    generate_pkce_pair,
    hash_browser_nonce,
    oidc_service,
)

logger = get_logger(__name__)

router = APIRouter(prefix="/api/auth/oidc", tags=["auth"])

_STATE_TTL_SECONDS = 600
_PENDING_TTL_SECONDS = 900
_LOCK_TTL_SECONDS = 30
_TX_COOKIE = "oidc_tx"
_PENDING_COOKIE = "oidc_pending"
_VALID_PLANS = {"monthly", "yearly"}
_MAX_INVITE_LENGTH = 128
_RELEASE_LOCK_LUA = """
if redis.call('get', KEYS[1]) == ARGV[1] then
    return redis.call('del', KEYS[1])
end
return 0
"""


def _require_oidc_enabled() -> None:
    if not settings.OIDC_ENABLED:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="OIDC authentication is not enabled",
        )


def _normalize_plan(plan: str | None) -> str | None:
    return plan if plan in _VALID_PLANS else None


def _no_store_redirect(location: str) -> RedirectResponse:
    return RedirectResponse(
        url=location,
        status_code=status.HTTP_302_FOUND,
        headers={"Cache-Control": "no-store"},
    )


def _clean_invite(invite: object) -> str | None:
    if not isinstance(invite, str):
        return None
    cleaned = invite.strip()
    if not cleaned or len(cleaned) > _MAX_INVITE_LENGTH:
        return None
    return cleaned


def _tx_cookie_matches(tx_cookie: str | None, expected_hash: object) -> bool:
    if not tx_cookie or not isinstance(expected_hash, str):
        return False
    actual_hash = hash_browser_nonce(tx_cookie)
    return secrets.compare_digest(actual_hash.encode("ascii"), expected_hash.encode("ascii"))


def _login_error_redirect(
    error_code: str,
    plan: str | None = None,
    invite: str | None = None,
    *,
    clear_tx: bool = True,
) -> RedirectResponse:
    params: dict[str, str] = {"oidc_error": error_code}
    normalized_plan = _normalize_plan(plan)
    if normalized_plan:
        params["plan"] = normalized_plan
    cleaned_invite = _clean_invite(invite)
    if cleaned_invite:
        params["invite"] = cleaned_invite
    response = _no_store_redirect(f"/login?{urlencode(params)}")
    if clear_tx:
        clear_oidc_cookie(response, _TX_COOKIE)
    return response


def _settings_link_redirect(
    status_name: str,
    *,
    clear_tx: bool = True,
) -> RedirectResponse:
    response = _no_store_redirect(f"/settings?{urlencode({'oidc_link': status_name})}#account")
    if clear_tx:
        clear_oidc_cookie(response, _TX_COOKIE)
    return response


def _post_login_destination(user: User, plan: str | None) -> str:
    normalized_plan = _normalize_plan(plan)
    unfinished_onboarding = user.learning_goals is None
    if normalized_plan:
        if unfinished_onboarding:
            return f"/onboarding?{urlencode({'plan': normalized_plan})}"
        return f"/settings?{urlencode({'plan': normalized_plan})}#plan"
    return "/onboarding" if unfinished_onboarding else "/dashboard"


def _is_blocked_email_domain(email: str) -> bool:
    if not settings.BLOCKED_EMAIL_DOMAINS:
        return False
    domain = email.split("@")[-1].lower()
    return domain in {d.lower() for d in settings.BLOCKED_EMAIL_DOMAINS}


def _pending_error_response(
    status_code: int,
    detail: str,
    *,
    clear_pending: bool = True,
) -> JSONResponse:
    error_response = JSONResponse(
        {"detail": detail},
        status_code=status_code,
        headers={"Cache-Control": "no-store"},
    )
    if clear_pending:
        clear_oidc_cookie(error_response, _PENDING_COOKIE)
    return error_response


def _sanitize_username_candidate(preferred_username: str | None, email: str) -> str:
    source = (preferred_username or "").strip() or email.split("@", 1)[0]
    normalized = unicodedata.normalize("NFKD", source).encode("ascii", "ignore").decode("ascii")
    cleaned = re.sub(r"\s+", "_", normalized.lower())
    cleaned = re.sub(r"[^a-z0-9._-]", "", cleaned)
    cleaned = cleaned.strip(".-_")
    if len(cleaned) < 3:
        cleaned = f"user_{cleaned}" if cleaned else "user"
    return cleaned[:50]


async def _suggest_unique_username(
    db: AsyncSession,
    preferred_username: str | None,
    email: str,
) -> str:
    base = _sanitize_username_candidate(preferred_username, email)
    existing = await db.scalar(select(User.id).where(User.username == base))
    if existing is None:
        return base
    for suffix in range(1, 100):
        suffix_str = f"_{suffix}"
        candidate = f"{base[: 50 - len(suffix_str)]}{suffix_str}"
        if await db.scalar(select(User.id).where(User.username == candidate)) is None:
            return candidate
    rand_suffix = f"_{secrets.token_hex(3)}"
    return f"{base[: 50 - len(rand_suffix)]}{rand_suffix}"


async def _registration_conflict_response(
    db: AsyncSession,
    redis: Redis,
    *,
    username: str,
    pending_token: str,
) -> JSONResponse:
    """Classify a registration IntegrityError after the session has been rolled back."""
    username_taken = await db.scalar(select(User.id).where(User.username == username))
    if username_taken is not None:
        # Keep oidc_pending + invite intact so the learner can pick another username.
        return _pending_error_response(
            status.HTTP_409_CONFLICT,
            "Username already taken",
            clear_pending=False,
        )
    # Email or (issuer, subject) collided: the pending signup can no longer succeed.
    await redis.delete(f"oidc_pending:{pending_token}")
    return _pending_error_response(
        status.HTTP_409_CONFLICT,
        "Account already registered",
    )


async def _cleanup_stale_pending(request: Request, redis: Redis) -> None:
    old_pending = request.cookies.get(_PENDING_COOKIE)
    if old_pending:
        await redis.delete(f"oidc_pending:{old_pending}")


async def _issue_session_redirect(
    *,
    request: Request,
    redis: Redis,
    user: User,
    plan: str | None,
) -> RedirectResponse:
    old_refresh = request.cookies.get("refresh_token")
    if old_refresh:
        await redis.delete(f"refresh:{old_refresh}")
    refresh_token = create_refresh_token()
    ttl = settings.REFRESH_TOKEN_EXPIRE_DAYS * 86400
    await redis.setex(f"refresh:{refresh_token}", ttl, str(user.id))

    response = _no_store_redirect(_post_login_destination(user, plan))
    clear_oidc_cookie(response, _TX_COOKIE)
    clear_oidc_cookie(response, _PENDING_COOKIE)
    set_refresh_cookie(response, refresh_token, ttl)
    return response


@router.get("/login")
@limiter.limit("10/minute")
async def oidc_login(
    request: Request,  # noqa: ARG001
    invite: str | None = Query(default=None),
    plan: str | None = Query(default=None),
    redis: Redis = Depends(get_redis),
) -> RedirectResponse:
    _require_oidc_enabled()
    # Validate in the handler so malformed values redirect to /login instead of a raw 422.
    # Unknown or over-long plans are dropped, matching how other invalid plans are handled.
    normalized_plan = _normalize_plan(plan)
    cleaned_invite = invite.strip() if invite and invite.strip() else None
    if cleaned_invite is not None and len(cleaned_invite) > _MAX_INVITE_LENGTH:
        return _login_error_redirect("invalid_invite", normalized_plan)

    try:
        metadata = await oidc_service.get_discovery_metadata()
    except OidcError:
        return _login_error_redirect("provider_error", normalized_plan, invite=cleaned_invite)

    state = secrets.token_urlsafe(32)
    nonce = secrets.token_urlsafe(32)
    code_verifier, code_challenge = generate_pkce_pair()
    browser_nonce = secrets.token_urlsafe(32)

    state_payload = {
        "mode": "login",
        "nonce": nonce,
        "code_verifier": code_verifier,
        "browser_nonce_hash": hash_browser_nonce(browser_nonce),
        "invite_token": cleaned_invite,
        "plan": normalized_plan,
    }
    await redis.setex(f"oidc_state:{state}", _STATE_TTL_SECONDS, json.dumps(state_payload))

    auth_url = build_authorization_url(
        metadata,
        state=state,
        nonce=nonce,
        code_challenge=code_challenge,
        redirect_uri=settings.resolved_oidc_redirect_uri,
    )
    response = _no_store_redirect(auth_url)
    response.set_cookie(
        _TX_COOKIE,
        browser_nonce,
        path=OIDC_COOKIE_PATH,
        httponly=True,
        secure=settings.COOKIE_SECURE,
        samesite="lax",
        max_age=_STATE_TTL_SECONDS,
    )
    return response


@router.post("/link", response_model=OidcLinkStartResponse)
@limiter.limit("10/minute")
async def oidc_link_start(
    request: Request,
    response: Response,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
    redis: Redis = Depends(get_redis),
) -> OidcLinkStartResponse:
    _require_oidc_enabled()
    response.headers["Cache-Control"] = "no-store"

    refresh_token = request.cookies.get("refresh_token")
    if not refresh_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing refresh session",
        )
    refresh_user_id = await redis.get(f"refresh:{refresh_token}")
    if not refresh_user_id:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired refresh session",
        )
    if str(refresh_user_id) != str(current_user.id):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="auth_context_changed",
        )

    try:
        metadata = await oidc_service.get_discovery_metadata()
    except OidcError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Could not reach identity provider",
        ) from exc

    existing_for_issuer = (
        await db.execute(
            select(UserOidcIdentity).where(
                UserOidcIdentity.user_id == current_user.id,
                UserOidcIdentity.issuer == metadata.issuer,
            )
        )
    ).scalar_one_or_none()
    if existing_for_issuer is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Account is already linked to this provider",
        )

    state = secrets.token_urlsafe(32)
    nonce = secrets.token_urlsafe(32)
    code_verifier, code_challenge = generate_pkce_pair()
    browser_nonce = secrets.token_urlsafe(32)

    state_payload = {
        "mode": "link",
        "user_id": current_user.id,
        "nonce": nonce,
        "code_verifier": code_verifier,
        "browser_nonce_hash": hash_browser_nonce(browser_nonce),
    }
    await redis.setex(f"oidc_state:{state}", _STATE_TTL_SECONDS, json.dumps(state_payload))

    auth_url = build_authorization_url(
        metadata,
        state=state,
        nonce=nonce,
        code_challenge=code_challenge,
        redirect_uri=settings.resolved_oidc_redirect_uri,
    )
    response.set_cookie(
        _TX_COOKIE,
        browser_nonce,
        path=OIDC_COOKIE_PATH,
        httponly=True,
        secure=settings.COOKIE_SECURE,
        samesite="lax",
        max_age=_STATE_TTL_SECONDS,
    )
    return OidcLinkStartResponse(authorization_url=auth_url)


@router.get("/callback")
@limiter.limit("10/minute")
async def oidc_callback(
    request: Request,
    code: str | None = Query(default=None),
    state: str | None = Query(default=None),
    error: str | None = Query(default=None),
    db: AsyncSession = Depends(get_db),
    redis: Redis = Depends(get_redis),
) -> RedirectResponse:
    _require_oidc_enabled()

    if error is not None:
        code_name = "cancelled" if error == "access_denied" else "provider_error"
        tx_cookie = request.cookies.get(_TX_COOKIE)
        if state:
            raw_state = await redis.getdel(f"oidc_state:{state}")
            if raw_state:
                try:
                    err_state = json.loads(raw_state)
                except ValueError, TypeError:
                    err_state = None
                if isinstance(err_state, dict) and _tx_cookie_matches(
                    tx_cookie, err_state.get("browser_nonce_hash")
                ):
                    if err_state.get("mode") == "link":
                        return _settings_link_redirect(code_name)
                    return _login_error_redirect(
                        code_name,
                        _normalize_plan(err_state.get("plan")),
                        invite=_clean_invite(err_state.get("invite_token")),
                    )
        return _login_error_redirect(code_name, clear_tx=False)

    if not code or not state:
        return _login_error_redirect("invalid_state", clear_tx=False)

    raw_state = await redis.getdel(f"oidc_state:{state}")
    tx_cookie = request.cookies.get(_TX_COOKIE)
    if not raw_state or not tx_cookie:
        return _login_error_redirect("invalid_state", clear_tx=False)

    try:
        state_data = json.loads(raw_state)
        expected_hash = state_data["browser_nonce_hash"]
        expected_nonce = state_data["nonce"]
        code_verifier = state_data["code_verifier"]
    except ValueError, TypeError, KeyError:
        return _login_error_redirect("invalid_state", clear_tx=False)

    if not _tx_cookie_matches(tx_cookie, expected_hash):
        return _login_error_redirect("invalid_state", clear_tx=False)

    mode = state_data.get("mode", "login")
    plan = _normalize_plan(state_data.get("plan"))
    invite_token = _clean_invite(state_data.get("invite_token"))

    try:
        metadata = await oidc_service.get_discovery_metadata()
        token_response = await oidc_service.exchange_code(
            code=code,
            code_verifier=code_verifier,
            redirect_uri=settings.resolved_oidc_redirect_uri,
            metadata=metadata,
        )
        id_claims = await oidc_service.verify_id_token(
            id_token=token_response["id_token"],
            expected_nonce=expected_nonce,
            metadata=metadata,
        )
        access_token = (
            token_response.get("access_token")
            if isinstance(token_response.get("access_token"), str)
            else None
        )
        claims = await oidc_service.extract_verified_claims(
            id_claims=id_claims,
            access_token=access_token,
            metadata=metadata,
        )
    except OidcEmailError:
        if mode == "link":
            return _settings_link_redirect("email_unverified")
        return _login_error_redirect("email_unverified", plan, invite=invite_token)
    except OidcError:
        if mode == "link":
            return _settings_link_redirect("provider_error")
        return _login_error_redirect("provider_error", plan, invite=invite_token)

    now = datetime.now(UTC).replace(tzinfo=None)

    # Explicit authenticated account-linking flow initiated from Settings.
    if mode == "link":
        raw_user_id = state_data.get("user_id")
        if not isinstance(raw_user_id, int) or isinstance(raw_user_id, bool):
            return _settings_link_redirect("invalid_state")

        refresh_token = request.cookies.get("refresh_token")
        session_user_id = await redis.get(f"refresh:{refresh_token}") if refresh_token else None
        if not session_user_id or str(session_user_id) != str(raw_user_id):
            return _settings_link_redirect("session_mismatch")

        user = await db.get(User, raw_user_id)
        if user is None or not user.is_active:
            return _settings_link_redirect("account_inactive")

        target_user_id = user.id
        existing_identity = (
            await db.execute(
                select(UserOidcIdentity).where(
                    UserOidcIdentity.issuer == claims.issuer,
                    UserOidcIdentity.subject == claims.subject,
                )
            )
        ).scalar_one_or_none()
        if existing_identity is not None:
            if existing_identity.user_id == target_user_id:
                return _settings_link_redirect("linked")
            logger.warning(
                "[oidc] Refusing link for user %s: subject already bound to another account",
                target_user_id,
            )
            return _settings_link_redirect("conflict")

        existing_for_issuer = (
            await db.execute(
                select(UserOidcIdentity).where(
                    UserOidcIdentity.user_id == target_user_id,
                    UserOidcIdentity.issuer == claims.issuer,
                )
            )
        ).scalar_one_or_none()
        if existing_for_issuer is not None:
            logger.warning(
                "[oidc] Refusing link for user %s: issuer already bound to another subject",
                target_user_id,
            )
            return _settings_link_redirect("conflict")

        db.add(
            UserOidcIdentity(
                user_id=target_user_id,
                issuer=claims.issuer,
                subject=claims.subject,
                email_at_link=claims.email,
                last_used_at=now,
            )
        )
        try:
            await db.commit()
        except IntegrityError:
            await db.rollback()
            raced = (
                await db.execute(
                    select(UserOidcIdentity).where(
                        UserOidcIdentity.issuer == claims.issuer,
                        UserOidcIdentity.subject == claims.subject,
                    )
                )
            ).scalar_one_or_none()
            if raced is not None and raced.user_id == target_user_id:
                return _settings_link_redirect("linked")
            return _settings_link_redirect("conflict")
        return _settings_link_redirect("linked")

    await _cleanup_stale_pending(request, redis)

    # Branch 1: existing permanent (issuer, subject) binding.
    identity = (
        await db.execute(
            select(UserOidcIdentity).where(
                UserOidcIdentity.issuer == claims.issuer,
                UserOidcIdentity.subject == claims.subject,
            )
        )
    ).scalar_one_or_none()
    if identity is not None:
        user = await db.get(User, identity.user_id)
        if user is None or not user.is_active:
            response = _login_error_redirect("account_inactive", plan)
            clear_oidc_cookie(response, _PENDING_COOKIE)
            return response
        user.last_login = now
        identity.last_used_at = now
        await db.commit()
        await ensure_retroactive_freemium_trial(db, user)
        return await _issue_session_redirect(request=request, redis=redis, user=user, plan=plan)

    # Branch 2: existing account with the same email -> require explicit linking in Settings.
    existing_email_user = (
        (await db.execute(select(User.id).where(func.lower(User.email) == claims.email.lower())))
        .scalars()
        .first()
    )
    if existing_email_user is not None:
        logger.warning(
            "[oidc] Refusing silent email auto-link: matching account exists; link from Settings"
        )
        response = _login_error_redirect("account_conflict", plan)
        clear_oidc_cookie(response, _PENDING_COOKIE)
        return response

    # Branch 3: brand-new OIDC user -> early registration/domain checks, then pending signup.
    if _is_blocked_email_domain(claims.email):
        response = _login_error_redirect("email_domain_blocked", plan)
        clear_oidc_cookie(response, _PENDING_COOKIE)
        return response

    if not settings.ALLOW_REGISTRATION:
        if not invite_token:
            response = _login_error_redirect("registration_closed", plan)
            clear_oidc_cookie(response, _PENDING_COOKIE)
            return response
        valid_invite = await redis.get(f"invite:{invite_token}")
        if not valid_invite:
            response = _login_error_redirect("invalid_invite", plan)
            clear_oidc_cookie(response, _PENDING_COOKIE)
            return response

    suggested_username = await _suggest_unique_username(db, claims.preferred_username, claims.email)
    suggested_display_name = (claims.display_name or suggested_username)[:100]

    pending_token = secrets.token_urlsafe(32)
    pending_payload = {
        "issuer": claims.issuer,
        "subject": claims.subject,
        "email": claims.email,
        "suggested_username": suggested_username,
        "suggested_display_name": suggested_display_name,
        "invite_token": invite_token,
        "plan": plan,
    }
    await redis.setex(
        f"oidc_pending:{pending_token}", _PENDING_TTL_SECONDS, json.dumps(pending_payload)
    )

    complete_url = "/register/oidc"
    if plan:
        complete_url = f"{complete_url}?{urlencode({'plan': plan})}"

    response = _no_store_redirect(complete_url)
    clear_oidc_cookie(response, _TX_COOKIE)
    response.set_cookie(
        _PENDING_COOKIE,
        pending_token,
        path=OIDC_COOKIE_PATH,
        httponly=True,
        secure=settings.COOKIE_SECURE,
        samesite="lax",
        max_age=_PENDING_TTL_SECONDS,
    )
    return response


@router.get("/pending", response_model=OidcPendingResponse)
@limiter.limit("30/minute")
async def oidc_pending(
    request: Request,
    response: Response,
    redis: Redis = Depends(get_redis),
) -> OidcPendingResponse | JSONResponse:
    _require_oidc_enabled()
    response.headers["Cache-Control"] = "no-store"

    pending_token = request.cookies.get(_PENDING_COOKIE)
    if not pending_token:
        return _pending_error_response(
            status.HTTP_404_NOT_FOUND,
            "Pending OIDC registration expired or not found",
            clear_pending=False,
        )
    raw = await redis.get(f"oidc_pending:{pending_token}")
    if not raw:
        return _pending_error_response(
            status.HTTP_404_NOT_FOUND,
            "Pending OIDC registration expired or not found",
        )
    try:
        data = json.loads(raw)
        return OidcPendingResponse(
            email=data["email"],
            suggested_username=data["suggested_username"],
            suggested_display_name=data["suggested_display_name"],
            provider_name=settings.oidc_provider_label,
            has_invite=bool(data.get("invite_token")),
            plan=_normalize_plan(data.get("plan")),
        )
    except ValueError, TypeError, KeyError:
        await redis.delete(f"oidc_pending:{pending_token}")
        return _pending_error_response(
            status.HTTP_404_NOT_FOUND,
            "Pending OIDC registration expired or not found",
        )


@router.post("/complete", response_model=RegisterResponse)
@limiter.limit("5/minute")
async def oidc_complete_registration(
    request: Request,
    data: OidcCompleteRegistrationRequest,
    response: Response,
    db: AsyncSession = Depends(get_db),
    redis: Redis = Depends(get_redis),
) -> RegisterResponse | JSONResponse:
    _require_oidc_enabled()
    response.headers["Cache-Control"] = "no-store"

    pending_token = request.cookies.get(_PENDING_COOKIE)
    if not pending_token:
        return _pending_error_response(
            status.HTTP_404_NOT_FOUND,
            "Pending OIDC registration expired or not found",
            clear_pending=False,
        )

    lock_key = f"oidc_pending_lock:{pending_token}"
    lock_owner = secrets.token_urlsafe(16)
    acquired = await redis.set(lock_key, lock_owner, nx=True, ex=_LOCK_TTL_SECONDS)
    if not acquired:
        return _pending_error_response(
            status.HTTP_409_CONFLICT,
            "Registration completion is already in progress",
            clear_pending=False,
        )

    try:
        raw = await redis.get(f"oidc_pending:{pending_token}")
        if not raw:
            return _pending_error_response(
                status.HTTP_404_NOT_FOUND,
                "Pending OIDC registration expired or not found",
            )
        try:
            pending = json.loads(raw)
            issuer = pending["issuer"]
            subject = pending["subject"]
            email = pending["email"]
            invite_token = pending.get("invite_token")
        except ValueError, TypeError, KeyError:
            await redis.delete(f"oidc_pending:{pending_token}")
            return _pending_error_response(
                status.HTTP_404_NOT_FOUND,
                "Pending OIDC registration expired or not found",
            )

        if _is_blocked_email_domain(email):
            await redis.delete(f"oidc_pending:{pending_token}")
            return _pending_error_response(
                status.HTTP_422_UNPROCESSABLE_CONTENT,
                "Email domain not allowed",
            )

        invite_key: str | None = None
        invite_ttl: int = 3600
        if not settings.ALLOW_REGISTRATION:
            if not invite_token:
                await redis.delete(f"oidc_pending:{pending_token}")
                return _pending_error_response(
                    status.HTTP_403_FORBIDDEN,
                    "Registration is closed",
                )
            peeked = await peek_invite(redis, invite_token)
            if peeked is None:
                await redis.delete(f"oidc_pending:{pending_token}")
                return _pending_error_response(
                    status.HTTP_403_FORBIDDEN,
                    "Invalid or expired invite",
                )
            invite_key, invite_ttl = peeked

        existing_identity = (
            await db.execute(
                select(UserOidcIdentity).where(
                    UserOidcIdentity.issuer == issuer,
                    UserOidcIdentity.subject == subject,
                )
            )
        ).scalar_one_or_none()
        if existing_identity is not None:
            await redis.delete(f"oidc_pending:{pending_token}")
            return _pending_error_response(
                status.HTTP_409_CONFLICT,
                "Account already registered",
            )

        existing_email = (
            (await db.execute(select(User).where(func.lower(User.email) == email.lower())))
            .scalars()
            .first()
        )
        if existing_email is not None:
            await redis.delete(f"oidc_pending:{pending_token}")
            return _pending_error_response(
                status.HTTP_409_CONFLICT,
                "Email already taken",
            )

        existing_username = (
            await db.execute(select(User).where(User.username == data.username))
        ).scalar_one_or_none()
        if existing_username is not None:
            # Keep oidc_pending + invite intact so the learner can pick another username.
            return _pending_error_response(
                status.HTTP_409_CONFLICT,
                "Username already taken",
                clear_pending=False,
            )

        now = datetime.now(UTC).replace(tzinfo=None)
        role = await resolve_new_user_role(db)

        freemium_trial_ends_at = None
        freemium_trial_used = False
        if settings.STRIPE_ENABLED and settings.FREEMIUM_TRIAL_ENABLED:
            freemium_trial_ends_at = now + timedelta(days=settings.FREEMIUM_TRIAL_DAYS)
            freemium_trial_used = True

        user = User(
            username=data.username,
            email=email,
            display_name=(data.display_name or "").strip() or data.username,
            hashed_password=None,
            native_language=data.native_language,
            target_language=data.target_language,
            role=role,
            is_active=True,
            is_verified=True,
            freemium_trial_ends_at=freemium_trial_ends_at,
            freemium_trial_used=freemium_trial_used,
            last_login=now,
        )
        db.add(user)
        try:
            await db.flush()
            identity = UserOidcIdentity(
                user_id=user.id,
                issuer=issuer,
                subject=subject,
                email_at_link=email,
                last_used_at=now,
            )
            db.add(identity)
            await db.flush()
        except IntegrityError:
            await db.rollback()
            return await _registration_conflict_response(
                db, redis, username=data.username, pending_token=pending_token
            )

        consumed_invite: str | None = None
        if invite_key is not None:
            consumed_invite = await consume_invite(redis, invite_key)
            if not consumed_invite:
                await db.rollback()
                await redis.delete(f"oidc_pending:{pending_token}")
                return _pending_error_response(
                    status.HTTP_403_FORBIDDEN,
                    "Invalid or expired invite",
                )

        try:
            await db.commit()
        except Exception as exc:
            await db.rollback()
            if invite_key is not None and consumed_invite is not None:
                await restore_invite(redis, invite_key, consumed_invite, invite_ttl)
            if isinstance(exc, IntegrityError):
                return await _registration_conflict_response(
                    db, redis, username=data.username, pending_token=pending_token
                )
            raise
        await db.refresh(user)

        await redis.delete(f"oidc_pending:{pending_token}")
        clear_oidc_cookie(response, _PENDING_COOKIE)

        old_refresh = request.cookies.get("refresh_token")
        if old_refresh:
            await redis.delete(f"refresh:{old_refresh}")

        access_token = create_access_token(user.id, user.role)
        refresh_token = create_refresh_token()
        ttl = settings.REFRESH_TOKEN_EXPIRE_DAYS * 86400
        await redis.setex(f"refresh:{refresh_token}", ttl, str(user.id))
        set_refresh_cookie(response, refresh_token, ttl)

        if user.email and settings.EMAIL_ENABLED:
            await email_service.send_welcome_email(
                user.email, user.display_name, locale=user.native_language
            )

        return RegisterResponse(
            id=user.id,
            username=user.username,
            role=user.role,
            access_token=access_token,
        )
    finally:
        await redis.eval(_RELEASE_LOCK_LUA, 1, lock_key, lock_owner)
