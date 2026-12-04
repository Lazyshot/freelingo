"""Tests for generic OIDC authentication, local-auth hardening, and ID-token verification."""

from __future__ import annotations

import base64
import json
import time
from urllib.parse import parse_qs, urlparse

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm
from sqlalchemy import select

from app.core.config import Settings, settings
from app.core.security import create_access_token, hash_password
from app.models.user import User
from app.models.user_language import UserLanguage
from app.models.user_oidc_identity import UserOidcIdentity
from app.services.oidc_service import (
    OidcEmailError,
    OidcMetadata,
    OidcTokenError,
    oidc_service,
)

_ISSUER = "https://idp.example.com/application/o/freelingo/"
_CLIENT_ID = "freelingo-client"
_CLIENT_SECRET = "super-secret-value"


def _make_rsa_keypair(kid: str = "key-1"):
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk_dict = json.loads(RSAAlgorithm.to_jwk(private_key.public_key()))
    jwk_dict["kid"] = kid
    jwk_dict["use"] = "sig"
    jwk_dict["alg"] = "RS256"
    return private_key, jwk_dict


def _make_id_token(
    private_key,
    *,
    kid: str | None = "key-1",
    nonce: str = "test-nonce",
    sub: str = "sub-123",
    email: str | None = "alice@example.com",
    email_verified: object = True,
    preferred_username: str | None = "alice",
    name: str | None = "Alice Example",
    aud: object = _CLIENT_ID,
    azp: str | None = None,
    iss: str = _ISSUER,
    exp_offset: int = 300,
) -> str:
    now = int(time.time())
    payload: dict[str, object] = {
        "iss": iss,
        "sub": sub,
        "aud": aud,
        "iat": now,
        "exp": now + exp_offset,
        "nonce": nonce,
    }
    if email is not None:
        payload["email"] = email
    if email_verified is not None:
        payload["email_verified"] = email_verified
    if preferred_username is not None:
        payload["preferred_username"] = preferred_username
    if name is not None:
        payload["name"] = name
    if azp is not None:
        payload["azp"] = azp
    headers = {"kid": kid} if kid is not None else None
    return jwt.encode(payload, private_key, algorithm="RS256", headers=headers)


def _mock_oidc_transport(
    *,
    jwks_keys: list[dict],
    token_handler,
    userinfo_handler=None,
    issuer: str = _ISSUER,
    include_userinfo: bool = True,
):
    discovery = {
        "issuer": issuer,
        "authorization_endpoint": "https://idp.example.com/authorize",
        "token_endpoint": "https://idp.example.com/token",
        "jwks_uri": "https://idp.example.com/jwks",
        "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post"],
    }
    if include_userinfo:
        discovery["userinfo_endpoint"] = "https://idp.example.com/userinfo"

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url.endswith("/.well-known/openid-configuration"):
            return httpx.Response(200, json=discovery)
        if url == discovery["jwks_uri"]:
            return httpx.Response(200, json={"keys": jwks_keys})
        if url == discovery["token_endpoint"]:
            return token_handler(request)
        if include_userinfo and url == discovery.get("userinfo_endpoint") and userinfo_handler:
            return userinfo_handler(request)
        return httpx.Response(404)

    return httpx.MockTransport(handler)


@pytest.fixture
def oidc_enabled(monkeypatch):
    oidc_service.reset_cache()
    monkeypatch.setattr(settings, "OIDC_ENABLED", True)
    monkeypatch.setattr(settings, "OIDC_ISSUER_URL", _ISSUER)
    monkeypatch.setattr(settings, "OIDC_CLIENT_ID", _CLIENT_ID)
    monkeypatch.setattr(settings, "OIDC_CLIENT_SECRET", _CLIENT_SECRET)
    monkeypatch.setattr(settings, "OIDC_REDIRECT_URI", "http://test/api/auth/oidc/callback")
    monkeypatch.setattr(settings, "OIDC_SCOPES", "openid email profile")
    monkeypatch.setattr(settings, "OIDC_PROVIDER_NAME", "Authentik")
    monkeypatch.setattr(settings, "LOCAL_AUTH_ENABLED", True)
    monkeypatch.setattr(settings, "ALLOW_REGISTRATION", True)
    yield
    oidc_service.reset_cache()


# ---------------------------------------------------------------------------
# Settings validation & /api/config
# ---------------------------------------------------------------------------


def test_validate_auth_rejects_both_disabled():
    cfg = Settings(
        DATABASE_URL="sqlite+aiosqlite:///:memory:",
        SECRET_KEY="x" * 32,
        LOCAL_AUTH_ENABLED=False,
        OIDC_ENABLED=False,
    )
    with pytest.raises(ValueError, match="At least one authentication method"):
        cfg.validate_auth()


def test_validate_auth_requires_oidc_fields_and_scopes():
    cfg = Settings(
        DATABASE_URL="sqlite+aiosqlite:///:memory:",
        SECRET_KEY="x" * 32,
        OIDC_ENABLED=True,
        OIDC_ISSUER_URL=_ISSUER,
        OIDC_CLIENT_ID=_CLIENT_ID,
        OIDC_CLIENT_SECRET="",
    )
    with pytest.raises(ValueError, match="OIDC_CLIENT_SECRET"):
        cfg.validate_auth()

    cfg_scopes = Settings(
        DATABASE_URL="sqlite+aiosqlite:///:memory:",
        SECRET_KEY="x" * 32,
        OIDC_ENABLED=True,
        OIDC_ISSUER_URL=_ISSUER,
        OIDC_CLIENT_ID=_CLIENT_ID,
        OIDC_CLIENT_SECRET=_CLIENT_SECRET,
        OIDC_SCOPES="openid profile",
    )
    with pytest.raises(ValueError, match="openid"):
        cfg_scopes.validate_auth()


@pytest.mark.asyncio
async def test_config_exposes_auth_flags(client, oidc_enabled):
    res = await client.get("/api/config")
    assert res.status_code == 200
    body = res.json()
    assert body["local_auth_enabled"] is True
    assert body["oidc_enabled"] is True
    assert body["oidc_provider_name"] == "Authentik"


@pytest.mark.asyncio
async def test_oidc_endpoints_return_404_when_disabled(client):
    assert (await client.get("/api/auth/oidc/login")).status_code == 404
    assert (await client.get("/api/auth/oidc/callback")).status_code == 404
    assert (await client.get("/api/auth/oidc/pending")).status_code == 404
    assert (
        await client.post(
            "/api/auth/oidc/complete",
            json={
                "username": "someone",
                "native_language": "en",
                "terms_accepted": True,
            },
        )
    ).status_code == 404


# ---------------------------------------------------------------------------
# OIDC service verification rules
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_verify_id_token_rejects_wrong_azp_and_hs256(oidc_enabled, monkeypatch):
    private_key, jwk = _make_rsa_keypair()
    transport = _mock_oidc_transport(
        jwks_keys=[jwk],
        token_handler=lambda req: httpx.Response(200, json={}),
    )
    monkeypatch.setattr(oidc_service, "_client", lambda: httpx.AsyncClient(transport=transport))
    metadata = await oidc_service.get_discovery_metadata()

    bad_azp = _make_id_token(private_key, nonce="n1", azp="other-client")
    with pytest.raises(OidcTokenError, match="azp"):
        await oidc_service.verify_id_token(id_token=bad_azp, expected_nonce="n1", metadata=metadata)

    hs_token = jwt.encode(
        {
            "iss": _ISSUER,
            "sub": "sub-1",
            "aud": _CLIENT_ID,
            "iat": int(time.time()),
            "exp": int(time.time()) + 300,
            "nonce": "n1",
        },
        "secret",
        algorithm="HS256",
    )
    with pytest.raises(OidcTokenError, match="algorithm"):
        await oidc_service.verify_id_token(
            id_token=hs_token, expected_nonce="n1", metadata=metadata
        )


@pytest.mark.asyncio
async def test_verify_id_token_without_kid_tries_compatible_keys_without_refresh(
    oidc_enabled, monkeypatch
):
    _, other_jwk = _make_rsa_keypair("key-a")
    private_key, jwk = _make_rsa_keypair("key-b")
    enc_key, enc_jwk = _make_rsa_keypair("key-enc")
    enc_jwk["use"] = "enc"
    _, rs384_jwk = _make_rsa_keypair("key-rs384")
    rs384_jwk["alg"] = "RS384"
    jwks_requests: list[str] = []
    base_transport = _mock_oidc_transport(
        jwks_keys=[rs384_jwk, enc_jwk, other_jwk, jwk],
        token_handler=lambda req: httpx.Response(200, json={}),
    )

    def counting_handler(request: httpx.Request) -> httpx.Response:
        if str(request.url).endswith("/jwks"):
            jwks_requests.append(str(request.url))
        return base_transport.handler(request)

    transport = httpx.MockTransport(counting_handler)
    monkeypatch.setattr(oidc_service, "_client", lambda: httpx.AsyncClient(transport=transport))
    metadata = await oidc_service.get_discovery_metadata()

    token = _make_id_token(private_key, kid=None, nonce="n1")
    claims = await oidc_service.verify_id_token(
        id_token=token, expected_nonce="n1", metadata=metadata
    )
    assert claims["sub"] == "sub-123"
    assert len(jwks_requests) == 1

    # Claim checks still apply once a candidate key verifies the signature.
    with pytest.raises(OidcTokenError, match="nonce"):
        await oidc_service.verify_id_token(id_token=token, expected_nonce="n2", metadata=metadata)

    # Keys marked for encryption are never used for signature verification.
    enc_token = _make_id_token(enc_key, kid=None, nonce="n1")
    with pytest.raises(OidcTokenError, match="verification failed"):
        await oidc_service.verify_id_token(
            id_token=enc_token, expected_nonce="n1", metadata=metadata
        )

    # Candidate keys exist but none verifies: reject without forcing a JWKS refresh.
    unknown_key, _ = _make_rsa_keypair("key-unknown")
    unknown_token = _make_id_token(unknown_key, kid=None, nonce="n1")
    with pytest.raises(OidcTokenError, match="verification failed"):
        await oidc_service.verify_id_token(
            id_token=unknown_token, expected_nonce="n1", metadata=metadata
        )
    assert len(jwks_requests) == 1


@pytest.mark.asyncio
async def test_exchange_code_basic_auth_uses_form_urlencoding(oidc_enabled, monkeypatch):
    monkeypatch.setattr(settings, "OIDC_CLIENT_ID", "my client")
    monkeypatch.setattr(settings, "OIDC_CLIENT_SECRET", "s3cr et+/:")
    captured: dict[str, str] = {}

    def token_handler(request: httpx.Request) -> httpx.Response:
        captured["authorization"] = request.headers.get("Authorization", "")
        return httpx.Response(200, json={"id_token": "token", "access_token": "at"})

    transport = _mock_oidc_transport(jwks_keys=[], token_handler=token_handler)
    monkeypatch.setattr(oidc_service, "_client", lambda: httpx.AsyncClient(transport=transport))
    metadata = await oidc_service.get_discovery_metadata()

    await oidc_service.exchange_code(
        code="code-1",
        code_verifier="verifier",
        redirect_uri="http://test/api/auth/oidc/callback",
        metadata=metadata,
    )

    scheme, _, encoded = captured["authorization"].partition(" ")
    assert scheme == "Basic"
    assert base64.b64decode(encoded).decode("ascii") == "my+client:s3cr+et%2B%2F%3A"


@pytest.mark.asyncio
async def test_extract_claims_rejects_false_email_verified_without_userinfo_fallback(
    oidc_enabled, monkeypatch
):
    userinfo_called = False

    def userinfo_handler(req: httpx.Request) -> httpx.Response:
        nonlocal userinfo_called
        userinfo_called = True
        return httpx.Response(
            200, json={"sub": "sub-1", "email": "a@example.com", "email_verified": True}
        )

    _, jwk = _make_rsa_keypair()
    transport = _mock_oidc_transport(
        jwks_keys=[jwk],
        token_handler=lambda req: httpx.Response(200, json={}),
        userinfo_handler=userinfo_handler,
    )
    monkeypatch.setattr(oidc_service, "_client", lambda: httpx.AsyncClient(transport=transport))
    metadata = OidcMetadata(
        issuer=_ISSUER,
        authorization_endpoint="https://idp.example.com/authorize",
        token_endpoint="https://idp.example.com/token",
        jwks_uri="https://idp.example.com/jwks",
        userinfo_endpoint="https://idp.example.com/userinfo",
        token_endpoint_auth_methods=("client_secret_basic",),
    )

    with pytest.raises(OidcEmailError):
        await oidc_service.extract_verified_claims(
            id_claims={"sub": "sub-1", "email": "a@example.com", "email_verified": False},
            access_token="tok",
            metadata=metadata,
        )
    assert userinfo_called is False


@pytest.mark.asyncio
async def test_extract_claims_uses_userinfo_fallback_when_email_omitted(oidc_enabled, monkeypatch):
    def userinfo_handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "sub": "sub-1",
                "email": "Alice@Example.com",
                "email_verified": True,
                "preferred_username": "alice_u",
                "name": "Alice U",
            },
        )

    _, jwk = _make_rsa_keypair()
    transport = _mock_oidc_transport(
        jwks_keys=[jwk],
        token_handler=lambda req: httpx.Response(200, json={}),
        userinfo_handler=userinfo_handler,
    )
    monkeypatch.setattr(oidc_service, "_client", lambda: httpx.AsyncClient(transport=transport))
    metadata = await oidc_service.get_discovery_metadata()

    claims = await oidc_service.extract_verified_claims(
        id_claims={"sub": "sub-1"},
        access_token="tok",
        metadata=metadata,
    )
    assert claims.email == "alice@example.com"
    assert claims.preferred_username == "alice_u"
    assert claims.display_name == "Alice U"


# ---------------------------------------------------------------------------
# Full OIDC login / callback / completion flows
# ---------------------------------------------------------------------------


async def _start_oidc_login(
    client, mock_redis, *, invite: str | None = None, plan: str | None = None
):
    params = {}
    if invite:
        params["invite"] = invite
    if plan:
        params["plan"] = plan
    res = await client.get("/api/auth/oidc/login", params=params, follow_redirects=False)
    assert res.status_code == 302
    assert res.headers.get("cache-control") == "no-store"
    parsed = urlparse(res.headers["location"])
    qs = parse_qs(parsed.query)
    state = qs["state"][0]
    nonce = qs["nonce"][0]
    return res, state, nonce


@pytest.mark.asyncio
async def test_oidc_new_user_complete_flow_and_existing_login(
    client, db_session, mock_redis, oidc_enabled, monkeypatch
):
    private_key, jwk = _make_rsa_keypair()
    issued_nonces: list[str] = []

    def token_handler(request: httpx.Request) -> httpx.Response:
        id_token = _make_id_token(
            private_key,
            nonce=issued_nonces[-1],
            sub="idp-sub-1",
            email="New.User@Example.com",
            preferred_username="New User",
            name="New User",
        )
        return httpx.Response(200, json={"id_token": id_token, "access_token": "at-1"})

    transport = _mock_oidc_transport(jwks_keys=[jwk], token_handler=token_handler)
    monkeypatch.setattr(oidc_service, "_client", lambda: httpx.AsyncClient(transport=transport))

    # 1. Start login with selected plan
    _, state, nonce = await _start_oidc_login(client, mock_redis, plan="monthly")
    issued_nonces.append(nonce)

    # 2. Callback redirects new user to /register/oidc?plan=monthly with oidc_pending cookie
    cb = await client.get(
        "/api/auth/oidc/callback",
        params={"code": "auth-code-1", "state": state},
        follow_redirects=False,
    )
    assert cb.status_code == 302
    assert cb.headers["location"] == "/register/oidc?plan=monthly"
    assert "oidc_pending=" in ";".join(cb.headers.get_list("set-cookie"))

    # 3. Pending endpoint returns pre-filled info
    pending = await client.get("/api/auth/oidc/pending")
    assert pending.status_code == 200
    pdata = pending.json()
    assert pdata["email"] == "new.user@example.com"
    assert pdata["suggested_username"] == "new_user"
    assert pdata["plan"] == "monthly"

    # 4. Complete registration -> creates first user as admin without password or premature UserLanguage
    done = await client.post(
        "/api/auth/oidc/complete",
        json={
            "username": "new_user",
            "display_name": "New User",
            "native_language": "en",
            "terms_accepted": True,
        },
    )
    assert done.status_code == 200
    body = done.json()
    assert body["username"] == "new_user"
    assert body["role"] == "admin"
    assert body["access_token"]

    # Pending record is consumed -> 404
    assert (await client.get("/api/auth/oidc/pending")).status_code == 404

    # /api/auth/me exposes has_password=False and oidc_linked=True
    me = await client.get(
        "/api/auth/me", headers={"Authorization": f"Bearer {body['access_token']}"}
    )
    assert me.status_code == 200
    me_data = me.json()
    assert me_data["has_password"] is False
    assert me_data["oidc_linked"] is True
    assert me_data["is_verified"] is True
    assert me_data["target_language"] == "en-GB"

    # No premature UserLanguage row created before onboarding
    ul_rows = (
        (await db_session.execute(select(UserLanguage).where(UserLanguage.user_id == body["id"])))
        .scalars()
        .all()
    )
    assert ul_rows == []

    # 5. Subsequent OIDC login resolves Branch 1 directly -> sets refresh_token and redirects
    _, state2, nonce2 = await _start_oidc_login(client, mock_redis)
    issued_nonces.append(nonce2)
    cb2 = await client.get(
        "/api/auth/oidc/callback",
        params={"code": "auth-code-2", "state": state2},
        follow_redirects=False,
    )
    assert cb2.status_code == 302
    assert cb2.headers["location"] == "/onboarding"
    assert "refresh_token=" in ";".join(cb2.headers.get_list("set-cookie"))


@pytest.mark.asyncio
async def test_oidc_callback_rejects_login_csrf_and_state_replay(
    client, mock_redis, oidc_enabled, monkeypatch
):
    private_key, jwk = _make_rsa_keypair()
    transport = _mock_oidc_transport(
        jwks_keys=[jwk],
        token_handler=lambda req: httpx.Response(
            200, json={"id_token": _make_id_token(private_key)}
        ),
    )
    monkeypatch.setattr(oidc_service, "_client", lambda: httpx.AsyncClient(transport=transport))

    _, state, _ = await _start_oidc_login(client, mock_redis)
    # Tamper browser oidc_tx cookie to simulate Login CSRF
    client.cookies.set("oidc_tx", "wrong-browser-nonce", path="/api/auth/oidc")
    cb = await client.get(
        "/api/auth/oidc/callback",
        params={"code": "c1", "state": state},
        follow_redirects=False,
    )
    assert cb.status_code == 302
    assert "oidc_error=invalid_state" in cb.headers["location"]

    # State was atomically consumed on first attempt; replay fails too
    cb_replay = await client.get(
        "/api/auth/oidc/callback",
        params={"code": "c1", "state": state},
        follow_redirects=False,
    )
    assert cb_replay.status_code == 302
    assert "oidc_error=invalid_state" in cb_replay.headers["location"]


@pytest.mark.asyncio
async def test_oidc_auto_links_existing_user_by_verified_email(
    client, db_session, mock_redis, oidc_enabled, monkeypatch
):
    existing = User(
        username="localuser",
        email="Local@Example.com",
        display_name="Local User",
        hashed_password=hash_password("Test1234!@"),
        native_language="es",
        target_language="en-GB",
        role="user",
        is_active=True,
        is_verified=True,
        learning_goals=json.dumps(["daily"]),
    )
    db_session.add(existing)
    await db_session.commit()
    await db_session.refresh(existing)

    private_key, jwk = _make_rsa_keypair()
    issued_nonces: list[str] = []
    transport = _mock_oidc_transport(
        jwks_keys=[jwk],
        token_handler=lambda req: httpx.Response(
            200,
            json={
                "id_token": _make_id_token(
                    private_key,
                    nonce=issued_nonces[-1],
                    sub="sub-linked",
                    email="local@example.com",
                    name="Different IdP Name",
                )
            },
        ),
    )
    monkeypatch.setattr(oidc_service, "_client", lambda: httpx.AsyncClient(transport=transport))

    _, state, nonce = await _start_oidc_login(client, mock_redis)
    issued_nonces.append(nonce)
    cb = await client.get(
        "/api/auth/oidc/callback",
        params={"code": "c1", "state": state},
        follow_redirects=False,
    )
    assert cb.status_code == 302
    assert cb.headers["location"] == "/dashboard"

    await db_session.refresh(existing)
    assert existing.is_verified is True
    # FreeLingo owns profile fields after linking; display_name is not overwritten.
    assert existing.display_name == "Local User"

    ident = (
        await db_session.execute(
            select(UserOidcIdentity).where(UserOidcIdentity.user_id == existing.id)
        )
    ).scalar_one()
    assert ident.issuer == _ISSUER
    assert ident.subject == "sub-linked"


@pytest.mark.asyncio
async def test_oidc_refuses_auto_link_to_unverified_local_account(
    client, db_session, mock_redis, oidc_enabled, monkeypatch
):
    # A local account that never verified its email must not be claimable via the IdP.
    existing = User(
        username="squatter",
        email="victim@example.com",
        display_name="Squatter",
        hashed_password=hash_password("Test1234!@"),
        native_language="en",
        target_language="en-GB",
        role="user",
        is_active=True,
        is_verified=False,
    )
    db_session.add(existing)
    await db_session.commit()
    await db_session.refresh(existing)

    private_key, jwk = _make_rsa_keypair()
    issued_nonces: list[str] = []
    transport = _mock_oidc_transport(
        jwks_keys=[jwk],
        token_handler=lambda req: httpx.Response(
            200,
            json={
                "id_token": _make_id_token(
                    private_key,
                    nonce=issued_nonces[-1],
                    sub="sub-victim",
                    email="Victim@Example.com",
                )
            },
        ),
    )
    monkeypatch.setattr(oidc_service, "_client", lambda: httpx.AsyncClient(transport=transport))

    _, state, nonce = await _start_oidc_login(client, mock_redis, plan="yearly")
    issued_nonces.append(nonce)
    cb = await client.get(
        "/api/auth/oidc/callback",
        params={"code": "c1", "state": state},
        follow_redirects=False,
    )
    assert cb.status_code == 302
    assert cb.headers["location"] == "/login?oidc_error=account_conflict&plan=yearly"
    set_cookies = ";".join(cb.headers.get_list("set-cookie"))
    assert "refresh_token=" not in set_cookies

    await db_session.refresh(existing)
    assert existing.is_verified is False
    identities = (
        (
            await db_session.execute(
                select(UserOidcIdentity).where(UserOidcIdentity.user_id == existing.id)
            )
        )
        .scalars()
        .all()
    )
    assert identities == []


@pytest.mark.asyncio
async def test_oidc_login_redirects_on_overlong_invite_and_drops_overlong_plan(
    client, mock_redis, oidc_enabled, monkeypatch
):
    long_invite = await client.get(
        "/api/auth/oidc/login",
        params={"invite": "x" * 129, "plan": "monthly"},
        follow_redirects=False,
    )
    assert long_invite.status_code == 302
    assert long_invite.headers["location"] == "/login?oidc_error=invalid_invite&plan=monthly"

    private_key, jwk = _make_rsa_keypair()
    transport = _mock_oidc_transport(
        jwks_keys=[jwk],
        token_handler=lambda req: httpx.Response(500),
    )
    monkeypatch.setattr(oidc_service, "_client", lambda: httpx.AsyncClient(transport=transport))

    # An over-long or unknown plan is ignored rather than rejected with a raw 422.
    _, state, _ = await _start_oidc_login(client, mock_redis, plan="p" * 64)
    stored = json.loads(await mock_redis.get(f"oidc_state:{state}"))
    assert stored["plan"] is None


@pytest.mark.asyncio
async def test_oidc_registration_conflict_response_classifies_collision(
    db_session, mock_redis, oidc_enabled
):
    from app.routers.oidc import _registration_conflict_response

    db_session.add(
        User(
            username="taken_name",
            email="other@example.com",
            display_name="Other",
            hashed_password=hash_password("Test1234!@"),
            native_language="en",
            target_language="en-GB",
            role="user",
            is_active=True,
        )
    )
    await db_session.commit()

    # Username collision keeps the pending signup so the learner can choose another name.
    await mock_redis.setex("oidc_pending:tok-1", 900, "{}")
    username_conflict = await _registration_conflict_response(
        db_session, mock_redis, username="taken_name", pending_token="tok-1"
    )
    assert username_conflict.status_code == 409
    assert json.loads(username_conflict.body) == {"detail": "Username already taken"}
    assert await mock_redis.get("oidc_pending:tok-1") == "{}"
    assert "oidc_pending=" not in ";".join(username_conflict.headers.getlist("set-cookie"))

    # Email or identity collision clears the pending signup.
    account_conflict = await _registration_conflict_response(
        db_session, mock_redis, username="free_name", pending_token="tok-1"
    )
    assert account_conflict.status_code == 409
    assert json.loads(account_conflict.body) == {"detail": "Account already registered"}
    assert await mock_redis.get("oidc_pending:tok-1") is None
    assert "oidc_pending=" in ";".join(account_conflict.headers.getlist("set-cookie"))


@pytest.mark.asyncio
async def test_oidc_closed_registration_and_invite_preserved_on_username_conflict(
    client, db_session, mock_redis, oidc_enabled, monkeypatch
):
    monkeypatch.setattr(settings, "ALLOW_REGISTRATION", False)
    db_session.add(
        User(
            username="taken_name",
            email="other@example.com",
            display_name="Other",
            hashed_password=hash_password("Test1234!@"),
            native_language="en",
            target_language="en-GB",
            role="user",
            is_active=True,
        )
    )
    await db_session.commit()

    private_key, jwk = _make_rsa_keypair()
    issued_nonces: list[str] = []
    transport = _mock_oidc_transport(
        jwks_keys=[jwk],
        token_handler=lambda req: httpx.Response(
            200,
            json={
                "id_token": _make_id_token(
                    private_key,
                    nonce=issued_nonces[-1],
                    sub="sub-invited",
                    email="invited@example.com",
                )
            },
        ),
    )
    monkeypatch.setattr(oidc_service, "_client", lambda: httpx.AsyncClient(transport=transport))

    # Without invite -> registration_closed
    _, state_no_inv, nonce_no_inv = await _start_oidc_login(client, mock_redis)
    issued_nonces.append(nonce_no_inv)
    cb_closed = await client.get(
        "/api/auth/oidc/callback",
        params={"code": "c1", "state": state_no_inv},
        follow_redirects=False,
    )
    assert "oidc_error=registration_closed" in cb_closed.headers["location"]

    # With valid invite -> reaches /register/oidc without consuming invite yet
    await mock_redis.setex("invite:inv-123", 3600, "1")
    _, state_inv, nonce_inv = await _start_oidc_login(client, mock_redis, invite="inv-123")
    issued_nonces.append(nonce_inv)
    cb_ok = await client.get(
        "/api/auth/oidc/callback",
        params={"code": "c2", "state": state_inv},
        follow_redirects=False,
    )
    assert cb_ok.headers["location"] == "/register/oidc"
    assert await mock_redis.get("invite:inv-123") == "1"

    # Submitting a taken username returns 409 WITHOUT burning invite or pending token
    conflict = await client.post(
        "/api/auth/oidc/complete",
        json={
            "username": "taken_name",
            "native_language": "en",
            "terms_accepted": True,
        },
    )
    assert conflict.status_code == 409
    assert await mock_redis.get("invite:inv-123") == "1"

    # Retrying with an available username succeeds and consumes the invite
    success = await client.post(
        "/api/auth/oidc/complete",
        json={
            "username": "available_name",
            "native_language": "en",
            "terms_accepted": True,
        },
    )
    assert success.status_code == 200
    assert await mock_redis.get("invite:inv-123") is None


@pytest.mark.asyncio
async def test_local_auth_disabled_and_oidc_only_account_guards(
    client, db_session, mock_redis, oidc_enabled, monkeypatch
):
    oidc_user = User(
        username="oidc_only",
        email="oidconly@example.com",
        display_name="OIDC Only",
        hashed_password=None,
        native_language="en",
        target_language="en-GB",
        role="user",
        is_active=True,
        is_verified=True,
    )
    db_session.add(oidc_user)
    await db_session.commit()
    await db_session.refresh(oidc_user)
    token = create_access_token(oidc_user.id, oidc_user.role)
    headers = {"Authorization": f"Bearer {token}"}

    # With LOCAL_AUTH_ENABLED=True, OIDC-only user still cannot log in or set password
    res_login = await client.post(
        "/api/auth/login", json={"email": "oidconly@example.com", "password": "Test1234!@"}
    )
    assert res_login.status_code == 401

    res_pw = await client.patch("/api/auth/me", headers=headers, json={"password": "NewPassword1!"})
    assert res_pw.status_code == 403

    await mock_redis.setex("reset_password:tok-oidc", 3600, str(oidc_user.id))
    res_reset = await client.post(
        "/api/auth/reset-password", json={"token": "tok-oidc", "new_password": "NewPassword1!"}
    )
    assert res_reset.status_code == 400
    assert await mock_redis.get("reset_password:tok-oidc") is None

    # With LOCAL_AUTH_ENABLED=False, all local auth endpoints return 403
    monkeypatch.setattr(settings, "LOCAL_AUTH_ENABLED", False)
    assert (
        await client.post(
            "/api/auth/login", json={"email": "oidconly@example.com", "password": "Test1234!@"}
        )
    ).status_code == 403
    assert (
        await client.post(
            "/api/auth/register",
            json={
                "username": "localblock",
                "email": "localblock@example.com",
                "password": "Test1234!@",
                "native_language": "en",
            },
        )
    ).status_code == 403
    assert (
        await client.post("/api/auth/forgot-password", json={"email": "oidconly@example.com"})
    ).status_code == 403
    assert (
        await client.post(
            "/api/auth/reset-password",
            json={"token": "any", "new_password": "NewPassword1!"},
        )
    ).status_code == 403


@pytest.mark.asyncio
async def test_oidc_pending_error_clears_cookie_and_sets_no_store(client, oidc_enabled):
    client.cookies.set("oidc_pending", "expired-token", path="/api/auth/oidc")
    res = await client.get("/api/auth/oidc/pending")
    assert res.status_code == 404
    assert res.headers.get("cache-control") == "no-store"
    set_cookies = ";".join(res.headers.get_list("set-cookie"))
    assert "oidc_pending=" in set_cookies
    assert "Max-Age=0" in set_cookies


@pytest.mark.asyncio
async def test_oidc_userinfo_failure_is_best_effort_when_id_token_email_verified(
    oidc_enabled, monkeypatch
):
    _, jwk = _make_rsa_keypair()
    transport = _mock_oidc_transport(
        jwks_keys=[jwk],
        token_handler=lambda req: httpx.Response(200, json={}),
        userinfo_handler=lambda req: httpx.Response(403, json={"error": "forbidden"}),
    )
    monkeypatch.setattr(oidc_service, "_client", lambda: httpx.AsyncClient(transport=transport))
    metadata = await oidc_service.get_discovery_metadata()

    claims = await oidc_service.extract_verified_claims(
        id_claims={"sub": "sub-2", "email": "ok@example.com", "email_verified": True},
        access_token="tok",
        metadata=metadata,
    )
    assert claims.email == "ok@example.com"


@pytest.mark.asyncio
async def test_oidc_rejects_string_email_verified_and_sanitizes_unicode_username(
    oidc_enabled,
):
    from app.routers.oidc import _sanitize_username_candidate

    metadata = OidcMetadata(
        issuer=_ISSUER,
        authorization_endpoint="https://idp.example.com/authorize",
        token_endpoint="https://idp.example.com/token",
        jwks_uri="https://idp.example.com/jwks",
        userinfo_endpoint=None,
        token_endpoint_auth_methods=("client_secret_basic",),
    )
    with pytest.raises(OidcEmailError):
        await oidc_service.extract_verified_claims(
            id_claims={"sub": "sub-3", "email": "a@example.com", "email_verified": "true"},
            access_token=None,
            metadata=metadata,
        )

    assert _sanitize_username_candidate("José Müller", "jose@example.com") == "jose_muller"
