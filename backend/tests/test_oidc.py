from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from sqlalchemy import select

from app.core.config import Settings, settings
from app.models.user import User
from app.routers import oidc as oidc_router


@pytest.fixture
def provider(monkeypatch):
    """Enable OIDC and replace Authlib's client; tests set the verified claims."""
    monkeypatch.setattr(settings, "OIDC_ENABLED", True)
    monkeypatch.setattr(settings, "ALLOW_REGISTRATION", True)
    client = SimpleNamespace(
        claims={},
        authorize_access_token=AsyncMock(),
        userinfo=AsyncMock(return_value={}),
    )
    client.authorize_access_token.side_effect = lambda request: {
        "access_token": "at",
        "userinfo": dict(client.claims),
    }
    monkeypatch.setattr(oidc_router, "oauth", SimpleNamespace(oidc=client))
    return client


def _claims(**overrides):
    return {
        "iss": "https://idp.example",
        "sub": "subject-1",
        "email": "sso@example.com",
        "email_verified": True,
        "name": "SSO User",
        "preferred_username": "sso.user",
        **overrides,
    }


async def _callback(client):
    return await client.get("/api/auth/oidc/callback?code=c&state=s")


@pytest.mark.asyncio
async def test_endpoints_hidden_when_disabled(client):
    assert (await client.get("/api/auth/oidc/login")).status_code == 404
    assert (await _callback(client)).status_code == 404


@pytest.mark.asyncio
async def test_new_user_is_created_and_signed_in(client, db_session, provider, mock_redis):
    provider.claims = _claims()
    client.cookies.set("NEXT_LOCALE", "de")

    response = await _callback(client)

    assert response.status_code == 302
    assert response.headers["location"] == "/dashboard"
    refresh = response.cookies["refresh_token"]
    user = await db_session.scalar(select(User).where(User.oidc_subject == "subject-1"))
    assert user.username == "sso.user"
    assert user.email == "sso@example.com"
    assert user.hashed_password is None
    assert user.is_verified is True
    assert user.native_language == "de"
    assert await mock_redis.get(f"refresh:{refresh}") == str(user.id)


@pytest.mark.asyncio
async def test_returning_user_is_matched_by_subject(client, db_session, provider):
    provider.claims = _claims()
    await _callback(client)
    provider.claims = _claims(email="changed@example.com", email_verified=False)

    response = await _callback(client)

    assert response.headers["location"] == "/dashboard"
    users = (await db_session.execute(select(User))).scalars().all()
    assert len(users) == 1


@pytest.mark.asyncio
async def test_verified_local_account_is_linked_by_email(client, db_session, provider, test_user):
    user, _ = test_user
    user.is_verified = True
    await db_session.commit()
    provider.claims = _claims(email="Test@Example.com")

    response = await _callback(client)

    assert response.headers["location"] == "/dashboard"
    await db_session.refresh(user)
    assert user.oidc_subject == "subject-1"


@pytest.mark.asyncio
async def test_unverified_local_account_is_not_linked(client, db_session, provider, test_user):
    user, _ = test_user
    provider.claims = _claims(email="test@example.com")

    response = await _callback(client)

    assert response.headers["location"] == "/login?oidc_error=failed"
    assert "refresh_token" not in response.cookies
    await db_session.refresh(user)
    assert user.oidc_subject is None


@pytest.mark.asyncio
async def test_unverified_provider_email_is_rejected(client, db_session, provider):
    provider.claims = _claims(email_verified=False)

    response = await _callback(client)

    assert response.headers["location"] == "/login?oidc_error=failed"
    assert await db_session.scalar(select(User)) is None


@pytest.mark.asyncio
async def test_closed_registration_blocks_new_users(client, db_session, provider, monkeypatch):
    monkeypatch.setattr(settings, "ALLOW_REGISTRATION", False)
    provider.claims = _claims()

    response = await _callback(client)

    assert response.headers["location"] == "/login?oidc_error=registration_closed"
    assert await db_session.scalar(select(User)) is None


@pytest.mark.asyncio
async def test_email_from_userinfo_endpoint_is_used(client, db_session, provider):
    provider.claims = {"iss": "https://idp.example", "sub": "subject-2"}
    provider.userinfo.return_value = {
        "sub": "subject-2",
        "email": "info@example.com",
        "email_verified": True,
    }

    response = await _callback(client)

    assert response.headers["location"] == "/dashboard"
    user = await db_session.scalar(select(User).where(User.oidc_subject == "subject-2"))
    assert user.email == "info@example.com"


@pytest.mark.asyncio
async def test_userinfo_with_different_subject_is_rejected(client, db_session, provider):
    provider.claims = {"iss": "https://idp.example", "sub": "subject-2"}
    provider.userinfo.return_value = {
        "sub": "someone-else",
        "email": "info@example.com",
        "email_verified": True,
    }

    response = await _callback(client)

    assert response.headers["location"] == "/login?oidc_error=failed"
    assert await db_session.scalar(select(User)) is None


@pytest.mark.asyncio
async def test_same_subject_from_another_issuer_is_a_different_identity(
    client, db_session, provider
):
    provider.claims = _claims()
    await _callback(client)
    provider.claims = _claims(iss="https://other-idp.example", email="other@example.com")

    await _callback(client)

    users = (await db_session.execute(select(User).order_by(User.id))).scalars().all()
    assert [(u.oidc_issuer, u.email) for u in users] == [
        ("https://idp.example", "sso@example.com"),
        ("https://other-idp.example", "other@example.com"),
    ]


@pytest.mark.asyncio
async def test_provider_error_redirects_to_login(client, provider):
    provider.authorize_access_token.side_effect = RuntimeError("bad state")

    response = await _callback(client)

    assert response.headers["location"] == "/login?oidc_error=failed"


@pytest.mark.asyncio
async def test_username_collision_gets_suffix(client, db_session, provider, test_user):
    provider.claims = _claims(preferred_username="testuser")

    await _callback(client)

    user = await db_session.scalar(select(User).where(User.oidc_subject == "subject-1"))
    assert user.username.startswith("testuser-")


@pytest.mark.asyncio
async def test_password_login_skips_accounts_without_password(client, provider):
    provider.claims = _claims()
    await _callback(client)

    response = await client.post(
        "/api/auth/login", json={"email": "sso@example.com", "password": "anything"}
    )

    assert response.status_code == 401


@pytest.mark.asyncio
async def test_local_auth_disabled_blocks_password_endpoints(client, monkeypatch):
    monkeypatch.setattr(settings, "LOCAL_AUTH_ENABLED", False)

    login = await client.post("/api/auth/login", json={"email": "a@b.com", "password": "x"})
    forgot = await client.post("/api/auth/forgot-password", json={"email": "a@b.com"})
    config = (await client.get("/api/config")).json()

    assert login.status_code == 403
    assert forgot.status_code == 403
    assert config["local_auth_enabled"] is False


def test_validate_auth_requires_a_method_and_oidc_credentials():
    base = {"DATABASE_URL": "sqlite://", "SECRET_KEY": "x" * 32}
    with pytest.raises(ValueError, match="at least one"):
        Settings(**base, LOCAL_AUTH_ENABLED=False, OIDC_ENABLED=False).validate_auth()
    with pytest.raises(ValueError, match="OIDC_CLIENT_SECRET"):
        Settings(
            **base, OIDC_ENABLED=True, OIDC_ISSUER_URL="https://idp", OIDC_CLIENT_ID="id"
        ).validate_auth()
