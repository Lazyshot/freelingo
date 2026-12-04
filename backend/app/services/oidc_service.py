"""Generic OpenID Connect client service using discovery, PKCE, and JWKS verification."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import secrets
import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote_plus, urlencode, urlparse

import httpx
import jwt
from jwt import PyJWK, PyJWKSet
from pydantic import EmailStr, TypeAdapter, ValidationError

from app.core.app_logger import get_logger
from app.core.config import settings

logger = get_logger(__name__)

_CACHE_TTL_SECONDS = 3600.0
_JWKS_FORCE_REFRESH_COOLDOWN_SECONDS = 60.0
_ALLOWED_ID_TOKEN_ALGS = (
    "RS256",
    "RS384",
    "RS512",
    "ES256",
    "ES384",
    "ES512",
    "PS256",
    "PS384",
    "PS512",
    "EdDSA",
)
_EMAIL_ADAPTER: TypeAdapter[EmailStr] = TypeAdapter(EmailStr)


class OidcError(Exception):
    """Base error for OIDC client operations."""


class OidcProviderError(OidcError):
    """Discovery, JWKS, token exchange, or userinfo communication/validation failure."""


class OidcTokenError(OidcError):
    """ID token signature or claim verification failure."""


class OidcEmailError(OidcError):
    """Missing, invalid, or unverified email claim."""


@dataclass(frozen=True)
class OidcMetadata:
    issuer: str
    authorization_endpoint: str
    token_endpoint: str
    jwks_uri: str
    userinfo_endpoint: str | None
    token_endpoint_auth_methods: tuple[str, ...]


@dataclass(frozen=True)
class OidcUserClaims:
    issuer: str
    subject: str
    email: str
    preferred_username: str | None
    display_name: str | None


def _validate_oidc_url(url: object, field_name: str) -> str:
    if not isinstance(url, str) or not url.strip():
        raise OidcProviderError(f"OIDC metadata missing {field_name}")
    cleaned = url.strip()
    parsed = urlparse(cleaned)
    allowed_schemes = ("http", "https") if settings.OIDC_ALLOW_INSECURE_HTTP else ("https",)
    if parsed.scheme not in allowed_schemes or not parsed.netloc:
        raise OidcProviderError(f"OIDC metadata invalid {field_name}")
    return cleaned


_ALG_KEY_TYPES = {"RS": "RSA", "PS": "RSA", "ES": "EC", "Ed": "OKP"}
_EC_ALG_CURVES = {"ES256": "P-256", "ES384": "P-384", "ES512": "P-521"}


def _is_key_compatible_with_alg(key: PyJWK, alg: str) -> bool:
    jwk_data = key._jwk_data  # noqa: SLF001
    jwk_alg = jwk_data.get("alg")
    if jwk_alg is not None and jwk_alg != alg:
        return False
    if jwk_data.get("kty") != _ALG_KEY_TYPES.get(alg[:2]):
        return False
    expected_curve = _EC_ALG_CURVES.get(alg)
    return expected_curve is None or jwk_data.get("crv") == expected_curve


def _normalize_verified_email(raw_email: object) -> str:
    if not isinstance(raw_email, str) or not raw_email.strip():
        raise OidcEmailError("OIDC provider did not return an email address")
    candidate = raw_email.strip()
    try:
        validated = _EMAIL_ADAPTER.validate_python(candidate)
    except ValidationError as exc:
        raise OidcEmailError("OIDC provider returned an invalid email address") from exc
    return str(validated).strip().lower()


def generate_pkce_pair() -> tuple[str, str]:
    """Return a (code_verifier, S256 code_challenge) pair per RFC 7636."""
    verifier = secrets.token_urlsafe(64)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return verifier, challenge


def hash_browser_nonce(nonce: str) -> str:
    return hashlib.sha256(nonce.encode("utf-8")).hexdigest()


def build_authorization_url(
    metadata: OidcMetadata,
    *,
    state: str,
    nonce: str,
    code_challenge: str,
    redirect_uri: str,
) -> str:
    params = {
        "response_type": "code",
        "client_id": settings.OIDC_CLIENT_ID.strip(),
        "redirect_uri": redirect_uri,
        "scope": " ".join(settings.OIDC_SCOPES.split()),
        "state": state,
        "nonce": nonce,
        "code_challenge": code_challenge,
        "code_challenge_method": "S256",
    }
    separator = "&" if "?" in metadata.authorization_endpoint else "?"
    return f"{metadata.authorization_endpoint}{separator}{urlencode(params)}"


class OidcService:
    """Async OIDC client with bounded discovery and JWKS caching."""

    def __init__(self) -> None:
        self._lock = asyncio.Lock()
        self._metadata: OidcMetadata | None = None
        self._metadata_issuer_url: str = ""
        self._metadata_expires_at: float = 0.0
        self._jwks: PyJWKSet | None = None
        self._jwks_uri: str = ""
        self._jwks_expires_at: float = 0.0
        self._jwks_last_force_refresh: float = float("-inf")

    def reset_cache(self) -> None:
        self._metadata = None
        self._metadata_issuer_url = ""
        self._metadata_expires_at = 0.0
        self._jwks = None
        self._jwks_uri = ""
        self._jwks_expires_at = 0.0
        self._jwks_last_force_refresh = float("-inf")

    def _client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            timeout=settings.OIDC_HTTP_TIMEOUT_SECONDS,
            follow_redirects=False,
        )

    async def get_discovery_metadata(self, *, force_refresh: bool = False) -> OidcMetadata:
        configured_issuer = settings.OIDC_ISSUER_URL.strip()
        now = time.monotonic()
        if (
            not force_refresh
            and self._metadata is not None
            and self._metadata_issuer_url == configured_issuer
            and now < self._metadata_expires_at
        ):
            return self._metadata

        async with self._lock:
            now = time.monotonic()
            if (
                not force_refresh
                and self._metadata is not None
                and self._metadata_issuer_url == configured_issuer
                and now < self._metadata_expires_at
            ):
                return self._metadata

            discovery_url = f"{configured_issuer.rstrip('/')}/.well-known/openid-configuration"
            try:
                async with self._client() as client:
                    response = await client.get(discovery_url)
            except httpx.HTTPError as exc:
                logger.warning("[oidc] Discovery fetch failed (%s)", type(exc).__name__)
                raise OidcProviderError("Failed to fetch OIDC discovery metadata") from exc

            if response.status_code != 200:
                logger.warning("[oidc] Discovery returned HTTP %s", response.status_code)
                raise OidcProviderError("OIDC discovery endpoint returned an error")

            try:
                payload = response.json()
            except ValueError as exc:
                raise OidcProviderError("OIDC discovery returned invalid JSON") from exc

            if not isinstance(payload, dict):
                raise OidcProviderError("OIDC discovery payload must be a JSON object")

            issuer = _validate_oidc_url(payload.get("issuer"), "issuer")
            if issuer.rstrip("/") != configured_issuer.rstrip("/"):
                raise OidcProviderError("OIDC discovery issuer does not match OIDC_ISSUER_URL")

            authorization_endpoint = _validate_oidc_url(
                payload.get("authorization_endpoint"), "authorization_endpoint"
            )
            token_endpoint = _validate_oidc_url(payload.get("token_endpoint"), "token_endpoint")
            jwks_uri = _validate_oidc_url(payload.get("jwks_uri"), "jwks_uri")
            raw_userinfo = payload.get("userinfo_endpoint")
            userinfo_endpoint = (
                _validate_oidc_url(raw_userinfo, "userinfo_endpoint")
                if raw_userinfo is not None
                else None
            )

            raw_methods = payload.get("token_endpoint_auth_methods_supported")
            if isinstance(raw_methods, list) and all(isinstance(m, str) for m in raw_methods):
                auth_methods = tuple(raw_methods)
            else:
                auth_methods = ("client_secret_basic",)

            metadata = OidcMetadata(
                issuer=issuer,
                authorization_endpoint=authorization_endpoint,
                token_endpoint=token_endpoint,
                jwks_uri=jwks_uri,
                userinfo_endpoint=userinfo_endpoint,
                token_endpoint_auth_methods=auth_methods,
            )
            self._metadata = metadata
            self._metadata_issuer_url = configured_issuer
            self._metadata_expires_at = time.monotonic() + _CACHE_TTL_SECONDS
            return metadata

    def _can_force_refresh_jwks(self) -> bool:
        return (
            time.monotonic() - self._jwks_last_force_refresh >= _JWKS_FORCE_REFRESH_COOLDOWN_SECONDS
        )

    async def _get_jwks(self, jwks_uri: str, *, force_refresh: bool = False) -> PyJWKSet:
        now = time.monotonic()
        if (
            not force_refresh
            and self._jwks is not None
            and self._jwks_uri == jwks_uri
            and now < self._jwks_expires_at
        ):
            return self._jwks

        async with self._lock:
            now = time.monotonic()
            if (
                not force_refresh
                and self._jwks is not None
                and self._jwks_uri == jwks_uri
                and now < self._jwks_expires_at
            ):
                return self._jwks
            if (
                force_refresh
                and self._jwks is not None
                and self._jwks_uri == jwks_uri
                and not self._can_force_refresh_jwks()
            ):
                return self._jwks

            try:
                async with self._client() as client:
                    response = await client.get(jwks_uri)
            except httpx.HTTPError as exc:
                logger.warning("[oidc] JWKS fetch failed (%s)", type(exc).__name__)
                raise OidcProviderError("Failed to fetch OIDC JWKS") from exc

            if response.status_code != 200:
                logger.warning("[oidc] JWKS returned HTTP %s", response.status_code)
                raise OidcProviderError("OIDC JWKS endpoint returned an error")

            try:
                payload = response.json()
                jwks = PyJWKSet.from_dict(payload)
            except (ValueError, jwt.PyJWKSetError, KeyError, TypeError) as exc:
                raise OidcProviderError("Invalid OIDC JWKS payload") from exc

            fetched_at = time.monotonic()
            self._jwks = jwks
            self._jwks_uri = jwks_uri
            self._jwks_expires_at = fetched_at + _CACHE_TTL_SECONDS
            if force_refresh:
                self._jwks_last_force_refresh = fetched_at
            return jwks

    def _select_signing_keys(self, jwks: PyJWKSet, kid: str | None, alg: str) -> list[PyJWK]:
        signing_keys = [
            key for key in jwks.keys if key._jwk_data.get("use") != "enc"  # noqa: SLF001
        ]
        if kid:
            return [key for key in signing_keys if key.key_id == kid][:1]
        # Without a kid, try every signing key compatible with the header algorithm.
        return [key for key in signing_keys if _is_key_compatible_with_alg(key, alg)]

    async def exchange_code(
        self,
        *,
        code: str,
        code_verifier: str,
        redirect_uri: str,
        metadata: OidcMetadata,
    ) -> dict[str, Any]:
        client_id = settings.OIDC_CLIENT_ID.strip()
        client_secret = settings.OIDC_CLIENT_SECRET.strip()
        form_data: dict[str, str] = {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": redirect_uri,
            "code_verifier": code_verifier,
        }
        headers: dict[str, str] = {"Accept": "application/json"}

        use_basic = (
            "client_secret_basic" in metadata.token_endpoint_auth_methods
            or "client_secret_post" not in metadata.token_endpoint_auth_methods
        )
        if use_basic:
            # RFC 6749 §2.3.1 requires application/x-www-form-urlencoded encoding before base64.
            encoded_id = quote_plus(client_id, safe="")
            encoded_secret = quote_plus(client_secret, safe="")
            basic_raw = f"{encoded_id}:{encoded_secret}".encode("ascii")
            headers["Authorization"] = f"Basic {base64.b64encode(basic_raw).decode('ascii')}"
        else:
            form_data["client_id"] = client_id
            form_data["client_secret"] = client_secret

        try:
            async with self._client() as client:
                response = await client.post(
                    metadata.token_endpoint,
                    data=form_data,
                    headers=headers,
                )
        except httpx.HTTPError as exc:
            logger.warning("[oidc] Token exchange failed (%s)", type(exc).__name__)
            raise OidcProviderError("OIDC token exchange failed") from exc

        if response.status_code != 200:
            logger.warning("[oidc] Token endpoint returned HTTP %s", response.status_code)
            raise OidcProviderError("OIDC token endpoint rejected authorization code")

        try:
            payload = response.json()
        except ValueError as exc:
            raise OidcProviderError("OIDC token endpoint returned invalid JSON") from exc

        if not isinstance(payload, dict) or not isinstance(payload.get("id_token"), str):
            raise OidcProviderError("OIDC token response missing id_token")
        return payload

    def _decode_with_candidates(
        self,
        *,
        id_token: str,
        candidate_keys: list[PyJWK],
        alg: str,
        client_id: str,
        issuer: str,
    ) -> dict[str, Any] | None:
        for signing_key in candidate_keys:
            try:
                return jwt.decode(
                    id_token,
                    signing_key.key,
                    algorithms=[alg],
                    audience=client_id,
                    issuer=issuer,
                    leeway=30,
                    options={"require": ["exp", "iat", "iss", "sub", "aud", "nonce"]},
                )
            except jwt.InvalidSignatureError, jwt.InvalidKeyError:
                # Signature is checked before claims, so try the next candidate key.
                continue
            except jwt.InvalidTokenError as exc:
                raise OidcTokenError("ID token verification failed") from exc
        return None

    async def verify_id_token(
        self,
        *,
        id_token: str,
        expected_nonce: str,
        metadata: OidcMetadata,
    ) -> dict[str, Any]:
        try:
            header = jwt.get_unverified_header(id_token)
        except jwt.InvalidTokenError as exc:
            raise OidcTokenError("Malformed ID token header") from exc

        alg = header.get("alg")
        if not isinstance(alg, str) or alg not in _ALLOWED_ID_TOKEN_ALGS:
            raise OidcTokenError("Unsupported ID token signing algorithm")

        kid = header.get("kid")
        if kid is not None and not isinstance(kid, str):
            raise OidcTokenError("Invalid ID token kid header")

        jwks = await self._get_jwks(metadata.jwks_uri)
        candidate_keys = self._select_signing_keys(jwks, kid, alg)
        refreshed = False
        if not candidate_keys and self._can_force_refresh_jwks():
            jwks = await self._get_jwks(metadata.jwks_uri, force_refresh=True)
            refreshed = True
            candidate_keys = self._select_signing_keys(jwks, kid, alg)
        if not candidate_keys:
            raise OidcTokenError("No matching OIDC signing key found")

        client_id = settings.OIDC_CLIENT_ID.strip()
        claims = self._decode_with_candidates(
            id_token=id_token,
            candidate_keys=candidate_keys,
            alg=alg,
            client_id=client_id,
            issuer=metadata.issuer,
        )
        if claims is None and not refreshed and self._can_force_refresh_jwks():
            # Handle key rotation when a provider omits or reuses kid.
            jwks = await self._get_jwks(metadata.jwks_uri, force_refresh=True)
            candidate_keys = self._select_signing_keys(jwks, kid, alg)
            if candidate_keys:
                claims = self._decode_with_candidates(
                    id_token=id_token,
                    candidate_keys=candidate_keys,
                    alg=alg,
                    client_id=client_id,
                    issuer=metadata.issuer,
                )
        if claims is None:
            raise OidcTokenError("ID token verification failed")

        aud = claims.get("aud")
        azp = claims.get("azp")
        if isinstance(aud, list) and len(aud) > 1:
            if not isinstance(azp, str) or azp != client_id:
                raise OidcTokenError("ID token azp mismatch for multi-audience token")
        elif azp is not None and (not isinstance(azp, str) or azp != client_id):
            raise OidcTokenError("ID token azp does not match client_id")

        nonce = claims.get("nonce")
        if not isinstance(nonce, str) or not secrets.compare_digest(
            nonce.encode("utf-8"), expected_nonce.encode("utf-8")
        ):
            raise OidcTokenError("ID token nonce mismatch")

        subject = claims.get("sub")
        if not isinstance(subject, str) or not subject.strip() or len(subject) > 255:
            raise OidcTokenError("ID token subject claim is invalid")

        return claims

    async def _fetch_userinfo(self, access_token: str, userinfo_endpoint: str) -> dict[str, Any]:
        try:
            async with self._client() as client:
                response = await client.get(
                    userinfo_endpoint,
                    headers={
                        "Authorization": f"Bearer {access_token}",
                        "Accept": "application/json",
                    },
                )
        except httpx.HTTPError as exc:
            logger.warning("[oidc] UserInfo fetch failed (%s)", type(exc).__name__)
            raise OidcProviderError("Failed to fetch OIDC userinfo") from exc

        if response.status_code != 200:
            logger.warning("[oidc] UserInfo returned HTTP %s", response.status_code)
            raise OidcProviderError("OIDC userinfo endpoint returned an error")

        try:
            payload = response.json()
        except ValueError as exc:
            raise OidcProviderError("OIDC userinfo returned invalid JSON") from exc

        if not isinstance(payload, dict):
            raise OidcProviderError("OIDC userinfo payload must be a JSON object")
        return payload

    async def extract_verified_claims(
        self,
        *,
        id_claims: dict[str, Any],
        access_token: str | None,
        metadata: OidcMetadata,
    ) -> OidcUserClaims:
        subject = id_claims["sub"]

        # If the ID token explicitly reports email_verified as non-True, reject without fallback.
        if "email_verified" in id_claims and id_claims["email_verified"] is not True:
            raise OidcEmailError("OIDC email is not verified")

        id_email = id_claims.get("email")
        id_email_verified = id_claims.get("email_verified")
        preferred_username = (
            id_claims.get("preferred_username")
            if isinstance(id_claims.get("preferred_username"), str)
            else None
        )
        display_name = id_claims.get("name") if isinstance(id_claims.get("name"), str) else None

        email_source_ready = isinstance(id_email, str) and id_email_verified is True
        needs_userinfo = (
            (not email_source_ready or preferred_username is None or display_name is None)
            and bool(metadata.userinfo_endpoint)
            and isinstance(access_token, str)
            and bool(access_token.strip())
        )

        userinfo: dict[str, Any] | None = None
        if needs_userinfo and metadata.userinfo_endpoint and access_token:
            try:
                userinfo = await self._fetch_userinfo(access_token, metadata.userinfo_endpoint)
            except OidcProviderError:
                if not email_source_ready:
                    raise
                logger.warning(
                    "[oidc] Best-effort userinfo profile enrichment failed; using ID token claims"
                )
            else:
                if userinfo.get("sub") != subject:
                    raise OidcTokenError("OIDC userinfo subject does not match ID token subject")

        if email_source_ready:
            verified_email = _normalize_verified_email(id_email)
        elif userinfo is not None:
            if userinfo.get("email_verified") is not True:
                raise OidcEmailError("OIDC email is not verified")
            verified_email = _normalize_verified_email(userinfo.get("email"))
            if isinstance(id_email, str) and id_email.strip():
                if _normalize_verified_email(id_email) != verified_email:
                    raise OidcEmailError("OIDC ID token and userinfo emails do not match")
        else:
            raise OidcEmailError("OIDC provider did not provide a verified email")

        if userinfo is not None:
            if preferred_username is None and isinstance(userinfo.get("preferred_username"), str):
                preferred_username = userinfo["preferred_username"]
            if display_name is None and isinstance(userinfo.get("name"), str):
                display_name = userinfo["name"]

        return OidcUserClaims(
            issuer=metadata.issuer,
            subject=subject,
            email=verified_email,
            preferred_username=preferred_username.strip() if preferred_username else None,
            display_name=display_name.strip() if display_name else None,
        )


oidc_service = OidcService()
