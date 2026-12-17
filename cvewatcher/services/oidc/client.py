"""The OpenID Connect protocol against one provider (authorization code + PKCE).

Discovery and the token exchange go through the ``oidc_http`` client; the
id_token signature, expiry and audience are verified by Hinoki's JWT verifier
with the provider's JWKS (``JWKSSource``, which refetches on an unknown ``kid``;
``_PlainHttpJWKS`` for a plain-http URL, which ``JWKSSource`` refuses).
"""

from __future__ import annotations

import base64
import hashlib
import logging
import secrets
import time
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any
from urllib.parse import urlencode

from hinoki.crypto import (
    JWK_ALGORITHMS,
    Caller,
    JWKSSource,
    JWTAuth,
    KeySet,
    KeysUnavailable,
)
from hinoki.http.clients import HTTPClientError

from cvewatcher.clients import oidc_http
from cvewatcher.services.oidc.errors import OidcError

if TYPE_CHECKING:
    from cvewatcher.services.oidc.registry import OidcProviderSettings

logger = logging.getLogger(__name__)

CALLBACK_PATH = "/auth/oidc/callback"
# Asymmetric algorithms only: "none" and shared-secret HS* are never accepted.
# Hinoki verifies RS256, ES256 and EdDSA from a JWKS (2.x also took RS384/512,
# PS* and ES384/512).
_ALLOWED_ALGS = set(JWK_ALGORITHMS)
_METADATA_TTL = 3600
_JWKS_TTL = 300.0
# A kid we have not seen means rotated keys: refetch almost at once (2.x
# refetched immediately; 1 s is Hinoki's floor, kept for both sources).
_JWKS_MIN_REFRESH = 1.0
_CLOCK_SKEW = 60
# Google's id_tokens may carry its issuer without the scheme.
_ISSUER_ALIASES = {"https://accounts.google.com": ["accounts.google.com"]}


async def _http_get_json(url: str) -> Any:
    response = await oidc_http.aget(url)
    if not 200 <= response.status < 300:
        raise OidcError("provider_unavailable")
    return response.json()


async def _http_post_form(
    url: str, form: dict[str, str], headers: dict[str, str]
) -> Any:
    # Hinoki's client sends only str/bytes as data: a dict would go out empty.
    response = await oidc_http.apost(
        url,
        data=urlencode(form),
        headers={**headers, "content-type": "application/x-www-form-urlencoded"},
    )
    if not 200 <= response.status < 300:
        raise OidcError("token_exchange_failed")
    return response.json()


@dataclass
class LoginRequest:
    url: str
    state: str
    nonce: str
    verifier: str


@dataclass
class _Discovery:
    metadata: dict[str, Any]
    verifier: _IdTokens
    fetched_at: float


def _pkce_challenge(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode()).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode()


class _PlainHttpJWKS:
    """A provider's JWKS at a plain-http URL on another host.

    ``JWKSSource`` takes https only (http for loopback), but 2.x fetched any
    URL, and the Keycloak of ``docker/docker-compose.yml`` publishes
    ``http://keycloak:8080/...``. Like ``JWKSSource``: the keys are kept for
    ``_JWKS_TTL`` and refetched for an unknown ``kid`` at most once per
    ``_JWKS_MIN_REFRESH``; a failed fetch keeps the keys already held.
    """

    def __init__(self, url: str, algorithms: list[str]) -> None:
        self.url = url
        self.algorithms = algorithms
        self._keys: KeySet | None = None
        self._fetched_at = 0.0
        self._attempted_at = float("-inf")

    async def key_set(self, kid: str | None) -> KeySet:
        keys = self._keys
        fresh = time.monotonic() - self._fetched_at < _JWKS_TTL
        if keys is not None and fresh and keys.has_kid(kid):
            return keys
        if time.monotonic() - self._attempted_at >= _JWKS_MIN_REFRESH:
            self._attempted_at = time.monotonic()
            await self._refresh()
        if self._keys is None:
            raise KeysUnavailable
        return self._keys

    async def _refresh(self) -> None:
        try:
            response = await oidc_http.aget(
                self.url, headers={"accept": "application/json"}
            )
            if response.status != 200:
                raise ValueError(f"status {response.status}")
            self._keys = KeySet.from_jwks(response.body, algorithms=self.algorithms)
            self._fetched_at = time.monotonic()
        except (HTTPClientError, ValueError) as e:
            logger.warning("JWKS refresh failed: %s", type(e).__name__)


class _IdTokens(JWTAuth[dict[str, Any]]):
    """Verifies one provider's id_tokens: signature (JWKS), ``exp``, ``aud``.

    The issuer is checked by :meth:`OidcProvider._verify_id_token`, because a
    provider may sign with an alias of its issuer (Google).
    """

    leeway = _CLOCK_SKEW

    def __init__(self, source: JWKSSource | _PlainHttpJWKS, audience: str) -> None:
        self.source = source
        self.audience = audience  # type: ignore[misc]
        super().__init__()

    async def keys_for(self, token, credentials):  # type: ignore[override]
        if isinstance(self.source, JWKSSource):
            return self.source
        return await self.source.key_set(token.kid)

    async def resolve_claims(
        self, claims: dict[str, Any]
    ) -> Caller[dict[str, Any]] | None:
        subject = claims.get("sub")
        if not isinstance(subject, str) or not subject:
            return None
        return Caller(subject, claims)


class OidcProvider:
    """One configured provider: its login URL and the checks on its answers."""

    def __init__(
        self, provider_id: str, config: OidcProviderSettings, redirect_uri: str
    ):
        self.id = provider_id
        self.name = config.name or provider_id.capitalize()
        self.config = config
        self.redirect_uri = redirect_uri
        self._discovery: _Discovery | None = None

    @property
    def issuer(self) -> str:
        return self.config.issuer

    async def start_login(self) -> LoginRequest:
        discovery = await self._load()
        state = secrets.token_urlsafe(24)
        nonce = secrets.token_urlsafe(24)
        verifier = secrets.token_urlsafe(48)
        query = urlencode(
            {
                "response_type": "code",
                "client_id": self.config.client_id,
                "redirect_uri": self.redirect_uri,
                "scope": self.config.scopes,
                "state": state,
                "nonce": nonce,
                "code_challenge": _pkce_challenge(verifier),
                "code_challenge_method": "S256",
            }
        )
        url = f"{discovery.metadata['authorization_endpoint']}?{query}"
        return LoginRequest(url=url, state=state, nonce=nonce, verifier=verifier)

    async def finish_login(
        self, code: str, nonce: str, verifier: str
    ) -> dict[str, Any]:
        """The verified id_token claims for an authorization ``code``."""
        discovery = await self._load()
        form = {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": self.redirect_uri,
            "code_verifier": verifier,
            "client_id": self.config.client_id,
        }
        # Confidential clients authenticate with HTTP Basic; public ones rely on PKCE.
        headers: dict[str, str] = {}
        if self.config.client_secret:
            pair = f"{self.config.client_id}:{self.config.client_secret}"
            headers["Authorization"] = "Basic " + base64.b64encode(
                pair.encode()
            ).decode("ascii")
        try:
            answer = await _http_post_form(
                discovery.metadata["token_endpoint"], form, headers
            )
            id_token = answer["id_token"]
        except (HTTPClientError, KeyError, TypeError, ValueError) as e:
            raise OidcError("token_exchange_failed") from e
        if not isinstance(id_token, str):
            raise OidcError("token_exchange_failed")
        return await self._verify_id_token(id_token, nonce)

    async def _load(self, force: bool = False) -> _Discovery:
        cached = self._discovery
        if (
            cached is not None
            and not force
            and time.monotonic() - cached.fetched_at < _METADATA_TTL
        ):
            return cached
        url = (
            self.config.discovery_url
            or f"{self.issuer.rstrip('/')}/.well-known/openid-configuration"
        )
        try:
            metadata = await _http_get_json(url)
            jwks_uri = metadata["jwks_uri"]
        except (HTTPClientError, KeyError, TypeError, ValueError) as e:
            raise OidcError("provider_unavailable") from e
        # The discovery document must describe the issuer we were told to trust.
        if metadata.get("issuer") != self.issuer:
            raise OidcError("provider_unavailable")
        advertised = metadata.get("id_token_signing_alg_values_supported")
        algorithms = sorted(_ALLOWED_ALGS.intersection(advertised or ["RS256"]))
        if not algorithms:
            raise OidcError("provider_unavailable")
        source = _jwks_source(jwks_uri, algorithms)
        self._discovery = _Discovery(
            metadata, _IdTokens(source, self.config.client_id), time.monotonic()
        )
        return self._discovery

    async def _verify_id_token(self, id_token: str, nonce: str) -> dict[str, Any]:
        discovery = await self._load()
        issuers = [self.issuer, *_ISSUER_ALIASES.get(self.issuer, [])]
        try:
            caller = await discovery.verifier.resolve_token(id_token)
        except (KeysUnavailable, HTTPClientError, ValueError) as e:
            raise OidcError("invalid_id_token") from e
        if caller is None:
            raise OidcError("invalid_id_token")
        claims = caller.user
        if (
            claims.get("iss") not in issuers
            or claims.get("nonce") != nonce
            or "exp" not in claims
        ):
            raise OidcError("invalid_id_token")
        return dict(claims)


def _jwks_source(url: object, algorithms: list[str]) -> JWKSSource | _PlainHttpJWKS:
    if not isinstance(url, str):
        raise OidcError("provider_unavailable")
    try:
        return JWKSSource(
            url,
            client=oidc_http,
            algorithms=algorithms,
            ttl=_JWKS_TTL,
            min_refresh=_JWKS_MIN_REFRESH,
        )
    except ValueError as e:
        if url.startswith("http://"):
            return _PlainHttpJWKS(url, algorithms)
        raise OidcError("provider_unavailable") from e
