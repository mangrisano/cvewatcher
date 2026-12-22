"""Passwords, JWTs and the access policies of the API.

Tokens are HS256/384/512 JWTs signed with ``JWT_SECRET_KEY``, as in 2.x, so
sessions survive the upgrade: Hinoki's verifier reads the tokens 2.x issued and
2.x-shaped claims (``sub`` = email, ``ver``, ``jti``, ``type``) are kept.

API tokens (``services.apitokens``) are accepted only where an action names one
of the ``can_*`` policies; ``signed_in`` and ``admin`` need a session.

The ``can_*`` policies are about one team's data: the one named by the
``X-Team`` header, or the caller's personal team; an API token has its own. The
role there decides the permissions, which a token can only narrow.

Passwords are hashed with Argon2id (``hinoki.crypto.PasswordHasher``). The
PBKDF2-SHA256 hashes 2.x stored are still verified, and replaced by an Argon2id
hash at the next successful sign-in.
"""

import asyncio
import hashlib
import hmac
import uuid
from datetime import UTC, datetime
from functools import cached_property
from typing import Any
from uuid import UUID

from hinoki import Access
from hinoki.auth import Caller, Credentials
from hinoki.crypto import JWTAuth, JWTKey, PasswordHasher, Unauthorized
from hinoki.errors import Forbidden, NotFound

from cvewatcher.apps.accounts.models import User
from cvewatcher.config import get_settings
from cvewatcher.services import admins, apitokens, teams, twofactor
from cvewatcher.services.blocklist import is_token_revoked
from cvewatcher.services.permissions import Permission, Role

# ---------------------------------------------------------------------------
# Passwords

hasher = PasswordHasher()

_ARGON2_PREFIX = "$argon2"
_PBKDF2_SCHEME = "pbkdf2_sha256"
# Hashes written before 2.7.2 are "salt:digest" at this fixed count.
_PBKDF2_LEGACY_ITERATIONS = 100_000
# Hashed once, lazily: what an unknown account's password is checked against.
_decoy: str | None = None


async def hash_password(password: str) -> str:
    return await hasher.ahash(password)


def _pbkdf2_parts(stored: str) -> tuple[int, bytes, bytes]:
    if stored.startswith(f"{_PBKDF2_SCHEME}$"):
        _, iterations, salt_hex, digest_hex = stored.split("$")
        return int(iterations), bytes.fromhex(salt_hex), bytes.fromhex(digest_hex)
    salt_hex, digest_hex = stored.split(":")
    return _PBKDF2_LEGACY_ITERATIONS, bytes.fromhex(salt_hex), bytes.fromhex(digest_hex)


def _verify_pbkdf2(password: str, stored: str) -> bool:
    try:
        iterations, salt, expected = _pbkdf2_parts(stored)
    except (ValueError, TypeError):
        return False
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations)
    return hmac.compare_digest(digest, expected)


async def verify_password(password: str, stored: str | None) -> bool:
    if not stored:
        return False
    if stored.startswith(_ARGON2_PREFIX):
        return await hasher.averify(password, stored)
    # 600k PBKDF2 rounds: off the event loop.
    return await asyncio.to_thread(_verify_pbkdf2, password, stored)


def password_needs_rehash(stored: str | None) -> bool:
    """True for a 2.x PBKDF2 hash, or Argon2id with weaker parameters."""
    if not stored or not stored.startswith(_ARGON2_PREFIX):
        return True
    return hasher.needs_rehash(stored)


async def spend_password_check(password: str) -> None:
    """Take as long as a real check, so unknown emails can't be told by timing."""
    global _decoy
    if _decoy is None:
        _decoy = await hasher.ahash(uuid.uuid4().hex)
    await hasher.averify(password, _decoy)


# ---------------------------------------------------------------------------
# Tokens


def _keys() -> tuple[JWTKey, ...]:
    settings = get_settings()
    return (JWTKey(None, settings.jwt_algorithm, settings.jwt_secret_key.reveal()),)


class _Signed[T](JWTAuth[T]):
    """Keys from the settings, read when first used (tests reload settings)."""

    @cached_property
    def keys(self) -> tuple[JWTKey, ...]:  # type: ignore[override]
        return _keys()

    def __init__(self) -> None:
        # The base class checks ``keys`` at construction; settings are not read
        # until the first token is issued or verified.
        pass


# The dashboard knows it by this text.
TWO_FACTOR_REQUIRED = "Turn on two-step sign-in first"


class UserTokens(_Signed[User]):
    """``Authorization: Bearer`` access tokens; the caller is the ``User`` row.

    With REQUIRE_TWO_FACTOR, refused until the user has set it up.
    """

    before_two_factor = False

    async def resolve_claims(self, claims: dict[str, Any]) -> Caller[User] | None:
        # Tokens issued before the "type" claim existed are access tokens.
        if claims.get("type", "access") != "access":
            raise Unauthorized("Invalid token type")
        subject = claims.get("sub")
        if not isinstance(subject, str) or not subject:
            raise Unauthorized("Invalid user token")
        # Fails closed: BlocklistUnavailableError is answered 503 (main).
        if await is_token_revoked(claims.get("jti")):
            raise Unauthorized("Token has been revoked")
        user = await User.aget_or_none(email=subject)
        # A deleted account, or sessions invalidated by a password change/reset.
        if user is None or not token_matches_session(claims, user):
            raise Unauthorized("Session expired, please sign in again")
        required = get_settings().require_two_factor and not self.before_two_factor
        is_admin = admins.is_admin(user)
        if (required or is_admin) and not await twofactor.enabled(user):
            if required:
                raise Forbidden(TWO_FACTOR_REQUIRED)
            # One password away from anybody: no rights yet.
            is_admin = False
        permissions = [Permission.ADMIN] if is_admin else []
        return Caller(subject, user, permissions, claims)


class SetupTokens(UserTokens):
    """For the few actions that lead to two-step sign-in, or out of the account."""

    before_two_factor = True


class DataTokens(UserTokens):
    """A session's access token, or an API token (never with admin rights).

    The caller acts in one team: its id is ``claims["team_id"]``.
    """

    async def authenticate(self, credentials: Credentials) -> Caller[User] | None:
        caller = await super().authenticate(credentials)
        if caller is None:
            return None
        return await _in_team(caller, credentials.headers.get("x-team"))

    async def resolve_token(self, token: str) -> Caller[User] | None:
        if not token.startswith(apitokens.PREFIX):
            return await super().resolve_token(token)
        found = await apitokens.find(token)
        if found is None:
            raise Unauthorized("Invalid or expired API token")
        row, user = found
        permissions = [p.value for p in apitokens.permissions_of(row)]
        return Caller(user.email, user, permissions, {"token_team_id": row.team_id})


async def _in_team(caller: Caller[User], header: str | None) -> Caller[User]:
    """The caller with the team the request is about, and what it may do there."""
    user = caller.user
    token_team = caller.claims.get("token_team_id")
    try:
        team_id = UUID(header) if header else token_team or teams.personal_team_id(user)
    except ValueError:
        raise NotFound("Team not found") from None
    if token_team is not None and team_id != token_team:
        raise Forbidden("This API token is for another team")
    role = (
        Role.OWNER
        if team_id == teams.personal_team_id(user)
        else await teams.role_in(team_id, user.id)
    )
    if role is None:
        # As for a team that does not exist.
        raise NotFound("Team not found")
    if token_team is not None:
        # Never more than its creator may do now.
        permissions = caller.permissions & role.permissions
    else:
        permissions = caller.permissions | role.permissions
    return Caller(caller.id, user, permissions, {**caller.claims, "team_id": team_id})


class _PurposeTokens(_Signed[dict[str, Any]]):
    """Short-lived tokens for one internal purpose (SSO state, refresh, handoff)."""

    async def resolve_claims(
        self, claims: dict[str, Any]
    ) -> Caller[dict[str, Any]] | None:
        return Caller(str(claims.get("sub") or "-"), claims)


user_tokens = UserTokens()
setup_tokens = SetupTokens()
data_tokens = DataTokens()
_purpose_tokens = _PurposeTokens()

# Every private action names one of these.
signed_in = Access(auth=user_tokens)
# As signed_in, and before two-step sign-in is on where it is required.
setting_up = Access(auth=setup_tokens)
can_read = Access(auth=data_tokens, permissions=[Permission.READ])
can_check = Access(auth=data_tokens, permissions=[Permission.CHECK])
can_triage = Access(auth=data_tokens, permissions=[Permission.TRIAGE])
can_edit_assets = Access(auth=data_tokens, permissions=[Permission.ASSETS])
can_scan = Access(auth=data_tokens, permissions=[Permission.SCAN])
admin = Access(auth=user_tokens, permissions=[Permission.ADMIN])


def _jti() -> str:
    return uuid.uuid4().hex


def issue_tokens(user: User, *, signed_in_now: bool = False) -> dict[str, Any]:
    """A fresh access/refresh pair bound to the user's current session version.

    ``signed_in_now`` marks the access token of a sign-in, not of a refresh.
    """
    settings = get_settings()
    # Tokens carry the stored email: assets are owned by that exact string.
    claims = {"sub": user.email, "ver": user.session_version or 0}
    access_seconds = settings.jwt_access_token_expire_minutes * 60
    refresh_seconds = settings.jwt_refresh_token_expire_days * 86400
    return {
        "access_token": user_tokens.issue(
            {**claims, "jti": _jti(), "type": "access", "new": signed_in_now},
            ttl=access_seconds,
        ),
        "refresh_token": user_tokens.issue(
            {**claims, "jti": _jti(), "type": "refresh"}, ttl=refresh_seconds
        ),
        "token_type": "bearer",
        "expires_in": access_seconds,
    }


def token_matches_session(claims: dict[str, Any], user: User) -> bool:
    """False once the user's sessions were invalidated (password change/reset)."""
    # Tokens issued before the "ver" claim existed belong to version 0.
    return claims.get("ver", 0) == (user.session_version or 0)


def sign_short_lived(data: dict[str, Any], purpose: str, seconds: int) -> str:
    """A signed token for one internal ``purpose``; never valid as an access token."""
    return _purpose_tokens.issue({**data, "type": purpose, "jti": _jti()}, ttl=seconds)


async def verify_short_lived(token: str, purpose: str) -> dict[str, Any] | None:
    """The claims of a valid, unexpired ``purpose`` token, else None."""
    if not token:
        return None
    caller = await _purpose_tokens.resolve_token(token)
    if caller is None or caller.user.get("type") != purpose:
        return None
    return dict(caller.user)


async def verified_claims(token: str) -> dict[str, Any] | None:
    """The claims of any token signed with our key and unexpired, else None."""
    if not token:
        return None
    caller = await _purpose_tokens.resolve_token(token)
    return None if caller is None else dict(caller.user)


def token_expiry(claims: dict[str, Any]) -> datetime:
    exp = claims.get("exp")
    return datetime.fromtimestamp(exp, tz=UTC) if exp else datetime.now(UTC)
