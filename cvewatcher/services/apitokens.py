"""Personal API tokens: created in the dashboard, used by scripts and CI.

A token is random, so its plain SHA-256 is enough to store and look it up: it
cannot be guessed from the hash as a password could.
"""

import hashlib
import secrets
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from uuid import UUID

from cvewatcher.apps.accounts.models import ApiToken, User

# Tells a token from a session's JWT, and lets secret scanners recognise it.
PREFIX = "cvw_"
MAX_TOKENS = 20
# The last use is written at most this often, not on every request.
_USED_EVERY = timedelta(minutes=5)


class Scope(StrEnum):
    READ = "read"
    WRITE = "write"


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


async def create(
    user: User, name: str, scope: Scope, days: int
) -> tuple[ApiToken, str]:
    """The stored token and its text, which is not stored anywhere."""
    text = PREFIX + secrets.token_urlsafe(32)
    now = datetime.now(UTC)
    row = await ApiToken.acreate(
        user_id=user.id,
        name=name,
        token_hash=_hash(text),
        hint=text[-4:],
        scope=scope.value,
        created_at=now,
        expires_at=now + timedelta(days=days),
    )
    return row, text


async def listed(user_id: UUID) -> list[ApiToken]:
    return list(await ApiToken.filter(user_id=user_id).order_by("-created_at", "id"))


async def find(text: str) -> tuple[ApiToken, User] | None:
    """The unexpired token with this text and its user; notes that it was used."""
    now = datetime.now(UTC)
    row = await ApiToken.aget_or_none(token_hash=_hash(text))
    if row is None or row.expires_at <= now:
        return None
    user = await User.aget_or_none(id=row.user_id)
    if user is None:
        return None
    if row.last_used_at is None or row.last_used_at <= now - _USED_EVERY:
        await ApiToken.filter(id=row.id).aupdate({"last_used_at": now})
    return row, user


async def revoke_all(user_id: UUID) -> None:
    await ApiToken.filter(user_id=user_id).adelete()
