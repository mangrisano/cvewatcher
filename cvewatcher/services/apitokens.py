"""API tokens: created in the dashboard, used by scripts and CI.

A token acts in one team, with the permissions it was given and only as long as
the role of whoever created it still has them.

A token is random, so its plain SHA-256 is enough to store and look it up: it
cannot be guessed from the hash as a password could.
"""

import hashlib
import secrets
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from uuid import UUID

from cvewatcher.apps.accounts.models import ApiToken, User
from cvewatcher.services.permissions import TokenPermission

# Tells a token from a session's JWT, and lets secret scanners recognise it.
PREFIX = "cvw_"
MAX_TOKENS = 20
# The last use is written at most this often, not on every request.
_USED_EVERY = timedelta(minutes=5)


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


async def create(
    user: User,
    team_id: UUID,
    name: str,
    permissions: Iterable[TokenPermission],
    days: int,
) -> tuple[ApiToken, str]:
    """The stored token and its text, which is not stored anywhere."""
    wanted = set(permissions)
    text = PREFIX + secrets.token_urlsafe(32)
    now = datetime.now(UTC)
    row = await ApiToken.acreate(
        user_id=user.id,
        team_id=team_id,
        name=name,
        token_hash=_hash(text),
        hint=text[-4:],
        permissions=" ".join(p.value for p in TokenPermission if p in wanted),
        created_at=now,
        expires_at=now + timedelta(days=days),
    )
    return row, text


def permissions_of(row: ApiToken) -> list[TokenPermission]:
    return [TokenPermission(value) for value in row.permissions.split()]


async def listed(user_id: UUID) -> list[ApiToken]:
    """With their ``team`` loaded."""
    rows = ApiToken.filter(user_id=user_id).select_related("team")
    return list(await rows.order_by("-created_at", "id"))


async def of_team(team_id: UUID) -> list[ApiToken]:
    """Every member's tokens for the team, with their ``user`` loaded."""
    rows = ApiToken.filter(team_id=team_id).select_related("user")
    return list(await rows.order_by("-created_at", "id"))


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


async def revoke_all(user_id: UUID, team_id: UUID | None = None) -> None:
    """All of the user's tokens, or those for one team."""
    rows = ApiToken.filter(user_id=user_id)
    if team_id is not None:
        rows = rows.filter(team_id=team_id)
    await rows.adelete()
