"""Invitations to a team: a single-use link, for one email address and one role."""

import hashlib
import secrets
from datetime import UTC, datetime, timedelta
from uuid import UUID

from cvewatcher.apps.accounts.models import Invitation, Membership, Team, User
from cvewatcher.services import teams
from cvewatcher.services.permissions import Role

TTL = timedelta(days=7)
# Waiting for an answer, per team.
MAX_PENDING = 50


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


async def issue(
    team: Team, email: str, role: Role, *, emailed: bool
) -> tuple[Invitation, str]:
    """The invitation and its token, which is not stored. It replaces an older one."""
    now = datetime.now(UTC)
    await Invitation.filter(team_id=team.id, email=email).adelete()
    await Invitation.filter(expires_at__lte=now).adelete()
    token = secrets.token_urlsafe(32)
    row = await Invitation.acreate(
        team_id=team.id,
        email=email,
        role=role.value,
        token_hash=_hash(token),
        emailed=emailed,
        created_at=now,
        expires_at=now + TTL,
    )
    return row, token


async def pending(team_id: UUID) -> list[Invitation]:
    rows = Invitation.filter(team_id=team_id, expires_at__gt=datetime.now(UTC))
    return list(await rows.order_by("-created_at", "id"))


async def find(token: str) -> Invitation | None:
    row = await Invitation.aget_or_none(token_hash=_hash(token))
    if row is None or row.expires_at <= datetime.now(UTC):
        return None
    return row


async def accept(invitation: Invitation, user: User) -> Team | None:
    """Spend the invitation and join; None if it was spent or revoked meanwhile.

    Who is a member already keeps the role they have.
    """
    team = await teams.locked(invitation.team_id)
    # Deleting claims it, so two concurrent uses cannot both win.
    claimed = await Invitation.filter(id=invitation.id).adelete()
    if team is None or not claimed:
        return None
    if await teams.role_in(team.id, user.id) is None:
        await Membership.acreate(team_id=team.id, user_id=user.id, role=invitation.role)
    return team
