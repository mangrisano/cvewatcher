"""Teams own the assets, their findings and their history; people belong to teams.

Every account has a personal team, created with it, whose id is the user's own:
whoever works alone never has to know that teams exist. It is never shared.
"""

from collections import defaultdict
from collections.abc import Collection
from typing import Any
from uuid import UUID

from cvewatcher.apps.accounts.models import Membership, Team, User
from cvewatcher.services.permissions import Role

PERSONAL_NAME = "Personal"
# Shared teams one account may own.
MAX_OWNED = 20


class LastOwnerError(Exception):
    """The team would be left with members but no owner."""

    def __init__(self, team: Team) -> None:
        super().__init__(team.name)
        self.team = team


async def create_user(**values: Any) -> User:
    """A new account with its personal team, in the caller's transaction.

    The first one of all administers the instance.
    """
    first = not await User.all().aexists()
    user = await User.acreate(**values, is_admin=first)
    await Team.acreate(id=user.id, name=PERSONAL_NAME, personal=True)
    await Membership.acreate(team_id=user.id, user_id=user.id, role=Role.OWNER.value)
    return user


def personal_team_id(user: User) -> UUID:
    return user.id


async def create_team(name: str, owner: User) -> Team:
    team = await Team.acreate(name=name)
    await Membership.acreate(team_id=team.id, user_id=owner.id, role=Role.OWNER.value)
    return team


async def role_in(team_id: UUID, user_id: UUID) -> Role | None:
    member = await Membership.aget_or_none(team_id=team_id, user_id=user_id)
    return None if member is None else Role(member.role)


async def teams_of(user_id: UUID) -> list[tuple[Team, Role]]:
    """The user's teams and role in each: the personal one first, then by name."""
    links = await Membership.filter(user_id=user_id).select_related("team")
    found = [(link.team, Role(link.role)) for link in links]
    return sorted(
        found, key=lambda t: (not t[0].personal, t[0].name.lower(), str(t[0].id))
    )


async def members_of(team_id: UUID) -> list[tuple[Membership, User]]:
    """In the order they joined."""
    links = await (
        Membership.filter(team_id=team_id)
        .select_related("user")
        .order_by("created_at", "id")
    )
    return [(link, link.user) for link in links]


async def member_emails(team_ids: Collection[UUID]) -> dict[UUID, list[str]]:
    if not team_ids:
        return {}
    emails: dict[UUID, list[str]] = defaultdict(list)
    links = await Membership.filter(team_id__in=list(team_ids)).select_related("user")
    for link in links:
        emails[link.team_id].append(link.user.email)
    return emails


async def locked(team_id: UUID) -> Team | None:
    """The team, its row locked until the transaction ends.

    Whatever changes who belongs to a team takes this lock before reading who
    does, so two owners cannot each remove the other.
    """
    return await Team.filter(id=team_id).for_update().order_by("id").afirst()


async def is_last_owner(member: Membership) -> bool:
    if member.role != Role.OWNER.value:
        return False
    owners = Membership.filter(team_id=member.team_id, role=Role.OWNER.value)
    return await owners.acount() == 1


async def leave_all(user: User) -> None:
    """Before deleting an account: its teams must not be left without an owner.

    Shared teams it is alone in are deleted, as its personal one is.
    ``LastOwnerError`` if others would remain with nobody to manage them.
    """
    links = await Membership.filter(user_id=user.id).order_by("team_id")
    for link in links:
        team = await locked(link.team_id)
        if team is None:
            continue
        # Read again: it may have changed before the lock was taken.
        member = await Membership.aget_or_none(id=link.id)
        if member is None:
            continue
        if await Membership.filter(team_id=team.id).acount() == 1:
            await Team.adelete(id=team.id)
        elif await is_last_owner(member):
            raise LastOwnerError(team)
        else:
            await Membership.adelete(id=member.id)
