"""Teams own the assets, their findings and their history; people belong to teams.

Every account has a personal team, created with it, whose id is the user's own:
whoever works alone never has to know that teams exist.
"""

from enum import StrEnum
from typing import Any
from uuid import UUID

from cvewatcher.apps.accounts.models import Membership, Team, User

PERSONAL_NAME = "Personal"


class Role(StrEnum):
    """What a member may do; each role includes the ones after it."""

    OWNER = "owner"  # everything, deleting the team included
    ADMIN = "admin"  # members, invitations and settings
    EDITOR = "editor"  # assets, scans and triage
    VIEWER = "viewer"  # reads only


async def create_user(**values: Any) -> User:
    """A new account with its personal team, in the caller's transaction."""
    user = await User.acreate(**values)
    await Team.acreate(id=user.id, name=PERSONAL_NAME, personal=True)
    await Membership.acreate(team_id=user.id, user_id=user.id, role=Role.OWNER.value)
    return user


def personal_team_id(user: User) -> UUID:
    return user.id
