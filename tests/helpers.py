"""Rows a test needs before the ones it is about."""

from typing import Any
from uuid import UUID

from cvewatcher.apps.accounts.models import User
from cvewatcher.apps.inventory.models import Asset
from cvewatcher.services.teams import create_user, personal_team_id


async def team_for(email: str) -> UUID:
    """The personal team of the account with this email, created if missing."""
    user = await User.aget_or_none(email=email)
    if user is None:
        user = await create_user(username=email, email=email)
    return personal_team_id(user)


async def new_asset(*, user_email: str, **values: Any) -> Asset:
    team_id = await team_for(user_email)
    return await Asset.acreate(team_id=team_id, user_email=user_email, **values)


async def make_admin(email: str) -> None:
    assert await User.filter(email=email).aupdate({"is_admin": True})
