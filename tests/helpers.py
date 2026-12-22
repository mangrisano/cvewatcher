"""Rows a test needs before the ones it is about."""

import base64
from typing import Any
from uuid import UUID

from hinoki import core

from cvewatcher.apps.accounts.models import TwoFactor, User
from cvewatcher.apps.inventory.models import Asset
from cvewatcher.services import twofactor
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
    """An admin with two-step sign-in on; without it the rights are off."""
    assert await User.filter(email=email).aupdate({"is_admin": True})
    await turn_on_two_factor(email)


async def turn_on_two_factor(email: str) -> bytes:
    """The secret of the user's app, now set up."""
    user = await User.aget_or_none(email=email)
    assert user is not None
    secret = base64.b32decode((await twofactor.begin(user)).secret)
    assert await twofactor.confirm(user, app_code(secret))
    # As if set up long ago: the code of right now is still good.
    await TwoFactor.filter(user_id=user.id).aupdate({"last_step": 0})
    return secret


def app_code(secret: bytes, ahead: int = 0) -> str:
    return core.totp_code(secret, twofactor._step() + ahead)


async def fresh_code(email: str) -> str:
    """A second factor not used yet: a recovery code, as the app has one per 30 s."""
    user = await User.aget_or_none(email=email)
    assert user is not None
    return (await twofactor.new_recovery_codes(user))[0]
