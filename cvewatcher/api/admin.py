"""Who has an account on this instance, and who administers it."""

from uuid import UUID

from hinoki import Caller, RouteGroup

from cvewatcher.api.common import http_error
from cvewatcher.apps.accounts.models import User
from cvewatcher.schemas import AccountInfo, AccountList, AdminUpdate
from cvewatcher.security import admin
from cvewatcher.services import admins, audit

instance = RouteGroup(tags=("Administration",), access=admin)


def _view(account: User) -> AccountInfo:
    return AccountInfo(
        id=account.id,
        username=account.username,
        email=account.email,
        created_at=account.created_at,
        admin=admins.is_admin(account),
        admin_set_by_server=admins.set_by_server(account),
    )


@instance.get("/admin/users")
async def list_accounts(caller: Caller[User]) -> AccountList:
    """Every account, by email. Their teams and data are not shown."""
    return AccountList(users=[_view(u) for u in await User.all().order_by("email")])


@instance.patch("/admin/users/{user_id}", atomic=True)
async def change_admin(
    user_id: UUID, body: AdminUpdate, caller: Caller[User]
) -> AccountInfo:
    """Make an account an instance admin, or not. One must always be left."""
    current = await admins.locked()
    # Read again: the caller may have lost the role before the lock was taken.
    if caller.user.id not in {user.id for user in current}:
        raise http_error(403, "You are no longer an instance admin")
    account = await User.aget_or_none(id=user_id)
    if account is None:
        raise http_error(404, "Account not found")
    if admins.set_by_server(account):
        raise http_error(409, "This admin is set by ADMIN_EMAILS on the server")
    if body.admin != account.is_admin:
        if not body.admin and len(current) == 1:
            raise http_error(409, "The instance needs at least one admin")
        account.is_admin = body.admin
        await account.asave()
        await audit.record(
            audit.Action.ADMIN_GRANTED if body.admin else audit.Action.ADMIN_REVOKED,
            caller.user.email,
            details={"email": account.email},
        )
    return _view(account)
