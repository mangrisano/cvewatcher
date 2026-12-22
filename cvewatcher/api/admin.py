"""The instance's admins. They see each other, and nobody else's account."""

from uuid import UUID

from hinoki import Caller, RouteGroup, db, http
from hinoki.orm import F

from cvewatcher.api.common import client_ip, http_error, too_many
from cvewatcher.api.confirm import confirm_any_password, confirm_second_factor
from cvewatcher.apps.accounts import emails
from cvewatcher.apps.accounts.models import User
from cvewatcher.schemas import (
    AdminConfirmation,
    AdminGrant,
    AdminInfo,
    AdminList,
    Message,
    ServiceStatus,
    ServiceStatusList,
    TwoFactorReset,
)
from cvewatcher.security import admin, signed_in
from cvewatcher.services import admins, audit, status, twofactor
from cvewatcher.utils.ratelimit import InMemoryRateLimiter

instance = RouteGroup(tags=("Administration",), access=admin)
claim = RouteGroup(tags=("Administration",), access=signed_in)

code_rate_limiter = InMemoryRateLimiter(max_attempts=5, window_seconds=3600)

_ATTEMPTS_COUNT = db.NoTransaction(
    "a wrong code must stay counted; the change has its own transaction"
)


async def _admins() -> AdminList:
    found = await User.filter(is_admin=True, email_verified=True).order_by("email")
    return AdminList(
        admins=[AdminInfo(id=u.id, username=u.username, email=u.email) for u in found]
    )


async def _change(account: User, *, admin: bool, by: User, ip: str) -> None:
    """In the caller's transaction."""
    told = {a.email for a in await admins.locked()} | {account.email}
    await User.filter(id=account.id).aupdate({"is_admin": admin})
    await audit.record(
        audit.Action.ADMIN_GRANTED if admin else audit.Action.ADMIN_REVOKED,
        by.email,
        ip=ip,
        details={"email": account.email},
    )
    for email in sorted(told):
        await emails.send_admin_changed_notice(
            email, account.email, admin=admin, by=by.email
        )


async def _still_admin(caller: User) -> list[User]:
    # Read again: the caller may have lost the role before the lock was taken.
    current = await admins.locked()
    if caller.id not in {user.id for user in current}:
        raise http_error(403, "You are no longer an instance admin")
    return current


@claim.post("/user/admin/code", atomic=db.NoTransaction("sends in its own"))
async def send_code(caller: Caller[User]) -> Message:
    """Email the one-time code to become an admin, if the settings name the caller."""
    account = caller.user
    if not admins.may_become_admin(account):
        raise http_error(403, "This account cannot administer the instance")
    key = str(account.id)
    if retry_after := code_rate_limiter.retry_after(key):
        raise too_many("Too many codes asked for. Try again later.", retry_after)
    code_rate_limiter.record_failure(key)
    await admins.send_code(account)
    return Message(message=f"Code sent to {account.email}")


@claim.post("/user/admin", atomic=_ATTEMPTS_COUNT)
async def become_admin(
    request: http.Request, body: AdminConfirmation, caller: Caller[User]
) -> Message:
    """Become an instance admin, if the server's settings name your address.

    As for every admin, the rights start once two-step sign-in is on.
    """
    account = caller.user
    if not admins.may_become_admin(account):
        raise http_error(403, "This account cannot administer the instance")
    await confirm_any_password(account, body.password)
    if not await admins.spend_code(account, body.code):
        raise http_error(400, "Wrong or expired code: ask for a new one")
    async with db.atomic():
        await _change(account, admin=True, by=account, ip=client_ip(request))
    return Message(message="You are now an instance admin")


@instance.get("/admin/status")
async def service_status() -> ServiceStatusList:
    """Whether scans, sources and email work. Nothing about who uses them."""
    return ServiceStatusList(
        services=[
            ServiceStatus(
                name=s.name,
                state=s.state.value,
                detail=s.detail,
                last_ok_at=s.last_ok_at,
            )
            for s in await status.overview()
        ]
    )


@instance.get("/admin/admins")
async def list_admins(caller: Caller[User]) -> AdminList:
    """The instance admins, by email. No other account is shown."""
    return await _admins()


@instance.post("/admin/admins", atomic=_ATTEMPTS_COUNT)
async def add_admin(
    request: http.Request, body: AdminGrant, caller: Caller[User]
) -> AdminList:
    """Make an existing account an instance admin; every admin is told by email."""
    await confirm_any_password(caller.user, body.password)
    # Before the code, which a mistyped address must not use up.
    account = await User.aget_or_none(email=body.email.strip().lower())
    if account is None or not account.email_verified:
        raise http_error(404, "No account with this address, or not confirmed yet")
    await confirm_second_factor(caller.user, body.code)
    async with db.atomic():
        current = await _still_admin(caller.user)
        if account.id not in {user.id for user in current}:
            await _change(account, admin=True, by=caller.user, ip=client_ip(request))
    return await _admins()


@instance.post("/admin/admins/{user_id}/remove", atomic=_ATTEMPTS_COUNT)
async def remove_admin(
    request: http.Request,
    user_id: UUID,
    body: AdminConfirmation,
    caller: Caller[User],
) -> AdminList:
    """Take the role away; every admin is told by email. One must always be left."""
    await confirm_any_password(caller.user, body.password)
    await confirm_second_factor(caller.user, body.code)
    async with db.atomic():
        current = await _still_admin(caller.user)
        account = next((user for user in current if user.id == user_id), None)
        if account is None:
            raise http_error(404, "Instance admin not found")
        if len(current) == 1:
            raise http_error(409, "The instance needs at least one admin")
        await _change(account, admin=False, by=caller.user, ip=client_ip(request))
    return await _admins()


@instance.post("/admin/two-factor/reset", atomic=_ATTEMPTS_COUNT)
async def reset_two_factor(
    request: http.Request, body: TwoFactorReset, caller: Caller[User]
) -> Message:
    """Turn it off for who lost the phone and the recovery codes; they are told.

    The answer does not say whether the account exists. The password is still
    needed to sign in, so this alone gives nobody the account.
    """
    await confirm_any_password(caller.user, body.password)
    await confirm_second_factor(caller.user, body.code)
    email = body.email.strip().lower()
    async with db.atomic():
        current = await _still_admin(caller.user)
        if email in {user.email for user in current}:
            raise http_error(409, "Remove them from the instance admins first")
        account = await User.aget_or_none(email=email)
        if account is not None and await twofactor.enabled(account):
            await twofactor.disable(account)
            await User.filter(id=account.id).aupdate(
                {"session_version": F("session_version") + 1}
            )
            await audit.record(
                audit.Action.TWO_FACTOR_RESET,
                account.email,
                actor=audit.Actor.SYSTEM,
                details={"by": "instance admin"},
            )
            await emails.send_two_factor_reset_notice(account.email)
    return Message(message="If they have an account, two-step sign-in is now off")
