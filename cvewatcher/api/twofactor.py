"""Two-step sign-in: set up an authenticator app, recovery codes, turn it off."""

from hinoki import Caller, RouteGroup, db, http

from cvewatcher.api.common import client_ip, http_error
from cvewatcher.api.confirm import confirm_any_password, confirm_second_factor
from cvewatcher.apps.accounts import emails
from cvewatcher.apps.accounts.models import User
from cvewatcher.config import get_settings
from cvewatcher.schemas import (
    Message,
    RecoveryCodes,
    TwoFactorConfirm,
    TwoFactorEnabled,
    TwoFactorProof,
    TwoFactorSetup,
    TwoFactorSetupRequest,
    TwoFactorStatus,
)
from cvewatcher.security import issue_tokens, setting_up
from cvewatcher.services import admins, audit, twofactor
from cvewatcher.utils.ratelimit import InMemoryRateLimiter

two_factor = RouteGroup(tags=("user",), access=setting_up)

_ATTEMPTS_COUNT = db.NoTransaction(
    "a wrong code must stay counted; the change has its own transaction"
)
_setup_rate_limiter = InMemoryRateLimiter(max_attempts=10, window_seconds=900)


@two_factor.get("/user/two-factor")
async def two_factor_status(caller: Caller[User]) -> TwoFactorStatus:
    return TwoFactorStatus(
        enabled=await twofactor.enabled(caller.user),
        recovery_codes_left=await twofactor.recovery_codes_left(caller.user),
    )


@two_factor.post("/user/two-factor", atomic=_ATTEMPTS_COUNT)
async def begin_two_factor(
    body: TwoFactorSetupRequest, caller: Caller[User]
) -> TwoFactorSetup:
    """A secret for the app; with one already set up, it takes a code to replace it."""
    account = caller.user
    await confirm_any_password(account, body.password)
    if await twofactor.enabled(account):
        await confirm_second_factor(account, body.code)
    elif account.password_hash is None and not caller.claims.get("new"):
        # An old session, stolen, could otherwise lock its owner out.
        raise http_error(403, "Sign out and in again, then set it up")
    async with db.atomic():
        setup = await twofactor.begin(account)
    return TwoFactorSetup(secret=setup.secret, qr=setup.qr)


@two_factor.post("/user/two-factor/confirm", atomic=True)
async def confirm_two_factor(
    request: http.Request, body: TwoFactorConfirm, caller: Caller[User]
) -> TwoFactorEnabled:
    """Turn it on with a code of the app. Every other session is signed out."""
    account = caller.user
    key = str(account.id)
    if _setup_rate_limiter.retry_after(key):
        raise http_error(429, "Too many attempts. Try again later.")
    if not await twofactor.confirm(account, body.code):
        _setup_rate_limiter.record_failure(key)
        raise http_error(400, "Wrong code. Check the time on your phone and try again")
    _setup_rate_limiter.reset(key)
    codes = await twofactor.new_recovery_codes(account)
    account.session_version = (account.session_version or 0) + 1
    await account.asave()
    await audit.record(
        audit.Action.TWO_FACTOR_ENABLED, account.email, ip=client_ip(request)
    )
    await emails.send_two_factor_notice(account.email, enabled=True)
    return TwoFactorEnabled(recovery_codes=codes, **issue_tokens(account))


@two_factor.post("/user/two-factor/recovery-codes", atomic=_ATTEMPTS_COUNT)
async def replace_recovery_codes(
    request: http.Request, body: TwoFactorProof, caller: Caller[User]
) -> RecoveryCodes:
    await confirm_any_password(caller.user, body.password)
    await confirm_second_factor(caller.user, body.code)
    async with db.atomic():
        codes = await twofactor.new_recovery_codes(caller.user)
        await audit.record(
            audit.Action.RECOVERY_CODES_REPLACED,
            caller.user.email,
            ip=client_ip(request),
        )
    return RecoveryCodes(recovery_codes=codes)


@two_factor.post("/user/two-factor/disable", atomic=_ATTEMPTS_COUNT)
async def disable_two_factor(
    request: http.Request, body: TwoFactorProof, caller: Caller[User]
) -> Message:
    account = caller.user
    if admins.is_admin(account):
        raise http_error(409, "Instance admins must keep two-step sign-in on")
    if get_settings().require_two_factor:
        raise http_error(409, "This server requires two-step sign-in")
    await confirm_any_password(account, body.password)
    await confirm_second_factor(account, body.code)
    async with db.atomic():
        await twofactor.disable(account)
        await audit.record(
            audit.Action.TWO_FACTOR_DISABLED, account.email, ip=client_ip(request)
        )
        await emails.send_two_factor_notice(account.email, enabled=False)
    return Message(message="Two-step sign-in is off")
