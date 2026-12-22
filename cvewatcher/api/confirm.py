"""Asking again who it is, before what a stolen session or password must not do."""

from cvewatcher.api.common import http_error, too_many
from cvewatcher.apps.accounts.models import User
from cvewatcher.security import verify_password
from cvewatcher.services import twofactor
from cvewatcher.utils.ratelimit import InMemoryRateLimiter

# A stolen session must not be able to brute-force the current password.
password_rate_limiter = InMemoryRateLimiter(max_attempts=5, window_seconds=900)


async def confirm_password(account: User, password: str) -> None:
    """400 unless ``password`` is the user's; failures are rate-limited."""
    key = account.email.lower()
    retry_after = password_rate_limiter.retry_after(key)
    if retry_after:
        raise too_many("Too many failed attempts. Try again later.", retry_after)
    # 400, not 401: the session is fine, and 401 would sign the client out.
    if not await verify_password(password, account.password_hash):
        password_rate_limiter.record_failure(key)
        raise http_error(400, "Current password is incorrect")
    password_rate_limiter.reset(key)


async def confirm_any_password(account: User, password: str | None) -> None:
    """As :func:`confirm_password`; accounts of single sign-on alone have none."""
    if account.password_hash is not None:
        await confirm_password(account, password or "")


async def spend_second_factor(account: User, code: str) -> str | None:
    """``twofactor.spend``, answering 429 once there were too many attempts."""
    try:
        return await twofactor.spend(account, code)
    except twofactor.TooManyAttempts:
        wait = int(twofactor.ATTEMPTS_WINDOW.total_seconds())
        raise too_many("Too many wrong codes. Try again later.", wait) from None


async def confirm_second_factor(account: User, code: str | None) -> None:
    """400 unless ``code`` is of the account's app, or a recovery code."""
    if not code or not await spend_second_factor(account, code):
        raise http_error(400, "Wrong code, or already used: wait for the next one")


async def check_sign_in_factor(account: User, code: str | None) -> str | None:
    """The second step of a sign-in: how it was passed, None if the account has none.

    428 asks for the code, 401 refuses it.
    """
    if not await twofactor.enabled(account):
        return None
    if not code:
        raise http_error(428, "Enter the code from your authenticator app")
    method = await spend_second_factor(account, code)
    if method is None:
        raise http_error(401, "Wrong code, or already used: wait for the next one")
    return method
