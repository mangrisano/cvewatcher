"""Asking for the password again before what a stolen session must not do."""

from cvewatcher.api.common import http_error, too_many
from cvewatcher.apps.accounts.models import User
from cvewatcher.security import verify_password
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
