"""Who runs the instance. It is not a role in a team, and opens none.

There are two ways to become one: another admin, who confirms with the password
and the authenticator app; or being named by the server's settings (ADMIN_EMAILS)
and proving it with a one-time code emailed there. Being named is not enough:
whoever signs up first with the address would be one. The code is only in that
email, never in the log.

The rights work only with two-step sign-in on (``security``).
"""

import hashlib
import hmac
import secrets
from datetime import UTC, datetime, timedelta

from hinoki import db
from hinoki.orm import F

from cvewatcher.apps.accounts import emails
from cvewatcher.apps.accounts.models import AdminCode, User
from cvewatcher.config import get_settings
from cvewatcher.services.notifications import email_available

CODE_TTL = timedelta(minutes=10)
CODE_DIGITS = 8
MAX_ATTEMPTS = 5


def is_admin(user: User) -> bool:
    # An address nobody proved may be a typo, or somebody else's.
    return user.is_admin and user.email_verified


def may_become_admin(user: User) -> bool:
    """Whether the settings name this account; it still has to prove it is theirs."""
    named = user.email.lower() in get_settings().admin_email_set
    return named and user.email_verified and email_available() and not is_admin(user)


async def locked() -> list[User]:
    """Every admin, their rows locked until the transaction ends.

    Whatever takes the role away reads them through this, so two admins cannot
    each remove the other.
    """
    found = User.filter(is_admin=True, email_verified=True)
    return list(await found.order_by("id").for_update())


def _hash(user: User, code: str) -> str:
    # Keyed: eight digits could be found from a plain hash in a moment.
    key = get_settings().jwt_secret_key.reveal().encode()
    return hmac.new(key, f"admin:{user.id}:{code}".encode(), hashlib.sha256).hexdigest()


async def send_code(user: User) -> None:
    """Email the user a new code; the one before stops working."""
    code = f"{secrets.randbelow(10**CODE_DIGITS):0{CODE_DIGITS}d}"
    async with db.atomic():
        await AdminCode.filter(user_id=user.id).adelete()
        await AdminCode.acreate(
            code_hash=_hash(user, code),
            user_id=user.id,
            expires_at=datetime.now(UTC) + CODE_TTL,
        )
        await emails.send_admin_code(
            user.email, code, minutes=int(CODE_TTL.total_seconds() // 60)
        )


async def spend_code(user: User, code: str) -> bool:
    """Whether it is the user's code. It works once, and dies after a few errors.

    Outside a transaction: the attempt must count even if the request fails.
    """
    # Counted before looking, so attempts at the same time all count.
    counted = await AdminCode.filter(
        user_id=user.id,
        expires_at__gt=datetime.now(UTC),
        attempts__lt=MAX_ATTEMPTS,
    ).aupdate({"attempts": F("attempts") + 1})
    if not counted:
        return False
    code_hash = _hash(user, code.replace(" ", ""))
    spent = await AdminCode.filter(user_id=user.id, code_hash=code_hash).adelete()
    return bool(spent)
