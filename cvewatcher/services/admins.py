"""Who runs the instance: accounts marked as such, plus those in ADMIN_EMAILS.

It is not a role in a team: it opens no team its holder does not belong to.
"""

from hinoki.orm import Q

from cvewatcher.apps.accounts.models import User
from cvewatcher.config import get_settings


def set_by_server(user: User) -> bool:
    """In ADMIN_EMAILS: an admin whatever the dashboard says."""
    return user.email.lower() in get_settings().admin_email_set


def is_admin(user: User) -> bool:
    return user.is_admin or set_by_server(user)


async def locked() -> list[User]:
    """Every admin, their rows locked until the transaction ends.

    Whatever takes the role away reads them through this, so two admins cannot
    each remove the other.
    """
    configured = sorted(get_settings().admin_email_set)
    admins = User.filter(Q(is_admin=True) | Q(email__in=configured))
    return list(await admins.order_by("id").for_update())
