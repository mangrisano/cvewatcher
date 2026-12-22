"""Which account a verified provider identity signs in as."""

import re
from typing import Any

from hinoki import db

from cvewatcher.apps.accounts.models import User, UserIdentity
from cvewatcher.services import audit
from cvewatcher.services.oidc.client import OidcProvider
from cvewatcher.services.oidc.errors import OidcError
from cvewatcher.services.teams import create_user


async def resolve_user(provider: OidcProvider, claims: dict[str, Any]) -> User:
    """The account for a verified identity, linking or creating it as allowed."""
    subject = str(claims["sub"])
    async with db.atomic():
        user = await _linked_user(provider.issuer, subject)
        if user is not None:
            return user

        email = _verified_email(provider, claims)
        user = await user_by_email(email)
        if user is None:
            if not provider.config.auto_create:
                raise OidcError("no_account")
            user = await create_user(
                username=await _unique_username(claims, email),
                email=email,
                password_hash=None,
                email_verified=True,
            )
            await audit.record(
                audit.Action.ACCOUNT_CREATED,
                user.email,
                details={"method": "sso", "provider": provider.id},
            )
        elif await UserIdentity.filter(
            user_id=user.id, issuer=provider.issuer
        ).aexists():
            # Another identity at the same provider already owns this account.
            raise OidcError("account_linked_elsewhere")
        else:
            user.email_verified = True
            await user.asave()

        await UserIdentity.acreate(
            user_id=user.id, issuer=provider.issuer, subject=subject
        )
        await audit.record(
            audit.Action.SSO_LINKED, user.email, details={"provider": provider.id}
        )
        return user


async def _linked_user(issuer: str, subject: str) -> User | None:
    identity = await UserIdentity.aget_or_none(issuer=issuer, subject=subject)
    if identity is None:
        return None
    return await User.aget_or_none(id=identity.user_id)


async def user_by_email(email: str) -> User | None:
    """The account with this email, case-insensitively (as 2.x matched).

    Emails are stored lowercased (``lowercase_email``), so lowercasing the one
    asked for is enough.
    """
    return await User.aget_or_none(email=email.strip().lower())


def _verified_email(provider: OidcProvider, claims: dict[str, Any]) -> str:
    email = str(claims.get("email") or "").strip().lower()
    # An unverified address could belong to anyone: never match accounts on it.
    if not email or claims.get("email_verified") is not True:
        raise OidcError("email_not_verified")
    domains = provider.config.allowed_domain_set
    if domains and email.rsplit("@", 1)[-1] not in domains:
        raise OidcError("domain_not_allowed")
    return email


async def _unique_username(claims: dict[str, Any], email: str) -> str:
    wanted = claims.get("preferred_username") or email.split("@")[0]
    base = re.sub(r"[^A-Za-z0-9._-]", "", str(wanted))[:40] or "user"
    candidate, n = base, 1
    while await User.filter(username=candidate).aexists():
        n += 1
        candidate = f"{base}{n}"
    return candidate
