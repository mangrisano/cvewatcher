"""Single sign-on through any number of OpenID Connect providers."""

from cvewatcher.services.oidc.accounts import resolve_user
from cvewatcher.services.oidc.client import CALLBACK_PATH, LoginRequest, OidcProvider
from cvewatcher.services.oidc.errors import OidcError
from cvewatcher.services.oidc.registry import get_provider, providers

__all__ = [
    "CALLBACK_PATH",
    "LoginRequest",
    "OidcError",
    "OidcProvider",
    "get_provider",
    "providers",
    "resolve_user",
]
