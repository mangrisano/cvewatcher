"""The providers configured in the environment, built once per settings object.

Providers are ``OIDC_PROVIDERS__<ID>__<FIELD>`` variables, unprefixed as in 2.x
(``OIDC_PROVIDERS__GOOGLE__ISSUER=...`` is provider ``google``): Hinoki settings
have no dict-keyed groups, and refuse unknown ``CVEWATCHER_`` names. The single
provider of 2.12 (``OIDC_ISSUER``, ...) is still read as provider ``default``.
"""

from collections.abc import Mapping

from hinoki.errors import ValidationError
from hinoki.porting import fastapi
from hinoki.schema import Invalid, field_check

from cvewatcher.config import get_settings
from cvewatcher.services.oidc.client import CALLBACK_PATH, OidcProvider
from cvewatcher.settings import CveWatcherSettings, process_environment

ENV_PREFIX = "OIDC_PROVIDERS__"
LEGACY_OIDC_PROVIDER = "default"


class OidcProviderSettings(fastapi.Schema):
    """One OpenID Connect provider (lax: values arrive as strings)."""

    issuer: str
    client_id: str
    client_secret: str | None = None
    # Where the app itself fetches the discovery document, when the issuer URL is
    # not reachable from the server (e.g. a provider in the same Docker network).
    discovery_url: str | None = None
    # Button label; defaults to the capitalised provider id.
    name: str | None = None
    # Icon file in static/img/providers (without .svg); defaults to the id.
    icon: str | None = None
    scopes: str = "openid email profile"
    auto_create: bool = True
    allowed_domains: str = ""

    @field_check("icon")
    def _icon_name(self, value: str | None) -> None:
        if value is not None and not value.replace("-", "").replace("_", "").isalnum():
            raise Invalid(
                "value_error",
                "an OIDC icon name may only use letters, digits, - and _",
            )

    @property
    def allowed_domain_set(self) -> set[str]:
        return {
            d.strip().lower().lstrip("@")
            for d in self.allowed_domains.split(",")
            if d.strip()
        }


class OidcConfigError(ValueError):
    """A provider is configured wrongly; the message names the variable."""


def provider_settings(
    environ: Mapping[str, str], settings: CveWatcherSettings
) -> dict[str, OidcProviderSettings]:
    """Every provider configured in ``environ``, by lowercase id."""
    raw: dict[str, dict[str, str]] = {}
    for name, value in environ.items():
        if not name.upper().startswith(ENV_PREFIX) or value == "":
            continue
        provider_id, sep, field = name[len(ENV_PREFIX) :].partition("__")
        if not sep or not field:
            raise OidcConfigError(f"{name}: expected {ENV_PREFIX}<ID>__<FIELD>")
        provider_id = provider_id.lower()
        if not provider_id.replace("_", "").isalnum():
            raise OidcConfigError(
                f"OIDC provider id {provider_id!r} may only use letters, "
                "digits and underscores"
            )
        raw.setdefault(provider_id, {})[field.lower()] = value

    found: dict[str, OidcProviderSettings] = {}
    for provider_id, values in raw.items():
        try:
            found[provider_id] = OidcProviderSettings.validate(values)
        except ValidationError as e:
            problems = "; ".join(
                f"{ENV_PREFIX}{provider_id.upper()}__{d.path.upper()}: {d.message}"
                for d in e.details
            )
            raise OidcConfigError(problems) from None
    if (
        settings.oidc_issuer
        and settings.oidc_client_id
        and LEGACY_OIDC_PROVIDER not in found
    ):
        secret = settings.oidc_client_secret
        found[LEGACY_OIDC_PROVIDER] = OidcProviderSettings(
            issuer=settings.oidc_issuer,
            client_id=settings.oidc_client_id,
            client_secret=secret.reveal() if secret else None,
            discovery_url=settings.oidc_discovery_url,
            name=settings.oidc_provider_name,
            scopes=settings.oidc_scopes,
            auto_create=settings.oidc_auto_create,
            allowed_domains=settings.oidc_allowed_domains,
        )
    return found


_cache: tuple[CveWatcherSettings, dict[str, OidcProvider]] | None = None


def _build(settings: CveWatcherSettings) -> dict[str, OidcProvider]:
    configured = provider_settings(process_environment(), settings)
    # PUBLIC_URL builds the redirect URI registered with every provider.
    if not settings.base_url:
        return {}
    redirect_uri = f"{settings.base_url}{CALLBACK_PATH}"
    built = [
        OidcProvider(provider_id, config, redirect_uri)
        for provider_id, config in configured.items()
    ]
    return {p.id: p for p in sorted(built, key=lambda p: p.name.lower())}


def providers() -> dict[str, OidcProvider]:
    """Every usable provider by id, ordered by name."""
    global _cache
    settings = get_settings()
    if _cache is None or _cache[0] is not settings:
        _cache = (settings, _build(settings))
    return _cache[1]


def get_provider(provider_id: str) -> OidcProvider | None:
    return providers().get(provider_id)


def check_configuration() -> None:
    """Fail at startup, not at the first sign-in, on a bad provider variable."""
    provider_settings(process_environment(), get_settings())
