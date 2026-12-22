"""Typed settings, read once from the environment (``CVEWATCHER_*``) and ``.env``.

CVE Watcher 2.x read unprefixed variables (``DATABASE_URL``, ``JWT_SECRET_KEY``,
...). :func:`load_settings` still accepts them: each legacy name is copied to its
``CVEWATCHER_*`` twin unless that twin is set, and a warning names the rename.

Email and Redis are optional services, so they are flat fields here and their
modules are installed only when configured (see ``cvewatcher.main``): a Hinoki
``email``/``redis`` settings group is always required once declared.
"""

import logging
import os
from collections.abc import Mapping
from typing import Literal

from cryptography.fernet import Fernet
from hinoki import settings

logger = logging.getLogger(__name__)

PREFIX = "CVEWATCHER_"

LegacyLevel = Literal["debug", "info", "warning", "error", "critical"]


class CveWatcherSettings(settings.AppSettings, prefix=PREFIX, dotenv=".env"):
    database: settings.DatabaseSettings

    jwt_secret_key: settings.Secret
    jwt_algorithm: Literal["HS256", "HS384", "HS512"] = "HS256"
    jwt_access_token_expire_minutes: int = 30
    jwt_refresh_token_expire_days: int = 7
    # Fernet key for secrets stored in the DB; derived from the JWT key if unset.
    secrets_encryption_key: settings.Secret | None = None

    registration_enabled: bool = False
    # Base URL users reach the app at, used in emailed links and SSO redirects.
    public_url: str | None = None

    # The single-provider variables of 2.12.0, still read as provider "default".
    # Several providers are OIDC_PROVIDERS__<ID>__<FIELD> (services/oidc/registry).
    oidc_issuer: str | None = None
    oidc_client_id: str | None = None
    oidc_client_secret: settings.Secret | None = None
    oidc_discovery_url: str | None = None
    oidc_provider_name: str = "SSO"
    oidc_scopes: str = "openid email profile"
    oidc_auto_create: bool = True
    oidc_allowed_domains: str = ""

    register_max_attempts: int = 5
    register_window_seconds: int = 3600
    login_max_attempts: int = 5
    login_ip_max_attempts: int = 30
    login_window_seconds: int = 300
    redis_url: settings.Secret | None = None
    # Comma-separated emails allowed to run admin-only operations.
    admin_emails: str = ""

    nvd_api_key: settings.Secret | None = None
    nvd_cache_ttl_seconds: int = 600
    nvd_max_concurrency: int | None = None
    enrich_enabled: bool = True

    monitor_enabled: bool = False
    monitor_interval_minutes: int = 360
    # Scan an asset right after it is created, imported or re-identified.
    scan_new_assets: bool = True
    # Per user and hour: manual scans and CVE searches that query NVD live.
    live_lookups_per_hour: int = 30
    # Audit events older than this are deleted daily; 0 keeps them forever.
    audit_retention_days: int = 365
    digest_enabled: bool = False
    digest_interval_minutes: int = 1440

    notify_console: bool = True
    notify_webhook_url: settings.Secret | None = None
    notify_slack_webhook_url: settings.Secret | None = None
    notify_email_host: str | None = None
    notify_email_port: int = 587
    notify_email_from: str | None = None
    notify_email_to: str = ""
    notify_email_username: str | None = None
    notify_email_password: settings.Secret | None = None
    notify_email_use_tls: bool = True

    def validate(self) -> None:
        # RFC 7518 §3.2: an HMAC key must be at least as long as the hash output.
        if len(self.jwt_secret_key.reveal().encode()) < 32:
            raise ValueError("JWT_SECRET_KEY must be at least 32 bytes long")
        if self.secrets_encryption_key is not None:
            try:
                Fernet(self.secrets_encryption_key.reveal())
            except ValueError:
                raise ValueError(
                    "SECRETS_ENCRYPTION_KEY must be a Fernet key "
                    "(32 url-safe base64-encoded bytes)"
                ) from None
        if self.audit_retention_days < 0:
            raise ValueError("AUDIT_RETENTION_DAYS must be 0 or more")
        if self.nvd_max_concurrency is not None and self.nvd_max_concurrency < 1:
            raise ValueError("NVD_MAX_CONCURRENCY must be a positive integer")
        if self.public_url is not None and not self.public_url.startswith(
            ("https://", "http://")
        ):
            raise ValueError("PUBLIC_URL must start with https:// or http://")

    @property
    def base_url(self) -> str | None:
        """``public_url`` without a trailing slash, or None when unset or blank."""
        if self.public_url is None or not self.public_url.strip():
            return None
        return self.public_url.strip().rstrip("/")

    @property
    def notify_email_recipients(self) -> list[str]:
        return [
            addr.strip() for addr in self.notify_email_to.split(",") if addr.strip()
        ]

    @property
    def admin_email_set(self) -> set[str]:
        return {e.strip().lower() for e in self.admin_emails.split(",") if e.strip()}

    @property
    def smtp_configured(self) -> bool:
        return bool(self.notify_email_host and self.notify_email_from)


# Variables of 2.x whose name is not just PREFIX + the old name.
_RENAMED = {
    "DATABASE_URL": "DATABASE__URL",
    "LOG_LEVEL": "LOGGING__LEVEL",
    # uvicorn's variable in 2.x images: the proxies whose X-Forwarded-For counts.
    "FORWARDED_ALLOW_IPS": "SERVER__TRUSTED_PROXIES",
}
# Every other 2.x variable kept its name under the prefix.
_KEPT = tuple(
    name.upper()
    for name in CveWatcherSettings.__dataclass_fields__
    if name not in {"database"} and not name.startswith("_")
)


# Which dotenv file is read; ``CVW_DOTENV`` (unprefixed, so Hinoki does not take
# it for a setting) points the test suite away from a developer's real ``.env``.
DOTENV_VARIABLE = "CVW_DOTENV"


def dotenv_path() -> str:
    return os.environ.get(DOTENV_VARIABLE, ".env")


def process_environment(dotenv: str | None = None) -> dict[str, str]:
    """The process environment over the ``.env`` file, as 2.x read them.

    Hinoki reads ``.env`` only for ``CVEWATCHER_*`` names; the legacy names and
    ``OIDC_PROVIDERS__*`` there must still count.
    """
    dotenv = dotenv_path() if dotenv is None else dotenv
    try:
        with open(dotenv, encoding="utf-8") as file:
            values = settings.parse_dotenv(file.read())
    except FileNotFoundError:
        values = {}
    return {**values, **os.environ}


def legacy_environment(environ: Mapping[str, str]) -> dict[str, str]:
    """``environ`` with every set 2.x variable copied to its ``CVEWATCHER_`` twin.

    A twin that is already set wins. Empty legacy values count as unset, as 2.x
    read them.
    """
    env = dict(environ)
    renamed = {**_RENAMED, **{name: name for name in _KEPT}}
    moved: list[str] = []
    for old, new in renamed.items():
        value = environ.get(old)
        if not value or (PREFIX + new) in environ:
            continue
        env[PREFIX + new] = _legacy_value(old, value)
        moved.append(old)
    if moved:
        logger.warning(
            "Read legacy variables %s; rename them with the %s prefix "
            "(DATABASE_URL -> CVEWATCHER_DATABASE__URL, LOG_LEVEL -> "
            "CVEWATCHER_LOGGING__LEVEL)",
            ", ".join(sorted(moved)),
            PREFIX,
        )
    return env


def _legacy_value(name: str, value: str) -> str:
    if name == "DATABASE_URL":
        return legacy_database_url(value)
    if name == "LOG_LEVEL":
        return value.lower()
    if name == "FORWARDED_ALLOW_IPS" and value.strip() == "*":
        # uvicorn's "trust everyone"; Hinoki takes addresses or CIDRs.
        return "0.0.0.0/0,::/0"
    return value


def legacy_database_url(url: str) -> str:
    """A SQLAlchemy URL of 2.x in the form Hinoki reads."""
    for driver in ("postgresql+psycopg2://", "postgresql+psycopg://"):
        if url.startswith(driver):
            return "postgresql://" + url.removeprefix(driver)
    if url.startswith("sqlite:///"):
        # SQLAlchemy: sqlite:///relative.db and sqlite:////absolute.db.
        return "sqlite://" + url.removeprefix("sqlite:///")
    return url


_SECURITY_DEFAULTS = {
    "SECURITY__FRAME_OPTIONS": "deny",
    "SECURITY__REFERRER_POLICY": "no-referrer",
    # SBOM uploads (POST /assets/import-sbom) may be up to 5 MB; Hinoki's
    # default limit is 1 MiB for every action (there is no per-action limit).
    "EXECUTION__MAX_BODY_BYTES": str(5 * 1024 * 1024),
}


# A year, for this host only (no includeSubDomains, no preload).
_HSTS_SECONDS = str(365 * 24 * 60 * 60)


def load_settings(
    environ: Mapping[str, str] | None = None,
    overrides: Mapping[str, object] | None = None,
) -> CveWatcherSettings:
    source = process_environment() if environ is None else environ
    # 2.x ignored empty variables (env_ignore_empty): FOO= in a compose file
    # keeps the default instead of failing "must be true or false".
    env = legacy_environment({k: v for k, v in source.items() if v != ""})
    # 2.x behaviour where Hinoki's defaults differ; still overridable
    # (CVEWATCHER_SECURITY__FRAME_OPTIONS=..., ...).
    for name, value in _SECURITY_DEFAULTS.items():
        env.setdefault(PREFIX + name, value)
    # Only a site whose public address is https may tell browsers never to use
    # plain http again. Hinoki sends the header on https answers only.
    if env.get(PREFIX + "PUBLIC_URL", "").strip().startswith("https://"):
        env.setdefault(PREFIX + "SECURITY__HSTS_SECONDS", _HSTS_SECONDS)
    # process_environment already merged .env; reading it again here would
    # bring its empty values back.
    return CveWatcherSettings.load(env=env, dotenv=None, overrides=overrides)
