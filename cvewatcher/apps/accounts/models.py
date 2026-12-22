"""Accounts: users, their single sign-on identities, emailed tokens and alert
preferences. Persistence only; nothing here knows about HTTP.

Table names are those of CVE Watcher 2.x, pinned so existing databases keep them.
"""

from datetime import datetime
from typing import ClassVar
from uuid import UUID, uuid4

from hinoki import db
from hinoki.orm import Model, OnDelete, Related, field, foreign_key, pk
from hinoki.utils import utc_now


def lowercase_email(value: str) -> None:
    """Field validator: emails are stored lowercased, so lookups need no LOWER().

    Migrations accounts 0002 and inventory 0003 lowercased what 2.x stored.
    """
    if value != value.lower():
        raise ValueError("email must be stored lowercase")


@db.table("users")
class User(Model):
    id: UUID = pk(default_factory=uuid4)
    username: str = field(max_length=50, unique=True)
    email: str = field(max_length=100, unique=True, validators=(lowercase_email,))
    # None for accounts that only ever sign in through OpenID Connect.
    password_hash: str | None = field(max_length=255, default=None)
    created_at: datetime | None = field(default_factory=utc_now)
    # Carried in every token as "ver"; bumping it (password change or reset)
    # invalidates all the sessions issued before.
    session_version: int = 0
    # False only while a sign-up waits for its emailed confirmation link.
    email_verified: bool = True
    # Runs the instance (services.admins).
    is_admin: bool = False
    # Where the dashboard opens. Not a foreign key: they may have left it since.
    last_team_id: UUID | None = None


@db.table("teams")
class Team(Model):
    """Who owns assets. A personal team has its user's id and that one member."""

    id: UUID = pk(default_factory=uuid4)
    name: str = field(max_length=100)
    personal: bool = False
    created_at: datetime = field(default_factory=utc_now)


@db.table("memberships")
@db.unique("team_id", "user_id")
@db.indexed("user_id")
class Membership(Model):
    # The loaded relations (``select_related("team", "user")``), typed.
    team: ClassVar[Related[Team]]
    user: ClassVar[Related[User]]

    id: UUID = pk(default_factory=uuid4)
    team_id: UUID = foreign_key(Team, on_delete=OnDelete.CASCADE)
    user_id: UUID = foreign_key(User, on_delete=OnDelete.CASCADE)
    # services.permissions.Role: owner, admin, editor or viewer.
    role: str = field(max_length=10)
    created_at: datetime = field(default_factory=utc_now)


@db.table("invitations")
@db.unique("team_id", "email")
class Invitation(Model):
    """A pending invitation to a team; only the SHA-256 of its token is kept."""

    id: UUID = pk(default_factory=uuid4)
    team_id: UUID = foreign_key(Team, on_delete=OnDelete.CASCADE)
    email: str = field(max_length=100, validators=(lowercase_email,))
    role: str = field(max_length=10)
    token_hash: str = field(max_length=64, unique=True)
    # True if the link went to the address itself: whoever has it reads that
    # mailbox. False if it was handed to whoever invited, for lack of email.
    emailed: bool
    created_at: datetime = field(default_factory=utc_now)
    expires_at: datetime


@db.table("user_identities")
@db.unique("issuer", "subject")
@db.indexed("user_id")
class UserIdentity(Model):
    """An OpenID Connect identity (issuer + subject) that signs in as a user."""

    id: UUID = pk(default_factory=uuid4)
    user_id: UUID = foreign_key(User, on_delete=OnDelete.CASCADE)
    issuer: str = field(max_length=255)
    subject: str = field(max_length=255)
    created_at: datetime | None = field(default_factory=utc_now)


@db.table("revoked_tokens")
class RevokedToken(Model):
    jti: str = pk(max_length=64)
    expires_at: datetime


@db.table("password_reset_tokens")
@db.indexed("user_id")
class PasswordResetToken(Model):
    """A pending password reset; only the SHA-256 of the emailed token is kept."""

    token_hash: str = pk(max_length=64)
    user_id: UUID = foreign_key(User, on_delete=OnDelete.CASCADE)
    expires_at: datetime


@db.table("email_verification_tokens")
@db.indexed("user_id")
class EmailVerificationToken(Model):
    """A pending sign-up confirmation; only the SHA-256 of the token is kept."""

    token_hash: str = pk(max_length=64)
    user_id: UUID = foreign_key(User, on_delete=OnDelete.CASCADE)
    expires_at: datetime


@db.table("admin_codes")
@db.indexed("user_id")
class AdminCode(Model):
    """The emailed code that confirms a change of admins; only a keyed hash is kept."""

    code_hash: str = pk(max_length=64)
    user_id: UUID = foreign_key(User, on_delete=OnDelete.CASCADE)
    expires_at: datetime
    attempts: int = 0


@db.table("two_factor")
class TwoFactor(Model):
    """An authenticator app: its secrets are encrypted (services.twofactor)."""

    id: UUID = pk(default_factory=uuid4)
    user_id: UUID = foreign_key(User, on_delete=OnDelete.CASCADE, unique=True)
    # None until the first setup is confirmed: the second factor is on with it.
    secret: str | None = None
    pending_secret: str | None = None
    pending_until: datetime | None = None
    # The time step of the newest code accepted: older ones never work again.
    last_step: int = 0
    attempts: int = 0
    attempts_since: datetime = field(default_factory=utc_now)


@db.table("recovery_codes")
@db.indexed("user_id")
class RecoveryCode(Model):
    """Signs in once without the app; only its SHA-256 is kept."""

    code_hash: str = pk(max_length=64)
    user_id: UUID = foreign_key(User, on_delete=OnDelete.CASCADE)


@db.table("api_tokens")
@db.indexed("user_id")
@db.indexed("team_id")
class ApiToken(Model):
    """A token for scripts and CI, for one team; only its SHA-256 is kept."""

    team: ClassVar[Related[Team]]
    user: ClassVar[Related[User]]

    id: UUID = pk(default_factory=uuid4)
    user_id: UUID = foreign_key(User, on_delete=OnDelete.CASCADE)
    team_id: UUID = foreign_key(Team, on_delete=OnDelete.CASCADE)
    name: str = field(max_length=100)
    token_hash: str = field(max_length=64, unique=True)
    # Its last characters, to tell one token from another.
    hint: str = field(max_length=4)
    # services.permissions.TokenPermission values, separated by spaces.
    permissions: str = field(max_length=200)
    created_at: datetime = field(default_factory=utc_now)
    expires_at: datetime
    last_used_at: datetime | None = None


@db.table("notification_preferences")
class NotificationPreference(Model):
    """A user's alert settings; users without a row get the defaults.

    The webhook URLs and the bot token are Fernet ciphertexts (``utils.crypto``):
    Hinoki has no column type that transforms values, so ``operations`` encrypts
    on write and decrypts on read.
    """

    # 2.x keyed this table by user_id alone; Hinoki models need their own key.
    id: UUID = pk(default_factory=uuid4)
    user_id: UUID = foreign_key(User, on_delete=OnDelete.CASCADE, unique=True)
    min_severity: str = field(max_length=10, default="HIGH")
    always_kev: bool = True
    escalations: bool = True
    slack_webhook_url: str | None = None
    teams_webhook_url: str | None = None
    discord_webhook_url: str | None = None
    telegram_bot_token: str | None = None
    telegram_chat_id: str | None = field(max_length=64, default=None)
    updated_at: datetime | None = field(default_factory=utc_now)


@db.table("team_notifications")
class TeamNotification(Model):
    """The chat channels of a shared team; without a row it has none.

    Members also get the team's alerts by their own ``NotificationPreference``.
    Secrets are encrypted as there.
    """

    id: UUID = pk(default_factory=uuid4)
    team_id: UUID = foreign_key(Team, on_delete=OnDelete.CASCADE, unique=True)
    min_severity: str = field(max_length=10, default="HIGH")
    always_kev: bool = True
    escalations: bool = True
    slack_webhook_url: str | None = None
    teams_webhook_url: str | None = None
    discord_webhook_url: str | None = None
    telegram_bot_token: str | None = None
    telegram_chat_id: str | None = field(max_length=64, default=None)
    updated_at: datetime | None = field(default_factory=utc_now)
