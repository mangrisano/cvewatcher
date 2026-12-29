"""Request and response shapes shared by the API, the services and the tests.

Request schemas derive from the FastAPI porting profile's ``Schema``: like the
pydantic models of 2.x they ignore unknown keys and read loose scalars, so
existing clients keep working. Responses are plain Hinoki schemas.
"""

import re
from collections.abc import Mapping
from datetime import date, datetime
from enum import StrEnum
from typing import Annotated, Any
from uuid import UUID

from hinoki import UNSET, Field, Schema, Unset
from hinoki.porting import fastapi
from hinoki.schema import Invalid, JsonValue, field_check, field_normalize, object_check

from cvewatcher.services.notifications import (
    check_telegram_chat_id,
    check_telegram_token,
    check_webhook_url,
)
from cvewatcher.services.osv import normalize_ecosystem
from cvewatcher.services.permissions import Role, TokenPermission

# Debian's rules accept "6.12..110-1" and order it above every 6.12.x, so a
# typo silently hides every fixed CVE; no real version looks like this.
_MALFORMED_VERSION = re.compile(r"\s|\.\.|\.-|-\.|--|^[.-]|[.-]$")

# Lengths of the database columns.
Name = Annotated[str, Field(max_length=100)]
Version = Annotated[str, Field(max_length=50)]
Cpe = Annotated[str, Field(max_length=255)]
Ecosystem = Annotated[str, Field(max_length=50)]
Description = Annotated[str, Field(max_length=10_000)]
Password = Annotated[str, Field(max_length=1024)]
SecondFactor = Annotated[str, Field(max_length=40)]
EmailAddress = Annotated[str, Field(format="email", max_length=100)]
InvitationToken = Annotated[str, Field(min_length=1, max_length=100)]
# It goes in emails: one line, and not blank.
TeamName = Annotated[
    str,
    Field(
        max_length=100,
        pattern=r"[^\x00-\x1f\x7f]*[^\s\x00-\x1f\x7f][^\x00-\x1f\x7f]*",
    ),
]
ProjectName = Annotated[
    str,
    Field(
        max_length=100,
        pattern=r"[^\x00-\x1f\x7f]*[^\s\x00-\x1f\x7f][^\x00-\x1f\x7f]*",
    ),
]


def check_version(value: str | None | Unset) -> None:
    if not isinstance(value, str) or not value:
        return
    problem = _MALFORMED_VERSION.search(value)
    if problem:
        found = repr(problem.group()) if problem.group().strip() else "a space"
        raise Invalid("value_error", f"Version '{value}' looks malformed ({found})")


def canonical_ecosystem(value: str) -> str:
    """OSV.dev's spelling of an ecosystem; unknown ones are left for the check."""
    if not value.strip():
        return ""
    try:
        return normalize_ecosystem(value)
    except ValueError:
        return value


def check_ecosystem(value: str | None | Unset) -> None:
    # A misspelt ecosystem makes OSV.dev reject every query for the asset.
    if not isinstance(value, str) or not value:
        return
    try:
        normalize_ecosystem(value)
    except ValueError as e:
        raise Invalid("value_error", str(e)) from None


def check_password_strength(password: str) -> None:
    if len(password) < 8:
        raise Invalid("value_error", "Password must be at least 8 characters long")
    if not re.search(r"[a-z]", password):
        raise Invalid("value_error", "Password must contain a lowercase letter")
    if not re.search(r"[A-Z]", password):
        raise Invalid("value_error", "Password must contain an uppercase letter")
    if not re.search(r"\d", password):
        raise Invalid("value_error", "Password must contain a digit")


class Message(Schema):
    message: str


class HealthResponse(Schema):
    status: str
    version: str


# --- accounts -------------------------------------------------------------------


class UserRegistrationRequest(fastapi.Schema):
    username: Annotated[str, Field(min_length=1, max_length=50)]
    email: EmailAddress
    password: Password
    # Of an emailed invitation: it signs up and joins the team in one step.
    invitation: InvitationToken | None = None

    @field_check("password")
    def strong_password(self, value: str) -> None:
        check_password_strength(value)


class UserLoginRequest(fastapi.Schema):
    # No password rules here: a password that breaks them is just a wrong one
    # (401, counted by the rate limiter), and rules would reveal the policy.
    email: EmailAddress
    password: Password
    # From the authenticator app, or a recovery code; asked for with a 428.
    second_factor: SecondFactor | None = None


class RefreshTokenRequest(fastapi.Schema):
    refresh_token: Annotated[str, Field(max_length=4096)]


class PasswordChangeRequest(fastapi.Schema):
    current_password: Password
    new_password: Password

    @field_check("new_password")
    def strong_password(self, value: str) -> None:
        check_password_strength(value)


class ForgotPasswordRequest(fastapi.Schema):
    email: EmailAddress


class DeleteAccountRequest(fastapi.Schema):
    # Accounts with a password confirm with it; single sign-on ones retype
    # their email address instead.
    password: Password | None = None
    confirm_email: Annotated[str, Field(max_length=254)] | None = None


class OidcExchangeRequest(fastapi.Schema):
    code: Annotated[str, Field(max_length=2048)]
    # As for a sign-in with the password.
    second_factor: SecondFactor | None = None


class VerifyEmailRequest(fastapi.Schema):
    token: Annotated[str, Field(max_length=256)]


class PasswordResetRequest(fastapi.Schema):
    token: Annotated[str, Field(max_length=256)]
    new_password: Password

    @field_check("new_password")
    def strong_password(self, value: str) -> None:
        check_password_strength(value)


class RegistrationResponse(Schema):
    message: str
    email: str
    verification_required: bool


class UserSummary(Schema):
    id: UUID
    username: str
    email: str


class TokenPair(Schema):
    access_token: str
    refresh_token: str
    token_type: str
    expires_in: int


class LoginResponse(Schema):
    # 2.x key order: message first, user last.
    message: str
    access_token: str
    refresh_token: str
    token_type: str
    expires_in: int
    user: UserSummary


class PasswordChanged(Schema):
    message: str
    access_token: str
    refresh_token: str
    token_type: str
    expires_in: int


class OidcProviderInfo(Schema):
    id: str
    name: str
    icon: str | None = None


class RegistrationStatus(Schema):
    open: bool
    # Someone the server's settings name can still sign up, even if not ``open``.
    admin_sign_up: bool
    password_reset: bool
    # One entry per single sign-on provider, in button order.
    oidc: list[OidcProviderInfo]


class UserProfile(Schema):
    id: UUID
    username: str
    email: str
    created_at: datetime | None
    has_password: bool
    sso: bool
    # Of the instance, not of a team.
    admin: bool
    # The server's settings name this address: a code emailed there confirms it.
    may_become_admin: bool
    # An instance admin has no rights as such until this is on.
    two_factor: bool
    # The server refuses nearly everything else until it is.
    two_factor_required: bool


class TwoFactorStatus(Schema):
    enabled: bool
    recovery_codes_left: int


class TwoFactorSetupRequest(fastapi.Schema):
    # Only accounts that use single sign-on alone have none.
    password: Password | None = None
    # Of the app being replaced, if there is one.
    code: SecondFactor | None = None


class TwoFactorSetup(Schema):
    secret: str
    qr: str


class TwoFactorConfirm(fastapi.Schema):
    code: SecondFactor


class TwoFactorProof(fastapi.Schema):
    password: Password | None = None
    code: SecondFactor


class RecoveryCodes(Schema):
    # Shown this once.
    recovery_codes: list[str]


class TwoFactorEnabled(Schema):
    recovery_codes: list[str]
    access_token: str
    refresh_token: str
    token_type: str
    expires_in: int


class LastTeam(fastapi.Schema):
    team_id: UUID


class AdminInfo(Schema):
    id: UUID
    username: str
    email: str


class AdminList(Schema):
    admins: list[AdminInfo]


class ServiceStatus(Schema):
    name: str
    # ok, problem, off or unknown (nothing seen of it yet).
    state: str
    detail: str
    last_ok_at: datetime | None = None


class ServiceStatusList(Schema):
    services: list[ServiceStatus]


class AdminConfirmation(fastapi.Schema):
    # Emailed to become an admin, of the authenticator app to change the others;
    # and the caller's password if they have one.
    code: Annotated[str, Field(min_length=1, max_length=40)]
    password: Password | None = None


class TwoFactorReset(AdminConfirmation):
    email: EmailAddress


class AdminGrant(AdminConfirmation):
    email: Annotated[str, Field(max_length=100)]


class TeamCreate(fastapi.Schema):
    name: TeamName


class TeamInfo(Schema):
    id: UUID
    name: str
    personal: bool
    # The caller's role, and what it allows.
    role: Role
    permissions: list[str]


class TeamList(Schema):
    teams: list[TeamInfo]
    # The one the dashboard showed last, if still yours.
    last_team_id: UUID | None


class TeamMember(Schema):
    user_id: UUID
    username: str
    email: str
    role: Role
    joined_at: datetime


class TeamMembers(Schema):
    members: list[TeamMember]


class RoleUpdate(fastapi.Schema):
    role: Role


class InvitationCreate(fastapi.Schema):
    email: EmailAddress
    role: Role = Role.VIEWER


class InvitationInfo(Schema):
    id: UUID
    email: str
    role: Role
    created_at: datetime
    expires_at: datetime


class InvitationList(Schema):
    invitations: list[InvitationInfo]


class InvitationCreated(Schema):
    info: InvitationInfo
    # Only when it could not be emailed: hand it over yourself.
    link: str | None


class InvitationAccept(fastapi.Schema):
    token: InvitationToken


class InvitationPreview(Schema):
    """What the link's page shows before signing in."""

    team_id: UUID
    team_name: str
    email: str
    role: Role
    # Whether a new account may be created with it.
    can_sign_up: bool
    # Null when the link was not emailed: it is not the address's owner asking.
    has_account: bool | None


class ApiTokenCreate(fastapi.Schema):
    name: Annotated[str, Field(min_length=1, max_length=100, pattern=r".*\S.*")]
    permissions: Annotated[list[TokenPermission], Field(min_length=1, max_length=10)]
    # Your personal team if left out.
    team_id: UUID | None = None
    expires_in_days: Annotated[int, Field(ge=1, le=365)] = 90


class ApiTokenInfo(Schema):
    id: UUID
    name: str
    # The token's last characters.
    hint: str
    team_id: UUID
    team_name: str
    permissions: list[TokenPermission]
    created_at: datetime
    expires_at: datetime
    last_used_at: datetime | None


class ApiTokenList(Schema):
    tokens: list[ApiTokenInfo]


class TeamToken(Schema):
    id: UUID
    name: str
    # Its creator.
    user_email: str
    permissions: list[TokenPermission]
    created_at: datetime
    expires_at: datetime
    last_used_at: datetime | None


class TeamTokenList(Schema):
    tokens: list[TeamToken]


class ApiTokenCreated(Schema):
    token: str
    info: ApiTokenInfo


class AlertSeverity(StrEnum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class NotificationSettings(Schema):
    """Alert settings. Webhook URLs are secrets: only their presence."""

    # None for a team's.
    email: str | None
    email_available: bool
    min_severity: AlertSeverity
    always_kev: bool
    escalations: bool
    slack_configured: bool
    teams_configured: bool
    discord_configured: bool
    telegram_configured: bool


WebhookUrl = Annotated[str, Field(max_length=500)] | None | Unset


class NotificationSettingsUpdate(fastapi.Schema):
    """Only the fields sent change; an empty webhook URL removes it.

    Telegram needs both the bot token and the chat id; sending either one empty
    removes Telegram.
    """

    min_severity: AlertSeverity | None | Unset = UNSET
    always_kev: bool | None | Unset = UNSET
    escalations: bool | None | Unset = UNSET
    slack_webhook_url: WebhookUrl = UNSET
    teams_webhook_url: WebhookUrl = UNSET
    discord_webhook_url: WebhookUrl = UNSET
    telegram_bot_token: Annotated[str, Field(max_length=100)] | None | Unset = UNSET
    telegram_chat_id: Annotated[str, Field(max_length=64)] | None | Unset = UNSET

    @object_check
    def webhook_channels(self) -> None:
        for channel in ("slack", "teams", "discord"):
            value = getattr(self, f"{channel}_webhook_url")
            if isinstance(value, str) and value.strip():
                try:
                    check_webhook_url(channel, value)
                except ValueError as e:
                    raise Invalid(
                        "value_error", str(e), path=f"{channel}_webhook_url"
                    ) from None

    @field_check("telegram_bot_token")
    def telegram_token(self, value: str | None | Unset) -> None:
        if isinstance(value, str) and value.strip():
            try:
                check_telegram_token(value)
            except ValueError as e:
                raise Invalid("value_error", str(e)) from None

    @field_check("telegram_chat_id")
    def telegram_chat(self, value: str | None | Unset) -> None:
        if isinstance(value, str) and value.strip():
            try:
                check_telegram_chat_id(value)
            except ValueError as e:
                raise Invalid("value_error", str(e)) from None

    @object_check
    def telegram_pair(self) -> None:
        token, chat = self.telegram_bot_token, self.telegram_chat_id
        token_set = isinstance(token, str) and bool(token.strip())
        chat_set = isinstance(chat, str) and bool(chat.strip())
        if token is UNSET and chat is UNSET:
            return
        if token_set != chat_set:
            raise Invalid(
                "value_error", "Telegram needs both a bot token and a chat id"
            )


class TestResults(Schema):
    results: dict[str, bool]


# --- inventory ------------------------------------------------------------------


class AssetCreate(fastapi.Schema):
    name: Annotated[str, Field(min_length=1, max_length=100)]
    version: Version | None = None
    cpe: Cpe | None = None
    ecosystem: Ecosystem | None = None
    description: Description | None = None

    @field_normalize("version")
    def strip_version(self, value: str) -> str:
        return value.strip()

    @field_check("version")
    def valid_version(self, value: str | None) -> None:
        check_version(value)

    @field_normalize("ecosystem")
    def osv_ecosystem(self, value: str) -> str:
        return canonical_ecosystem(value)

    @field_check("ecosystem")
    def known_ecosystem(self, value: str | None) -> None:
        check_ecosystem(value)


class AssetUpdate(fastapi.Schema):
    """Partial update: only the fields sent change; null clears an optional one."""

    name: Name | Unset = UNSET
    version: Version | None | Unset = UNSET
    cpe: Cpe | None | Unset = UNSET
    ecosystem: Ecosystem | None | Unset = UNSET
    description: Description | None | Unset = UNSET

    @field_check("name")
    def name_not_blank(self, value: str | Unset) -> None:
        if isinstance(value, str) and not value.strip():
            raise Invalid("value_error", "name cannot be empty")

    @field_normalize("version")
    def strip_version(self, value: str) -> str:
        return value.strip()

    @field_check("version")
    def valid_version(self, value: str | None | Unset) -> None:
        check_version(value)

    @field_normalize("ecosystem")
    def osv_ecosystem(self, value: str) -> str:
        return canonical_ecosystem(value)

    @field_check("ecosystem")
    def known_ecosystem(self, value: str | None | Unset) -> None:
        check_ecosystem(value)


class AssetResponse(Schema):
    id: UUID
    name: str
    version: str | None = None
    cpe: str | None = None
    ecosystem: str | None = None
    user_email: str
    description: str | None = None
    created_at: datetime | None
    # None until its first scan ends, or the first after it was re-identified.
    last_scanned_at: datetime | None = None
    # When it stopped being tracked: no project uses it any more.
    archived_at: datetime | None = None


class ProjectRef(Schema):
    id: UUID
    name: str


class AssetListItem(AssetResponse):
    projects: list[ProjectRef]


class ProjectWrite(fastapi.Schema):
    name: ProjectName

    @field_normalize("name")
    def strip_name(self, value: str) -> str:
        return value.strip()


class ProjectInfo(Schema):
    id: UUID
    name: str
    assets: int
    created_at: datetime
    last_import_at: datetime | None = None


class ProjectSummary(ProjectInfo):
    """With its active findings (suppressed ones left out)."""

    vulnerabilities: int
    kev: int
    by_severity: dict[str, int]


class ProjectList(Schema):
    projects: list[ProjectSummary]


class ResolutionTime(Schema):
    count: int
    median_days: Annotated[
        float | None, Field(description="Half were resolved within this many days")
    ]


class ProjectResolutions(Schema):
    """What stopped affecting the project in the last ``days`` days, false
    positives left out. ``package_dropped``: it no longer uses that version of the
    package. ``not_found``: a scan of the same one no longer found it."""

    days: int
    total: ResolutionTime
    package_dropped: ResolutionTime
    not_found: ResolutionTime
    by_severity: dict[str, ResolutionTime]


class ProjectDetail(ProjectSummary):
    resolutions: ProjectResolutions


class ProjectDeleted(Schema):
    archived: Annotated[int, Field(description="Assets that only it used")]


class AssetExposure(Schema):
    """An asset's active findings (suppressed ones left out)."""

    asset_id: UUID
    total: int
    kev: int
    worst: Annotated[str, Field(description="Worst severity band, UNKNOWN if none")]


class AssetExposureResponse(Schema):
    """Only the assets with at least one active finding."""

    assets: list[AssetExposure]


class SbomImportResponse(Schema):
    """``project`` is the name in the SBOM; ``imported_into`` the project updated,
    if one was asked for, and ``removed`` what it no longer uses. ``archived``
    are the removed ones that no other project uses."""

    project: str | None = None
    imported_into: ProjectInfo | None = None
    created: int
    restored: list[str]
    removed: list[str]
    archived: list[str]
    skipped_existing: list[str]
    skipped_invalid: list[str]
    unsupported: list[str]


class SbomVulnerability(Schema):
    """A vulnerability of one package; ``blocking`` if it fails the check."""

    package: str
    version: str
    ecosystem: str
    cve_id: str
    severity: str
    score: float | None = None
    summary: str | None = None
    fixed_versions: list[str]
    cve_url: str
    blocking: bool


class SbomCheckResponse(Schema):
    """``dismissed`` counts the vulnerabilities left out because of your triage;
    ``unversioned`` and ``unsupported`` list what could not be checked."""

    passed: bool
    fail_on: str
    project: str | None = None
    checked: int
    by_severity: dict[str, int]
    dismissed: int
    vulnerabilities: list[SbomVulnerability]
    unversioned: list[str]
    unsupported: list[str]


class VulnerabilityResponse(Schema):
    """A single CVE finding. The asset_* fields are set when a finding is returned
    outside a per-asset envelope (e.g. by ``GET /cves/vulnerabilities``)."""

    cve_id: str
    asset_id: UUID | None = None
    asset_name: str | None = None
    asset_version: str | None = None
    asset_ecosystem: str | None = None
    severity: str | None = None
    score: float | None = None
    summary: str | None = None
    publish_date: str | None = None
    modified_date: str | None = None
    cve_url: str | None = None
    relevance_reason: str | None = None
    # Versions that fix it, nearest upgrade first; empty when none is known.
    fixed_versions: list[str] = Field(default_factory=list)
    kev: bool = False
    epss: float | None = None
    status: str = "open"
    notes: str | None = None
    # The projects that use the asset.
    projects: list[ProjectRef] = Field(default_factory=list)


def finding_view(finding: Mapping[str, Any]) -> VulnerabilityResponse:
    """The answer for one finding of ``findingsquery.query_findings``."""
    projects = [ProjectRef(**project) for project in finding["projects"]]
    return VulnerabilityResponse(**{**finding, "projects": projects})


class AssetVulnerabilitiesResponse(Schema):
    asset: AssetResponse
    vulnerabilities: list[VulnerabilityResponse]
    total_vulnerabilities: int
    days_searched: int


class FindingStatus(StrEnum):
    OPEN = "open"
    ACKNOWLEDGED = "acknowledged"
    FIXED = "fixed"
    FALSE_POSITIVE = "false_positive"
    ACCEPTED_RISK = "accepted_risk"


# Statuses that take a finding out of the "active" set (hidden from the global
# view, counts, metrics and exports unless explicitly requested).
SUPPRESSED_STATUSES = frozenset(
    {
        FindingStatus.FIXED.value,
        FindingStatus.FALSE_POSITIVE.value,
        FindingStatus.ACCEPTED_RISK.value,
    }
)


class FindingsSummary(Schema):
    """Counts cover every active finding; ``findings`` is one page of those
    matching the filters, ``matched`` how many match in total."""

    total: int
    kev: int
    by_severity: dict[str, int]
    by_status: dict[str, int]
    matched: int
    limit: int
    offset: int
    last_scan: datetime | None = None
    unscanned_assets: int = 0
    total_assets: int = 0
    findings: list[VulnerabilityResponse]


class FindingStatusUpdate(fastapi.Schema):
    """Notes left out keep the ones stored; null clears them."""

    status: FindingStatus
    notes: Annotated[str, Field(max_length=10_000)] | None | Unset = UNSET


class FindingStatusResponse(Schema):
    asset_id: UUID
    cve_id: str
    status: FindingStatus
    notes: str | None = None
    updated_at: datetime | None = None


# CVE ids plus OSV ids (GHSA-…, PYSEC-…, GO-…, RUSTSEC-…); 64 = cves.id column size.
FINDING_ID_PATTERN = r"^[A-Z][A-Z0-9]{1,15}-[A-Za-z0-9-]+$"
FINDING_ID_MAX_LENGTH = 64
# The largest page of GET /findings.
MAX_BULK_FINDINGS = 500


class FindingRef(fastapi.Schema):
    asset_id: UUID
    cve_id: Annotated[
        str, Field(max_length=FINDING_ID_MAX_LENGTH, pattern=FINDING_ID_PATTERN)
    ]


class FindingStatusBulkUpdate(fastapi.Schema):
    """One status for many findings; their notes are kept."""

    status: FindingStatus
    findings: Annotated[
        list[FindingRef], Field(min_length=1, max_length=MAX_BULK_FINDINGS)
    ]


class FindingStatusBulkResponse(Schema):
    updated: list[FindingStatusResponse]


class CVEResponse(Schema):
    cve_id: str
    summary: str | None
    severity: str | None
    score: float | None
    publish_date: str | None
    modified_date: str | None
    affected_products: list[Any] | None


def finding(values: dict[str, Any]) -> VulnerabilityResponse:
    return VulnerabilityResponse(**values)


# --- audit ----------------------------------------------------------------------


class AuditEventResponse(Schema):
    id: UUID
    occurred_at: datetime
    user_email: str
    # user, system (a scan) or anonymous (a failed sign-in, a reset request).
    actor: str
    action: str
    asset_id: UUID | None = None
    asset_name: str | None = None
    cve_id: str | None = None
    ip: str | None = None
    details: JsonValue | None = None


class AuditLog(Schema):
    total: int
    limit: int
    offset: int
    events: list[AuditEventResponse]


class ChangeResponse(Schema):
    """One line of what changed: one asset, one CVE, or several counted together."""

    action: str
    at: datetime
    count: int
    assets: int
    asset_id: UUID | None = None
    asset_name: str | None = None
    cve_id: str | None = None
    critical: int = 0
    asset_deleted: bool = False
    details: JsonValue | None = None
    # Who did it, by email; null for a scan, or for several people.
    by: str | None = None


class ChangesDay(Schema):
    date: date
    changes: list[ChangeResponse]


class RecentChanges(Schema):
    days: list[ChangesDay]
    # The ``before`` of the next, older page; null when there is nothing older.
    older: date | None


class FindingHistory(Schema):
    first_seen: datetime | None
    resolved_at: datetime | None
    events: list[AuditEventResponse]
