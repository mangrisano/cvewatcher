"""Writing, reading and purging the audit log.

``record`` runs in the caller's transaction, so an event is stored if and only
if the change it describes is.
"""

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Any
from uuid import UUID

from hinoki.orm import Q, QuerySet

from cvewatcher.apps.audit.models import AuditEvent
from cvewatcher.apps.inventory.models import Asset

# Stands for the email of a deleted account in the history of shared teams.
DELETED_ACCOUNT = "deleted account"

# Rows per INSERT: SQLite and PostgreSQL bound a statement's parameters.
_BATCH = 500


class Actor(StrEnum):
    USER = "user"
    SYSTEM = "system"
    ANONYMOUS = "anonymous"


class Action(StrEnum):
    ACCOUNT_CREATED = "account.created"
    EMAIL_VERIFIED = "account.email_verified"
    SSO_LINKED = "account.sso_linked"
    ADMIN_GRANTED = "account.admin_granted"
    ADMIN_REVOKED = "account.admin_revoked"
    LOGIN = "auth.login"
    LOGIN_FAILED = "auth.login_failed"
    LOGOUT = "auth.logout"
    PASSWORD_CHANGED = "auth.password_changed"
    PASSWORD_RESET_REQUESTED = "auth.password_reset_requested"
    PASSWORD_RESET = "auth.password_reset"
    TWO_FACTOR_ENABLED = "auth.two_factor_enabled"
    TWO_FACTOR_DISABLED = "auth.two_factor_disabled"
    TWO_FACTOR_RESET = "auth.two_factor_reset"
    RECOVERY_CODES_REPLACED = "auth.recovery_codes_replaced"
    TOKEN_CREATED = "auth.token_created"
    TOKEN_REVOKED = "auth.token_revoked"
    NOTIFICATIONS_CHANGED = "settings.notifications_changed"
    TEAM_CREATED = "team.created"
    TEAM_RENAMED = "team.renamed"
    TEAM_DELETED = "team.deleted"
    MEMBER_INVITED = "team.member_invited"
    INVITATION_REVOKED = "team.invitation_revoked"
    MEMBER_JOINED = "team.member_joined"
    MEMBER_ROLE_CHANGED = "team.member_role_changed"
    MEMBER_REMOVED = "team.member_removed"
    MEMBER_LEFT = "team.member_left"
    TEAM_NOTIFICATIONS_CHANGED = "team.notifications_changed"
    TEAM_TOKEN_REVOKED = "team.token_revoked"
    ASSET_CREATED = "asset.created"
    ASSET_UPDATED = "asset.updated"
    ASSET_DELETED = "asset.deleted"
    ASSET_ARCHIVED = "asset.archived"
    ASSET_RESTORED = "asset.restored"
    PROJECT_CREATED = "project.created"
    PROJECT_RENAMED = "project.renamed"
    PROJECT_IMPORTED = "project.imported"
    PROJECT_DELETED = "project.deleted"
    FINDING_DETECTED = "finding.detected"
    FINDING_RESOLVED = "finding.resolved"
    FINDING_REOPENED = "finding.reopened"
    FINDING_ESCALATED = "finding.escalated"
    FINDING_STATUS_CHANGED = "finding.status_changed"
    FINDING_NOTES_CHANGED = "finding.notes_changed"


class Category(StrEnum):
    """Several actions at once, for the log's filter."""

    ACCOUNT = "account"
    SETTINGS = "settings"
    TEAM = "team"
    ASSET = "asset"
    FINDING = "finding"

    @property
    def actions(self) -> list[str]:
        prefixes = {self.value}
        if self is Category.ACCOUNT:
            prefixes.add("auth")
        elif self is Category.ASSET:
            prefixes.add("project")
        return [a.value for a in Action if a.value.split(".")[0] in prefixes]


def _event(
    action: Action,
    user_email: str,
    *,
    actor: Actor = Actor.USER,
    team_id: UUID | None = None,
    asset: Asset | None = None,
    cve_id: str | None = None,
    ip: str | None = None,
    details: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    name = None
    if asset is not None:
        name = f"{asset.name} {asset.version}" if asset.version else asset.name
    return {
        "occurred_at": datetime.now(UTC),
        "user_email": user_email,
        "team_id": asset.team_id if asset is not None else team_id,
        "actor": actor.value,
        "action": action.value,
        "asset_id": asset.id if asset is not None else None,
        "asset_name": name,
        "cve_id": cve_id,
        "ip": ip,
        "details": dict(details) if details else None,
    }


async def record(
    action: Action,
    user_email: str,
    *,
    actor: Actor = Actor.USER,
    team_id: UUID | None = None,
    ip: str | None = None,
    details: Mapping[str, Any] | None = None,
) -> None:
    """Record something about the account itself, or done by it in a team.

    A team's events are read by all its members: leave ``ip`` out of them.
    """
    event = _event(
        action, user_email, actor=actor, team_id=team_id, ip=ip, details=details
    )
    await AuditEvent.acreate(**event)


async def record_asset(
    action: Action,
    asset: Asset,
    *,
    by: str,
    details: Mapping[str, Any] | None = None,
) -> None:
    await record_assets(action, [asset], by=by, details=details)


async def record_assets(
    action: Action,
    assets: Iterable[Asset],
    *,
    by: str,
    details: Mapping[str, Any] | None = None,
) -> None:
    """One event per asset; ``by`` is the email of who did it."""
    await _store([_event(action, by, asset=a, details=details) for a in assets])


async def record_findings(
    asset: Asset,
    changes: Iterable[tuple[Action, str, Mapping[str, Any] | None]],
    *,
    by: str | None,
) -> None:
    """One event per ``(action, CVE id, details)`` on the asset's findings.

    ``by`` is the email of who did it, None for a scan.
    """
    await _store(
        [
            _event(
                action,
                asset.user_email if by is None else by,
                actor=Actor.SYSTEM if by is None else Actor.USER,
                asset=asset,
                cve_id=cve_id,
                details=details,
            )
            for action, cve_id, details in changes
        ]
    )


async def _store(events: list[dict[str, Any]]) -> None:
    for start in range(0, len(events), _BATCH):
        await AuditEvent.abulk_create(events[start : start + _BATCH], returning=False)


@dataclass(frozen=True)
class Viewer:
    """Sees the events of one team, and those about their own account."""

    email: str
    team_id: UUID


@dataclass(frozen=True)
class AuditFilters:
    visible_to: Viewer
    user_email: str | None = None
    team_id: UUID | None = None
    action: str | None = None
    category: Category | None = None
    asset_id: UUID | None = None
    cve_id: str | None = None
    since: datetime | None = None
    until: datetime | None = None


async def query_events(
    filters: AuditFilters, *, limit: int, offset: int = 0
) -> tuple[int, list[AuditEvent]]:
    """How many events match, and one page of them, newest first."""
    viewer = filters.visible_to
    matching: QuerySet[AuditEvent] = AuditEvent.filter(
        Q(team_id=viewer.team_id) | Q(team_id__isnull=True, user_email=viewer.email)
    )
    if filters.user_email is not None:
        matching = matching.filter(user_email=filters.user_email)
    if filters.team_id is not None:
        matching = matching.filter(team_id=filters.team_id)
    if filters.action is not None:
        matching = matching.filter(action=filters.action)
    if filters.category is not None:
        matching = matching.filter(action__in=filters.category.actions)
    if filters.asset_id is not None:
        matching = matching.filter(asset_id=filters.asset_id)
    if filters.cve_id is not None:
        matching = matching.filter(cve_id=filters.cve_id)
    if filters.since is not None:
        matching = matching.filter(occurred_at__gte=filters.since)
    if filters.until is not None:
        matching = matching.filter(occurred_at__lt=filters.until)
    total = await matching.acount()
    rows = await matching.order_by("-occurred_at", "id").limit(limit).offset(offset)
    return total, list(rows)


async def delete_account_events(user_email: str, personal_team: UUID) -> None:
    """Delete an account's events; those in shared teams only lose its email."""
    await AuditEvent.filter(team_id=personal_team).adelete()
    own = AuditEvent.filter(user_email=user_email)
    await own.filter(team_id__isnull=True).adelete()
    await own.aupdate({"user_email": DELETED_ACCOUNT})


async def purge(retention_days: int) -> int:
    """Delete the events older than the retention; how many there were."""
    cutoff = datetime.now(UTC) - timedelta(days=retention_days)
    return await AuditEvent.filter(occurred_at__lt=cutoff).adelete()
