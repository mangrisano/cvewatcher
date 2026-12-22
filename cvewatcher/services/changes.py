"""What changed lately in an account's assets and findings, from the audit log.

A scan writes one event per finding, thousands at once: they are counted in the
database, and each day keeps a few lines whatever happened in it.
"""

from dataclasses import dataclass, field
from datetime import UTC, date, datetime, time, timedelta
from typing import Any
from uuid import UUID
from zoneinfo import ZoneInfo

from hinoki.orm import Count, Max, QuerySet

from cvewatcher.apps.audit.models import AuditEvent
from cvewatcher.apps.inventory.models import Asset
from cvewatcher.services.audit import Action

# Up to this many lines of one kind in a day; more become a single line.
_LINES = 3

# One line per asset.
_PER_ASSET = (
    Action.FINDING_DETECTED,
    Action.FINDING_REOPENED,
    Action.FINDING_RESOLVED,
    Action.ASSET_CREATED,
    Action.ASSET_UPDATED,
    Action.ASSET_DELETED,
)
# One line per event: which CVE, and what was decided, matter.
_PER_EVENT = (Action.FINDING_ESCALATED, Action.FINDING_STATUS_CHANGED)


@dataclass
class Change:
    action: str
    at: datetime
    # Events counted in this line, and the assets they are about.
    count: int
    assets: int
    # Set when the line is about one asset, or one CVE. The id only while the
    # asset exists.
    asset_id: UUID | None = None
    asset_name: str | None = None
    cve_id: str | None = None
    # Of the findings detected, those rated critical.
    critical: int = 0
    details: Any = None


@dataclass
class Day:
    date: date
    changes: list[Change] = field(default_factory=list)


async def recent_changes(user_email: str, *, days: int, tz: ZoneInfo) -> list[Day]:
    """The last ``days`` days in ``tz``, newest first, without the empty ones."""
    today = datetime.now(tz).date()
    found = []
    for back in range(days):
        day = Day(today - timedelta(days=back))
        day.changes = await _changes_of(user_email, day.date, tz)
        if day.changes:
            found.append(day)
    await _forget_deleted_assets([c for day in found for c in day.changes])
    return found


def _midnight(day: date, tz: ZoneInfo) -> datetime:
    return datetime.combine(day, time.min, tz).astimezone(UTC)


async def _changes_of(user_email: str, day: date, tz: ZoneInfo) -> list[Change]:
    events = AuditEvent.filter(
        user_email=user_email,
        occurred_at__gte=_midnight(day, tz),
        occurred_at__lt=_midnight(day + timedelta(days=1), tz),
    )
    rows = (
        await events.filter(action__in=[a.value for a in (*_PER_ASSET, *_PER_EVENT)])
        .group_by("action", "asset_id", "asset_name")
        .aaggregate(n=Count(), at=Max("occurred_at"))
    )
    by_action: dict[str, list[Change]] = {}
    for row in rows:
        change = Change(
            action=row["action"],
            at=row["at"],
            count=int(row["n"]),
            assets=1,
            asset_id=row["asset_id"],
            asset_name=row["asset_name"],
        )
        by_action.setdefault(change.action, []).append(change)

    if detected := by_action.get(Action.FINDING_DETECTED.value):
        await _count_critical(events, detected)

    changes: list[Change] = []
    for action, lines in by_action.items():
        if action in _PER_EVENT and sum(line.count for line in lines) <= _LINES:
            changes += await _single_events(events, action)
        elif action in _PER_ASSET and len(lines) <= _LINES:
            changes += lines
        else:
            changes.append(_merged(action, lines))
    return sorted(changes, key=lambda change: change.at, reverse=True)


async def _count_critical(events: QuerySet[AuditEvent], lines: list[Change]) -> None:
    rows = (
        await events.filter(
            action=Action.FINDING_DETECTED.value, details={"severity": "CRITICAL"}
        )
        .group_by("asset_id", "asset_name")
        .aaggregate(n=Count())
    )
    critical = {(row["asset_id"], row["asset_name"]): int(row["n"]) for row in rows}
    for line in lines:
        line.critical = critical.get((line.asset_id, line.asset_name), 0)


async def _single_events(events: QuerySet[AuditEvent], action: str) -> list[Change]:
    return [
        Change(
            action=action,
            at=event.occurred_at,
            count=1,
            assets=1,
            asset_id=event.asset_id,
            asset_name=event.asset_name,
            cve_id=event.cve_id,
            details=event.details,
        )
        for event in await events.filter(action=action)
    ]


def _merged(action: str, lines: list[Change]) -> Change:
    assets = {line.asset_id for line in lines}
    one = lines[0] if len(assets) == 1 else None
    return Change(
        action=action,
        at=max(line.at for line in lines),
        count=sum(line.count for line in lines),
        assets=len(assets),
        asset_id=one.asset_id if one else None,
        asset_name=one.asset_name if one else None,
        critical=sum(line.critical for line in lines),
    )


async def _forget_deleted_assets(changes: list[Change]) -> None:
    """Events outlive their asset: leave no id to follow to a missing one."""
    wanted = {c.asset_id for c in changes if c.asset_id is not None}
    if not wanted:
        return
    existing = {asset.id for asset in await Asset.filter(id__in=list(wanted))}
    for change in changes:
        if change.asset_id not in existing:
            change.asset_id = None
