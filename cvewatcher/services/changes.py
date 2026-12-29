"""What changed lately in a team's assets and findings, from the audit log.

A scan writes one event per finding, thousands at once: they are counted in the
database, and each day keeps a few lines whatever happened in it.
"""

from dataclasses import dataclass, field
from datetime import UTC, date, datetime, time, timedelta
from enum import StrEnum
from typing import Any
from uuid import UUID
from zoneinfo import ZoneInfo

from hinoki.orm import Count, Max, Min, QuerySet

from cvewatcher.apps.audit.models import AuditEvent
from cvewatcher.apps.inventory.models import Asset
from cvewatcher.services.audit import Action, Actor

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
    Action.ASSET_ARCHIVED,
    Action.ASSET_RESTORED,
)
# One line per event: which CVE, and what was decided, matter.
_PER_EVENT = (
    Action.FINDING_ESCALATED,
    Action.FINDING_STATUS_CHANGED,
    Action.FINDING_NOTES_CHANGED,
    *(a for a in Action if a.value.startswith(("team.", "project."))),
)


class Kind(StrEnum):
    VULNERABILITIES = "vulnerabilities"
    TRIAGE = "triage"
    ASSETS = "assets"
    TEAM = "team"

    def covers(self, action: Action) -> bool:
        if action in (Action.FINDING_STATUS_CHANGED, Action.FINDING_NOTES_CHANGED):
            return self is Kind.TRIAGE
        if action.value.startswith(("asset.", "project.")):
            return self is Kind.ASSETS
        if action.value.startswith("team."):
            return self is Kind.TEAM
        return self is Kind.VULNERABILITIES


@dataclass
class Change:
    action: str
    at: datetime
    # Events counted in this line, and the assets they are about.
    count: int
    assets: int
    # Set when the line is about one asset, or one CVE. The asset may be gone.
    asset_id: UUID | None = None
    asset_name: str | None = None
    cve_id: str | None = None
    # Of the findings detected, those rated critical.
    critical: int = 0
    asset_deleted: bool = False
    # Who did it, by email; None for a scan, or for several people.
    by: str | None = None
    details: Any = None


@dataclass
class Day:
    date: date
    changes: list[Change] = field(default_factory=list)


async def recent_changes(
    team_id: UUID,
    *,
    days: int,
    tz: ZoneInfo,
    before: date | None = None,
    kind: Kind | None = None,
) -> tuple[list[Day], date | None]:
    """``days`` days in ``tz``, newest first, without the empty ones.

    They end today, or the day before ``before``. The date returned is the
    ``before`` that shows the next older changes, None when there are none.
    """
    actions = [
        action.value
        for action in (*_PER_ASSET, *_PER_EVENT)
        if kind is None or kind.covers(action)
    ]
    events = AuditEvent.filter(team_id=team_id, action__in=actions)
    end = before or datetime.now(tz).date() + timedelta(days=1)
    found = []
    for back in range(1, days + 1):
        day = Day(end - timedelta(days=back))
        day.changes = await _changes_of(events, day.date, tz)
        if day.changes:
            found.append(day)
    await _mark_deleted_assets([c for day in found for c in day.changes])

    start = _midnight(end - timedelta(days=days), tz)
    older = await events.filter(occurred_at__lt=start).order_by("-occurred_at").afirst()
    if older is None:
        return found, None
    return found, older.occurred_at.astimezone(tz).date() + timedelta(days=1)


def _midnight(day: date, tz: ZoneInfo) -> datetime:
    return datetime.combine(day, time.min, tz).astimezone(UTC)


async def _changes_of(
    events: QuerySet[AuditEvent], day: date, tz: ZoneInfo
) -> list[Change]:
    events = events.filter(
        occurred_at__gte=_midnight(day, tz),
        occurred_at__lt=_midnight(day + timedelta(days=1), tz),
    )
    rows = await events.group_by("action", "asset_id", "asset_name").aaggregate(
        n=Count(),
        at=Max("occurred_at"),
        first_by=Min("user_email"),
        last_by=Max("user_email"),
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
        # Findings are resolved by scans too, whose events are nobody's.
        if row["action"].startswith("asset.") and row["first_by"] == row["last_by"]:
            change.by = row["first_by"]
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
            by=event.user_email if event.actor == Actor.USER.value else None,
        )
        for event in await events.filter(action=action)
    ]


def _merged(action: str, lines: list[Change]) -> Change:
    assets = {line.asset_id for line in lines}
    one = lines[0] if len(assets) == 1 else None
    people = {line.by for line in lines}
    return Change(
        action=action,
        at=max(line.at for line in lines),
        count=sum(line.count for line in lines),
        assets=len(assets),
        asset_id=one.asset_id if one else None,
        asset_name=one.asset_name if one else None,
        critical=sum(line.critical for line in lines),
        by=people.pop() if len(people) == 1 else None,
    )


async def _mark_deleted_assets(changes: list[Change]) -> None:
    """Events outlive their asset."""
    wanted = {c.asset_id for c in changes if c.asset_id is not None}
    if not wanted:
        return
    existing = {asset.id for asset in await Asset.filter(id__in=list(wanted))}
    for change in changes:
        change.asset_deleted = (
            change.asset_id is not None and change.asset_id not in existing
        )
