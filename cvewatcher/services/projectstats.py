"""How a project is doing: what is open in it, and how long it takes to resolve.

A vulnerability affects a project while the project uses the package and the
package has it. It ends when the project drops the package, usually for a newer
version, or when a scan of the same package no longer finds it.
"""

from collections import defaultdict
from collections.abc import Collection, Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from statistics import median
from typing import Any
from uuid import UUID

from cvewatcher.apps.inventory.models import AssetCve, ProjectAsset, ProjectPastAsset
from cvewatcher.schemas import FindingStatus
from cvewatcher.services.findingsquery import exposure_by_asset
from cvewatcher.services.severity import band_of_rank

RESOLUTION_DAYS = 365
_BATCH = 500


@dataclass
class Exposure:
    """The active findings of a project."""

    vulnerabilities: int = 0
    kev: int = 0
    by_severity: dict[str, int] = field(default_factory=dict)

    def add(self, asset: dict[str, Any]) -> None:
        self.vulnerabilities += asset["total"]
        self.kev += asset["kev"]
        for band, count in asset["by_severity"].items():
            self.by_severity[band] = self.by_severity.get(band, 0) + count


@dataclass(frozen=True)
class Resolved:
    severity: str
    days: float
    # The project dropped the package; else a scan no longer found it there.
    package_dropped: bool


async def exposure(team_id: UUID) -> dict[UUID, Exposure]:
    """The team's projects with something active, by id."""
    assets = await exposure_by_asset(team_id)
    found: dict[UUID, Exposure] = defaultdict(Exposure)
    for link in await ProjectAsset.filter(project__team_id=team_id):
        if link.asset_id in assets:
            found[link.project_id].add(assets[link.asset_id])
    return found


async def resolved(project_id: UUID, days: int = RESOLUTION_DAYS) -> list[Resolved]:
    """What stopped affecting the project in the last ``days`` days.

    False positives never affected it.
    """
    periods: dict[UUID, list[tuple[datetime | None, datetime | None]]] = defaultdict(
        list
    )
    for link in await ProjectAsset.filter(project_id=project_id):
        periods[link.asset_id].append((link.added_at, None))
    for past in await ProjectPastAsset.filter(project_id=project_id):
        periods[past.asset_id].append((past.added_at, past.removed_at))
    since = datetime.now(UTC) - timedelta(days=days)
    result = []
    for batch in _batches(periods):
        findings = await (
            AssetCve.filter(asset_id__in=batch)
            .exclude(status=FindingStatus.FALSE_POSITIVE.value)
            .select_related("cve")
        )
        for finding in findings:
            severity = band_of_rank(finding.cve.severity_rank)
            for added, removed in periods[finding.asset_id]:
                ended = _ended(finding, added, removed)
                if ended is None or ended[1] < since:
                    continue
                start, end = ended
                result.append(
                    Resolved(
                        severity=severity,
                        days=(end - start) / timedelta(days=1),
                        package_dropped=end == removed,
                    )
                )
    return result


def _ended(
    finding: AssetCve, added: datetime | None, removed: datetime | None
) -> tuple[datetime, datetime] | None:
    """From when to when it affected the project; None if it still does, or never did."""
    ends = [end for end in (finding.resolved_at, removed) if end is not None]
    starts = [start for start in (finding.first_seen, added) if start is not None]
    if not ends or not starts:
        return None
    start, end = max(starts), min(ends)
    return (start, end) if start <= end else None


def median_days(resolved: Iterable[Resolved]) -> float | None:
    days = [entry.days for entry in resolved]
    return round(median(days), 1) if days else None


def _batches(ids: Collection[UUID]) -> Iterable[list[UUID]]:
    wanted = list(ids)
    return [wanted[i : i + _BATCH] for i in range(0, len(wanted), _BATCH)]
