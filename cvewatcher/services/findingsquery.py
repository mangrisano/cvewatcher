"""Read side of findings: the user's current findings, straight from the database.

Scans write ``asset_cves`` and ``cves``; this module pages, filters, sorts and
counts them with the ORM, so reading never waits on NVD or OSV.dev. Sorting
uses the CVE's and the asset's sort keys (``Cve.severity_rank``,
``Asset.sort_name``…): they hold no NULL, so every database orders the same.
"""

from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, Literal, get_args
from uuid import UUID

from hinoki.orm import Count, Max, Q, QuerySet

from cvewatcher.apps.inventory.models import Asset, AssetCve
from cvewatcher.schemas import SUPPRESSED_STATUSES
from cvewatcher.services.findingsrepo import current_links
from cvewatcher.services.severity import band_of_rank, band_rank

SortKey = Literal["cve_id", "asset_name", "severity", "score", "kev", "epss", "status"]
SORT_KEYS = get_args(SortKey)

_SORT_COLUMNS = {
    "cve_id": "cve_id",
    "asset_name": "asset__sort_name",
    "severity": "cve__severity_rank",
    "score": "cve__score_rank",
    "kev": "cve__in_kev",
    "epss": "cve__epss_rank",
    "status": "status",
}
# KEV first, then severity, exploit probability and recency (undated last).
_DEFAULT_ORDER = (
    "-cve__in_kev",
    "-cve__severity_rank",
    "-cve__epss_rank",
    "-cve__has_publish_date",
    "-cve__publish_date",
)
# Unique tie-break so pages never repeat or skip rows.
_TIE_BREAK = ("asset_id", "cve_id")


@dataclass(frozen=True)
class FindingFilters:
    days: int = 0
    include_suppressed: bool = False
    severity: str | None = None
    status: str | None = None
    search: str | None = None
    sort: str | None = None
    descending: bool = True
    asset_id: Any | None = None


@dataclass
class FindingsPage:
    # Counts cover every active finding; ``matched`` also applies the filters.
    total: int = 0
    kev: int = 0
    by_severity: dict[str, int] = field(default_factory=dict)
    by_status: dict[str, int] = field(default_factory=dict)
    matched: int = 0
    findings: list[dict[str, Any]] = field(default_factory=list)


_NO_FILTERS = FindingFilters()


def advisory_url(finding_id: str) -> str:
    if finding_id.startswith("CVE-"):
        return f"https://www.cve.org/CVERecord?id={finding_id}"
    return f"https://osv.dev/vulnerability/{finding_id}"


async def query_findings(
    user_email: str,
    filters: FindingFilters = _NO_FILTERS,
    limit: int | None = None,
    offset: int = 0,
) -> FindingsPage:
    """The user's current findings: counts plus one sorted page (all if no limit)."""
    active = _active(user_email, filters)
    page = FindingsPage(
        total=await active.acount(),
        kev=await active.filter(cve__in_kev=True).acount(),
    )
    for row in await active.group_by("cve__severity_rank").aaggregate(n=Count()):
        band = band_of_rank(row["cve__severity_rank"])
        page.by_severity[band] = page.by_severity.get(band, 0) + row["n"]
    for row in await active.group_by("status").aaggregate(n=Count()):
        page.by_status[row["status"]] = row["n"]

    matching = _filtered(active, filters)
    page.matched = await matching.acount()
    if limit == 0:
        return page
    ordered = matching.select_related("asset", "cve").order_by(*_ordering(filters))
    if limit is not None:
        ordered = ordered.limit(limit)
    if offset:
        ordered = ordered.offset(offset)
    page.findings = [_as_finding(link) for link in await ordered]
    return page


async def exposure_by_asset(user_email: str) -> dict[UUID, dict[str, Any]]:
    """Per asset with active findings: how many, how many in KEV, the worst band."""
    rows = await (
        _active(user_email, _NO_FILTERS)
        .group_by("asset_id", "cve__severity_rank", "cve__in_kev")
        .aaggregate(n=Count())
    )
    exposure: dict[UUID, dict[str, Any]] = {}
    for row in rows:
        entry = exposure.setdefault(
            row["asset_id"], {"total": 0, "kev": 0, "worst": "UNKNOWN"}
        )
        entry["total"] += row["n"]
        if row["cve__in_kev"]:
            entry["kev"] += row["n"]
        band = band_of_rank(row["cve__severity_rank"])
        if band_rank(band) > band_rank(entry["worst"]):
            entry["worst"] = band
    return exposure


async def scan_state(user_email: str) -> tuple[datetime | None, int, int]:
    """Last full scan of the user's assets, how many never had one, and the total."""
    assets = Asset.filter(user_email=user_email)
    summary = await assets.aaggregate(last_scan=Max("last_scanned_at"), total=Count())
    unscanned = await assets.filter(last_scanned_at__isnull=True).acount()
    return summary["last_scan"], unscanned, summary["total"]


def _active(user_email: str, filters: FindingFilters) -> QuerySet[AssetCve]:
    active = current_links().filter(asset__user_email=user_email)
    if not filters.include_suppressed:
        active = active.filter(status__not_in=sorted(SUPPRESSED_STATUSES))
    if filters.asset_id is not None:
        active = active.filter(asset_id=UUID(str(filters.asset_id)))
    if filters.days > 0:
        since = datetime.now(UTC) - timedelta(days=filters.days)
        active = active.filter(cve__publish_date__gte=since)
    return active


def _filtered(
    active: QuerySet[AssetCve], filters: FindingFilters
) -> QuerySet[AssetCve]:
    matching = active
    if filters.severity:
        # UNKNOWN is rank 0: no severity, or one outside the known bands.
        matching = matching.filter(cve__severity_rank=band_rank(filters.severity))
    if filters.status:
        matching = matching.filter(status=filters.status)
    if filters.search:
        # contains ignores case and takes % and _ literally, on every database.
        text = filters.search
        matching = matching.filter(
            Q(cve_id__contains=text)
            | Q(asset__name__contains=text)
            | Q(asset__ecosystem__contains=text)
        )
    return matching


def _ordering(filters: FindingFilters) -> list[str]:
    column = _SORT_COLUMNS.get(filters.sort or "")
    if column is None:
        return [*_DEFAULT_ORDER, *_TIE_BREAK]
    chosen = f"-{column}" if filters.descending else column
    return [chosen, *_DEFAULT_ORDER, *_TIE_BREAK]


def _as_finding(link: AssetCve) -> dict[str, Any]:
    cve, asset = link.cve, link.asset
    return {
        "cve_id": link.cve_id,
        "asset_id": link.asset_id,
        "asset_name": asset.name,
        "asset_version": asset.version,
        "asset_ecosystem": asset.ecosystem,
        "severity": cve.severity,
        "score": cve.score,
        "summary": cve.summary,
        "publish_date": _iso(cve.publish_date),
        "modified_date": _iso(cve.modified_date),
        "cve_url": advisory_url(link.cve_id),
        "relevance_reason": link.relevance_reason,
        "fixed_versions": link.fixed_versions or [],
        "kev": bool(cve.kev),
        "epss": cve.epss,
        "status": link.status,
        "notes": link.notes,
    }


def _iso(moment: datetime | None) -> str | None:
    if moment is None:
        return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=UTC)
    return moment.isoformat()
