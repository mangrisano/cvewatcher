"""Team-scoped vulnerability findings: global summary and export.

A "finding" is a CVE that affects one of the team's assets. Findings are read
from the database, as stored by the last scan; ``refresh=true`` scans first.
Suppressed ones (status fixed / false_positive / accepted_risk) are hidden by
default.
"""

import csv
import io
import json
from enum import StrEnum
from typing import Annotated, Literal
from uuid import UUID

from hinoki import Caller, Field, RouteGroup, http
from hinoki.porting import fastapi

from cvewatcher.api.audit import event_view
from cvewatcher.api.common import (
    check_finding_id,
    count_live_lookup,
    http_error,
    json_ready,
    owned_asset,
    owned_project,
    team_of,
)
from cvewatcher.apps.accounts.models import User
from cvewatcher.apps.inventory.models import Asset, AssetCve
from cvewatcher.schemas import (
    FindingHistory,
    FindingsSummary,
    FindingStatus,
    FindingStatusBulkResponse,
    FindingStatusBulkUpdate,
    FindingStatusResponse,
    finding_view,
)
from cvewatcher.security import can_read, can_triage
from cvewatcher.services import audit, findingsrepo, projects
from cvewatcher.services.findingsquery import (
    FindingFilters,
    SortKey,
    query_findings,
    scan_state,
)
from cvewatcher.services.monitoring import CVEMonitoringService
from cvewatcher.services.nvd import MAX_DATE_RANGE_DAYS
from cvewatcher.services.permissions import Permission
from cvewatcher.services.scanning import scan_and_alert

findings = RouteGroup(tags=("Findings",), access=can_read)


class SeverityFilter(StrEnum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    UNKNOWN = "UNKNOWN"


class FilterQuery(fastapi.Schema):
    """The filters and order of the findings list, shared by its export."""

    days: Annotated[
        int, Field(ge=0, le=MAX_DATE_RANGE_DAYS, description="0 = all time")
    ] = 0
    include_suppressed: bool = False
    severity: SeverityFilter | None = None
    status: FindingStatus | None = None
    q: (
        Annotated[
            str,
            Field(max_length=100, description="Search CVE id, asset name or ecosystem"),
        ]
        | None
    ) = None
    sort: (
        Annotated[
            SortKey, Field(description="Default: KEV, severity, EPSS, then newest")
        ]
        | None
    ) = None
    order: Literal["asc", "desc"] = "desc"
    asset_id: (
        Annotated[UUID, Field(description="Only this asset's findings")] | None
    ) = None
    project_id: (
        Annotated[UUID, Field(description="Only what affects this project")] | None
    ) = None


class SummaryQuery(FilterQuery):
    limit: Annotated[int, Field(ge=0, le=500, description="0 = counts only")] = 100
    offset: Annotated[int, Field(ge=0)] = 0
    refresh: Annotated[
        bool, Field(description="Scan all your assets before reading")
    ] = False


class ExportQuery(FilterQuery):
    """Every finding the list's filters match, in its order, not one page."""

    format: Annotated[str, Field(max_length=4, pattern="^(json|csv)$")] = "json"


async def _filters(query: FilterQuery, team_id: UUID) -> FindingFilters:
    asset_ids = None
    if query.project_id is not None:
        project = await owned_project(query.project_id, team_id)
        asset_ids = tuple(await projects.asset_ids(project.id))
    search = query.q.strip() if query.q and query.q.strip() else None
    return FindingFilters(
        days=query.days,
        include_suppressed=query.include_suppressed,
        severity=query.severity.value if query.severity else None,
        status=query.status.value if query.status else None,
        search=search,
        sort=query.sort,
        descending=query.order == "desc",
        asset_id=query.asset_id,
        asset_ids=asset_ids,
    )


_EXPORT_COLUMNS = [
    "cve_id",
    "asset_name",
    "asset_version",
    "asset_ecosystem",
    "severity",
    "score",
    "kev",
    "epss",
    "status",
    "fixed_versions",
    "publish_date",
    "cve_url",
    "summary",
    "projects",
]


@findings.get("/findings")
async def findings_summary(
    query: http.Query[SummaryQuery], caller: Caller[User]
) -> FindingsSummary:
    team_id = team_of(caller)
    filters = await _filters(query, team_id)
    if query.refresh:
        if Permission.SCAN.value not in caller.permissions:
            raise http_error(403, "You are not allowed to start a scan")
        count_live_lookup(caller.user.email)
        assets = await Asset.filter(team_id=team_id, archived_at__isnull=True)
        await scan_and_alert(CVEMonitoringService(), assets)

    page = await query_findings(
        team_id, filters, limit=query.limit, offset=query.offset
    )
    last_scan, unscanned, total_assets = await scan_state(team_id)
    return FindingsSummary(
        total=page.total,
        kev=page.kev,
        by_severity=page.by_severity,
        by_status=page.by_status,
        matched=page.matched,
        limit=query.limit,
        offset=query.offset,
        last_scan=last_scan,
        unscanned_assets=unscanned,
        total_assets=total_assets,
        findings=[finding_view(f) for f in page.findings],
    )


@findings.post("/findings/status", access=can_triage, atomic=True)
async def set_findings_status(
    update: FindingStatusBulkUpdate, caller: Caller[User]
) -> FindingStatusBulkResponse:
    """Give many findings one triage status, in one transaction.

    Their notes are kept. If any asset is missing or another team's, the
    answer is 404 and nothing changes.
    """
    asset_ids = {ref.asset_id for ref in update.findings}
    owned = {
        asset.id: asset
        for asset in await Asset.filter(
            id__in=list(asset_ids), team_id=team_of(caller), archived_at__isnull=True
        )
    }
    if len(owned) != len(asset_ids):
        raise http_error(404, "Asset not found")
    updated = []
    seen = set()
    for ref in update.findings:
        if (ref.asset_id, ref.cve_id) in seen:
            continue
        seen.add((ref.asset_id, ref.cve_id))
        link = await findingsrepo.set_status(
            owned[ref.asset_id],
            ref.cve_id,
            update.status.value,
            by=caller.user.email,
        )
        # from_model refuses a str column for a StrEnum field: pass it converted.
        updated.append(
            FindingStatusResponse.from_model(link, status=FindingStatus(link.status))
        )
    return FindingStatusBulkResponse(updated=updated)


# A finding seldom has more events than this; /audit pages through them all.
_HISTORY_LIMIT = 200


@findings.get("/findings/{asset_id}/{cve_id}/history")
async def finding_history(
    asset_id: UUID, cve_id: str, caller: Caller[User]
) -> FindingHistory:
    """When the finding was seen and resolved, and its events, newest first."""
    check_finding_id(cve_id)
    asset = await owned_asset(asset_id, team_of(caller))
    link = await AssetCve.aget_or_none(asset_id=asset.id, cve_id=cve_id)
    if link is None:
        raise http_error(404, "Finding not found")
    _, events = await audit.query_events(
        audit.AuditFilters(
            visible_to=audit.Viewer(caller.user.email, asset.team_id),
            team_id=asset.team_id,
            asset_id=asset.id,
            cve_id=cve_id,
        ),
        limit=_HISTORY_LIMIT,
    )
    return FindingHistory(
        first_seen=link.first_seen,
        resolved_at=link.resolved_at,
        events=[event_view(event) for event in events],
    )


@findings.get("/findings/export")
async def export_findings(
    query: http.Query[ExportQuery], caller: Caller[User]
) -> http.Response:
    team_id = team_of(caller)
    page = await query_findings(team_id, await _filters(query, team_id))
    if query.format == "csv":
        buffer = io.StringIO()
        writer = csv.DictWriter(
            buffer, fieldnames=_EXPORT_COLUMNS, extrasaction="ignore"
        )
        writer.writeheader()
        for finding in page.findings:
            row = {key: finding.get(key) for key in _EXPORT_COLUMNS}
            row["fixed_versions"] = "; ".join(finding["fixed_versions"])
            row["projects"] = "; ".join(p["name"] for p in finding["projects"])
            writer.writerow(row)
        return http.Response(
            200,
            buffer.getvalue(),
            content_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": "attachment; filename=findings.csv"},
        )

    payload = json_ready(page.findings)
    return http.Response(
        200,
        json.dumps(payload, indent=2),
        content_type="application/json",
        headers={"Content-Disposition": "attachment; filename=findings.json"},
    )
