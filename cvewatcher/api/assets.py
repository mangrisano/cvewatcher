"""The team's assets: CRUD, SBOM import, findings per asset and live scans."""

import logging
from datetime import UTC, datetime
from enum import StrEnum
from typing import Annotated
from uuid import UUID

from hinoki import UNSET, Caller, Field, RouteGroup, db, http
from hinoki.porting import fastapi
from hinoki.schema import JsonObject, field_normalize

from cvewatcher.api.common import (
    check_finding_id,
    count_live_lookup,
    http_error,
    json_ready,
    owned_asset,
    owned_project,
    sbom_from,
    team_of,
    tracked_asset,
)
from cvewatcher.apps.accounts.models import User
from cvewatcher.apps.inventory.models import Asset
from cvewatcher.jobs import scan_later
from cvewatcher.schemas import (
    AssetCreate,
    AssetExposure,
    AssetExposureResponse,
    AssetListItem,
    AssetResponse,
    AssetUpdate,
    AssetVulnerabilitiesResponse,
    FindingStatus,
    FindingStatusResponse,
    FindingStatusUpdate,
    ProjectInfo,
    ProjectName,
    ProjectRef,
    SbomImportResponse,
    finding_view,
)
from cvewatcher.security import can_edit_assets, can_read, can_scan, can_triage
from cvewatcher.services import audit, findingsrepo, projects
from cvewatcher.services.findingsquery import (
    FindingFilters,
    exposure_by_asset,
    query_findings,
)
from cvewatcher.services.monitoring import CVEMonitoringService
from cvewatcher.services.nvd import MAX_DATE_RANGE_DAYS
from cvewatcher.services.osv import OSV_ECOSYSTEMS
from cvewatcher.services.sbom import Package
from cvewatcher.services.scanning import scan_and_alert

logger = logging.getLogger(__name__)

assets = RouteGroup(tags=("Assets",), access=can_read)

# Fields that decide which CVEs match an asset.
_IDENTITY_FIELDS = ("name", "version", "cpe", "ecosystem")

# Column sizes of assets.name and assets.version.
_MAX_NAME_LENGTH = 100
_MAX_VERSION_LENGTH = 50


class SeverityLevel(StrEnum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class AssetPage(fastapi.Schema):
    limit: Annotated[int, Field(ge=1, le=100, description="Max assets to return")] = 50
    offset: Annotated[int, Field(ge=0, description="Number of assets to skip")] = 0
    project_id: (
        Annotated[UUID, Field(description="Only what this project uses")] | None
    ) = None
    archived: Annotated[
        bool, Field(description="The archived assets instead of the tracked ones")
    ] = False


class ImportQuery(fastapi.Schema):
    project: Annotated[
        ProjectName | None,
        Field(description="Project to update, by name; created if missing"),
    ] = None

    @field_normalize("project")
    def strip_project(self, value: str) -> str:
        return value.strip()


class VulnerabilitiesQuery(fastapi.Schema):
    days: Annotated[
        int,
        Field(
            ge=0,
            le=MAX_DATE_RANGE_DAYS,
            description="Only CVEs published in the last N days; 0 = all time",
        ),
    ] = 0
    severity: SeverityLevel | None = None


class ReportQuery(fastapi.Schema):
    days: Annotated[int, Field(ge=1, le=MAX_DATE_RANGE_DAYS)] = 7


def _view(asset: Asset) -> AssetResponse:
    return AssetResponse.from_model(asset)


def _label(package: Asset | Package) -> str:
    return f"{package.name}@{package.version}" if package.version else package.name


async def _reject_duplicate(
    team_id: UUID,
    name: str,
    version: str | None,
    ecosystem: str | None,
    exclude_id: UUID | None = None,
) -> None:
    """400 if the team already has this package: same name, version and ecosystem."""
    query = Asset.filter(
        team_id=team_id,
        name=name,
        version=version,
        ecosystem=ecosystem,
        archived_at__isnull=True,
    )
    if exclude_id is not None:
        query = query.exclude(id=exclude_id)
    if await query.aexists():
        where = f" in '{ecosystem}'" if ecosystem else ""
        raise http_error(
            400, f"Asset '{name}' version '{version}'{where} already exists"
        )


@assets.post("/assets/", access=can_edit_assets, atomic=True)
async def create_asset(asset_data: AssetCreate, caller: Caller[User]) -> AssetResponse:
    user_email = caller.user.email
    # A blank optional field is stored as NULL, as 2.x did.
    version = asset_data.version or None
    ecosystem = asset_data.ecosystem or None
    team_id = team_of(caller)
    await projects.lock_team(team_id)
    await _reject_duplicate(team_id, asset_data.name, version, ecosystem)
    archived = await (
        Asset.filter(
            team_id=team_id,
            name=asset_data.name,
            version=version,
            ecosystem=ecosystem,
            archived_at__isnull=False,
        )
        .order_by("-archived_at", "id")
        .afirst()
    )
    if archived is not None:
        # The same asset, with its history and triage.
        archived.cpe = asset_data.cpe or archived.cpe
        archived.description = asset_data.description or archived.description
        await archived.asave()
        await projects.restore([archived], standalone=True, by=user_email)
        await scan_later([archived.id])
        return _view(archived)
    new_asset = await Asset.acreate(
        team_id=team_id,
        name=asset_data.name,
        version=version,
        cpe=asset_data.cpe or None,
        ecosystem=ecosystem,
        user_email=user_email,
        description=asset_data.description or None,
    )
    await audit.record_asset(audit.Action.ASSET_CREATED, new_asset, by=user_email)
    await scan_later([new_asset.id])
    return _view(new_asset)


@assets.post("/assets/import-sbom", access=can_edit_assets, atomic=True)
async def import_sbom(
    request: http.Request, query: http.Query[ImportQuery], caller: Caller[User]
) -> SbomImportResponse:
    """Create one asset per package listed in the SBOM, then scan them.

    With ``project`` they become the packages it uses: those it no longer lists
    are removed from it, and archived if no other project uses them.
    """
    sbom = sbom_from(request)

    user_email = caller.user.email
    team_id = team_of(caller)
    packages = [
        package
        for package in sbom.packages
        if len(package.name) <= _MAX_NAME_LENGTH
        and len(package.version or "") <= _MAX_VERSION_LENGTH
    ]
    await projects.lock_team(team_id)
    project = None
    if query.project is not None:
        if not packages:
            # Most likely the wrong file: it would leave the project empty.
            raise http_error(
                400, "The SBOM lists no supported package: the project is unchanged"
            )
        project = await projects.named(team_id, query.project)
        if project is None:
            project = await projects.create(team_id, query.project, by=user_email)
    result = await projects.import_packages(
        team_id,
        packages,
        project=project,
        source=sbom.project[:200] if sbom.project else None,
        by=user_email,
    )
    await scan_later(result.to_scan)
    kept = set(packages)
    return SbomImportResponse(
        project=sbom.project,
        imported_into=None
        if project is None
        else ProjectInfo.from_model(project, assets=len(packages)),
        created=len(result.created),
        restored=[_label(asset) for asset in result.restored],
        removed=[_label(asset) for asset in result.removed],
        archived=[_label(asset) for asset in result.archived],
        skipped_existing=[_label(asset) for asset in result.existing],
        skipped_invalid=[_label(p) for p in sbom.packages if p not in kept],
        unsupported=sbom.unsupported,
    )


@assets.get("/assets/")
async def get_my_assets(
    query: http.Query[AssetPage], caller: Caller[User]
) -> list[AssetListItem]:
    team_id = team_of(caller)
    found = Asset.filter(team_id=team_id, archived_at__isnull=not query.archived)
    if query.project_id is not None:
        project = await owned_project(query.project_id, team_id)
        found = found.filter(id__in=await projects.asset_ids(project.id))
    rows = await (
        found.order_by("-created_at", "id").offset(query.offset).limit(query.limit)
    )
    used_by = await projects.by_asset([asset.id for asset in rows])
    return [
        AssetListItem.from_model(
            asset,
            projects=[
                ProjectRef(id=p.id, name=p.name) for p in used_by.get(asset.id, [])
            ],
        )
        for asset in rows
    ]


@assets.get("/assets/ecosystems")
async def list_ecosystems() -> list[str]:
    """OSV.dev ecosystem names; distributions take a release suffix (Debian:13)."""
    return sorted(OSV_ECOSYSTEMS, key=str.lower)


@assets.get("/assets/exposure")
async def asset_exposure(caller: Caller[User]) -> AssetExposureResponse:
    """Active findings per asset, for the asset list: count, KEV, worst severity."""
    exposure = await exposure_by_asset(team_of(caller))
    return AssetExposureResponse(
        assets=[
            AssetExposure(
                asset_id=asset_id,
                total=counts["total"],
                kev=counts["kev"],
                worst=counts["worst"],
            )
            for asset_id, counts in sorted(
                exposure.items(), key=lambda item: str(item[0])
            )
        ]
    )


@assets.get("/assets/{asset_id}")
async def get_asset(asset_id: UUID, caller: Caller[User]) -> AssetResponse:
    return _view(await owned_asset(asset_id, team_of(caller)))


@assets.get("/assets/{asset_id}/vulnerabilities")
async def get_asset_vulnerabilities(
    asset_id: UUID, query: http.Query[VulnerabilitiesQuery], caller: Caller[User]
) -> AssetVulnerabilitiesResponse:
    """The asset's findings as stored by its last scan (all triage statuses)."""
    asset = await owned_asset(asset_id, team_of(caller))
    filters = FindingFilters(
        days=query.days,
        include_suppressed=True,
        severity=query.severity.value if query.severity else None,
        asset_id=asset.id,
    )
    page = await query_findings(asset.team_id, filters)
    return AssetVulnerabilitiesResponse(
        asset=_view(asset),
        vulnerabilities=[finding_view(v) for v in page.findings],
        total_vulnerabilities=len(page.findings),
        days_searched=query.days,
    )


@assets.patch(
    "/assets/{asset_id}/vulnerabilities/{cve_id}", access=can_triage, atomic=True
)
async def set_vulnerability_status(
    asset_id: UUID,
    cve_id: str,
    update: FindingStatusUpdate,
    caller: Caller[User],
) -> FindingStatusResponse:
    check_finding_id(cve_id)
    asset = await tracked_asset(asset_id, team_of(caller))
    link = await findingsrepo.set_status(
        asset, cve_id, update.status.value, update.notes, by=caller.user.email
    )
    # from_model refuses a str column for a StrEnum field: pass it converted.
    return FindingStatusResponse.from_model(link, status=FindingStatus(link.status))


@assets.patch("/assets/{asset_id}", access=can_edit_assets, atomic=True)
async def update_asset(
    asset_id: UUID, asset_data: AssetUpdate, caller: Caller[User]
) -> AssetResponse:
    asset = await tracked_asset(asset_id, team_of(caller))
    changes = {
        key: (getattr(asset_data, key) or None)
        for key in ("name", "version", "cpe", "ecosystem", "description")
        if getattr(asset_data, key) is not UNSET
    }
    # A sent name is never blank (AssetUpdate refuses it), so never None here.
    name = changes.get("name") or asset.name
    version = changes.get("version", asset.version)
    ecosystem = changes.get("ecosystem", asset.ecosystem)
    await _reject_duplicate(
        asset.team_id, name, version, ecosystem, exclude_id=asset.id
    )

    identity_changed = any(
        key in _IDENTITY_FIELDS and getattr(asset, key) != value
        for key, value in changes.items()
    )
    changed = {
        key: {"from": getattr(asset, key), "to": value}
        for key, value in changes.items()
        if getattr(asset, key) != value
    }
    for key, value in changes.items():
        setattr(asset, key, value)
    if identity_changed:
        asset.last_scanned_at = None  # what it is now was never scanned
    await asset.asave()
    if changed:
        await audit.record_asset(
            audit.Action.ASSET_UPDATED,
            asset,
            by=caller.user.email,
            details={"changes": changed},
        )

    if identity_changed:
        # Untriaged findings belonged to the old identity: resolved; the rescan
        # reopens those that still apply. Triaged ones keep their status.
        await findingsrepo.resolve_untriaged(asset, by=caller.user.email)
        await scan_later([asset.id])
    return _view(asset)


@assets.post("/assets/{asset_id}/restore", access=can_edit_assets, atomic=True)
async def restore_asset(asset_id: UUID, caller: Caller[User]) -> AssetResponse:
    """Track an archived asset again, whatever the projects use, and scan it."""
    team_id = team_of(caller)
    await projects.lock_team(team_id)
    asset = await owned_asset(asset_id, team_id)
    if asset.archived_at is None:
        raise http_error(409, "This asset is not archived")
    await _reject_duplicate(team_id, asset.name, asset.version, asset.ecosystem)
    await projects.restore([asset], standalone=True, by=caller.user.email)
    await scan_later([asset.id])
    return _view(asset)


@assets.delete("/assets/{asset_id}", access=can_edit_assets, status=204, atomic=True)
async def delete_asset(asset_id: UUID, caller: Caller[User]) -> None:
    asset = await owned_asset(asset_id, team_of(caller))
    # Model.adelete is a class method (delete by conditions), even on an instance.
    await Asset.adelete(id=asset.id)
    await audit.record_asset(audit.Action.ASSET_DELETED, asset, by=caller.user.email)


@assets.get("/assets/{asset_id}/monitor", access=can_scan)
async def monitor_asset_cves(asset_id: UUID, caller: Caller[User]) -> JsonObject:
    asset = await tracked_asset(asset_id, team_of(caller))
    count_live_lookup(caller.user.email)
    try:
        (result,) = await scan_and_alert(CVEMonitoringService(), [asset])
    except Exception:
        logger.exception("Error monitoring asset %s", asset.id)
        raise http_error(500, "Error monitoring asset")
    return json_ready(
        {
            "message": f"Monitoring completed for asset '{asset.name}'",
            "monitoring_result": result,
        }
    )


@assets.get("/assets/monitoring/report")
async def get_monitoring_report(
    query: http.Query[ReportQuery], caller: Caller[User]
) -> JsonObject:
    try:
        report = await CVEMonitoringService().get_monitoring_report(
            team_of(caller), caller.user.email, days=query.days
        )
    except Exception:
        logger.exception("Error generating monitoring report")
        raise http_error(500, "Error generating report")
    return json_ready(report)


@assets.post(
    "/assets/monitoring/scan-all",
    access=can_scan,
    atomic=db.NoTransaction("each asset's scan is stored in its own transaction"),
)
async def scan_all_assets(caller: Caller[User]) -> JsonObject:
    user_email = caller.user.email
    count_live_lookup(user_email)
    try:
        user_assets = await Asset.filter(
            team_id=team_of(caller), archived_at__isnull=True
        )
        if not user_assets:
            return {"message": "No assets found to monitor"}
        results = await scan_and_alert(CVEMonitoringService(), user_assets)
    except Exception:
        logger.exception("Error scanning assets")
        raise http_error(500, "Error scanning assets")
    return json_ready(
        {
            "timestamp": datetime.now(UTC).isoformat(),
            "user_email": user_email,
            "total_assets_scanned": len(user_assets),
            "asset_results": results,
        }
    )
