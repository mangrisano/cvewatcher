"""The user's assets: CRUD, SBOM import, findings per asset and live scans."""

import json
import logging
from datetime import UTC, datetime
from enum import StrEnum
from typing import Annotated, Any
from uuid import UUID

from hinoki import UNSET, Caller, Field, RouteGroup, db, http
from hinoki.porting import fastapi
from hinoki.schema import JsonObject

from cvewatcher.api.common import (
    check_finding_id,
    count_live_lookup,
    http_error,
    json_ready,
    owned_asset,
)
from cvewatcher.apps.accounts.models import User
from cvewatcher.apps.inventory.models import Asset
from cvewatcher.jobs import scan_later
from cvewatcher.schemas import (
    AssetCreate,
    AssetExposure,
    AssetExposureResponse,
    AssetResponse,
    AssetUpdate,
    AssetVulnerabilitiesResponse,
    FindingStatus,
    FindingStatusResponse,
    FindingStatusUpdate,
    SbomImportResponse,
    VulnerabilityResponse,
)
from cvewatcher.security import data_read, data_write
from cvewatcher.services import audit, findingsrepo
from cvewatcher.services.findingsquery import (
    FindingFilters,
    exposure_by_asset,
    query_findings,
)
from cvewatcher.services.monitoring import CVEMonitoringService
from cvewatcher.services.nvd import MAX_DATE_RANGE_DAYS
from cvewatcher.services.osv import OSV_ECOSYSTEMS
from cvewatcher.services.sbom import SbomError, parse_sbom
from cvewatcher.services.scanning import scan_and_alert

logger = logging.getLogger(__name__)

assets = RouteGroup(tags=("Assets",), access=data_read)

# Fields that decide which CVEs match an asset.
_IDENTITY_FIELDS = ("name", "version", "cpe", "ecosystem")

MAX_SBOM_BYTES = 5 * 1024 * 1024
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


async def _reject_duplicate(
    user_email: str,
    name: str,
    version: str | None,
    ecosystem: str | None,
    exclude_id: UUID | None = None,
) -> None:
    """400 if the user already has this package: same name, version and ecosystem."""
    query = Asset.filter(
        user_email=user_email, name=name, version=version, ecosystem=ecosystem
    )
    if exclude_id is not None:
        query = query.exclude(id=exclude_id)
    if await query.aexists():
        where = f" in '{ecosystem}'" if ecosystem else ""
        raise http_error(
            400, f"Asset '{name}' version '{version}'{where} already exists"
        )


@assets.post("/assets/", access=data_write, atomic=True)
async def create_asset(asset_data: AssetCreate, caller: Caller[User]) -> AssetResponse:
    user_email = caller.user.email
    # A blank optional field is stored as NULL, as 2.x did.
    version = asset_data.version or None
    ecosystem = asset_data.ecosystem or None
    await _reject_duplicate(user_email, asset_data.name, version, ecosystem)
    new_asset = await Asset.acreate(
        name=asset_data.name,
        version=version,
        cpe=asset_data.cpe or None,
        ecosystem=ecosystem,
        user_email=user_email,
        description=asset_data.description or None,
    )
    await audit.record_asset(audit.Action.ASSET_CREATED, new_asset)
    await scan_later([new_asset.id])
    return _view(new_asset)


@assets.post("/assets/import-sbom", access=data_write, atomic=True)
async def import_sbom(
    request: http.Request, caller: Caller[User]
) -> SbomImportResponse:
    """Create one asset per package listed in the SBOM, then scan them."""
    body = request.body
    if len(body) > MAX_SBOM_BYTES:
        raise http_error(413, "The SBOM is larger than 5 MB")
    try:
        document = json.loads(body)
    except (ValueError, RecursionError):
        raise http_error(400, "The SBOM is not valid JSON")
    try:
        sbom = parse_sbom(document)
    except SbomError as e:
        raise http_error(400, str(e))
    except RecursionError:
        raise http_error(400, "The SBOM is nested too deeply")

    user_email = caller.user.email
    existing = {
        (a.name, a.version, a.ecosystem)
        for a in await Asset.filter(user_email=user_email)
    }
    description = f"Imported from SBOM: {sbom.project[:200]}" if sbom.project else None
    skipped_existing: list[str] = []
    skipped_invalid: list[str] = []
    created: list[dict[str, Any]] = []
    for package in sbom.packages:
        label = f"{package.name}@{package.version}" if package.version else package.name
        key = (package.name, package.version, package.ecosystem)
        if key in existing:
            skipped_existing.append(label)
        elif len(package.name) > _MAX_NAME_LENGTH or (
            len(package.version or "") > _MAX_VERSION_LENGTH
        ):
            skipped_invalid.append(label)
        else:
            created.append(
                {
                    "name": package.name,
                    "version": package.version,
                    "ecosystem": package.ecosystem,
                    "user_email": user_email,
                    "description": description,
                }
            )
            existing.add(key)
    rows = await Asset.abulk_create(created) if created else []
    await audit.record_assets(
        audit.Action.ASSET_CREATED,
        rows,
        {"source": "sbom", "project": sbom.project[:200] if sbom.project else None},
    )
    await scan_later([row.id for row in rows])
    return SbomImportResponse(
        project=sbom.project,
        created=len(rows),
        skipped_existing=skipped_existing,
        skipped_invalid=skipped_invalid,
        unsupported=sbom.unsupported,
    )


@assets.get("/assets/")
async def get_my_assets(
    query: http.Query[AssetPage], caller: Caller[User]
) -> list[AssetResponse]:
    rows = await (
        Asset.filter(user_email=caller.user.email)
        .order_by("-created_at", "id")
        .offset(query.offset)
        .limit(query.limit)
    )
    return [_view(asset) for asset in rows]


@assets.get("/assets/ecosystems")
async def list_ecosystems() -> list[str]:
    """OSV.dev ecosystem names; distributions take a release suffix (Debian:13)."""
    return sorted(OSV_ECOSYSTEMS, key=str.lower)


@assets.get("/assets/exposure")
async def asset_exposure(caller: Caller[User]) -> AssetExposureResponse:
    """Active findings per asset, for the asset list: count, KEV, worst severity."""
    exposure = await exposure_by_asset(caller.user.email)
    return AssetExposureResponse(
        assets=[
            AssetExposure(asset_id=asset_id, **counts)
            for asset_id, counts in sorted(
                exposure.items(), key=lambda item: str(item[0])
            )
        ]
    )


@assets.get("/assets/{asset_id}")
async def get_asset(asset_id: UUID, caller: Caller[User]) -> AssetResponse:
    return _view(await owned_asset(asset_id, caller.user.email))


@assets.get("/assets/{asset_id}/vulnerabilities")
async def get_asset_vulnerabilities(
    asset_id: UUID, query: http.Query[VulnerabilitiesQuery], caller: Caller[User]
) -> AssetVulnerabilitiesResponse:
    """The asset's findings as stored by its last scan (all triage statuses)."""
    asset = await owned_asset(asset_id, caller.user.email)
    filters = FindingFilters(
        days=query.days,
        include_suppressed=True,
        severity=query.severity.value if query.severity else None,
        asset_id=asset.id,
    )
    page = await query_findings(asset.user_email, filters)
    return AssetVulnerabilitiesResponse(
        asset=_view(asset),
        vulnerabilities=[VulnerabilityResponse(**v) for v in page.findings],
        total_vulnerabilities=len(page.findings),
        days_searched=query.days,
    )


@assets.patch(
    "/assets/{asset_id}/vulnerabilities/{cve_id}", access=data_write, atomic=True
)
async def set_vulnerability_status(
    asset_id: UUID,
    cve_id: str,
    update: FindingStatusUpdate,
    caller: Caller[User],
) -> FindingStatusResponse:
    check_finding_id(cve_id)
    asset = await owned_asset(asset_id, caller.user.email)
    link = await findingsrepo.set_status(
        asset, cve_id, update.status.value, update.notes
    )
    # from_model refuses a str column for a StrEnum field: pass it converted.
    return FindingStatusResponse.from_model(link, status=FindingStatus(link.status))


@assets.patch("/assets/{asset_id}", access=data_write, atomic=True)
async def update_asset(
    asset_id: UUID, asset_data: AssetUpdate, caller: Caller[User]
) -> AssetResponse:
    asset = await owned_asset(asset_id, caller.user.email)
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
        asset.user_email, name, version, ecosystem, exclude_id=asset.id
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
    await asset.asave()
    if changed:
        await audit.record_asset(
            audit.Action.ASSET_UPDATED, asset, {"changes": changed}
        )

    if identity_changed:
        # Untriaged findings belonged to the old identity: resolved; the rescan
        # reopens those that still apply. Triaged ones keep their status.
        await findingsrepo.resolve_untriaged(asset)
        await scan_later([asset.id])
    return _view(asset)


@assets.delete("/assets/{asset_id}", access=data_write, status=204, atomic=True)
async def delete_asset(asset_id: UUID, caller: Caller[User]) -> None:
    asset = await owned_asset(asset_id, caller.user.email)
    # Model.adelete is a class method (delete by conditions), even on an instance.
    await Asset.adelete(id=asset.id)
    await audit.record_asset(audit.Action.ASSET_DELETED, asset)


@assets.get("/assets/{asset_id}/monitor", access=data_write)
async def monitor_asset_cves(asset_id: UUID, caller: Caller[User]) -> JsonObject:
    asset = await owned_asset(asset_id, caller.user.email)
    count_live_lookup(asset.user_email)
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
            user_email=caller.user.email, days=query.days
        )
    except Exception:
        logger.exception("Error generating monitoring report")
        raise http_error(500, "Error generating report")
    return json_ready(report)


@assets.post(
    "/assets/monitoring/scan-all",
    access=data_write,
    atomic=db.NoTransaction("each asset's scan is stored in its own transaction"),
)
async def scan_all_assets(caller: Caller[User]) -> JsonObject:
    user_email = caller.user.email
    count_live_lookup(user_email)
    try:
        user_assets = await Asset.filter(user_email=user_email)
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
