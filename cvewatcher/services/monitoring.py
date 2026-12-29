import asyncio
import logging
import weakref
from collections import Counter
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

from hinoki import db

from cvewatcher.apps.inventory.models import Asset
from cvewatcher.schemas import AssetResponse
from cvewatcher.services import alerts, audit, findingsrepo, matching, status
from cvewatcher.services.enrichment import EnrichmentService, enrichment_service
from cvewatcher.services.findingsquery import FindingFilters, query_findings
from cvewatcher.services.nvd import NvdUnavailableError
from cvewatcher.services.severity import severity_band, severity_rank
from cvewatcher.services.sources import VulnerabilitySource, default_sources

logger = logging.getLogger(__name__)

# Assets scanned at once; each source also bounds its own requests.
_SCAN_CONCURRENCY = 8

# One scan per asset at a time: two overlapping scans would both report the
# same finding as new (duplicate alerts). Per process: scans run in the worker
# (scheduled cycles, new assets) and in the API (``/monitor``, ``/scan-all``);
# across processes the unique (asset_id, cve_id) link keeps the data right.
_asset_locks: "weakref.WeakValueDictionary[str, asyncio.Lock]" = (
    weakref.WeakValueDictionary()
)


def _asset_lock(asset_id: Any) -> asyncio.Lock:
    key = str(asset_id)
    lock = _asset_locks.get(key)
    if lock is None:
        lock = asyncio.Lock()
        _asset_locks[key] = lock
    return lock


class CVEMonitoringService:
    def __init__(
        self,
        sources: list[VulnerabilitySource] | None = None,
        enricher: EnrichmentService | None = None,
    ):
        self.sources = sources if sources is not None else default_sources()
        self.enricher = enricher if enricher is not None else enrichment_service

    async def monitor_all_assets(self) -> dict[str, Any]:
        try:
            assets = await Asset.filter(archived_at__isnull=True)

            monitoring_results: dict[str, Any] = {
                "timestamp": datetime.now(UTC),
                "total_assets_monitored": len(assets),
                "asset_results": [],
                "summary": {
                    "new_vulnerabilities": 0,
                    "critical_vulnerabilities": 0,
                    "high_vulnerabilities": 0,
                    "medium_vulnerabilities": 0,
                    "low_vulnerabilities": 0,
                },
            }

            for asset_result in await self.monitor_assets(assets):
                monitoring_results["asset_results"].append(asset_result)

                monitoring_results["summary"]["new_vulnerabilities"] += len(
                    asset_result.get("new_vulnerabilities", [])
                )
                for vuln in asset_result.get("new_vulnerabilities", []):
                    severity = (vuln.get("severity") or "").upper()
                    if severity == "CRITICAL":
                        monitoring_results["summary"]["critical_vulnerabilities"] += 1
                    elif severity == "HIGH":
                        monitoring_results["summary"]["high_vulnerabilities"] += 1
                    elif severity == "MEDIUM":
                        monitoring_results["summary"]["medium_vulnerabilities"] += 1
                    elif severity == "LOW":
                        monitoring_results["summary"]["low_vulnerabilities"] += 1

            monitoring_results["asset_results"].sort(
                key=lambda asset_result: max(
                    [
                        vuln.get("publish_date", "1900-01-01T00:00:00")
                        for vuln in asset_result.get("new_vulnerabilities", [])
                    ],
                    default="1900-01-01T00:00:00",
                ),
                reverse=True,
            )

            return monitoring_results

        except Exception as e:
            logger.error("Error in monitor_all_assets: %s", type(e).__name__)
            return {"error": str(e), "timestamp": datetime.now(UTC)}

    async def monitor_asset(self, asset: Asset) -> dict[str, Any]:
        return (await self.monitor_assets([asset]))[0]

    async def monitor_assets(self, assets: list[Asset]) -> list[dict[str, Any]]:
        """Scan the assets and store what each scan found, one result per asset.

        Lookups run concurrently; each asset's results are stored in its own
        transaction, so one failing store does not undo the others.
        """
        semaphore = asyncio.Semaphore(_SCAN_CONCURRENCY)
        views = AssetResponse.from_models(assets)

        async def scan(asset: Asset, view: AssetResponse) -> dict[str, Any]:
            async with _asset_lock(view.id):
                try:
                    async with semaphore:
                        # Monitoring must never miss a freshly published CVE,
                        # so it bypasses the read cache (and refreshes it).
                        found, complete = await self._collect(view, use_cache=False)
                except Exception as e:
                    return self._scan_error(view, e)
                return await self._record_scan(asset, view, found, complete)

        results = list(await asyncio.gather(*map(scan, assets, views)))
        await status.save()
        return results

    def _scan_error(self, view: AssetResponse, error: Any) -> dict[str, Any]:
        # Not its name, nor the message, which may have it: the log is not the team's.
        kind = error if isinstance(error, str) else type(error).__name__
        logger.error("Error monitoring asset %s: %s", view.id, kind)
        return {
            "asset_id": view.id,
            "asset_name": view.name,
            "error": str(error),
            "status": "error",
        }

    async def _record_scan(
        self,
        asset: Asset,
        view: AssetResponse,
        current_vulnerabilities: list[dict[str, Any]],
        complete: bool,
    ) -> dict[str, Any]:
        scanned_at = datetime.now(UTC)
        try:
            async with db.atomic():
                # Locked: archiving it now would leave these findings current.
                tracked = Asset.filter(id=view.id, archived_at__isnull=True)
                if await tracked.for_update().order_by("id").afirst() is None:
                    logger.info("Asset %s went away during its scan", view.id)
                    return {
                        "asset_id": view.id,
                        "asset_name": view.name,
                        "status": "deleted",
                    }
                existing, new_vulnerabilities, escalations = await self._store_scan(
                    asset, view, current_vulnerabilities, complete, scanned_at
                )
            stored = True
        except Exception as e:
            # E.g. the asset was deleted while its scan ran (foreign key).
            logger.error("Error storing the scan of asset %s: %s", view.id, e)
            stored = False
        if not stored:
            if not await Asset.filter(id=view.id).aexists():
                logger.info("Asset %s was deleted during its scan", view.id)
                return {
                    "asset_id": view.id,
                    "asset_name": view.name,
                    "status": "deleted",
                }
            # Nothing was stored: alerting now would repeat on the next scan.
            return self._scan_error(view, "could not store the scan results")

        return {
            "asset_id": view.id,
            "asset_name": view.name,
            "asset_version": view.version,
            "user_email": view.user_email,
            "team_id": str(asset.team_id),
            "total_vulnerabilities": len(current_vulnerabilities),
            "new_vulnerabilities": new_vulnerabilities,
            "escalations": escalations,
            "existing_vulnerabilities": len(existing),
            "last_monitored": scanned_at,
            "status": "success",
        }

    async def _store_scan(
        self,
        asset: Asset,
        view: AssetResponse,
        current_vulnerabilities: list[dict[str, Any]],
        complete: bool,
        scanned_at: datetime,
    ) -> tuple[dict[str, Any], list[dict[str, Any]], list[dict[str, Any]]]:
        """Store one scan's findings: links, new ones, escalations."""
        candidate_cve_ids = [
            vuln["cve_id"] for vuln in current_vulnerabilities if vuln.get("cve_id")
        ]
        existing = await findingsrepo.links(view.id, candidate_cve_ids)
        kev_known = self.enricher.kev_catalog_loaded

        new_vulnerabilities = []
        escalations = []
        events: list[tuple[audit.Action, str, dict[str, Any] | None]] = []
        for vuln in current_vulnerabilities:
            cve_id = vuln.get("cve_id")
            if not cve_id:
                continue
            link = existing.get(cve_id)
            if link is None:
                seen = {"severity": severity_band(vuln.get("severity"))}
                events.append((audit.Action.FINDING_DETECTED, cve_id, seen))
            elif link.resolved_at is not None:
                events.append((audit.Action.FINDING_REOPENED, cve_id, None))
            if link is None or findingsrepo.returns_as_new(link):
                new_vulnerabilities.append(vuln)
            else:
                raised = list(alerts.observe(link, vuln, kev_known))
                escalations.extend(raised)
                events.extend(
                    (
                        audit.Action.FINDING_ESCALATED,
                        cve_id,
                        {
                            key: alert[key]
                            for key in ("alert", "severity", "previous_severity")
                            if alert.get(key) is not None
                        },
                    )
                    for alert in raised
                )
            await findingsrepo.record(
                view.id, vuln, kev_known, scanned_at, link, complete=complete
            )
        await audit.record_findings(asset, events, by=None)
        # A source that did not answer may have hidden findings: keep them all.
        if complete:
            await findingsrepo.close_scan(asset, scanned_at)
        return existing, new_vulnerabilities, escalations

    async def find_vulnerabilities(
        self,
        asset: AssetResponse,
        days: int = 0,
        severity_filter: str | None = None,
        use_cache: bool = True,
    ) -> list[dict[str, Any]]:
        """Findings for one asset from every source: merged, enriched, sorted."""
        findings, _ = await self._collect(asset, days, severity_filter, use_cache)
        return findings

    async def _collect(
        self,
        asset: AssetResponse,
        days: int = 0,
        severity_filter: str | None = None,
        use_cache: bool = True,
    ) -> tuple[list[dict[str, Any]], bool]:
        """Findings for one asset, and whether every source answered."""
        pub_start_date = None
        pub_end_date = None
        if days > 0:
            pub_end_date = datetime.now(UTC)
            pub_start_date = pub_end_date - timedelta(days=days)

        results = await asyncio.gather(
            *(
                source.search(asset, pub_start_date, pub_end_date, use_cache)
                for source in self.sources
            )
        )
        vulnerabilities = [f for result in results for f in result.findings]
        complete = not any(result.unavailable for result in results)

        if not vulnerabilities and not complete:
            raise NvdUnavailableError(
                "Could not retrieve vulnerabilities: a vulnerability source "
                "(NVD or OSV.dev) is unavailable."
            )

        vulnerabilities_list = matching.merge_duplicates(vulnerabilities)

        if severity_filter:
            severity_filter_upper = severity_filter.upper()
            vulnerabilities_list = [
                vuln
                for vuln in vulnerabilities_list
                if (vuln.get("severity") or "").upper() == severity_filter_upper
            ]

        await self.enricher.enrich(vulnerabilities_list)

        # Actively-exploited (KEV) findings sort first, then by severity, then by
        # exploit probability (EPSS), then recency.
        vulnerabilities_list.sort(
            key=lambda x: (
                -int(bool(x.get("kev"))),
                -severity_rank(x.get("severity")),
                -(x.get("epss") or 0.0),
                -_timestamp(x.get("publish_date")),
                -_timestamp(x.get("modified_date")),
            )
        )

        await self._attach_triage_status(asset, vulnerabilities_list)
        return vulnerabilities_list, complete

    async def _attach_triage_status(
        self, asset: AssetResponse, findings: list[dict[str, Any]]
    ) -> None:
        """Tag each finding with its triage status from ``asset_cves`` (or 'open')."""
        cve_ids = [f["cve_id"] for f in findings if f.get("cve_id")]
        status_map = await findingsrepo.statuses(asset.id, cve_ids)
        for finding in findings:
            cve_id = finding.get("cve_id")
            finding["status"] = status_map.get(cve_id, "open") if cve_id else "open"

    async def get_monitoring_report(
        self, team_id: UUID, user_email: str, days: int = 7
    ) -> dict[str, Any]:
        """CVEs published in the last ``days`` affecting the team's assets.

        Read from the findings stored by the last scans, one entry per CVE.
        """
        user_assets = await Asset.filter(team_id=team_id, archived_at__isnull=True)
        if not user_assets:
            return {
                "message": "No assets registered for monitoring",
                "total_assets": 0,
            }

        page = await query_findings(
            team_id, FindingFilters(days=days, include_suppressed=True)
        )
        findings = page.findings
        recent: dict[str, dict[str, Any]] = {}
        for finding in findings:
            recent.setdefault(finding["cve_id"], finding)
        recent_cves = sorted(
            recent.values(),
            key=lambda x: (
                -severity_rank(x.get("severity")),
                -_timestamp(x.get("publish_date")),
            ),
        )
        by_severity = Counter(
            (cve.get("severity") or "").upper() for cve in recent_cves
        )

        return {
            "user_email": user_email,
            "report_period_days": days,
            "generated_at": datetime.now(UTC).isoformat(),
            "total_assets": len(user_assets),
            "assets": [
                {
                    "id": asset.id,
                    "name": asset.name,
                    "version": asset.version,
                    "description": asset.description,
                }
                for asset in user_assets
            ],
            "recent_vulnerabilities": recent_cves[:50],
            "vulnerability_summary": {
                "total_recent": len(recent_cves),
                "critical": by_severity["CRITICAL"],
                "high": by_severity["HIGH"],
                "medium": by_severity["MEDIUM"],
                "low": by_severity["LOW"],
            },
            "data_source": "NIST NVD + OSV.dev (as of the last scan)",
        }


def _timestamp(value: str | None) -> float:
    if not value:
        return 0
    return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
