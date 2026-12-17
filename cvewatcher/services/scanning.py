"""Running scans outside the scheduled cycle: on request, or as a job."""

import logging
from typing import Any
from uuid import UUID

from cvewatcher.apps.inventory.models import Asset
from cvewatcher.config import get_settings
from cvewatcher.services.alerts import deliver_alerts, extract_alerts
from cvewatcher.services.monitoring import CVEMonitoringService
from cvewatcher.services.notifications import build_notifiers_from_env

logger = logging.getLogger(__name__)


async def scan_and_alert(
    service: CVEMonitoringService, assets: list[Asset]
) -> list[dict[str, Any]]:
    """Scan the assets and alert on what changed."""
    results = await service.monitor_assets(assets)
    # A scan records new findings as seen: alert now or the next cycle never will.
    await deliver_alerts(
        extract_alerts({"asset_results": results}), build_notifiers_from_env()
    )
    return results


def scan_new_assets_enabled() -> bool:
    return get_settings().scan_new_assets


async def scan_assets(asset_ids: list[UUID]) -> None:
    """Scan freshly created or changed assets (run by the ``scan_assets`` job)."""
    assets = await Asset.filter(id__in=asset_ids) if asset_ids else []
    await scan_and_alert(CVEMonitoringService(), assets)
