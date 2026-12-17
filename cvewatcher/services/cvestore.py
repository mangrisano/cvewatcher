import logging
from datetime import UTC, datetime
from typing import cast

from hinoki import db
from hinoki.db import numbered_placeholders
from hinoki.orm import current_database
from hinoki.schema import JsonValue

from cvewatcher.apps.inventory.models import Cve
from cvewatcher.services.nvd import CVEData, nist_client

logger = logging.getLogger(__name__)

# Rows written per transaction when storing a feed of recent CVEs.
_BATCH = 200


class CVEService:
    def __init__(self):
        self.nist_client = nist_client

    async def fetch_and_store_recent_cves(self, days: int = 7) -> int:
        try:
            recent_cves = await self.nist_client.get_recent_cves(days=days)
            stored_count = await self._store_all(recent_cves)

            logger.info(
                f"Stored {stored_count} recent CVEs out of {len(recent_cves)} retrieved"
            )
            return stored_count

        except Exception as e:
            logger.error(f"Error retrieving recent CVEs: {e}")
            raise

    async def _store_all(self, cves: list[CVEData]) -> int:
        stored_count = 0
        for start in range(0, len(cves), _BATCH):
            batch = cves[start : start + _BATCH]
            existing = {
                row.id: row
                for row in await Cve.filter(id__in=[c.cve_id for c in batch])
            }
            async with db.atomic():
                for cve_data in batch:
                    if await self._store_cve(existing.get(cve_data.cve_id), cve_data):
                        stored_count += 1
        return stored_count

    async def search_cves_for_asset(
        self, asset_name: str, version: str | None = None
    ) -> list[CVEData]:
        try:
            return await self.nist_client.search_cves_for_product(asset_name, version)
        except Exception as e:
            logger.error(f"Error in CVE search for asset {asset_name}: {e}")
            raise

    async def _store_cve(self, existing_cve: Cve | None, cve_data: CVEData) -> bool:
        modified = _utc(cve_data.modified_date)
        if existing_cve is not None:
            if (
                modified
                and existing_cve.modified_date is not None
                and modified > existing_cve.modified_date
            ):
                existing_cve.summary = cve_data.summary
                existing_cve.severity = cve_data.severity
                existing_cve.score = cve_data.score
                existing_cve.modified_date = modified
                existing_cve.affected_products = cast(
                    JsonValue, cve_data.affected_products
                )
                await existing_cve.asave()
                logger.debug(f"Updated existing CVE: {cve_data.cve_id}")
                return True
            return False

        values = {
            "id": cve_data.cve_id,
            "summary": cve_data.summary,
            "severity": cve_data.severity,
            "score": cve_data.score,
            "publish_date": _utc(cve_data.publish_date),
            "affected_products": cve_data.affected_products,
        }
        if modified is not None:
            values["modified_date"] = modified
        await Cve.acreate(**values)
        logger.debug(f"Stored new CVE: {cve_data.cve_id}")
        return True

    async def get_stored_cves(
        self, user_email: str, limit: int = 50, offset: int = 0
    ) -> list[Cve]:
        """Stored CVEs linked to the user's assets, newest first."""
        database = current_database()
        rows = await database.afetch(
            numbered_placeholders(
                database.dialect,
                "SELECT DISTINCT l.cve_id AS id FROM asset_cves l"
                " JOIN assets a ON a.id = l.asset_id WHERE a.user_email = ?",
            ),
            user_email,
        )
        ids = [row["id"] for row in rows]
        if not ids:
            return []
        # Newest first, undated last (as PostgreSQL sorted them in 2.x).
        return await (
            Cve.filter(id__in=ids)
            .order_by("-publish_date", "id")
            .offset(offset)
            .limit(limit)
        )


def _utc(value: datetime | None) -> datetime | None:
    """NVD timestamps carry no offset; they are UTC."""
    if value is None or value.tzinfo is not None:
        return value
    return value.replace(tzinfo=UTC)


cve_service = CVEService()
