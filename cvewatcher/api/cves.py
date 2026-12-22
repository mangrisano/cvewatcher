"""Stored CVEs, live NVD search, and the admin's feed import."""

import logging
from typing import Annotated, Any

from hinoki import Caller, Field, RouteGroup, http
from hinoki.porting import fastapi
from hinoki.schema import JsonObject

from cvewatcher.api.common import count_live_lookup, http_error, team_of
from cvewatcher.apps.accounts.models import User
from cvewatcher.schemas import CVEResponse, VulnerabilityResponse
from cvewatcher.security import admin, data_read
from cvewatcher.services.cvestore import cve_service
from cvewatcher.services.findingsquery import FindingFilters, query_findings

logger = logging.getLogger(__name__)

cves = RouteGroup(tags=("CVE",), access=data_read)


class FetchRecentQuery(fastapi.Schema):
    days: Annotated[int, Field(ge=1, le=30, description="Days back to search")] = 7


class RecentQuery(fastapi.Schema):
    limit: Annotated[
        int, Field(ge=1, le=100, description="Number of CVE to return")
    ] = 20
    offset: Annotated[int, Field(ge=0, description="Number of CVE to skip")] = 0


class SearchQuery(fastapi.Schema):
    product: Annotated[str, Field(max_length=200, description="Product name to search")]
    version: (
        Annotated[str, Field(max_length=50, description="Product version (optional)")]
        | None
    ) = None


def _public_affected_products(products: Any) -> list[Any]:
    """Drop any legacy per-asset tracking entries (which carried tenant data).

    Defence in depth: the tenant tracking now lives in ``asset_cves``, but a
    database that never ran 2.x's scrub migration could still have such dicts
    in ``cves.affected_products``; never expose them.
    """
    if not isinstance(products, list):
        return []
    return [
        product
        for product in products
        if not (isinstance(product, dict) and "user_email" in product)
    ]


@cves.get("/cves/fetch-recent", access=admin)
async def fetch_recent_cves(query: http.Query[FetchRecentQuery]) -> JsonObject:
    try:
        stored_count = await cve_service.fetch_and_store_recent_cves(days=query.days)
    except Exception:
        logger.exception("Error retrieving recent CVEs")
        raise http_error(500, "Error retrieving CVEs")
    return {
        "message": f"Retrieved and saved {stored_count} CVEs from the last "
        f"{query.days} days",
        "stored_count": stored_count,
        "days": query.days,
    }


@cves.get("/cves/recent")
async def get_recent_cves(
    query: http.Query[RecentQuery], caller: Caller[User]
) -> list[CVEResponse]:
    try:
        rows = await cve_service.get_stored_cves(
            team_of(caller), limit=query.limit, offset=query.offset
        )
    except Exception:
        logger.exception("Error retrieving stored CVEs")
        raise http_error(500, "Error retrieving CVEs")
    return [
        CVEResponse(
            cve_id=cve.id,
            summary=cve.summary or None,
            severity=cve.severity or None,
            score=float(cve.score) if cve.score else None,
            publish_date=cve.publish_date.isoformat() if cve.publish_date else None,
            modified_date=cve.modified_date.isoformat() if cve.modified_date else None,
            affected_products=_public_affected_products(cve.affected_products),
        )
        for cve in rows
    ]


@cves.get("/cves/vulnerabilities")
async def check_my_vulnerabilities(caller: Caller[User]) -> list[VulnerabilityResponse]:
    """All your findings as stored by the last scans, every triage status."""
    page = await query_findings(
        team_of(caller), FindingFilters(include_suppressed=True)
    )
    return [VulnerabilityResponse(**finding) for finding in page.findings]


@cves.get("/cves/search")
async def search_cves(
    query: http.Query[SearchQuery], caller: Caller[User]
) -> JsonObject:
    count_live_lookup(caller.user.email)
    try:
        found = await cve_service.search_cves_for_asset(query.product, query.version)
    except Exception:
        logger.exception("Error searching CVEs for product %s", query.product)
        raise http_error(500, "Error searching CVEs")
    answer: dict[str, Any] = {
        "product": query.product,
        "version": query.version,
        "cve_count": len(found),
        "cves": [
            {
                "cve_id": cve.cve_id,
                "summary": cve.summary,
                "severity": cve.severity,
                "score": cve.score,
                "publish_date": cve.publish_date.isoformat()
                if cve.publish_date
                else None,
                "modified_date": cve.modified_date.isoformat()
                if cve.modified_date
                else None,
                "affected_products": cve.affected_products,
                "references": cve.references,
            }
            for cve in found
        ],
    }
    return answer
