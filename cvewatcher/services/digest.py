"""Scheduled per-user email digest of active findings.

Reads persisted findings (the ``asset_cves`` association populated by the
monitoring cycle) so it never calls NVD, and emails each user a summary of
their active (non-suppressed) findings. Opt-in via ``DIGEST_ENABLED``.
"""

import logging
from typing import Any

from hinoki.orm import Count

from cvewatcher.apps.inventory.models import Asset
from cvewatcher.config import get_settings
from cvewatcher.schemas import SUPPRESSED_STATUSES
from cvewatcher.services.findingsrepo import current_links
from cvewatcher.services.notifications import send_email

logger = logging.getLogger(__name__)


def digest_enabled() -> bool:
    return get_settings().digest_enabled


def _format_digest(rows: list[dict[str, Any]]) -> str:
    lines = []
    for row in rows:
        version = f" v{row['version']}" if row["version"] else ""
        lines.append(
            f"{row['cve_id']} [{row['severity'] or 'UNKNOWN'}] {row['name']}{version} "
            f"— status: {row['status']}"
        )
    return "\n".join(lines)


async def _active_findings(email: str) -> list[dict[str, Any]]:
    """The user's current, non-suppressed findings, as rows for the digest."""
    links = await (
        current_links()
        .filter(asset__user_email=email, status__not_in=sorted(SUPPRESSED_STATUSES))
        .select_related("asset", "cve")
        .order_by("cve_id")
    )
    return [
        {
            "cve_id": link.cve_id,
            "severity": link.cve.severity,
            "name": link.asset.name,
            "version": link.asset.version,
            "status": link.status,
        }
        for link in links
    ]


async def run_digest_cycle() -> int:
    """Email every user with active findings a summary. Returns emails sent."""
    if not digest_enabled():
        return 0

    sent = 0
    try:
        owners = await Asset.all().group_by("user_email").aaggregate(n=Count())
        for email in (row["user_email"] for row in owners):
            rows = await _active_findings(email)
            if not rows:
                continue
            subject = f"CVE Watcher digest: {len(rows)} active finding(s)"
            if await send_email([email], subject, _format_digest(rows)):
                sent += 1
        logger.info("Digest cycle complete: %d email(s) sent", sent)
        return sent
    except Exception as e:
        logger.error("Digest cycle failed: %s", e)
        return sent
