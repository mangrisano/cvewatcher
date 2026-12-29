"""Scheduled per-user email digest of active findings.

Reads persisted findings (the ``asset_cves`` association populated by the
monitoring cycle) so it never calls NVD, and emails each user a summary of the
active (non-suppressed) findings of their teams. Opt-in via ``DIGEST_ENABLED``.
"""

import logging
from collections import defaultdict
from typing import Any

from cvewatcher.apps.accounts.models import Membership, Team
from cvewatcher.config import get_settings
from cvewatcher.schemas import SUPPRESSED_STATUSES
from cvewatcher.services import projects
from cvewatcher.services.findingsrepo import current_links
from cvewatcher.services.notifications import queue_email, used_by

logger = logging.getLogger(__name__)


def digest_enabled() -> bool:
    return get_settings().digest_enabled


def _format_digest(rows: list[dict[str, Any]]) -> str:
    lines = []
    for row in rows:
        version = f" v{row['version']}" if row["version"] else ""
        team = f" (team {row['team']})" if row.get("team") else ""
        lines.append(
            f"{row['cve_id']} [{row['severity'] or 'UNKNOWN'}] {row['name']}{version}"
            f"{used_by(row.get('projects'))} — status: {row['status']}{team}"
        )
    return "\n".join(lines)


async def _active_findings(team: Team) -> list[dict[str, Any]]:
    """The team's current, non-suppressed findings, as rows for the digest."""
    links = await (
        current_links()
        .filter(asset__team_id=team.id, status__not_in=sorted(SUPPRESSED_STATUSES))
        .select_related("asset", "cve")
        .order_by("cve_id")
    )
    used = await projects.by_asset({link.asset_id for link in links})
    return [
        {
            "cve_id": link.cve_id,
            "severity": link.cve.severity,
            "name": link.asset.name,
            "version": link.asset.version,
            "status": link.status,
            "projects": [p.name for p in used.get(link.asset_id, [])],
            "team": None if team.personal else team.name,
        }
        for link in links
    ]


async def run_digest_cycle() -> int:
    """Email every user with active findings a summary. Returns emails sent."""
    if not digest_enabled():
        return 0

    sent = 0
    try:
        findings: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for team in await Team.all().order_by("-personal", "name", "id"):
            if not (rows := await _active_findings(team)):
                continue
            members = await Membership.filter(team_id=team.id).select_related("user")
            for member in members:
                findings[member.user.email] += rows
        for email, rows in findings.items():
            subject = f"CVE Watcher digest: {len(rows)} active finding(s)"
            if await queue_email([email], subject, _format_digest(rows)):
                sent += 1
        logger.info("Digest cycle complete: %d email(s) sent", sent)
        return sent
    except Exception as e:
        logger.error("Digest cycle failed: %s", e)
        return sent
