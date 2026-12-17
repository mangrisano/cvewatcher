"""Scheduled per-user email digest of active findings.

Reads persisted findings (the ``asset_cves`` association populated by the
monitoring cycle) so it never calls NVD, and emails each user a summary of
their active (non-suppressed) findings. Opt-in via ``DIGEST_ENABLED``.
"""

import logging
from typing import Any

from hinoki.db import numbered_placeholders
from hinoki.orm import current_database

from cvewatcher.config import get_settings
from cvewatcher.schemas import SUPPRESSED_STATUSES
from cvewatcher.services.findingsrepo import VISIBLE_LINK_SQL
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


async def _fetch(sql: str, *params: Any) -> list[dict[str, Any]]:
    database = current_database()
    return await database.afetch(numbered_placeholders(database.dialect, sql), *params)


async def run_digest_cycle() -> int:
    """Email every user with active findings a summary. Returns emails sent."""
    if not digest_enabled():
        return 0

    sent = 0
    suppressed = sorted(SUPPRESSED_STATUSES)
    marks = ", ".join("?" for _ in suppressed)
    try:
        emails = [
            row["user_email"]
            for row in await _fetch("SELECT DISTINCT user_email FROM assets")
        ]
        for email in emails:
            # A NULL status (none in 3.x) is left out, as NOT IN did in 2.x.
            rows = await _fetch(
                "SELECT c.id AS cve_id, c.severity AS severity, a.name AS name,"
                " a.version AS version, l.status AS status"
                " FROM asset_cves l JOIN cves c ON c.id = l.cve_id"
                " JOIN assets a ON a.id = l.asset_id"
                f" WHERE a.user_email = ? AND l.status NOT IN ({marks})"
                f" AND {VISIBLE_LINK_SQL}",
                email,
                *suppressed,
            )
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
