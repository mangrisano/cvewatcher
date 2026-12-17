"""Prometheus metrics rendered from the database (no live NVD calls).

Metrics are aggregate across all users (no per-tenant labels), so the endpoint
can be scraped without authentication like a normal ``/metrics`` target.
"""

from typing import Any

from hinoki.db import numbered_placeholders
from hinoki.orm import current_database

from cvewatcher.services.findingsrepo import VISIBLE_LINK_SQL

_CURRENT = (
    f" FROM asset_cves l JOIN assets a ON a.id = l.asset_id WHERE {VISIBLE_LINK_SQL}"
)


def _gauge(name: str, help_text: str, samples: list[tuple[dict, int]]) -> list[str]:
    lines = [f"# HELP {name} {help_text}", f"# TYPE {name} gauge"]
    for labels, value in samples:
        if labels:
            rendered = ",".join(f'{key}="{val}"' for key, val in labels.items())
            lines.append(f"{name}{{{rendered}}} {value}")
        else:
            lines.append(f"{name} {value}")
    return lines


async def _fetch(sql: str) -> list[dict[str, Any]]:
    database = current_database()
    return await database.afetch(numbered_placeholders(database.dialect, sql))


async def render_metrics() -> str:
    assets_total = int((await _fetch("SELECT COUNT(*) AS n FROM assets"))[0]["n"])
    findings_total = int((await _fetch(f"SELECT COUNT(*) AS n{_CURRENT}"))[0]["n"])
    severity_rows = await _fetch(
        "SELECT c.severity AS key, COUNT(*) AS n FROM asset_cves l"
        " JOIN assets a ON a.id = l.asset_id JOIN cves c ON c.id = l.cve_id"
        f" WHERE {VISIBLE_LINK_SQL} GROUP BY c.severity"
    )
    status_rows = await _fetch(
        f"SELECT l.status AS key, COUNT(*) AS n{_CURRENT} GROUP BY l.status"
    )

    lines: list[str] = []
    lines += _gauge(
        "cvewatcher_assets_total", "Registered assets.", [({}, assets_total)]
    )
    lines += _gauge(
        "cvewatcher_findings_total",
        "Asset-CVE findings.",
        [({}, findings_total)],
    )
    lines += _gauge(
        "cvewatcher_findings_by_severity",
        "Findings grouped by CVE severity.",
        [
            ({"severity": row["key"] or "UNKNOWN"}, int(row["n"]))
            for row in severity_rows
        ],
    )
    lines += _gauge(
        "cvewatcher_findings_by_status",
        "Findings grouped by triage status.",
        [({"status": row["key"] or "open"}, int(row["n"])) for row in status_rows],
    )
    return "\n".join(lines) + "\n"
