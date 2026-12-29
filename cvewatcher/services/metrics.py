"""Prometheus metrics rendered from the database (no live NVD calls).

Metrics are aggregate across all users (no per-tenant labels), so the endpoint
can be scraped without authentication like a normal ``/metrics`` target.
"""

from hinoki.orm import Count

from cvewatcher.apps.inventory.models import Asset
from cvewatcher.services.findingsrepo import current_links


def _gauge(name: str, help_text: str, samples: list[tuple[dict, int]]) -> list[str]:
    lines = [f"# HELP {name} {help_text}", f"# TYPE {name} gauge"]
    for labels, value in samples:
        if labels:
            rendered = ",".join(f'{key}="{val}"' for key, val in labels.items())
            lines.append(f"{name}{{{rendered}}} {value}")
        else:
            lines.append(f"{name} {value}")
    return lines


async def render_metrics() -> str:
    assets_total = await Asset.filter(archived_at__isnull=True).acount()
    findings_total = await current_links().acount()
    severity_rows = (
        await current_links().group_by("cve__severity").aaggregate(n=Count())
    )
    status_rows = await current_links().group_by("status").aaggregate(n=Count())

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
            ({"severity": row["cve__severity"] or "UNKNOWN"}, int(row["n"]))
            for row in severity_rows
        ],
    )
    lines += _gauge(
        "cvewatcher_findings_by_status",
        "Findings grouped by triage status.",
        [({"status": row["status"] or "open"}, int(row["n"])) for row in status_rows],
    )
    return "\n".join(lines) + "\n"
