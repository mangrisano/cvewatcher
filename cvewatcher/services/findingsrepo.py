"""Persistence of findings: the ``asset_cves`` links and the shared ``cves`` rows.

The ORM finds the worker's database from the context (a request, a job, a hook
or a test's ``use_database``), so nothing here takes a connection.
"""

import logging
from collections.abc import Iterable
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from hinoki import UNSET, Unset, db
from hinoki.orm import QuerySet

from cvewatcher.apps.inventory.models import Asset, AssetCve, Cve
from cvewatcher.schemas import FindingStatus
from cvewatcher.services import audit
from cvewatcher.services.severity import severity_band

logger = logging.getLogger(__name__)


def current_links() -> QuerySet[AssetCve]:
    """The findings still current: not resolved by a scan or an identity change.

    "Seen in the asset's last complete scan" needs no test of its own:
    close_scan resolves every link that scan did not see (and migration
    inventory 0002 did the same for the links hidden before it), so an
    unresolved link was seen in it.
    """
    return AssetCve.filter(resolved_at__isnull=True)


async def statuses(asset_id: UUID, cve_ids: Iterable[str]) -> dict[str, str]:
    """Triage status of the given CVEs on an asset (only those linked)."""
    wanted = list(cve_ids)
    if not wanted:
        return {}
    rows = await AssetCve.filter(asset_id=asset_id, cve_id__in=wanted)
    return {row.cve_id: row.status for row in rows}


async def links(asset_id: UUID, candidates: Iterable[str]) -> dict[str, AssetCve]:
    """The asset's existing links among the given CVE ids, keyed by CVE id.

    Only the candidate ids are queried, so this never scans the whole table.
    """
    wanted = list(candidates)
    if not wanted:
        return {}
    rows = await AssetCve.filter(asset_id=asset_id, cve_id__in=wanted)
    return {row.cve_id: row for row in rows}


async def record(
    asset_id: UUID,
    finding: dict[str, Any],
    kev_known: bool = False,
    seen_at: datetime | None = None,
    link: AssetCve | None = None,
    *,
    complete: bool = True,
) -> AssetCve:
    """Store a finding seen by a scan: refresh the CVE, create or touch the link.

    ``kev_known`` says whether the KEV catalog was available, so a missing
    catalog is not recorded as "not in KEV". ``complete`` says whether every
    source answered: if not, the one that names the fixed versions may be the
    one missing, so having none does not erase those stored. Run it inside ``db.atomic()``.
    """
    cve_id = finding["cve_id"]
    now = datetime.now(UTC)
    # The shared CVE row holds only global metadata; the per-asset link lives in
    # ``asset_cves`` (no tenant data there).
    values: dict[str, Any] = {
        name: finding[name]
        for name in ("summary", "severity", "score", "epss")
        if finding.get(name) is not None
    }
    published = parse_date(finding.get("publish_date"))
    if published is not None:
        values["publish_date"] = published
    if kev_known:
        values["kev"] = bool(finding.get("kev"))
    # 2.x stamped modified_date on every insert and update (SQL onupdate).
    values["modified_date"] = now
    # Saved as an instance, so Cve.before_save refreshes its sort keys.
    cve = await Cve.aget_or_none(id=cve_id)
    if cve is None:
        await Cve.acreate(id=cve_id, **values)
    else:
        for name, value in values.items():
            setattr(cve, name, value)
        await cve.asave()

    if link is None:
        link = await AssetCve.aget_or_none(asset_id=asset_id, cve_id=cve_id)
    reason = finding.get("relevance_reason")
    fixed_versions = finding.get("fixed_versions") or None
    if link is None:
        return await AssetCve.acreate(
            asset_id=asset_id,
            cve_id=cve_id,
            kev=bool(finding.get("kev")) if kev_known else None,
            severity=severity_band(finding.get("severity")),
            last_seen=seen_at or now,
            relevance_reason=reason,
            fixed_versions=fixed_versions,
        )
    if fixed_versions or complete:
        link.fixed_versions = fixed_versions
    link.last_seen = seen_at or now
    link.relevance_reason = reason
    link.updated_at = now
    # Back after being resolved: current again, first_seen unchanged.
    link.resolved_at = None
    await link.asave()
    return link


def returns_as_new(link: AssetCve) -> bool:
    """Whether a stored finding seen again counts as a new vulnerability.

    An untriaged one that had been resolved does, as when resolving deleted
    it. A triaged one that comes back keeps its status and is not reported
    again.
    """
    return link.resolved_at is not None and link.status == FindingStatus.OPEN.value


async def close_scan(asset: Asset, scanned_at: datetime) -> None:
    """Mark a complete scan: findings it did not see are resolved.

    They are kept, with their triage status, so that how long they were open
    can be measured and their status survives if they come back.
    """
    await Asset.aupdate_where({"id": asset.id}, {"last_scanned_at": scanned_at})
    asset.last_scanned_at = scanned_at
    current = AssetCve.filter(asset_id=asset.id, resolved_at__isnull=True)
    resolved = {"resolved_at": scanned_at, "updated_at": scanned_at}
    gone = [
        *await current.filter(last_seen__isnull=True).aupdate(resolved),
        *await current.filter(last_seen__lt=scanned_at).aupdate(resolved),
    ]
    await record_resolved(asset, gone, "not_found_by_scan", by=None)


async def set_status(
    asset: Asset,
    cve_id: str,
    status: str,
    notes: str | None | Unset = UNSET,
    *,
    by: str,
) -> AssetCve:
    """Create or update the triage status of an (asset, CVE) finding.

    What changed goes to the audit log, as done by ``by`` (an email).
    ``notes`` left ``UNSET`` keeps the stored ones; ``None`` clears them.
    """
    async with db.atomic():
        link = await AssetCve.aget_or_none(asset_id=asset.id, cve_id=cve_id)
        await _record_triage(asset, cve_id, link, status, notes, by)
        if link is None:
            # The finding may not have been stored yet: the shared CVE row must
            # exist first (foreign key).
            if not await Cve.filter(id=cve_id).aexists():
                await Cve.acreate(id=cve_id)
            return await AssetCve.acreate(
                asset_id=asset.id,
                cve_id=cve_id,
                last_seen=datetime.now(UTC),
                status=status,
                notes=None if notes is UNSET else notes,
            )
        link.status = status
        if notes is not UNSET:
            link.notes = notes
        link.updated_at = datetime.now(UTC)
        await link.asave()
        return link


async def _record_triage(
    asset: Asset,
    cve_id: str,
    link: AssetCve | None,
    status: str,
    notes: str | None | Unset,
    by: str,
) -> None:
    """Record a new status, new notes or both; nothing if neither changes."""
    old_status = link.status if link is not None else FindingStatus.OPEN.value
    old_notes = (link.notes if link is not None else None) or None
    details: dict[str, Any] = {}
    if notes is not UNSET and (notes or None) != old_notes:
        details["notes"] = notes or None
    action = audit.Action.FINDING_NOTES_CHANGED
    if status != old_status:
        action = audit.Action.FINDING_STATUS_CHANGED
        details = {"from": old_status, "to": status, **details}
    if details:
        await audit.record_findings(asset, [(action, cve_id, details)], by=by)


async def record_resolved(
    asset: Asset, links: Iterable[AssetCve], reason: str, *, by: str | None
) -> None:
    """Write to the audit log why the findings, already updated, were resolved."""
    await audit.record_findings(
        asset,
        [
            (audit.Action.FINDING_RESOLVED, link.cve_id, {"reason": reason})
            for link in links
        ],
        by=by,
    )


async def resolve_untriaged(asset: Asset, *, by: str) -> None:
    """Resolve the asset's current ``open`` links, within the caller's transaction.

    For a change of the asset's identity: they belonged to the old one, and
    the rescan reopens those that still apply.
    """
    now = datetime.now(UTC)
    gone = await AssetCve.filter(
        asset_id=asset.id, status=FindingStatus.OPEN.value, resolved_at__isnull=True
    ).aupdate({"resolved_at": now, "updated_at": now})
    await record_resolved(asset, gone, "asset_changed", by=by)


def parse_date(value: str | None) -> datetime | None:
    """Parse an ISO timestamp as aware UTC, the form ``cves.publish_date`` holds."""
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (AttributeError, TypeError, ValueError):
        return None
    if parsed.tzinfo is None:
        # NVD and OSV.dev publish UTC without an offset.
        return parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)
