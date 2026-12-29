"""Projects: which of the team's products use which packages.

An import replaces what a project uses. A package no project uses any more is
archived: not scanned nor listed, its findings resolved, its history kept.
Those added on their own (``Asset.standalone``) are never archived.

Everything here runs in the caller's transaction, after :func:`lock_team`.
"""

from collections import defaultdict
from collections.abc import Collection, Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from uuid import UUID

from hinoki.orm import Count

from cvewatcher.apps.inventory.models import (
    Asset,
    AssetCve,
    Project,
    ProjectAsset,
    ProjectPastAsset,
)
from cvewatcher.services import audit, findingsrepo, teams
from cvewatcher.services.sbom import Package

# Values per IN (...): SQLite and PostgreSQL bound a statement's parameters.
_BATCH = 500

type _Key = tuple[str, str | None, str | None]


@dataclass
class Imported:
    created: list[Asset] = field(default_factory=list)
    restored: list[Asset] = field(default_factory=list)
    # Already tracked, whatever brought them in.
    existing: list[Asset] = field(default_factory=list)
    # No longer used by the project; ``archived`` are those nobody uses.
    removed: list[Asset] = field(default_factory=list)
    archived: list[Asset] = field(default_factory=list)

    @property
    def to_scan(self) -> list[UUID]:
        return [asset.id for asset in (*self.created, *self.restored)]


async def lock_team(team_id: UUID) -> None:
    """One import, or change of projects, at a time in a team.

    Otherwise one could archive a package while another starts to use it.
    """
    await teams.locked(team_id)


async def named(team_id: UUID, name: str) -> Project | None:
    return await Project.aget_or_none(team_id=team_id, sort_name=name.lower())


async def create(team_id: UUID, name: str, *, by: str) -> Project:
    project = await Project.acreate(team_id=team_id, name=name)
    await audit.record(
        audit.Action.PROJECT_CREATED, by, team_id=team_id, details={"name": name}
    )
    return project


async def asset_counts(team_id: UUID) -> dict[UUID, int]:
    rows = await (
        ProjectAsset.filter(project__team_id=team_id)
        .group_by("project_id")
        .aaggregate(n=Count())
    )
    return {row["project_id"]: int(row["n"]) for row in rows}


async def by_asset(asset_ids: Collection[UUID]) -> dict[UUID, list[Project]]:
    """The projects that use each asset, by name."""
    found: dict[UUID, list[Project]] = defaultdict(list)
    for batch in _batches(asset_ids):
        links = await ProjectAsset.filter(asset_id__in=batch).select_related("project")
        for link in links:
            found[link.asset_id].append(link.project)
    for projects in found.values():
        projects.sort(key=lambda project: project.sort_name)
    return found


async def asset_ids(project_id: UUID) -> list[UUID]:
    links = await ProjectAsset.filter(project_id=project_id)
    return [link.asset_id for link in links]


async def import_packages(
    team_id: UUID,
    packages: Iterable[Package],
    *,
    project: Project | None,
    source: str | None,
    by: str,
) -> Imported:
    """Track the packages; with a project, they become all that it uses.

    ``source`` is the name the SBOM gives itself.
    """
    result = Imported()
    label = project.name if project is not None else source
    description = f"Imported from SBOM: {label}" if label else None
    tracked: dict[_Key, Asset] = {}
    # Of two with the same identity, the one not archived wins.
    for asset in await Asset.filter(team_id=team_id):
        key = (asset.name, asset.version, asset.ecosystem)
        if key not in tracked or asset.archived_at is None:
            tracked[key] = asset
    missing = []
    for package in packages:
        found = tracked.get((package.name, package.version, package.ecosystem))
        if found is None:
            missing.append(
                {
                    "name": package.name,
                    "version": package.version,
                    "ecosystem": package.ecosystem,
                    "team_id": team_id,
                    "user_email": by,
                    "description": description,
                    "standalone": project is None,
                }
            )
        elif found.archived_at is None:
            result.existing.append(found)
        else:
            result.restored.append(found)
    details = {"source": "sbom", "project": label}
    if missing:
        result.created = list(await Asset.abulk_create(missing))
        await audit.record_assets(
            audit.Action.ASSET_CREATED, result.created, by=by, details=details
        )
    await restore(result.restored, standalone=project is None, by=by, details=details)
    if project is not None:
        await _replace(project, result, by=by)
    return result


async def _replace(project: Project, result: Imported, *, by: str) -> None:
    """Make the assets of the import the ones the project uses."""
    used = {a.id for a in (*result.created, *result.restored, *result.existing)}
    now = datetime.now(UTC)
    links = {
        link.asset_id: link for link in await ProjectAsset.filter(project_id=project.id)
    }
    linked = set(links)
    added = [
        {"project_id": project.id, "asset_id": asset_id} for asset_id in used - linked
    ]
    if added:
        await ProjectAsset.abulk_create(added, returning=False)
    dropped = linked - used
    for batch in _batches(dropped):
        await ProjectAsset.filter(project_id=project.id, asset_id__in=batch).adelete()
        result.removed += await Asset.filter(id__in=batch)
    if dropped:
        past = [
            {
                "project_id": project.id,
                "asset_id": asset_id,
                "added_at": links[asset_id].added_at,
                "removed_at": now,
            }
            for asset_id in dropped
        ]
        await ProjectPastAsset.abulk_create(past, returning=False)
    result.archived = await archive_unused(result.removed, project.name, by=by)
    project.last_import_at = now
    await project.asave()
    await audit.record(
        audit.Action.PROJECT_IMPORTED,
        by,
        team_id=project.team_id,
        details={
            "name": project.name,
            "added": len(added),
            "removed": len(dropped),
            "archived": len(result.archived),
        },
    )


async def delete(project: Project, *, by: str) -> list[Asset]:
    """Delete the project; the assets archived because only it used them."""
    links = await ProjectAsset.filter(project_id=project.id).select_related("asset")
    assets = [link.asset for link in links]
    await Project.adelete(id=project.id)
    archived = await archive_unused(assets, project.name, by=by)
    await audit.record(
        audit.Action.PROJECT_DELETED,
        by,
        team_id=project.team_id,
        details={"name": project.name, "archived": len(archived)},
    )
    return archived


async def archive_unused(
    assets: Iterable[Asset], project_name: str, *, by: str
) -> list[Asset]:
    """Archive those that no project uses and that nobody added on their own."""
    candidates = {a.id: a for a in assets if not a.standalone and a.archived_at is None}
    for batch in _batches(list(candidates)):
        for link in await ProjectAsset.filter(asset_id__in=batch):
            candidates.pop(link.asset_id, None)
    now = datetime.now(UTC)
    for batch in _batches(candidates):
        await Asset.filter(id__in=batch).aupdate({"archived_at": now})
        gone = await AssetCve.filter(
            asset_id__in=batch, resolved_at__isnull=True
        ).aupdate({"resolved_at": now, "updated_at": now})
        by_asset: dict[UUID, list[AssetCve]] = defaultdict(list)
        for finding in gone:
            by_asset[finding.asset_id].append(finding)
        for asset_id, findings in by_asset.items():
            await findingsrepo.record_resolved(
                candidates[asset_id], findings, "asset_archived", by=by
            )
    archived = list(candidates.values())
    for asset in archived:
        asset.archived_at = now
    await audit.record_assets(
        audit.Action.ASSET_ARCHIVED, archived, by=by, details={"project": project_name}
    )
    return archived


async def restore(
    assets: Collection[Asset],
    *,
    standalone: bool,
    by: str,
    details: dict[str, str | None] | None = None,
) -> None:
    """Track archived assets again; the caller scans them.

    The scan reopens the findings that still apply; triaged ones keep their status.
    """
    changes = {
        "archived_at": None,
        "last_scanned_at": None,
        "standalone": standalone,
    }
    for batch in _batches([asset.id for asset in assets]):
        await Asset.filter(id__in=batch).aupdate(changes)
    for asset in assets:
        for name, value in changes.items():
            setattr(asset, name, value)
    await audit.record_assets(
        audit.Action.ASSET_RESTORED, assets, by=by, details=details
    )


def _batches(ids: Iterable[UUID]) -> Iterable[list[UUID]]:
    wanted = list(ids)
    return [wanted[i : i + _BATCH] for i in range(0, len(wanted), _BATCH)]
