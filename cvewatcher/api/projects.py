"""The team's projects. Packages get into one by importing its SBOM (api.assets)."""

from collections import defaultdict
from dataclasses import asdict
from uuid import UUID

from hinoki import Caller, RouteGroup

from cvewatcher.api.common import http_error, owned_project, team_of
from cvewatcher.apps.accounts.models import User
from cvewatcher.apps.inventory.models import Project
from cvewatcher.schemas import (
    ProjectDeleted,
    ProjectDetail,
    ProjectInfo,
    ProjectList,
    ProjectResolutions,
    ProjectSummary,
    ProjectWrite,
    ResolutionTime,
)
from cvewatcher.security import can_edit_assets, can_read
from cvewatcher.services import audit, projectstats
from cvewatcher.services import projects as service
from cvewatcher.services.projectstats import Exposure, Resolved

projects = RouteGroup(tags=("Projects",), access=can_read)

_TAKEN = "A project with this name already exists"


def _time(resolved: list[Resolved]) -> ResolutionTime:
    return ResolutionTime(
        count=len(resolved), median_days=projectstats.median_days(resolved)
    )


def _resolutions(resolved: list[Resolved]) -> ProjectResolutions:
    by_severity: dict[str, list[Resolved]] = defaultdict(list)
    for entry in resolved:
        by_severity[entry.severity].append(entry)
    return ProjectResolutions(
        days=projectstats.RESOLUTION_DAYS,
        total=_time(resolved),
        package_dropped=_time([r for r in resolved if r.package_dropped]),
        not_found=_time([r for r in resolved if not r.package_dropped]),
        by_severity={band: _time(found) for band, found in by_severity.items()},
    )


@projects.get("/projects")
async def list_projects(caller: Caller[User]) -> ProjectList:
    """By name, with how many assets each one uses and what affects them."""
    team_id = team_of(caller)
    counts = await service.asset_counts(team_id)
    exposure = await projectstats.exposure(team_id)
    rows = await Project.filter(team_id=team_id).order_by("sort_name")
    return ProjectList(
        projects=[
            ProjectSummary.from_model(
                row,
                assets=counts.get(row.id, 0),
                **asdict(exposure.get(row.id, Exposure())),
            )
            for row in rows
        ]
    )


@projects.get("/projects/{project_id}")
async def get_project(project_id: UUID, caller: Caller[User]) -> ProjectDetail:
    """With how long its vulnerabilities took to be resolved."""
    team_id = team_of(caller)
    project = await owned_project(project_id, team_id)
    exposure = await projectstats.exposure(team_id)
    return ProjectDetail(
        id=project.id,
        name=project.name,
        assets=len(await service.asset_ids(project.id)),
        created_at=project.created_at,
        last_import_at=project.last_import_at,
        **asdict(exposure.get(project.id, Exposure())),
        resolutions=_resolutions(await projectstats.resolved(project.id)),
    )


@projects.post("/projects", access=can_edit_assets, status=201, atomic=True)
async def create_project(body: ProjectWrite, caller: Caller[User]) -> ProjectInfo:
    team_id = team_of(caller)
    await service.lock_team(team_id)
    if await service.named(team_id, body.name) is not None:
        raise http_error(409, _TAKEN)
    project = await service.create(team_id, body.name, by=caller.user.email)
    return ProjectInfo.from_model(project, assets=0)


@projects.patch("/projects/{project_id}", access=can_edit_assets, atomic=True)
async def rename_project(
    project_id: UUID, body: ProjectWrite, caller: Caller[User]
) -> ProjectInfo:
    team_id = team_of(caller)
    await service.lock_team(team_id)
    project = await owned_project(project_id, team_id)
    other = await service.named(team_id, body.name)
    if other is not None and other.id != project.id:
        raise http_error(409, _TAKEN)
    if project.name != body.name:
        details = {"from": project.name, "to": body.name}
        project.name = body.name
        await project.asave()
        await audit.record(
            audit.Action.PROJECT_RENAMED,
            caller.user.email,
            team_id=team_id,
            details=details,
        )
    counts = await service.asset_counts(team_id)
    return ProjectInfo.from_model(project, assets=counts.get(project.id, 0))


@projects.delete("/projects/{project_id}", access=can_edit_assets, atomic=True)
async def delete_project(project_id: UUID, caller: Caller[User]) -> ProjectDeleted:
    """Its assets stay if another project uses them, or if added on their own."""
    team_id = team_of(caller)
    await service.lock_team(team_id)
    project = await owned_project(project_id, team_id)
    archived = await service.delete(project, by=caller.user.email)
    return ProjectDeleted(archived=len(archived))
