"""The team's projects. Packages get into one by importing its SBOM (api.assets)."""

from uuid import UUID

from hinoki import Caller, RouteGroup

from cvewatcher.api.common import http_error, team_of
from cvewatcher.apps.accounts.models import User
from cvewatcher.apps.inventory.models import Project
from cvewatcher.schemas import ProjectDeleted, ProjectInfo, ProjectList, ProjectWrite
from cvewatcher.security import can_edit_assets, can_read
from cvewatcher.services import audit
from cvewatcher.services import projects as service

projects = RouteGroup(tags=("Projects",), access=can_read)

_TAKEN = "A project with this name already exists"


async def _owned(project_id: UUID, team_id: UUID) -> Project:
    project = await Project.aget_or_none(id=project_id, team_id=team_id)
    if project is None:
        raise http_error(404, "Project not found")
    return project


@projects.get("/projects")
async def list_projects(caller: Caller[User]) -> ProjectList:
    """By name, with how many assets each one uses."""
    team_id = team_of(caller)
    counts = await service.asset_counts(team_id)
    rows = await Project.filter(team_id=team_id).order_by("sort_name")
    return ProjectList(
        projects=[
            ProjectInfo.from_model(row, assets=counts.get(row.id, 0)) for row in rows
        ]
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
    project = await _owned(project_id, team_id)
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
    project = await _owned(project_id, team_id)
    archived = await service.delete(project, by=caller.user.email)
    return ProjectDeleted(archived=len(archived))
