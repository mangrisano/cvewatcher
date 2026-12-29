"""Small helpers shared by the actions."""

import json
import re
from typing import Any
from uuid import UUID

from hinoki import Caller, Schema, errors, http

from cvewatcher.apps.accounts.models import User
from cvewatcher.apps.inventory.models import Asset, Project
from cvewatcher.schemas import FINDING_ID_MAX_LENGTH, FINDING_ID_PATTERN
from cvewatcher.services.sbom import ParsedSbom, SbomError, parse_sbom
from cvewatcher.utils import ratelimit

MAX_SBOM_BYTES = 5 * 1024 * 1024

_FINDING_ID = re.compile(FINDING_ID_PATTERN)


def http_error(
    status: int, detail: str, headers: dict[str, str] | None = None
) -> errors.APIError:
    """FastAPI's ``HTTPException``: written ``{"detail": ...}`` by the profile.

    The code is required: without one an ``APIError`` is ``internal_error`` and
    answered ``500`` whatever its status.
    """
    return errors.APIError(
        detail, status=status, code=f"http_{status}", headers=headers
    )


def too_many(detail: str, retry_after: int) -> errors.APIError:
    return http_error(429, detail, {"Retry-After": str(retry_after)})


def client_ip(request: http.Request) -> str:
    return request.client[0] if request.client else "unknown"


def team_of(caller: Caller[User]) -> UUID:
    """The team whose data the request is about; for the ``can_*`` policies only."""
    team_id = caller.claims["team_id"]
    assert isinstance(team_id, UUID)
    return team_id


async def owned_asset(asset_id: UUID, team_id: UUID) -> Asset:
    """The ``{asset_id}`` asset of the team; 404 if missing or another team's."""
    asset = await Asset.aget_or_none(id=asset_id, team_id=team_id)
    if asset is None:
        raise http_error(404, "Asset not found")
    return asset


async def tracked_asset(asset_id: UUID, team_id: UUID) -> Asset:
    """As :func:`owned_asset`, to change or scan it: 409 if it is archived."""
    asset = await owned_asset(asset_id, team_id)
    if asset.archived_at is not None:
        raise http_error(409, "This asset is archived: add it again to track it")
    return asset


async def owned_project(project_id: UUID, team_id: UUID) -> Project:
    """The project of the team; 404 if missing or another team's."""
    project = await Project.aget_or_none(id=project_id, team_id=team_id)
    if project is None:
        raise http_error(404, "Project not found")
    return project


def check_finding_id(cve_id: str) -> None:
    """Hinoki enforces no constraint on a path parameter: check it here."""
    if len(cve_id) > FINDING_ID_MAX_LENGTH or not _FINDING_ID.match(cve_id):
        raise http_error(422, "Invalid finding id")


def count_live_lookup(user_email: str) -> None:
    """Count a request that queries NVD / OSV.dev live; 429 once over the quota."""
    limiter = ratelimit.live_lookup_rate_limiter
    retry_after = limiter.retry_after(user_email)
    if retry_after:
        raise too_many("Too many scans or searches, try again later", retry_after)
    limiter.record_failure(user_email)


def sbom_from(request: http.Request) -> ParsedSbom:
    """The SBOM sent as the request's body; 413 or 400 if it cannot be read."""
    body = request.body
    if len(body) > MAX_SBOM_BYTES:
        raise http_error(413, "The SBOM is larger than 5 MB")
    try:
        document = json.loads(body)
    except (ValueError, RecursionError):
        raise http_error(400, "The SBOM is not valid JSON")
    try:
        return parse_sbom(document)
    except SbomError as e:
        raise http_error(400, str(e))
    except RecursionError:
        raise http_error(400, "The SBOM is nested too deeply")


def json_ready(value: Any) -> Any:
    """Plain JSON values for a free-form answer (datetimes and UUIDs as text)."""
    if isinstance(value, dict):
        return {str(k): json_ready(v) for k, v in value.items()}
    if isinstance(value, list | tuple):
        return [json_ready(v) for v in value]
    if isinstance(value, UUID):
        return str(value)
    if hasattr(value, "isoformat"):
        return value.isoformat()
    return value


def optional_body[S: Schema](request: http.Request, schema: type[S]) -> S | None:
    """A JSON body read by hand: Hinoki takes no optional body, nor one on DELETE.

    No body (or ``null``) is ``None``; invalid JSON or values answer ``422``.
    """
    if not request.body.strip():
        return None
    try:
        data = json.loads(request.body)
    except ValueError:
        raise http_error(422, "JSON decode error") from None
    if data is None:
        return None
    return schema.validate(data)
