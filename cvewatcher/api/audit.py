"""The audit log: your team's and your own account's events, whoever you are."""

from datetime import date, datetime
from typing import Annotated
from uuid import UUID
from zoneinfo import ZoneInfo

from hinoki import Caller, Field, RouteGroup, http
from hinoki.porting import fastapi

from cvewatcher.api.common import http_error, team_of
from cvewatcher.apps.accounts.models import User
from cvewatcher.apps.audit.models import AuditEvent
from cvewatcher.schemas import (
    AuditEventResponse,
    AuditLog,
    ChangeResponse,
    ChangesDay,
    RecentChanges,
)
from cvewatcher.security import can_read
from cvewatcher.services import audit, changes

audit_log = RouteGroup(tags=("Audit",), access=can_read)


class AuditQuery(fastapi.Schema):
    limit: Annotated[int, Field(ge=1, le=200)] = 50
    offset: Annotated[int, Field(ge=0)] = 0
    user: (
        Annotated[
            str, Field(max_length=100, description="Only this account's, among those")
        ]
        | None
    ) = None
    team_only: Annotated[
        bool, Field(description="Only the events of the current team")
    ] = False
    action: audit.Action | None = None
    category: (
        Annotated[
            audit.Category,
            Field(description="account covers sign-ins and passwords too"),
        ]
        | None
    ) = None
    asset_id: UUID | None = None
    cve_id: Annotated[str, Field(max_length=64)] | None = None
    since: (
        Annotated[datetime, Field(description="From this time on, with an offset")]
        | None
    ) = None
    until: (
        Annotated[datetime, Field(description="Before this time, with an offset")]
        | None
    ) = None


def event_view(event: AuditEvent) -> AuditEventResponse:
    return AuditEventResponse.from_model(event)


@audit_log.get("/audit")
async def get_audit_log(
    query: http.Query[AuditQuery], caller: Caller[User]
) -> AuditLog:
    """Newest first: the team's events, and your own account's sign-ins and changes.

    Instance admins see no more than anyone else.
    """
    own = caller.user.email
    wanted = query.user.strip().lower() if query.user and query.user.strip() else None
    total, events = await audit.query_events(
        audit.AuditFilters(
            user_email=wanted,
            team_id=team_of(caller) if query.team_only else None,
            visible_to=audit.Viewer(own, team_of(caller)),
            action=query.action.value if query.action else None,
            category=query.category,
            asset_id=query.asset_id,
            cve_id=query.cve_id,
            since=query.since,
            until=query.until,
        ),
        limit=query.limit,
        offset=query.offset,
    )
    return AuditLog(
        total=total,
        limit=query.limit,
        offset=query.offset,
        events=[event_view(event) for event in events],
    )


class ChangesQuery(fastapi.Schema):
    days: Annotated[int, Field(ge=1, le=31)] = 7
    tz: Annotated[
        str, Field(max_length=64, description="IANA time zone the days are in")
    ] = "UTC"
    before: (
        Annotated[date, Field(description="Only the days before this one")] | None
    ) = None
    kind: changes.Kind | None = None


@audit_log.get("/changes")
async def get_recent_changes(
    query: http.Query[ChangesQuery], caller: Caller[User]
) -> RecentChanges:
    """What changed in your assets and findings, by day, newest first.

    ``older`` in the answer is the ``before`` of the next page.
    """
    try:
        zone = ZoneInfo(query.tz)
    except (LookupError, ValueError, OSError):
        raise http_error(422, "Unknown time zone") from None
    days, older = await changes.recent_changes(
        team_of(caller),
        days=query.days,
        tz=zone,
        before=query.before,
        kind=query.kind,
    )
    return RecentChanges(
        days=[
            ChangesDay(
                date=day.date,
                changes=[ChangeResponse(**vars(change)) for change in day.changes],
            )
            for day in days
        ],
        older=older,
    )
