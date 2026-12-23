"""Teams, their members and invitations. Only a session manages them, never a token.

Each action names its team in the path; ``X-Team`` is for the team's data.
"""

from uuid import UUID

from hinoki import Caller, RouteGroup, db

from cvewatcher.api import alertsettings
from cvewatcher.api.common import http_error, too_many
from cvewatcher.apps.accounts import emails
from cvewatcher.apps.accounts.models import (
    ApiToken,
    Invitation,
    Membership,
    Team,
    TeamNotification,
    User,
)
from cvewatcher.schemas import (
    InvitationAccept,
    InvitationCreate,
    InvitationCreated,
    InvitationInfo,
    InvitationList,
    NotificationSettings,
    NotificationSettingsUpdate,
    RoleUpdate,
    TeamCreate,
    TeamInfo,
    TeamList,
    TeamMember,
    TeamMembers,
    TeamToken,
    TeamTokenList,
    TestResults,
)
from cvewatcher.security import signed_in
from cvewatcher.services import apitokens, audit, invitations
from cvewatcher.services import teams as service
from cvewatcher.services.alerts import AlertPreferences, team_notifiers
from cvewatcher.services.permissions import Permission, Role
from cvewatcher.utils.ratelimit import InMemoryRateLimiter

teams = RouteGroup(tags=("Teams",), access=signed_in)

# Each one may send an email to an address of the caller's choice.
invitation_rate_limiter = InMemoryRateLimiter(max_attempts=30, window_seconds=3600)

_LAST_OWNER = "A team needs at least one owner: make someone else an owner first"


def _view(team: Team, role: Role) -> TeamInfo:
    return TeamInfo(
        id=team.id,
        name=team.name,
        personal=team.personal,
        role=role,
        permissions=sorted(role.permissions),
    )


def _invitation_view(row: Invitation) -> InvitationInfo:
    return InvitationInfo.from_model(row, role=Role(row.role))


async def _role_in(
    team: Team | None, account: User, permission: Permission | None
) -> tuple[Team, Role]:
    """404 for who is not a member, 403 without the permission."""
    role = None if team is None else await service.role_in(team.id, account.id)
    if team is None or role is None:
        raise http_error(404, "Team not found")
    if permission is not None and permission not in role.permissions:
        raise http_error(403, "Your role in this team does not allow it")
    return team, role


async def _reading(
    team_id: UUID, account: User, permission: Permission | None = None
) -> tuple[Team, Role]:
    return await _role_in(await Team.aget_or_none(id=team_id), account, permission)


async def _changing(
    team_id: UUID, account: User, permission: Permission | None = None
) -> tuple[Team, Role]:
    """The shared team, locked until the transaction ends."""
    found = await _role_in(await service.locked(team_id), account, permission)
    if found[0].personal:
        raise http_error(400, "Your personal team is yours only: create another one")
    return found


async def _member(team_id: UUID, user_id: UUID) -> tuple[Membership, User]:
    member = await Membership.aget_or_none(team_id=team_id, user_id=user_id)
    person = await User.aget_or_none(id=user_id)
    if member is None or person is None:
        raise http_error(404, "Member not found")
    return member, person


async def join_team(invitation: Invitation, account: User) -> Team:
    """Accept the invitation in the caller's transaction; 400 if it is gone."""
    team = await invitations.accept(invitation, account)
    if team is None:
        raise http_error(400, "Invitation expired or revoked")
    await audit.record(
        audit.Action.MEMBER_JOINED,
        account.email,
        team_id=team.id,
        details={"role": invitation.role},
    )
    return team


@teams.get("/teams")
async def list_teams(caller: Caller[User]) -> TeamList:
    """The teams you belong to, your personal one first."""
    found = await service.teams_of(caller.user.id)
    last = caller.user.last_team_id
    return TeamList(
        teams=[_view(team, role) for team, role in found],
        last_team_id=last if last in {team.id for team, _ in found} else None,
    )


@teams.post("/teams", status=201, atomic=True)
async def create_team(body: TeamCreate, caller: Caller[User]) -> TeamInfo:
    account = caller.user
    owned = [
        team
        for team, role in await service.teams_of(account.id)
        if role is Role.OWNER and not team.personal
    ]
    if len(owned) >= service.MAX_OWNED:
        raise http_error(400, f"You already own {service.MAX_OWNED} teams")
    team = await service.create_team(body.name.strip(), account)
    await audit.record(
        audit.Action.TEAM_CREATED,
        account.email,
        team_id=team.id,
        details={"name": team.name},
    )
    return _view(team, Role.OWNER)


@teams.patch("/teams/{team_id}", atomic=True)
async def rename_team(
    team_id: UUID, body: TeamCreate, caller: Caller[User]
) -> TeamInfo:
    team, role = await _changing(team_id, caller.user, Permission.MEMBERS)
    old, team.name = team.name, body.name.strip()
    if team.name != old:
        await team.asave()
        await audit.record(
            audit.Action.TEAM_RENAMED,
            caller.user.email,
            team_id=team.id,
            details={"from": old, "to": team.name},
        )
    return _view(team, role)


@teams.delete("/teams/{team_id}", status=204, atomic=True)
async def delete_team(team_id: UUID, caller: Caller[User]) -> None:
    """With its assets, their findings, its members and invitations."""
    team, _ = await _changing(team_id, caller.user, Permission.DELETE_TEAM)
    await Team.adelete(id=team.id)
    # On the account: the team has no members left to read it.
    await audit.record(
        audit.Action.TEAM_DELETED, caller.user.email, details={"name": team.name}
    )


@teams.get("/teams/{team_id}/members")
async def list_members(team_id: UUID, caller: Caller[User]) -> TeamMembers:
    team, _ = await _reading(team_id, caller.user)
    return TeamMembers(
        members=[
            TeamMember(
                user_id=person.id,
                username=person.username,
                email=person.email,
                role=Role(member.role),
                joined_at=member.created_at,
            )
            for member, person in await service.members_of(team.id)
        ]
    )


@teams.patch("/teams/{team_id}/members/{user_id}", atomic=True)
async def change_role(
    team_id: UUID, user_id: UUID, body: RoleUpdate, caller: Caller[User]
) -> TeamMember:
    """Only an owner makes, or unmakes, an owner."""
    team, role = await _changing(team_id, caller.user, Permission.MEMBERS)
    member, person = await _member(team.id, user_id)
    old = Role(member.role)
    if not (role.may_manage(old) and role.may_manage(body.role)):
        raise http_error(403, "Only an owner can do this")
    if body.role is not old:
        if await service.is_last_owner(member):
            raise http_error(409, _LAST_OWNER)
        member.role = body.role.value
        await member.asave()
        await audit.record(
            audit.Action.MEMBER_ROLE_CHANGED,
            caller.user.email,
            team_id=team.id,
            details={"email": person.email, "from": old.value, "to": member.role},
        )
    return TeamMember(
        user_id=person.id,
        username=person.username,
        email=person.email,
        role=body.role,
        joined_at=member.created_at,
    )


@teams.delete("/teams/{team_id}/members/{user_id}", status=204, atomic=True)
async def remove_member(team_id: UUID, user_id: UUID, caller: Caller[User]) -> None:
    """Remove someone, or leave the team yourself, whatever your role."""
    account = caller.user
    leaving = user_id == account.id
    team, role = await _changing(
        team_id, account, None if leaving else Permission.MEMBERS
    )
    member, person = await _member(team.id, user_id)
    if not leaving and not role.may_manage(Role(member.role)):
        raise http_error(403, "Only an owner can do this")
    if await service.is_last_owner(member):
        raise http_error(409, _LAST_OWNER)
    await Membership.adelete(id=member.id)
    await apitokens.revoke_all(person.id, team.id)
    await audit.record(
        audit.Action.MEMBER_LEFT if leaving else audit.Action.MEMBER_REMOVED,
        account.email,
        team_id=team.id,
        details=None if leaving else {"email": person.email},
    )


@teams.get("/teams/{team_id}/invitations")
async def list_invitations(team_id: UUID, caller: Caller[User]) -> InvitationList:
    """Those still waiting, newest first."""
    team, _ = await _reading(team_id, caller.user, Permission.MEMBERS)
    rows = await invitations.pending(team.id)
    return InvitationList(invitations=[_invitation_view(row) for row in rows])


@teams.post("/teams/{team_id}/invitations", status=201, atomic=True)
async def invite(
    team_id: UUID, body: InvitationCreate, caller: Caller[User]
) -> InvitationCreated:
    """Email a link that lasts 7 days. Inviting an address again replaces it.

    The answer never tells whether the address has an account.
    """
    account = caller.user
    team, role = await _changing(team_id, account, Permission.MEMBERS)
    if not role.may_manage(body.role):
        raise http_error(403, "Only an owner can do this")
    email = body.email.lower()
    if email in {person.email for _, person in await service.members_of(team.id)}:
        raise http_error(400, "Already a member of this team")
    waiting = await invitations.pending(team.id)
    others = [row for row in waiting if row.email != email]
    if any(not role.may_manage(Role(r.role)) for r in waiting if r.email == email):
        raise http_error(403, "Only an owner can replace this invitation")
    if len(others) >= invitations.MAX_PENDING:
        raise http_error(400, "Too many pending invitations: revoke one first")
    if retry_after := invitation_rate_limiter.retry_after(account.email):
        raise too_many("Too many invitations, try again later", retry_after)
    invitation_rate_limiter.record_failure(account.email)

    emailed = emails.email_links_available()
    row, token = await invitations.issue(team, email, body.role, emailed=emailed)
    if emailed:
        await emails.send_invitation_email(
            email, token, team=team.name, role=row.role, invited_by=account.email
        )
    await audit.record(
        audit.Action.MEMBER_INVITED,
        account.email,
        team_id=team.id,
        details={"email": email, "role": row.role},
    )
    return InvitationCreated(
        info=_invitation_view(row),
        link=None if emailed else emails.invitation_link(token),
    )


@teams.delete("/teams/{team_id}/invitations/{invitation_id}", status=204, atomic=True)
async def revoke_invitation(
    team_id: UUID, invitation_id: UUID, caller: Caller[User]
) -> None:
    team, role = await _changing(team_id, caller.user, Permission.MEMBERS)
    row = await Invitation.aget_or_none(id=invitation_id, team_id=team.id)
    if row is None:
        raise http_error(404, "Invitation not found")
    if not role.may_manage(Role(row.role)):
        raise http_error(403, "Only an owner can do this")
    await Invitation.adelete(id=row.id)
    await audit.record(
        audit.Action.INVITATION_REVOKED,
        caller.user.email,
        team_id=team.id,
        details={"email": row.email},
    )


@teams.get("/teams/{team_id}/tokens")
async def list_team_tokens(team_id: UUID, caller: Caller[User]) -> TeamTokenList:
    """Every member's API tokens for the team, never the tokens themselves."""
    team, _ = await _reading(team_id, caller.user, Permission.MEMBERS)
    return TeamTokenList(
        tokens=[
            TeamToken.from_model(
                row,
                user_email=row.user.email,
                permissions=apitokens.permissions_of(row),
            )
            for row in await apitokens.of_team(team.id)
        ]
    )


@teams.delete("/teams/{team_id}/tokens/{token_id}", status=204, atomic=True)
async def revoke_team_token(
    team_id: UUID, token_id: UUID, caller: Caller[User]
) -> None:
    """Anyone's, an owner's too: a leaked token must be stoppable at once."""
    team, _ = await _changing(team_id, caller.user, Permission.MEMBERS)
    row = await ApiToken.aget_or_none(id=token_id, team_id=team.id)
    creator = None if row is None else await User.aget_or_none(id=row.user_id)
    if row is None or creator is None:
        raise http_error(404, "API token not found")
    await ApiToken.adelete(id=row.id)
    await audit.record(
        audit.Action.TEAM_TOKEN_REVOKED,
        caller.user.email,
        team_id=team.id,
        details={"name": row.name, "email": creator.email},
    )


@teams.get("/teams/{team_id}/notifications")
async def get_team_notifications(
    team_id: UUID, caller: Caller[User]
) -> NotificationSettings:
    """The team's chat channels. Members have their own settings besides."""
    team, _ = await _reading(team_id, caller.user, Permission.MEMBERS)
    return alertsettings.view(
        await TeamNotification.aget_or_none(team_id=team.id), None
    )


@teams.put("/teams/{team_id}/notifications", atomic=True)
async def update_team_notifications(
    team_id: UUID, update: NotificationSettingsUpdate, caller: Caller[User]
) -> NotificationSettings:
    team, _ = await _changing(team_id, caller.user, Permission.MEMBERS)
    row = await TeamNotification.aget_or_none(team_id=team.id)
    if row is None:
        row = await TeamNotification.acreate(team_id=team.id)
    if sent := alertsettings.change(row, update):
        await audit.record(
            audit.Action.TEAM_NOTIFICATIONS_CHANGED,
            caller.user.email,
            team_id=team.id,
            details={"fields": sent},
        )
    await row.asave()
    return alertsettings.view(row, None)


@teams.post(
    "/teams/{team_id}/notifications/test",
    atomic=db.NoTransaction("only sends test messages; nothing is written"),
)
async def send_team_test(team_id: UUID, caller: Caller[User]) -> TestResults:
    team, _ = await _reading(team_id, caller.user, Permission.MEMBERS)
    row = await TeamNotification.aget_or_none(team_id=team.id)
    return await alertsettings.send_test(
        caller.user.email,
        team_notifiers(AlertPreferences.from_row(row), at_once=True),
    )


@teams.post("/invitations/accept", atomic=True)
async def accept_invitation(body: InvitationAccept, caller: Caller[User]) -> TeamInfo:
    account = caller.user
    invitation = await invitations.find(body.token)
    if invitation is None:
        raise http_error(400, "Invitation expired or revoked")
    if invitation.email != account.email:
        raise http_error(403, "This invitation is for another email address")
    team = await join_team(invitation, account)
    role = await service.role_in(team.id, account.id)
    assert role is not None
    return _view(team, role)
