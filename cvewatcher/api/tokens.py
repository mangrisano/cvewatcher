"""The user's API tokens. Only a session manages them, never a token."""

from uuid import UUID

from hinoki import Caller, RouteGroup, http

from cvewatcher.api.common import client_ip, http_error
from cvewatcher.apps.accounts.models import ApiToken, Team, User
from cvewatcher.schemas import (
    ApiTokenCreate,
    ApiTokenCreated,
    ApiTokenInfo,
    ApiTokenList,
)
from cvewatcher.security import signed_in
from cvewatcher.services import apitokens, audit
from cvewatcher.services import teams as team_service

tokens = RouteGroup(tags=("API tokens",), access=signed_in)


def _info(row: ApiToken, team: Team) -> ApiTokenInfo:
    return ApiTokenInfo.from_model(
        row, team_name=team.name, permissions=apitokens.permissions_of(row)
    )


@tokens.get("/user/tokens")
async def list_api_tokens(caller: Caller[User]) -> ApiTokenList:
    """Newest first, the expired ones too, never the tokens themselves."""
    rows = await apitokens.listed(caller.user.id)
    return ApiTokenList(tokens=[_info(row, row.team) for row in rows])


@tokens.post("/user/tokens", status=201, atomic=True)
async def create_api_token(
    request: http.Request, body: ApiTokenCreate, caller: Caller[User]
) -> ApiTokenCreated:
    """``token`` is in this answer only: it cannot be read again."""
    account = caller.user
    if len(await apitokens.listed(account.id)) >= apitokens.MAX_TOKENS:
        raise http_error(
            400, f"You have {apitokens.MAX_TOKENS} API tokens: revoke one first"
        )
    # Locked, so who is being removed cannot leave a token behind.
    team = await team_service.locked(
        body.team_id or team_service.personal_team_id(account)
    )
    role = None if team is None else await team_service.role_in(team.id, account.id)
    if team is None or role is None:
        raise http_error(404, "Team not found")
    if not {p.value for p in body.permissions} <= role.permissions:
        raise http_error(403, "Your role in this team does not have these permissions")
    row, text = await apitokens.create(
        account, team.id, body.name.strip(), body.permissions, body.expires_in_days
    )
    await audit.record(
        audit.Action.TOKEN_CREATED,
        account.email,
        ip=client_ip(request),
        details={
            "name": row.name,
            "team": team.name,
            "permissions": row.permissions.split(),
        },
    )
    return ApiTokenCreated(token=text, info=_info(row, team))


@tokens.delete("/user/tokens/{token_id}", status=204, atomic=True)
async def revoke_api_token(
    request: http.Request, token_id: UUID, caller: Caller[User]
) -> None:
    account = caller.user
    row = await ApiToken.aget_or_none(id=token_id, user_id=account.id)
    if row is None:
        raise http_error(404, "API token not found")
    await ApiToken.filter(id=row.id).adelete()
    await audit.record(
        audit.Action.TOKEN_REVOKED,
        account.email,
        ip=client_ip(request),
        details={"name": row.name},
    )
