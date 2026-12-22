"""The user's API tokens. Only a session manages them, never a token."""

from uuid import UUID

from hinoki import Caller, RouteGroup, http

from cvewatcher.api.common import client_ip, http_error
from cvewatcher.apps.accounts.models import ApiToken, User
from cvewatcher.schemas import (
    ApiTokenCreate,
    ApiTokenCreated,
    ApiTokenInfo,
    ApiTokenList,
)
from cvewatcher.security import signed_in
from cvewatcher.services import apitokens, audit

tokens = RouteGroup(tags=("API tokens",), access=signed_in)


def _info(row: ApiToken) -> ApiTokenInfo:
    return ApiTokenInfo.from_model(row, scope=apitokens.Scope(row.scope))


@tokens.get("/user/tokens")
async def list_api_tokens(caller: Caller[User]) -> ApiTokenList:
    """Newest first, the expired ones too, never the tokens themselves."""
    rows = await apitokens.listed(caller.user.id)
    return ApiTokenList(tokens=[_info(row) for row in rows])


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
    row, text = await apitokens.create(
        account, body.name.strip(), body.scope, body.expires_in_days
    )
    await audit.record(
        audit.Action.TOKEN_CREATED,
        account.email,
        ip=client_ip(request),
        details={"name": row.name, "scope": row.scope},
    )
    return ApiTokenCreated(token=text, info=_info(row))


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
