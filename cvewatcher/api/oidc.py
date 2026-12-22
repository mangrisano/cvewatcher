"""Single sign-on: redirect to a provider, take its answer, hand off a session."""

import hmac
from pathlib import Path
from typing import Annotated

from hinoki import Field, Public, RouteGroup, db, http
from hinoki.porting import fastapi

from cvewatcher.api.common import client_ip, http_error
from cvewatcher.api.confirm import check_sign_in_factor
from cvewatcher.apps.accounts.models import User
from cvewatcher.config import get_settings
from cvewatcher.schemas import LoginResponse, OidcExchangeRequest, UserSummary
from cvewatcher.security import (
    issue_tokens,
    sign_short_lived,
    token_expiry,
    token_matches_session,
    verify_short_lived,
)
from cvewatcher.services import audit, twofactor
from cvewatcher.services.blocklist import is_token_revoked, revoke_token
from cvewatcher.services.oidc import (
    OidcError,
    OidcProvider,
    get_provider,
    providers,
    resolve_user,
)

oidc = RouteGroup(tags=("auth",))

_SSO = Public("single sign-on starts and ends before the user has a session")

# Holds state, nonce and the PKCE verifier between the redirect and the callback.
_COOKIE = "cvw_oidc"
_COOKIE_PATH = "/auth/oidc"
_LOGIN_SECONDS = 600
_HANDOFF_SECONDS = 60
# Time to take the phone out.
_HANDOFF_SECONDS_WITH_CODE = 300
# Dropping <name>.svg here gives every provider using that icon its logo.
_ICONS_DIR = Path(__file__).resolve().parent.parent / "static" / "img" / "providers"


class OidcLoginQuery(fastapi.Schema):
    provider: Annotated[str, Field(max_length=64)] | None = None


class OidcCallbackQuery(fastapi.Schema):
    # 2.x read them unbounded; these bounds are far above what providers send.
    code: Annotated[str, Field(max_length=4096)] | None = None
    state: Annotated[str, Field(max_length=512)] | None = None
    error: Annotated[str, Field(max_length=512)] | None = None


def _icon_url(provider: OidcProvider) -> str | None:
    name = provider.config.icon or provider.id
    if (_ICONS_DIR / f"{name}.svg").is_file():
        return f"/static/img/providers/{name}.svg"
    return None


def public_providers() -> list[dict[str, str | None]]:
    """What the login page needs to draw one button per provider."""
    return [
        {"id": p.id, "name": p.name, "icon": _icon_url(p)} for p in providers().values()
    ]


def _provider(provider_id: str | None) -> OidcProvider:
    """The provider asked for; the only one when there is just one."""
    configured = providers()
    if provider_id is None and len(configured) == 1:
        return next(iter(configured.values()))
    provider = get_provider(provider_id or "")
    if provider is None:
        raise http_error(404, "Unknown sign-in provider")
    return provider


def _to_dashboard(fragment: str) -> http.Redirect:
    # A fragment is never sent to the server, so it stays out of access logs.
    return http.Redirect(
        f"{get_settings().base_url}/dashboard#{fragment}", allow_external=True
    )


def _secure_cookie() -> bool:
    return str(get_settings().base_url).startswith("https://")


@oidc.get("/auth/oidc/login", access=_SSO)
async def oidc_login(query: http.Query[OidcLoginQuery]) -> http.Redirect:
    selected = _provider(query.provider)
    try:
        login = await selected.start_login()
    except OidcError as e:
        return _to_dashboard(f"oidc_error={e.code}")
    pending = sign_short_lived(
        {
            "p": selected.id,
            "state": login.state,
            "nonce": login.nonce,
            "cv": login.verifier,
        },
        "oidc_login",
        _LOGIN_SECONDS,
    )
    return http.Redirect(login.url, allow_external=True).set_cookie(
        _COOKIE,
        pending,
        max_age=_LOGIN_SECONDS,
        path=_COOKIE_PATH,
        http_only=True,
        same_site="Lax",
        secure=_secure_cookie(),
    )


@oidc.get("/auth/oidc/callback", access=_SSO, atomic=True)
async def oidc_callback(
    request: http.Request, query: http.Query[OidcCallbackQuery]
) -> http.Redirect:
    pending = await verify_short_lived(request.cookies.get(_COOKIE, ""), "oidc_login")
    try:
        if query.error:
            raise OidcError("provider_refused")
        # The state must come back to the same browser that started the login.
        if not (pending and query.code and query.state) or not hmac.compare_digest(
            query.state, str(pending["state"])
        ):
            raise OidcError("invalid_state")
        provider = get_provider(str(pending.get("p")))
        if provider is None:
            raise OidcError("invalid_state")
        claims = await provider.finish_login(
            query.code, pending["nonce"], pending["cv"]
        )
        user = await resolve_user(provider, claims)
        handoff = sign_short_lived(
            {"sub": user.email, "ver": user.session_version or 0},
            "oidc_handoff",
            _HANDOFF_SECONDS_WITH_CODE
            if await twofactor.enabled(user)
            else _HANDOFF_SECONDS,
        )
        response = _to_dashboard(f"oidc={handoff}")
    except OidcError as e:
        response = _to_dashboard(f"oidc_error={e.code}")
    return response.delete_cookie(_COOKIE, path=_COOKIE_PATH)


@oidc.post(
    "/auth/oidc/exchange",
    access=_SSO,
    atomic=db.NoTransaction(
        "a wrong code must stay counted; the sign-in has its own transaction"
    ),
)
async def oidc_exchange(
    request: http.Request, body: OidcExchangeRequest
) -> LoginResponse:
    """Trade the one-time code from the callback for a session."""
    claims = await verify_short_lived(body.code, "oidc_handoff")
    if claims is None or await is_token_revoked(claims.get("jti")):
        raise http_error(400, "This sign-in link has expired")
    user = await User.aget_or_none(email=claims.get("sub"))
    if user is None or not token_matches_session(claims, user):
        raise http_error(400, "This sign-in link has expired")
    # The provider's own second step does not count: whoever has the mailbox may
    # have the provider's account too. The link stays good until a code is right.
    second = await check_sign_in_factor(user, body.second_factor)
    async with db.atomic():
        await revoke_token(claims.get("jti"), token_expiry(claims))
        await audit.record(
            audit.Action.LOGIN,
            user.email,
            ip=client_ip(request),
            details={"method": "sso"} | ({"second_factor": second} if second else {}),
        )
    return LoginResponse(
        message="Login successful",
        **issue_tokens(user, signed_in_now=True),
        user=UserSummary(id=user.id, username=user.username, email=user.email),
    )
