"""Sign-up, sign-in, token refresh and emailed account links."""

from hinoki import Caller, Public, RouteGroup, db, errors, http

from cvewatcher.api.common import client_ip, http_error, optional_body, too_many
from cvewatcher.api.confirm import check_sign_in_factor
from cvewatcher.api.oidc import public_providers
from cvewatcher.api.teams import join_team
from cvewatcher.apps.accounts import emails
from cvewatcher.apps.accounts.models import Team, User
from cvewatcher.config import get_settings
from cvewatcher.schemas import (
    ForgotPasswordRequest,
    InvitationAccept,
    InvitationPreview,
    LoginResponse,
    Message,
    OidcProviderInfo,
    PasswordResetRequest,
    RefreshTokenRequest,
    RegistrationResponse,
    RegistrationStatus,
    TokenPair,
    UserLoginRequest,
    UserRegistrationRequest,
    UserSummary,
    VerifyEmailRequest,
)
from cvewatcher.security import (
    hash_password,
    issue_tokens,
    password_needs_rehash,
    setting_up,
    spend_password_check,
    token_expiry,
    token_matches_session,
    verified_claims,
    verify_password,
)
from cvewatcher.services import apitokens, audit, invitations
from cvewatcher.services.blocklist import is_token_revoked, revoke_token
from cvewatcher.services.oidc.accounts import user_by_email
from cvewatcher.services.permissions import Role
from cvewatcher.services.teams import create_user
from cvewatcher.utils.ratelimit import (
    login_ip_rate_limiter,
    login_rate_limiter,
    registration_rate_limiter,
    reset_email_rate_limiter,
    reset_ip_rate_limiter,
)

auth = RouteGroup(tags=("auth",))

_SIGN_IN = Public("signing in, signing up and account recovery precede a session")


def _admin_sign_up(email: str) -> bool:
    """An address named by the settings may sign up even with registration closed.

    Only where the sign-up is confirmed by email. It gives no rights by itself.
    """
    return email in get_settings().admin_email_set and emails.email_links_available()


async def _admin_sign_up_waiting() -> bool:
    """Whether an address named by the settings has no account yet."""
    named = [e for e in get_settings().admin_email_set if _admin_sign_up(e)]
    return bool(named) and await User.filter(email__in=named).acount() < len(named)


@auth.get("/auth/registration-status", access=_SIGN_IN)
async def registration_status() -> RegistrationStatus:
    return RegistrationStatus(
        open=get_settings().registration_enabled,
        admin_sign_up=await _admin_sign_up_waiting(),
        password_reset=emails.email_links_available(),
        # One entry per single sign-on provider, in button order.
        oidc=[
            OidcProviderInfo(id=str(p["id"]), name=str(p["name"]), icon=p["icon"])
            for p in public_providers()
        ],
    )


def _limit_email_links(request: http.Request, email: str) -> None:
    """429 once an address or an IP asked for too many emailed links."""
    ip = client_ip(request)
    retry_after = max(
        reset_ip_rate_limiter.retry_after(ip),
        reset_email_rate_limiter.retry_after(email),
    )
    if retry_after > 0:
        raise too_many("Too many requests. Please try again later.", retry_after)
    reset_ip_rate_limiter.record_failure(ip)
    reset_email_rate_limiter.record_failure(email)


@auth.post(
    "/auth/invitation",
    access=_SIGN_IN,
    atomic=db.NoTransaction("only reads; a POST keeps the token out of URLs and logs"),
)
async def preview_invitation(body: InvitationAccept) -> InvitationPreview:
    """What an invitation link is for."""
    row = await invitations.find(body.token)
    team = None if row is None else await Team.aget_or_none(id=row.team_id)
    if row is None or team is None:
        raise http_error(400, "Invitation expired or revoked")
    known = await user_by_email(row.email) is not None if row.emailed else None
    return InvitationPreview(
        team_id=team.id,
        team_name=team.name,
        email=row.email,
        role=Role(row.role),
        can_sign_up=row.emailed or get_settings().registration_enabled,
        has_account=known,
    )


@auth.post("/auth/register", access=_SIGN_IN, atomic=True)
async def register_user(
    request: http.Request, user: UserRegistrationRequest
) -> RegistrationResponse:
    email = user.email.lower()
    invitation = None
    if user.invitation:
        invitation = await invitations.find(user.invitation)
        if invitation is None or invitation.email != email:
            raise http_error(400, "Invitation expired, revoked or for another address")
    # An emailed link proves the address is theirs, so it opens the door and
    # needs no confirmation. One handed over by the inviter proves nothing.
    invited = invitation is not None and invitation.emailed
    allowed = invited or get_settings().registration_enabled
    if not allowed and not _admin_sign_up(email):
        raise http_error(403, "Registration is disabled")

    ip = client_ip(request)
    retry_after = registration_rate_limiter.retry_after(ip)
    if retry_after > 0:
        raise too_many(
            "Too many registration attempts. Please try again later.", retry_after
        )
    registration_rate_limiter.record_failure(ip)

    if (
        await user_by_email(email) is not None
        or await User.filter(username=user.username).aexists()
    ):
        raise http_error(400, "User already exists")

    # With email set up, a new account stays inactive until its link is opened.
    verify = emails.email_links_available() and not invited
    db_user = await create_user(
        username=user.username,
        email=email,
        password_hash=await hash_password(user.password),
        email_verified=not verify,
    )
    await audit.record(
        audit.Action.ACCOUNT_CREATED, email, ip=ip, details={"method": "password"}
    )
    if invited and invitation is not None:
        await join_team(invitation, db_user)
    if verify:
        token = await emails.issue_verification_token(db_user)
        await emails.send_verification_email(email, token)

    return RegistrationResponse(
        message=f"User {user.username} registered successfully",
        email=email,
        verification_required=verify,
    )


@auth.post(
    "/auth/login",
    access=_SIGN_IN,
    atomic=db.NoTransaction(
        "a failed sign-in is recorded, then answered 401, which would undo it"
    ),
)
async def login_user(request: http.Request, user: UserLoginRequest) -> LoginResponse:
    ip = client_ip(request)
    rate_limit_key = f"{user.email.lower()}:{ip}"

    retry_after = max(
        login_rate_limiter.retry_after(rate_limit_key),
        login_ip_rate_limiter.retry_after(ip),
    )
    if retry_after > 0:
        raise too_many(
            "Too many failed login attempts. Please try again later.", retry_after
        )

    db_user = await user_by_email(user.email)
    if db_user is None or db_user.password_hash is None:
        await spend_password_check(user.password)
    if db_user is None or not await verify_password(
        user.password, db_user.password_hash
    ):
        login_rate_limiter.record_failure(rate_limit_key)
        login_ip_rate_limiter.record_failure(ip)
        # Only for existing accounts: their owner is who can see the event.
        if db_user is not None:
            await audit.record(
                audit.Action.LOGIN_FAILED,
                db_user.email,
                actor=audit.Actor.ANONYMOUS,
                ip=ip,
            )
        raise http_error(401, "Invalid credentials")

    # The per-IP counter is not reset: one valid account must not unlock spraying.
    login_rate_limiter.reset(rate_limit_key)

    # Checked after the password, so it can't reveal which addresses have accounts.
    # Without email set up there is no way to confirm, so the check is skipped.
    if not db_user.email_verified and emails.email_links_available():
        raise http_error(
            403, "Confirm your email address first: check your inbox for the link."
        )

    try:
        second = await check_sign_in_factor(db_user, user.second_factor)
    except errors.APIError as e:
        if e.status == 401:
            await audit.record(
                audit.Action.LOGIN_FAILED,
                db_user.email,
                actor=audit.Actor.ANONYMOUS,
                ip=ip,
                details={"second_factor": "wrong"},
            )
        raise

    # 2.x PBKDF2 hashes (and weaker Argon2id ones) are replaced on sign-in.
    async with db.atomic():
        if password_needs_rehash(db_user.password_hash):
            db_user.password_hash = await hash_password(user.password)
            await db_user.asave()
        await audit.record(
            audit.Action.LOGIN,
            db_user.email,
            ip=ip,
            details={"method": "password"}
            | ({"second_factor": second} if second else {}),
        )

    return LoginResponse(
        message="Login successful",
        **issue_tokens(db_user, signed_in_now=True),
        user=UserSummary(id=db_user.id, username=db_user.username, email=db_user.email),
    )


@auth.post("/auth/refresh", access=_SIGN_IN, atomic=True)
async def refresh_access_token(body: RefreshTokenRequest) -> TokenPair:
    payload = await verified_claims(body.refresh_token)
    if payload is None:
        raise http_error(401, "Invalid or expired refresh token")
    if payload.get("type") != "refresh":
        raise http_error(401, "Invalid token type")
    user_email = payload.get("sub")
    if not user_email:
        raise http_error(401, "Invalid refresh token")
    if await is_token_revoked(payload.get("jti")):
        raise http_error(401, "Refresh token has been revoked")

    db_user = await User.aget_or_none(email=user_email)
    if db_user is None:
        raise http_error(401, "User not found")
    if not token_matches_session(payload, db_user):
        raise http_error(401, "Session expired, please sign in again")

    # Rotation: the presented refresh token is single-use.
    await revoke_token(payload.get("jti"), token_expiry(payload))
    return TokenPair(**issue_tokens(db_user))


@auth.post("/auth/logout", access=setting_up, atomic=True)
async def logout_user(request: http.Request, caller: Caller[User]) -> Message:
    # The body is optional (an access token alone signs out), and Hinoki has no
    # optional body parameter: read it by hand.
    body = optional_body(request, RefreshTokenRequest)
    claims = dict(caller.claims)
    await revoke_token(claims.get("jti"), token_expiry(claims))

    if body is not None and body.refresh_token:
        refresh = await verified_claims(body.refresh_token)
        # An invalid or already-expired refresh token does not block logout.
        if (
            refresh is not None
            and refresh.get("type") == "refresh"
            and refresh.get("sub") == claims.get("sub")
        ):
            await revoke_token(refresh.get("jti"), token_expiry(refresh))

    await audit.record(audit.Action.LOGOUT, caller.user.email, ip=client_ip(request))
    return Message(message="Logout successful. Tokens revoked.")


_RESET_SENT = "If an account exists for that email, a reset link is on its way."


@auth.post("/auth/forgot-password", access=_SIGN_IN, atomic=True)
async def forgot_password(
    request: http.Request, body: ForgotPasswordRequest
) -> Message:
    if not emails.email_links_available():
        raise http_error(503, "Password reset is not available")

    email = body.email.lower()
    _limit_email_links(request, email)

    # Same answer whether or not the account exists; the email is queued and
    # sent by the mail worker, so the SMTP round-trip doesn't give it away.
    db_user = await user_by_email(email)
    if db_user is not None:
        token = await emails.issue_reset_token(db_user)
        await emails.send_reset_email(db_user.email, token)
        await audit.record(
            audit.Action.PASSWORD_RESET_REQUESTED,
            db_user.email,
            actor=audit.Actor.ANONYMOUS,
            ip=client_ip(request),
        )
    return Message(message=_RESET_SENT)


@auth.post("/auth/reset-password", access=_SIGN_IN, atomic=True)
async def reset_password(request: http.Request, body: PasswordResetRequest) -> Message:
    db_user = await emails.consume_reset_token(body.token)
    if db_user is None:
        raise http_error(400, "This reset link is invalid or has expired")

    db_user.password_hash = await hash_password(body.new_password)
    db_user.session_version = (db_user.session_version or 0) + 1
    # The link reached this inbox, which is what confirming the address proves.
    db_user.email_verified = True
    await db_user.asave()
    # Someone recovering an account must not leave an intruder's tokens behind.
    await apitokens.revoke_all(db_user.id)
    await audit.record(
        audit.Action.PASSWORD_RESET, db_user.email, ip=client_ip(request)
    )

    login_rate_limiter.reset(f"{db_user.email.lower()}:{client_ip(request)}")
    await emails.send_password_changed_notice(db_user.email)
    return Message(message="Password reset. You can now sign in.")


@auth.post("/auth/verify-email", access=_SIGN_IN, atomic=True)
async def verify_email(request: http.Request, body: VerifyEmailRequest) -> Message:
    db_user = await emails.consume_verification_token(body.token)
    if db_user is None:
        raise http_error(400, "This confirmation link is invalid or has expired")
    db_user.email_verified = True
    await db_user.asave()
    await audit.record(
        audit.Action.EMAIL_VERIFIED, db_user.email, ip=client_ip(request)
    )
    return Message(message="Email confirmed. You can now sign in.")


_VERIFICATION_SENT = (
    "If that account is waiting for confirmation, a new link is on its way."
)


@auth.post("/auth/resend-verification", access=_SIGN_IN, atomic=True)
async def resend_verification(
    request: http.Request, body: ForgotPasswordRequest
) -> Message:
    if not emails.email_links_available():
        raise http_error(503, "Email is not available")

    email = body.email.lower()
    _limit_email_links(request, email)

    db_user = await user_by_email(email)
    if db_user is not None and not db_user.email_verified:
        token = await emails.issue_verification_token(db_user)
        await emails.send_verification_email(db_user.email, token)
    return Message(message=_VERIFICATION_SENT)
