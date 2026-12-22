"""The signed-in user's account and alert settings."""

from hinoki import Caller, RouteGroup, db, http

from cvewatcher.api import alertsettings
from cvewatcher.api.common import client_ip, http_error, too_many
from cvewatcher.apps.accounts import emails
from cvewatcher.apps.accounts.models import (
    Invitation,
    NotificationPreference,
    User,
    UserIdentity,
)
from cvewatcher.apps.inventory.models import Asset
from cvewatcher.schemas import (
    DeleteAccountRequest,
    LastTeam,
    Message,
    NotificationSettings,
    NotificationSettingsUpdate,
    PasswordChanged,
    PasswordChangeRequest,
    TestResults,
    UserProfile,
)
from cvewatcher.security import (
    hash_password,
    issue_tokens,
    signed_in,
    verify_password,
)
from cvewatcher.services import admins, audit, teams
from cvewatcher.services.alerts import AlertPreferences, personal_notifiers
from cvewatcher.services.notifications import email_available
from cvewatcher.utils.ratelimit import InMemoryRateLimiter

user = RouteGroup(tags=("user",), access=signed_in)

# A stolen session must not be able to brute-force the current password.
_password_rate_limiter = InMemoryRateLimiter(max_attempts=5, window_seconds=900)


async def _preferences_row(account: User) -> NotificationPreference | None:
    return await NotificationPreference.aget_or_none(user_id=account.id)


@user.get("/user")
async def get_user_profile(caller: Caller[User]) -> UserProfile:
    account = caller.user
    return UserProfile(
        id=account.id,
        username=account.username,
        email=account.email,
        created_at=account.created_at,
        has_password=account.password_hash is not None,
        sso=await UserIdentity.filter(user_id=account.id).aexists(),
        admin=admins.is_admin(account),
    )


@user.put("/user/last-team", status=204, atomic=True)
async def remember_team(body: LastTeam, caller: Caller[User]) -> None:
    """The team the dashboard opens at the next sign-in, on any device."""
    if await teams.role_in(body.team_id, caller.user.id) is None:
        raise http_error(404, "Team not found")
    await User.filter(id=caller.user.id).aupdate({"last_team_id": body.team_id})


async def _confirm_password(account: User, password: str) -> None:
    """400 unless ``password`` is the user's; failures are rate-limited."""
    key = account.email.lower()
    retry_after = _password_rate_limiter.retry_after(key)
    if retry_after:
        raise too_many("Too many failed attempts. Try again later.", retry_after)
    # 400, not 401: the session is fine, and 401 would sign the client out.
    if not await verify_password(password, account.password_hash):
        _password_rate_limiter.record_failure(key)
        raise http_error(400, "Current password is incorrect")
    _password_rate_limiter.reset(key)


@user.post("/user/password", atomic=True)
async def change_password(
    request: http.Request, body: PasswordChangeRequest, caller: Caller[User]
) -> PasswordChanged:
    account = caller.user
    await _confirm_password(account, body.current_password)
    if body.new_password == body.current_password:
        raise http_error(400, "The new password must differ from the current one")

    account.password_hash = await hash_password(body.new_password)
    # Signs out every session, this one included: it gets a fresh pair below.
    account.session_version = (account.session_version or 0) + 1
    await account.asave()
    await audit.record(
        audit.Action.PASSWORD_CHANGED, account.email, ip=client_ip(request)
    )

    await emails.send_password_changed_notice(account.email)
    return PasswordChanged(message="Password changed", **issue_tokens(account))


# 2.x answered DELETE /user with this body. Hinoki never reads the body of a
# DELETE, so the confirmation could not arrive: 3.0 moved the action to POST.
@user.post("/user/delete", atomic=True)
async def delete_account(body: DeleteAccountRequest, caller: Caller[User]) -> Message:
    account = caller.user
    email = account.email
    if account.password_hash is not None:
        await _confirm_password(account, body.password or "")
    elif (body.confirm_email or "").strip().lower() != email.lower():
        raise http_error(400, "Type your email address to confirm")

    if admins.is_admin(account):
        others = [a for a in await admins.locked() if a.id != account.id]
        if not others and await User.all().acount() > 1:
            raise http_error(
                409, "You are the only instance admin: make someone else one first"
            )

    # The personal team takes its assets and their findings with it; the rest
    # cascades from users.
    try:
        await teams.leave_all(account)
    except teams.LastOwnerError as e:
        raise http_error(
            409,
            f"You are the only owner of the team '{e.team.name}': make someone "
            "else an owner, or delete the team",
        ) from None
    await audit.delete_account_events(email, teams.personal_team_id(account))
    # What it added to shared teams stays there.
    await Asset.filter(user_email=email).aupdate({"user_email": audit.DELETED_ACCOUNT})
    await Invitation.filter(email=email).adelete()
    # Model.adelete is a class method (delete by conditions), even on an instance.
    await User.adelete(id=account.id)

    await emails.send_account_deleted_notice(email)
    # Every token of this account now fails: its user no longer exists.
    return Message(message="Account deleted")


@user.get("/user/notifications")
async def get_notification_settings(caller: Caller[User]) -> NotificationSettings:
    account = caller.user
    return alertsettings.view(await _preferences_row(account), account.email)


@user.put("/user/notifications", atomic=True)
async def update_notification_settings(
    update: NotificationSettingsUpdate, caller: Caller[User]
) -> NotificationSettings:
    account = caller.user
    row = await _preferences_row(account)
    if row is None:
        row = await NotificationPreference.acreate(user_id=account.id)
    if sent := alertsettings.change(row, update):
        await audit.record(
            audit.Action.NOTIFICATIONS_CHANGED, account.email, details={"fields": sent}
        )
    await row.asave()
    return alertsettings.view(row, account.email)


@user.post(
    "/user/notifications/test",
    atomic=db.NoTransaction("only sends test messages; nothing is written"),
)
async def send_test_notification(caller: Caller[User]) -> TestResults:
    account = caller.user
    prefs = AlertPreferences.from_row(await _preferences_row(account))
    return await alertsettings.send_test(
        account.email, personal_notifiers(account.email, prefs, email_available())
    )
