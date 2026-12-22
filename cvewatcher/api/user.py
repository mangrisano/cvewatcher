"""The signed-in user's account and alert settings."""

from typing import Any

from hinoki import UNSET, Caller, RouteGroup, db, http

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
    AlertSeverity,
    DeleteAccountRequest,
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
from cvewatcher.services import audit, teams
from cvewatcher.services.alerts import AlertPreferences, personal_notifiers
from cvewatcher.services.notifications import email_available
from cvewatcher.utils import crypto
from cvewatcher.utils.ratelimit import InMemoryRateLimiter

user = RouteGroup(tags=("user",), access=signed_in)

# Test messages hit external services: a few per user per hour is plenty.
_test_rate_limiter = InMemoryRateLimiter(max_attempts=5, window_seconds=3600)
# A stolen session must not be able to brute-force the current password.
_password_rate_limiter = InMemoryRateLimiter(max_attempts=5, window_seconds=900)

_SAMPLE_ALERT = {
    "alert": "test",
    "cve_id": "CVE-0000-0000",
    "severity": "CRITICAL",
    "score": 9.8,
    "asset_name": "cvewatcher",
    "asset_version": "test",
    "kev": True,
}
_SECRET_FIELDS = (
    "slack_webhook_url",
    "teams_webhook_url",
    "discord_webhook_url",
    "telegram_bot_token",
)

_SETTING_FIELDS = (
    "min_severity",
    "always_kev",
    "escalations",
    *_SECRET_FIELDS,
    "telegram_chat_id",
)


async def _preferences_row(account: User) -> NotificationPreference | None:
    return await NotificationPreference.aget_or_none(user_id=account.id)


def _settings(
    account: User, row: NotificationPreference | None
) -> NotificationSettings:
    prefs = AlertPreferences.from_row(row)
    return NotificationSettings(
        email=account.email,
        email_available=email_available(),
        min_severity=AlertSeverity(prefs.min_severity),
        always_kev=prefs.always_kev,
        escalations=prefs.escalations,
        slack_configured=prefs.slack_webhook_url is not None,
        teams_configured=prefs.teams_webhook_url is not None,
        discord_configured=prefs.discord_webhook_url is not None,
        telegram_configured=prefs.telegram_bot_token is not None
        and prefs.telegram_chat_id is not None,
    )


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
    )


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
    return _settings(account, await _preferences_row(account))


@user.put("/user/notifications", atomic=True)
async def update_notification_settings(
    update: NotificationSettingsUpdate, caller: Caller[User]
) -> NotificationSettings:
    account = caller.user
    row = await _preferences_row(account)
    if row is None:
        row = await NotificationPreference.acreate(user_id=account.id)
    for field in ("min_severity", "always_kev", "escalations"):
        value = getattr(update, field)
        if value is not UNSET and value is not None:
            setattr(row, field, value)
    for field in ("slack_webhook_url", "teams_webhook_url", "discord_webhook_url"):
        value = getattr(update, field)
        if value is not UNSET:
            text = value.strip() if value and value.strip() else None
            setattr(row, field, crypto.encrypt(text) if text else None)
    if update.telegram_bot_token is not UNSET or update.telegram_chat_id is not UNSET:
        # The validator guarantees both are set, or this removes Telegram.
        token = update.telegram_bot_token or None
        row.telegram_bot_token = crypto.encrypt(token) if token else None
        row.telegram_chat_id = update.telegram_chat_id or None
    await row.asave()
    # Which settings, never their values: webhook URLs and tokens are secrets.
    sent = [f for f in _SETTING_FIELDS if getattr(update, f) is not UNSET]
    if sent:
        await audit.record(
            audit.Action.NOTIFICATIONS_CHANGED, account.email, details={"fields": sent}
        )
    return _settings(account, row)


@user.post(
    "/user/notifications/test",
    atomic=db.NoTransaction("only sends test messages; nothing is written"),
)
async def send_test_notification(caller: Caller[User]) -> TestResults:
    account = caller.user
    key = account.email.lower()
    retry_after = _test_rate_limiter.retry_after(key)
    if retry_after:
        raise too_many("Too many test notifications. Try again later.", retry_after)

    prefs = AlertPreferences.from_row(await _preferences_row(account))
    notifiers = personal_notifiers(account.email, prefs, email_available())
    if not notifiers:
        raise http_error(400, "No notification channel is configured")
    _test_rate_limiter.record_failure(key)

    sample: dict[str, Any] = {**_SAMPLE_ALERT, "user_email": account.email}
    results: dict[str, bool] = {}
    for name, notifier in notifiers.items():
        try:
            results[name] = bool(await notifier.notify([sample]))
        except Exception:
            results[name] = False
    return TestResults(results=results)
