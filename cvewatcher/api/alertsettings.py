"""Alert settings, the same for an account and for a team."""

from typing import Any

from hinoki import UNSET

from cvewatcher.api.common import http_error, too_many
from cvewatcher.apps.accounts.models import NotificationPreference, TeamNotification
from cvewatcher.schemas import (
    AlertSeverity,
    NotificationSettings,
    NotificationSettingsUpdate,
    TestResults,
)
from cvewatcher.services.alerts import AlertPreferences
from cvewatcher.services.notifications import Notifier, email_available
from cvewatcher.utils import crypto
from cvewatcher.utils.ratelimit import InMemoryRateLimiter

# Test messages hit external services: a few per user per hour is plenty.
_test_rate_limiter = InMemoryRateLimiter(max_attempts=5, window_seconds=3600)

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


def view(
    row: NotificationPreference | TeamNotification | None, email: str | None
) -> NotificationSettings:
    """``email`` is None for a team: its members are emailed one by one."""
    prefs = AlertPreferences.from_row(row)
    return NotificationSettings(
        email=email,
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


def change(
    row: NotificationPreference | TeamNotification, update: NotificationSettingsUpdate
) -> list[str]:
    """Apply the update to the row, unsaved; the names of the settings sent.

    For the audit log: never their values, since webhook URLs and tokens are
    secrets.
    """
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
    return [f for f in _SETTING_FIELDS if getattr(update, f) is not UNSET]


async def send_test(user_email: str, notifiers: dict[str, Notifier]) -> TestResults:
    key = user_email.lower()
    retry_after = _test_rate_limiter.retry_after(key)
    if retry_after:
        raise too_many("Too many test notifications. Try again later.", retry_after)
    if not notifiers:
        raise http_error(400, "No notification channel is configured")
    _test_rate_limiter.record_failure(key)

    sample: dict[str, Any] = {**_SAMPLE_ALERT, "user_email": user_email}
    results: dict[str, bool] = {}
    for name, notifier in notifiers.items():
        try:
            results[name] = bool(await notifier.notify([sample]))
        except Exception:
            results[name] = False
    return TestResults(results=results)
