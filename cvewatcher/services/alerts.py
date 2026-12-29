"""Vulnerability alerts: what changed in a monitoring pass, and who gets told.

The members of the asset's team get an alert, each filtered by their own
preferences, by email and on the chat webhooks they configured, and so do the
team's own chat channels.
"""

import json
import logging
from collections import defaultdict
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Any
from uuid import UUID

from hinoki import Schema
from hinoki.jobs import Job, JobContext
from hinoki.jobs_store.models import JobRow

from cvewatcher.apps.accounts.models import (
    NotificationPreference,
    TeamNotification,
    User,
)
from cvewatcher.apps.inventory.models import AssetCve
from cvewatcher.schemas import SUPPRESSED_STATUSES, FindingStatus
from cvewatcher.services import projects
from cvewatcher.services.notifications import (
    ChatNotifier,
    DiscordNotifier,
    EmailNotifier,
    Finding,
    Notifier,
    Outcome,
    SlackNotifier,
    TeamsNotifier,
    TelegramNotifier,
    dispatch,
    email_available,
)
from cvewatcher.services.severity import band_rank, severity_band
from cvewatcher.services.teams import member_emails
from cvewatcher.utils import crypto

logger = logging.getLogger(__name__)


class AlertKind(StrEnum):
    NEW = "new"
    KEV_ADDED = "kev_added"
    SEVERITY_RAISED = "severity_raised"


# Findings nobody wants to hear about again, whatever happens to the CVE.
_SILENT_STATUSES = frozenset(
    {FindingStatus.FIXED.value, FindingStatus.FALSE_POSITIVE.value}
)

_ALERT_FIELDS = (
    "cve_id",
    "severity",
    "score",
    "cve_url",
    "publish_date",
    "kev",
    "epss",
    "status",
    "previous_severity",
)


def observe(link: AssetCve, finding: Finding, kev_known: bool) -> list[Finding]:
    """Record a known finding's current KEV/severity on its link.

    Returns the escalation alerts (entered KEV, severity raised). A NULL
    last-seen value is a baseline: it is recorded without alerting.
    """
    alerts: list[Finding] = []
    status = str(link.status or FindingStatus.OPEN.value)
    in_kev = bool(finding.get("kev"))
    severity = severity_band(finding.get("severity"))
    previous = link.severity

    # KEV entries are never withdrawn, and an unavailable catalog says nothing.
    if kev_known:
        if in_kev and link.kev is False and status not in _SILENT_STATUSES:
            alerts.append({**finding, "alert": AlertKind.KEV_ADDED.value})
        if in_kev or link.kev is None:
            link.kev = in_kev  # type: ignore[assignment]

    if (
        not alerts
        and previous is not None
        and band_rank(severity) > band_rank(str(previous))
        and status not in SUPPRESSED_STATUSES
    ):
        alerts.append(
            {
                **finding,
                "alert": AlertKind.SEVERITY_RAISED.value,
                "previous_severity": previous,
            }
        )
    link.severity = severity  # type: ignore[assignment]
    return alerts


def extract_alerts(monitoring_results: dict[str, Any]) -> list[Finding]:
    """Flatten a monitoring pass into alerts tagged with asset and team."""
    alerts: list[Finding] = []
    for asset_result in monitoring_results.get("asset_results", []):
        base = {
            "asset_id": asset_result.get("asset_id"),
            "asset_name": asset_result.get("asset_name"),
            "asset_version": asset_result.get("asset_version"),
            "user_email": asset_result.get("user_email"),
            "team_id": asset_result.get("team_id"),
        }
        for vuln in asset_result.get("new_vulnerabilities", []):
            alerts.append(_alert(base, vuln, AlertKind.NEW.value))
        for vuln in asset_result.get("escalations", []):
            alerts.append(_alert(base, vuln, vuln.get("alert", AlertKind.NEW.value)))
    return alerts


def _alert(base: dict[str, Any], vuln: Finding, kind: str) -> Finding:
    alert = {**base, **{key: vuln.get(key) for key in _ALERT_FIELDS}}
    alert["kev"] = bool(alert["kev"])
    alert["status"] = alert["status"] or FindingStatus.OPEN.value
    alert["alert"] = kind
    return alert


@dataclass(frozen=True)
class AlertPreferences:
    min_severity: str = "HIGH"
    always_kev: bool = True
    escalations: bool = True
    slack_webhook_url: str | None = None
    teams_webhook_url: str | None = None
    discord_webhook_url: str | None = None
    telegram_bot_token: str | None = None
    telegram_chat_id: str | None = None
    # Whose chats these are: a queued message looks them up again when it is sent.
    user_id: UUID | None = None
    team_id: UUID | None = None

    @classmethod
    def from_row(
        cls, row: NotificationPreference | TeamNotification | None
    ) -> "AlertPreferences":
        if row is None:
            return cls()
        return cls(
            min_severity=str(row.min_severity),
            always_kev=bool(row.always_kev),
            escalations=bool(row.escalations),
            slack_webhook_url=_secret(row.slack_webhook_url),
            teams_webhook_url=_secret(row.teams_webhook_url),
            discord_webhook_url=_secret(row.discord_webhook_url),
            telegram_bot_token=_secret(row.telegram_bot_token),
            telegram_chat_id=_optional_str(row.telegram_chat_id),
            user_id=row.user_id if isinstance(row, NotificationPreference) else None,
            team_id=row.team_id if isinstance(row, TeamNotification) else None,
        )


def _optional_str(value: Any) -> str | None:
    return str(value) if value else None


def _secret(ciphertext: str | None) -> str | None:
    """A stored secret in clear text; None when unset or no longer readable."""
    return crypto.decrypt(ciphertext) if ciphertext else None


def wants(alert: Finding, prefs: AlertPreferences) -> bool:
    """Whether someone with these preferences should receive the alert."""
    status = alert.get("status") or FindingStatus.OPEN.value
    kind = alert.get("alert") or AlertKind.NEW.value
    if status in _SILENT_STATUSES:
        return False
    if kind != AlertKind.NEW.value and not prefs.escalations:
        return False
    if status in SUPPRESSED_STATUSES and kind != AlertKind.KEV_ADDED.value:
        return False
    if alert.get("kev") and prefs.always_kev:
        return True
    # LOW is the lowest threshold: it also covers findings not yet scored.
    if prefs.min_severity == "LOW":
        return True
    return band_rank(alert.get("severity")) >= band_rank(prefs.min_severity)


def _chats(prefs: AlertPreferences) -> dict[str, ChatNotifier]:
    chats: dict[str, ChatNotifier] = {}
    if prefs.slack_webhook_url:
        chats["slack"] = SlackNotifier(prefs.slack_webhook_url)
    if prefs.teams_webhook_url:
        chats["teams"] = TeamsNotifier(prefs.teams_webhook_url)
    if prefs.discord_webhook_url:
        chats["discord"] = DiscordNotifier(prefs.discord_webhook_url)
    if prefs.telegram_bot_token and prefs.telegram_chat_id:
        chats["telegram"] = TelegramNotifier(
            prefs.telegram_bot_token, prefs.telegram_chat_id
        )
    return chats


class ChatMessages(Schema):
    """Messages for one chat, by whose it is: its URL is a secret, not copied here."""

    channel: str
    # JSON texts: the job worker does not decode every nested type (see AssetIds).
    messages: list[str]
    user_id: str | None = None
    team_id: str | None = None


class ChatUnavailable(Exception):
    """The chat service did not take a message: the job is to be retried."""


class SendChatMessages(Job[ChatMessages]):
    """Send the first message, then queue the others: a retry repeats only one.

    The waits double up to an hour: about a day in all, as for the emails.
    """

    max_attempts = 36
    backoff_max = 3600.0

    async def arun(self, payload: ChatMessages, ctx: JobContext) -> None:
        chat = await _chat_of(payload)
        if chat is None:
            logger.info("A %s channel was removed: message dropped", payload.channel)
            return
        first, *others = payload.messages
        outcome = await chat.send(json.loads(first))
        if outcome is Outcome.UNAVAILABLE:
            raise ChatUnavailable(payload.channel)
        if outcome is Outcome.DELIVERED and others:
            await type(self).aenqueue(
                ChatMessages(
                    channel=payload.channel,
                    messages=others,
                    user_id=payload.user_id,
                    team_id=payload.team_id,
                )
            )


async def _chat_of(payload: ChatMessages) -> ChatNotifier | None:
    """The chat as it is set now, or None if it was removed meanwhile."""
    row: NotificationPreference | TeamNotification | None
    if payload.team_id:
        row = await TeamNotification.aget_or_none(team_id=UUID(payload.team_id))
    elif payload.user_id:
        row = await NotificationPreference.aget_or_none(user_id=UUID(payload.user_id))
    else:
        row = None
    return _chats(AlertPreferences.from_row(row)).get(payload.channel)


@dataclass(frozen=True)
class QueuedChat:
    """Leaves a chat's messages to the worker, which retries them for a day."""

    channel: str
    chat: ChatNotifier
    prefs: AlertPreferences

    async def notify(self, findings: list[Finding]) -> bool:
        user_id, team_id = self.prefs.user_id, self.prefs.team_id
        await SendChatMessages.aenqueue(
            ChatMessages(
                channel=self.channel,
                messages=[json.dumps(m) for m in self.chat.messages(findings)],
                user_id=str(user_id) if user_id else None,
                team_id=str(team_id) if team_id else None,
            )
        )
        return True


async def purge_chat_messages() -> int:
    """Delete the messages sent, and those given up on after a week.

    They name assets, and nothing else empties the jobs' table.
    """
    now = datetime.now(UTC)
    deleted = 0
    for state, age in (("done", timedelta(minutes=10)), ("dead", timedelta(days=7))):
        deleted += await JobRow.filter(
            job_name=SendChatMessages.name,
            status=state,
            updated_at__lt=int((now - age).timestamp()),
        ).adelete()
    return deleted


def personal_notifiers(
    email: str, prefs: AlertPreferences, with_email: bool, *, at_once: bool = False
) -> dict[str, Notifier]:
    """A user's own channels by name: always email (if SMTP is set), plus chats.

    Queued, unless ``at_once``: a test tells whether each channel took it.
    """
    notifiers: dict[str, Notifier] = {}
    if with_email:
        notifiers["email"] = EmailNotifier(recipients=[email], at_once=at_once)
    for channel, chat in _chats(prefs).items():
        notifiers[channel] = chat if at_once else QueuedChat(channel, chat, prefs)
    return notifiers


async def load_preferences(emails: list[str]) -> dict[str, AlertPreferences]:
    users = await User.filter(email__in=emails) if emails else []
    ids = [user.id for user in users]
    rows = {
        row.user_id: row
        for row in (await NotificationPreference.filter(user_id__in=ids) if ids else [])
    }
    return {
        str(user.email): AlertPreferences.from_row(rows.get(user.id)) for user in users
    }


async def deliver_alerts(alerts: list[Finding]) -> None:
    """Send each team's alerts to its own channels and members, and to no one else."""
    if not alerts:
        return
    by_user: dict[str, list[Finding]] = defaultdict(list)
    team_ids = {UUID(alert["team_id"]) for alert in alerts if alert.get("team_id")}
    alerts = await _with_projects(alerts)
    await _deliver_to_teams(alerts, team_ids)
    members = await member_emails(team_ids)
    for alert in alerts:
        if alert.get("team_id"):
            for email in members.get(UUID(alert["team_id"]), []):
                by_user[email].append(alert)
    preferences = await load_preferences(list(by_user))
    with_email = email_available()
    for email, user_alerts in by_user.items():
        prefs = preferences.get(email, AlertPreferences())
        selected = [alert for alert in user_alerts if wants(alert, prefs)]
        if not selected:
            continue
        notifiers = personal_notifiers(email, prefs, with_email)
        await dispatch(selected, list(notifiers.values()))


async def _with_projects(alerts: list[Finding]) -> list[Finding]:
    """The alerts, each with the names of the projects that use its asset."""
    used = await projects.by_asset({a["asset_id"] for a in alerts if a.get("asset_id")})
    return [
        {**a, "projects": [p.name for p in used.get(a["asset_id"], [])]}
        if a.get("asset_id")
        else a
        for a in alerts
    ]


async def _deliver_to_teams(alerts: list[Finding], team_ids: set[UUID]) -> None:
    """Send each team's alerts to the chat channels the team itself has."""
    if not team_ids:
        return
    for row in await TeamNotification.filter(team_id__in=list(team_ids)):
        prefs = AlertPreferences.from_row(row)
        selected = [
            alert
            for alert in alerts
            if alert.get("team_id") == str(row.team_id) and wants(alert, prefs)
        ]
        if selected:
            channels = team_notifiers(prefs)
            await dispatch(selected, list(channels.values()))


def team_notifiers(
    prefs: AlertPreferences, *, at_once: bool = False
) -> dict[str, Notifier]:
    """Chats only: the members are emailed by their own preferences."""
    return personal_notifiers("", prefs, with_email=False, at_once=at_once)
