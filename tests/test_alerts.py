"""Tests for per-user alert routing, escalation detection and alert settings."""

from types import SimpleNamespace

import pytest
from tests.helpers import new_asset

from cvewatcher.apps.accounts.models import NotificationPreference, User
from cvewatcher.apps.inventory.models import Project, ProjectAsset
from cvewatcher.services import alerts, notifications
from cvewatcher.services.alerts import AlertPreferences, deliver_alerts, observe, wants
from cvewatcher.services.monitoring import CVEMonitoringService
from cvewatcher.services.sources import SourceResult
from cvewatcher.services.teams import create_user


def _alert(**overrides):
    return {
        "alert": "new",
        "cve_id": "CVE-2024-1",
        "severity": "MEDIUM",
        "kev": False,
        "status": "open",
        **overrides,
    }


DEFAULTS = AlertPreferences()


@pytest.mark.parametrize(
    "alert, prefs, expected",
    [
        (_alert(severity="HIGH"), DEFAULTS, True),
        (_alert(severity="MEDIUM"), DEFAULTS, False),
        (_alert(severity="LOW", kev=True), DEFAULTS, True),
        (
            _alert(severity="LOW", kev=True),
            AlertPreferences(always_kev=False),
            False,
        ),
        (_alert(severity=None), AlertPreferences(min_severity="LOW"), True),
        (_alert(severity="CRITICAL", status="fixed"), DEFAULTS, False),
        (_alert(severity="CRITICAL", status="false_positive"), DEFAULTS, False),
        (_alert(severity="CRITICAL", status="accepted_risk"), DEFAULTS, False),
        (_alert(alert="kev_added", kev=True, status="accepted_risk"), DEFAULTS, True),
        (
            _alert(alert="kev_added", kev=True),
            AlertPreferences(escalations=False),
            False,
        ),
        (
            _alert(alert="severity_raised", severity="CRITICAL"),
            DEFAULTS,
            True,
        ),
    ],
)
def test_wants_applies_threshold_kev_status_and_escalation_preferences(
    alert, prefs, expected
):
    assert wants(alert, prefs) is expected


def _link(status="open", kev=None, severity=None):
    return SimpleNamespace(status=status, kev=kev, severity=severity)


def test_observe_records_a_silent_baseline():
    link = _link()
    assert observe(link, {"kev": True, "severity": "HIGH"}, kev_known=True) == []
    assert (link.kev, link.severity) == (True, "HIGH")


def test_observe_alerts_once_when_a_finding_enters_kev():
    link = _link(kev=False, severity="HIGH")
    finding = {"cve_id": "CVE-1", "kev": True, "severity": "HIGH"}
    [alert] = observe(link, finding, kev_known=True)
    assert alert["alert"] == "kev_added"
    assert link.kev is True
    assert observe(link, finding, kev_known=True) == []


def test_observe_ignores_kev_when_the_catalog_is_unavailable():
    link = _link(kev=None, severity="HIGH")
    observe(link, {"kev": False, "severity": "HIGH"}, kev_known=False)
    assert link.kev is None  # still a baseline once the catalog is back
    assert observe(link, {"kev": True, "severity": "HIGH"}, kev_known=True) == []


def test_observe_alerts_once_when_severity_rises():
    link = _link(kev=False, severity="UNKNOWN")
    finding = {"cve_id": "CVE-1", "kev": False, "severity": "CRITICAL"}
    [alert] = observe(link, finding, kev_known=True)
    assert alert["alert"] == "severity_raised"
    assert alert["previous_severity"] == "UNKNOWN"
    assert observe(link, finding, kev_known=True) == []
    # A drop is recorded without an alert.
    assert observe(link, {**finding, "severity": "LOW"}, kev_known=True) == []
    assert link.severity == "LOW"


@pytest.mark.parametrize("status", ["fixed", "false_positive", "accepted_risk"])
def test_observe_does_not_escalate_suppressed_findings_on_severity(status):
    link = _link(status=status, kev=False, severity="LOW")
    assert observe(link, {"kev": False, "severity": "CRITICAL"}, True) == []


def test_observe_reports_kev_for_accepted_risk_but_not_fixed():
    finding = {"kev": True, "severity": "HIGH"}
    assert observe(_link("accepted_risk", False, "HIGH"), finding, True)
    assert observe(_link("fixed", False, "HIGH"), finding, True) == []


class _Source:
    def __init__(self, findings):
        self.findings = findings

    async def search(self, asset, start, end, use_cache):
        return SourceResult(findings=[dict(f) for f in self.findings])


class _Enricher:
    kev_catalog_loaded = True

    def __init__(self):
        self.kev = set()

    async def enrich(self, findings):
        for finding in findings:
            finding["kev"] = finding["cve_id"] in self.kev
            finding["epss"] = None
        return findings


_OWNER = "escalation-owner@example.com"
_CVE = "CVE-2099-7777"


async def test_monitor_asset_reports_new_findings_then_escalations(database):
    asset = await new_asset(name="escalation-app", version="1.0", user_email=_OWNER)
    source = _Source([{"cve_id": _CVE, "severity": None, "summary": "x"}])
    enricher = _Enricher()
    service = CVEMonitoringService(sources=[source], enricher=enricher)

    first = await service.monitor_asset(asset)
    assert [v["cve_id"] for v in first["new_vulnerabilities"]] == [_CVE]
    assert first["escalations"] == []

    # Nothing changed: no alerts at all.
    second = await service.monitor_asset(asset)
    assert second["new_vulnerabilities"] == second["escalations"] == []

    source.findings = [{"cve_id": _CVE, "severity": "CRITICAL", "summary": "x"}]
    enricher.kev.add(_CVE)
    third = await service.monitor_asset(asset)
    assert [e["alert"] for e in third["escalations"]] == ["kev_added"]

    source.findings = [{"cve_id": _CVE, "severity": "CRITICAL", "summary": "x"}]
    assert (await service.monitor_asset(asset))["escalations"] == []


class _Recorder:
    def __init__(self):
        self.received = []

    async def notify(self, findings):
        self.received.extend(findings)
        return True


async def test_deliver_alerts_sends_each_owner_only_their_filtered_alerts(
    database, monkeypatch
):
    anna = await create_user(username="deliver-anna", email="deliver-anna@example.com")
    bob = await create_user(username="deliver-bob", email="deliver-bob@example.com")
    await NotificationPreference.acreate(user_id=bob.id, min_severity="LOW")

    personal = {}

    def fake_personal(email, prefs, with_email):
        personal[email] = {"email": _Recorder(), "slack": _Recorder()}
        return personal[email]

    monkeypatch.setattr(alerts, "personal_notifiers", fake_personal)

    found = [
        _alert(cve_id="CVE-A1", severity="LOW", team_id=str(anna.id)),
        _alert(cve_id="CVE-A2", severity="CRITICAL", team_id=str(anna.id)),
        _alert(cve_id="CVE-B1", severity="LOW", team_id=str(bob.id)),
    ]
    await deliver_alerts(found)

    anna_channels = personal[anna.email]
    assert [a["cve_id"] for a in anna_channels["email"].received] == ["CVE-A2"]
    assert [a["cve_id"] for a in anna_channels["slack"].received] == ["CVE-A2"]
    bob_channels = personal[bob.email]
    assert [a["cve_id"] for a in bob_channels["email"].received] == ["CVE-B1"]
    assert [a["cve_id"] for a in bob_channels["slack"].received] == ["CVE-B1"]


async def _login(client, username):
    email = f"{username}@example.com"
    await client.post(
        "/auth/register",
        json={"username": username, "email": email, "password": "Password123"},
    )
    reply = await client.post(
        "/auth/login", json={"email": email, "password": "Password123"}
    )
    return reply.body["access_token"]


async def test_notification_settings_defaults_and_update(client):
    token = await _login(client, "notif-carla")
    settings = (await client.get("/user/notifications", token=token)).body
    assert settings == {
        "email": "notif-carla@example.com",
        "email_available": False,
        "min_severity": "HIGH",
        "always_kev": True,
        "escalations": True,
        "slack_configured": False,
        "teams_configured": False,
        "discord_configured": False,
        "telegram_configured": False,
    }

    slack = "https://hooks.slack.com/services/T0/B0/secret"
    response = await client.put(
        "/user/notifications",
        token=token,
        json={"min_severity": "CRITICAL", "slack_webhook_url": slack},
    )
    assert response.status == 200
    assert response.body["min_severity"] == "CRITICAL"
    assert response.body["slack_configured"] is True
    assert b"secret" not in response.raw

    # Fields not sent are kept; an empty URL removes the webhook.
    response = await client.put(
        "/user/notifications", token=token, json={"slack_webhook_url": ""}
    )
    assert response.body["slack_configured"] is False
    assert response.body["min_severity"] == "CRITICAL"


async def test_notification_secrets_are_encrypted_at_rest(make_app):
    async with make_app() as a:
        token = await _login(a.client, "notif-gina")
        slack = "https://hooks.slack.com/services/T0/B0/at-rest-secret"
        bot_token = "123456789:" + "B" * 35
        await a.client.put(
            "/user/notifications",
            token=token,
            json={
                "slack_webhook_url": slack,
                "telegram_bot_token": bot_token,
                "telegram_chat_id": "42",
            },
        )

        user = await User.aget_or_none(email="notif-gina@example.com")
        [raw] = await NotificationPreference.filter(user_id=user.id)
        assert slack not in raw.slack_webhook_url
        assert bot_token not in raw.telegram_bot_token
        assert raw.telegram_chat_id == "42"  # the chat id is not a secret
        prefs = (await alerts.load_preferences([str(user.email)]))[str(user.email)]
        assert prefs.slack_webhook_url == slack
        assert prefs.telegram_bot_token == bot_token


async def test_telegram_settings_need_token_and_chat_and_can_be_removed(client):
    token = await _login(client, "notif-fabio")
    bot_token = "123456789:" + "A" * 35
    response = await client.put(
        "/user/notifications",
        token=token,
        json={"telegram_bot_token": bot_token, "telegram_chat_id": "-100123"},
    )
    assert response.body["telegram_configured"] is True
    assert bot_token.encode() not in response.raw

    response = await client.put(
        "/user/notifications",
        token=token,
        json={"telegram_bot_token": "", "telegram_chat_id": ""},
    )
    assert response.body["telegram_configured"] is False


@pytest.mark.parametrize(
    "payload",
    [
        {"slack_webhook_url": "http://hooks.slack.com/services/x"},
        {"teams_webhook_url": "https://169.254.169.254/latest/meta-data"},
        {"discord_webhook_url": "https://discord.com.evil.com/api/webhooks/1/a"},
        {"min_severity": "EVERYTHING"},
        {"telegram_bot_token": "123456789:" + "A" * 35},
        {"telegram_bot_token": "123456789:" + "A" * 35, "telegram_chat_id": ""},
        {"telegram_bot_token": "not-a-token", "telegram_chat_id": "42"},
    ],
)
async def test_notification_settings_reject_invalid_values(client, payload):
    token = await _login(client, "notif-dario")
    response = await client.put("/user/notifications", token=token, json=payload)
    assert response.status == 422


async def test_test_notification_needs_a_channel_and_reports_results(
    client, monkeypatch
):
    from cvewatcher.api import alertsettings
    from cvewatcher.utils.ratelimit import InMemoryRateLimiter

    # The limiter is per process: start from a fresh one in each backend's run.
    monkeypatch.setattr(
        alertsettings,
        "_test_rate_limiter",
        InMemoryRateLimiter(max_attempts=5, window_seconds=3600),
    )
    token = await _login(client, "notif-elena")
    response = await client.post("/user/notifications/test", token=token)
    assert response.status == 400

    await client.put(
        "/user/notifications",
        token=token,
        json={"discord_webhook_url": "https://discord.com/api/webhooks/1/abc"},
    )

    async def fake_post(url, **kwargs):
        return SimpleNamespace(status=204, headers={})

    monkeypatch.setattr(notifications, "_http_post", fake_post)
    response = await client.post("/user/notifications/test", token=token)
    assert response.status == 200
    assert response.body == {"results": {"discord": True}}

    for _ in range(4):
        await client.post("/user/notifications/test", token=token)
    assert (await client.post("/user/notifications/test", token=token)).status == 429


async def test_alerts_name_the_projects_that_use_the_asset(database, monkeypatch):
    asset = await new_asset(name="log4j", version="2.14", user_email="p@example.com")
    for name in ("signing", "Portal"):
        project = await Project.acreate(team_id=asset.team_id, name=name)
        await ProjectAsset.acreate(project_id=project.id, asset_id=asset.id)
    sent = []

    async def record(findings, notifiers):
        sent.extend(findings)

    monkeypatch.setattr(alerts, "dispatch", record)
    result = {
        "asset_id": asset.id,
        "asset_name": asset.name,
        "asset_version": asset.version,
        "team_id": str(asset.team_id),
        "new_vulnerabilities": [_alert(severity="HIGH")],
    }
    await deliver_alerts(alerts.extract_alerts({"asset_results": [result]}))

    assert [alert["projects"] for alert in sent] == [["Portal", "signing"]]
