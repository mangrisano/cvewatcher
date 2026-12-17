"""Tests for notification backends."""

import logging
from types import SimpleNamespace

import pytest
from hinoki import mail
from hinoki import settings as hinoki_settings
from hinoki.http.clients import ClientConnectError, FakeReply

from cvewatcher.clients import WebhookHttp
from cvewatcher.config import get_settings
from cvewatcher.services import notifications
from cvewatcher.services.notifications import (
    ConsoleNotifier,
    DiscordNotifier,
    EmailNotifier,
    SlackNotifier,
    TeamsNotifier,
    TelegramNotifier,
    WebhookNotifier,
    build_notifiers_from_env,
    check_telegram_chat_id,
    check_telegram_token,
    check_webhook_url,
    dispatch,
)

OK = SimpleNamespace(status=200, headers={})


def _as_async(fn):
    async def wrapper(*args, **kwargs):
        return fn(*args, **kwargs)

    return wrapper


FINDINGS = [
    {
        "asset_name": "nginx",
        "asset_version": "1.20.0",
        "user_email": "u@example.com",
        "cve_id": "CVE-2024-1",
        "severity": "HIGH",
        "score": 7.5,
        "cve_url": "https://example.com/CVE-2024-1",
        "publish_date": None,
        "kev": True,
        "epss": 0.97,
    }
]


class RecordingNotifier:
    def __init__(self):
        self.received = None

    async def notify(self, findings):
        self.received = findings


def _env(monkeypatch, **values):
    for name, value in values.items():
        if value is None:
            monkeypatch.delenv(f"CVEWATCHER_{name}", raising=False)
        else:
            monkeypatch.setenv(f"CVEWATCHER_{name}", value)
    get_settings.cache_clear()


async def test_console_notifier_does_not_raise():
    await ConsoleNotifier().notify(FINDINGS)


async def test_webhook_notifier_posts_findings(monkeypatch):
    captured = {}

    def fake_post(url, json, timeout):
        captured["url"] = url
        captured["json"] = json
        captured["timeout"] = timeout
        return OK

    monkeypatch.setattr(notifications, "_http_post", _as_async(fake_post))
    delivered = await WebhookNotifier("https://hook.example.com", timeout=7).notify(
        FINDINGS
    )

    assert delivered is True
    assert captured["url"] == "https://hook.example.com"
    assert captured["json"] == {"findings": FINDINGS}
    assert captured["timeout"] == 7


async def test_webhook_notifier_reports_http_error_status(monkeypatch):
    def fake_post(url, json, timeout):
        return SimpleNamespace(status=404, headers={})

    monkeypatch.setattr(notifications, "_http_post", _as_async(fake_post))
    notifier = WebhookNotifier("https://hook.example.com")
    assert await notifier.notify(FINDINGS) is False


async def test_webhook_notifier_swallows_http_errors(monkeypatch):
    def boom(*args, **kwargs):
        raise ClientConnectError("down")

    monkeypatch.setattr(notifications, "_http_post", _as_async(boom))
    # Should not raise.
    await WebhookNotifier("https://hook.example.com").notify(FINDINGS)


async def test_dispatch_skips_when_no_findings():
    recorder = RecordingNotifier()
    await dispatch([], [recorder])
    assert recorder.received is None


async def test_dispatch_sends_to_all_notifiers():
    recorder = RecordingNotifier()
    await dispatch(FINDINGS, [recorder])
    assert recorder.received == FINDINGS


async def test_dispatch_isolates_failing_notifier():
    class FailingNotifier:
        async def notify(self, findings):
            raise RuntimeError("boom")

    recorder = RecordingNotifier()
    # The failing notifier must not prevent the recorder from being called.
    await dispatch(FINDINGS, [FailingNotifier(), recorder])
    assert recorder.received == FINDINGS


def test_build_notifiers_from_env(monkeypatch):
    _env(monkeypatch, NOTIFY_CONSOLE="true", NOTIFY_WEBHOOK_URL=None)
    notifiers = build_notifiers_from_env()
    assert any(isinstance(n, ConsoleNotifier) for n in notifiers)
    assert not any(isinstance(n, WebhookNotifier) for n in notifiers)

    _env(
        monkeypatch,
        NOTIFY_CONSOLE="false",
        NOTIFY_WEBHOOK_URL="https://hook.example.com",
    )
    notifiers = build_notifiers_from_env()
    assert not any(isinstance(n, ConsoleNotifier) for n in notifiers)
    assert any(isinstance(n, WebhookNotifier) for n in notifiers)


async def test_slack_notifier_posts_text(monkeypatch):
    captured = {}

    def fake_post(url, json, timeout):
        captured["url"] = url
        captured["json"] = json
        return OK

    monkeypatch.setattr(notifications, "_http_post", _as_async(fake_post))
    await SlackNotifier("https://slack.example.com/hook").notify(FINDINGS)

    assert captured["url"] == "https://slack.example.com/hook"
    text = captured["json"]["text"]
    assert "CVE-2024-1" in text
    assert "KEV" in text
    assert "EPSS 0.97" in text


async def test_slack_notifier_escapes_mentions(monkeypatch):
    captured = {}

    def fake_post(url, json, timeout):
        captured["text"] = json["text"]
        return OK

    monkeypatch.setattr(notifications, "_http_post", _as_async(fake_post))
    finding = {**FINDINGS[0], "asset_name": "<!channel>"}
    await SlackNotifier("https://slack.example.com/hook").notify([finding])

    assert "<!channel>" not in captured["text"]
    assert "&lt;!channel&gt;" in captured["text"]


async def test_teams_notifier_posts_adaptive_card(monkeypatch):
    captured = {}

    def fake_post(url, json, timeout):
        captured["json"] = json
        return OK

    monkeypatch.setattr(notifications, "_http_post", _as_async(fake_post))
    await TeamsNotifier("https://x.webhook.office.com/hook").notify(FINDINGS)

    attachment = captured["json"]["attachments"][0]
    assert attachment["contentType"] == "application/vnd.microsoft.card.adaptive"
    texts = [block["text"] for block in attachment["content"]["body"]]
    assert "1 vulnerability alert(s)" in texts[0]
    assert "CVE-2024-1" in texts[1]


async def test_discord_notifier_splits_long_messages_and_blocks_mentions(monkeypatch):
    posts = []

    def fake_post(url, json, timeout):
        posts.append(json)
        return OK

    monkeypatch.setattr(notifications, "_http_post", _as_async(fake_post))
    findings = [
        {**FINDINGS[0], "cve_id": f"CVE-2024-{i}", "asset_name": "x" * 100}
        for i in range(40)
    ]
    delivered = await DiscordNotifier("https://discord.com/api/webhooks/1/abc").notify(
        findings
    )

    assert delivered is True
    assert len(posts) > 1
    assert all(len(p["content"]) <= 2000 for p in posts)
    assert all(p["allowed_mentions"] == {"parse": []} for p in posts)
    assert "CVE-2024-39" in posts[-1]["content"]


@pytest.mark.parametrize(
    "channel, url",
    [
        ("slack", "https://hooks.slack.com/services/T0/B0/xyz"),
        ("teams", "https://acme.webhook.office.com/webhookb2/abc"),
        ("teams", "https://prod-01.westeurope.logic.azure.com:443/workflows/abc"),
        ("discord", "https://discord.com/api/webhooks/123/abc"),
    ],
)
def test_check_webhook_url_accepts_service_hosts(channel, url):
    assert check_webhook_url(channel, f" {url} ") == url


@pytest.mark.parametrize(
    "channel, url",
    [
        ("slack", "http://hooks.slack.com/services/T0/B0/xyz"),
        ("slack", "https://hooks.slack.com.evil.com/services/x"),
        ("slack", "https://hooks.slack.com@169.254.169.254/latest"),
        ("slack", "https://hooks.slack.com:8443/services/x"),
        ("slack", "https://discord.com/api/webhooks/1/a"),
        ("teams", "https://webhook.office.com.evil.com/x"),
        ("discord", "https://discord.com/channels/1/2"),
        ("discord", "https://localhost/api/webhooks/1/a"),
        ("discord", "not a url"),
    ],
)
def test_check_webhook_url_rejects_other_hosts(channel, url):
    with pytest.raises(ValueError):
        check_webhook_url(channel, url)


async def test_slack_notifier_swallows_http_errors(monkeypatch):
    def boom(*args, **kwargs):
        raise ClientConnectError("down")

    monkeypatch.setattr(notifications, "_http_post", _as_async(boom))
    await SlackNotifier("https://slack.example.com/hook").notify(FINDINGS)


async def test_email_notifier_sends_message(make_app, monkeypatch):
    # 2.x checked its own smtplib session; the SMTP relay is now Hinoki's, built
    # from the same NOTIFY_EMAIL_* settings, and the notifier sends through it.
    _env(
        monkeypatch,
        NOTIFY_EMAIL_HOST="smtp.example.com",
        NOTIFY_EMAIL_PORT="587",
        NOTIFY_EMAIL_FROM="cve@example.com",
        NOTIFY_EMAIL_USERNAME="user",
        NOTIFY_EMAIL_PASSWORD="pass",
        NOTIFY_EMAIL_USE_TLS="true",
    )
    relay = notifications.email_settings()
    assert relay.backend is hinoki_settings.EmailBackend.SMTP
    assert (relay.host, relay.port) == ("smtp.example.com", 587)
    assert relay.security is hinoki_settings.EmailSecurity.STARTTLS
    assert relay.username == "user"
    password = relay.password
    assert getattr(password, "reveal", lambda: password)() == "pass"

    async with make_app(email=True) as a:
        with mail.use(a.mailer):
            delivered = await EmailNotifier(recipients=["ops@example.com"]).notify(
                FINDINGS
            )
        assert delivered is True
        [message] = a.mail
        assert [str(getattr(r, "address", r)) for r in message.to] == [
            "ops@example.com"
        ]
        assert message.subject == "CVE Watcher: 1 vulnerability alert(s)"
        assert "CVE-2024-1" in message.text


async def test_email_notifier_swallows_smtp_errors():
    class BrokenMailer:
        async def asend(self, message):
            raise mail.EmailError(mail.EmailErrorKind.CONNECT)

    with mail.use(BrokenMailer()):
        delivered = await EmailNotifier(recipients=["ops@example.com"]).notify(FINDINGS)
    assert delivered is False


async def test_build_notifiers_includes_slack_and_email(make_app):
    async with make_app(
        email=True,
        notify_console=False,
        notify_slack_webhook_url="https://slack.example.com/hook",
        notify_email_host="smtp.example.com",
        notify_email_from="cve@example.com",
        notify_email_to="ops@example.com, sec@example.com",
    ) as a:
        with mail.use(a.mailer):
            notifiers = build_notifiers_from_env()

    assert any(isinstance(n, SlackNotifier) for n in notifiers)
    email = next(n for n in notifiers if isinstance(n, EmailNotifier))
    assert email.recipients == ["ops@example.com", "sec@example.com"]


async def test_admin_email_feed_includes_admin_emails(make_app):
    async with make_app(
        email=True,
        notify_email_host="smtp.example.com",
        notify_email_from="cve@example.com",
        notify_email_to="ops@example.com",
        admin_emails="Boss@Example.com, ops@example.com",
    ) as a:
        with mail.use(a.mailer):
            notifiers = build_notifiers_from_env()

    email = next(n for n in notifiers if isinstance(n, EmailNotifier))
    assert email.recipients == ["ops@example.com", "boss@example.com"]


TOKEN = "123456789:" + "A" * 35


async def test_telegram_notifier_sends_plain_text_chunks(monkeypatch):
    posts = []

    def fake_post(url, json, timeout):
        posts.append((url, json))
        return OK

    monkeypatch.setattr(notifications, "_http_post", _as_async(fake_post))
    findings = [
        {**FINDINGS[0], "cve_id": f"CVE-2024-{i}", "asset_name": "x" * 150}
        for i in range(50)
    ]
    delivered = await TelegramNotifier(TOKEN, "-100123").notify(findings)

    assert delivered is True
    assert len(posts) > 1
    for url, payload in posts:
        assert url == f"https://api.telegram.org/bot{TOKEN}/sendMessage"
        assert payload["chat_id"] == "-100123"
        assert "parse_mode" not in payload
        assert len(payload["text"]) <= 4096
    assert "CVE-2024-49" in posts[-1][1]["text"]


def test_telegram_token_and_chat_id_validation():
    assert check_telegram_token(f" {TOKEN} ") == TOKEN
    assert check_telegram_chat_id("-100123") == "-100123"
    assert check_telegram_chat_id("@my_channel") == "@my_channel"
    for bad in ("123:short", "abc:" + "A" * 35, TOKEN + "/../x"):
        with pytest.raises(ValueError):
            check_telegram_token(bad)
    for bad in ("12ab", "@x", "-", "123/sendMessage"):
        with pytest.raises(ValueError):
            check_telegram_chat_id(bad)


async def test_webhook_request_urls_are_not_logged(monkeypatch, caplog):
    # 2.x silenced httpx's per-request INFO log. The webhook client is now
    # Hinoki's: neither it nor the notifiers may log the secret-bearing URL.
    secret = "T0/B0/never-log-this"
    url = f"https://hooks.slack.com/services/{secret}"
    for reply in (FakeReply(status=500), None):
        routes = {("POST", url): reply} if reply else {}
        monkeypatch.setattr(notifications, "webhook_http", WebhookHttp.fake(routes))
        caplog.clear()
        with caplog.at_level(logging.DEBUG):
            assert await SlackNotifier(url).notify(FINDINGS) is False
        assert caplog.records  # the failure itself is logged...
        assert secret not in caplog.text  # ...without the URL


def test_format_finding_labels_escalations():
    kev = notifications._format_finding({**FINDINGS[0], "alert": "kev_added"})
    raised = notifications._format_finding(
        {**FINDINGS[0], "alert": "severity_raised", "previous_severity": "LOW"}
    )
    assert kev.startswith("[NOW IN KEV] CVE-2024-1")
    assert raised.startswith("[SEVERITY RAISED from LOW] CVE-2024-1")


def test_format_finding_labels_unscored_findings():
    line = notifications._format_finding(
        {"cve_id": "CVE-2099-1", "severity": None, "score": None}
    )
    assert line.startswith("CVE-2099-1 [UNKNOWN] ")
