"""Chat alerts are queued: a service that does not answer delays them, no more."""

import json
import time
from types import SimpleNamespace

import pytest
from hinoki.http.clients import ClientConnectError
from hinoki.jobs_store.models import JobRow

from cvewatcher.apps.accounts.models import NotificationPreference
from cvewatcher.services import notifications
from cvewatcher.services.alerts import (
    SendChatMessages,
    deliver_alerts,
    purge_chat_messages,
)
from cvewatcher.services.teams import create_user
from cvewatcher.utils import crypto

SECRET = "never-copy-this"
HOOK = f"https://discord.com/api/webhooks/1/{SECRET}"


class Chat:
    """The chat service: answers ``replies`` in order, then always 204."""

    def __init__(self):
        self.replies = []
        self.posts = []

    async def post(self, url, json, timeout):
        reply = self.replies.pop(0) if self.replies else 204
        if isinstance(reply, Exception):
            raise reply
        if reply < 300:
            self.posts.append((url, json["content"]))
        return SimpleNamespace(status=reply, headers={})


@pytest.fixture
def chat(monkeypatch):
    service = Chat()
    monkeypatch.setattr(notifications, "_http_post", service.post)
    return service


@pytest.fixture
async def app(make_app):
    async with make_app() as started:
        await started.run_jobs()
        yield started


async def _alert(count=1, name="nginx"):
    user = await create_user(username="ann", email="ann@example.com")
    await NotificationPreference.acreate(
        user_id=user.id, discord_webhook_url=crypto.encrypt(HOOK)
    )
    alert = {"alert": "new", "severity": "HIGH", "asset_name": name}
    await deliver_alerts(
        [
            {**alert, "cve_id": f"CVE-2024-{i}", "team_id": str(user.id)}
            for i in range(count)
        ]
    )
    return user


async def _jobs():
    return await JobRow.filter(job_name=SendChatMessages.name)


async def _retry_now():
    await JobRow.filter(job_name=SendChatMessages.name, status="pending").aupdate(
        {"available_at": 0}
    )


@pytest.mark.parametrize("failure", [ClientConnectError("down"), 503, 429])
async def test_a_message_waits_for_the_chat_service(app, chat, failure):
    chat.replies = [failure]
    await _alert()
    assert chat.posts == []  # left to the worker

    await app.run_jobs()
    [job] = await _jobs()
    assert (job.status, job.attempt, chat.posts) == ("pending", 1, [])
    assert SECRET not in f"{job.payload_json}{job.last_error}"

    await _retry_now()
    await app.run_jobs()
    [(url, text)] = chat.posts
    assert url == HOOK and "CVE-2024-0" in text
    assert [job.status for job in await _jobs()] == ["done"]


async def test_a_refused_message_is_not_retried(app, chat):
    chat.replies = [404]
    await _alert()
    await app.run_jobs()
    assert [job.status for job in await _jobs()] == ["done"]
    assert chat.posts == []


async def test_a_long_alert_resumes_from_the_message_that_failed(app, chat):
    chat.replies = [204, 503]
    await _alert(count=40, name="x" * 100)
    [job] = await _jobs()
    expected = [
        json.loads(m)["content"] for m in json.loads(job.payload_json)["messages"]
    ]
    assert len(expected) > 2

    await app.run_jobs()
    assert [text for _, text in chat.posts] == expected[:1]
    await _retry_now()
    await app.run_jobs()
    assert [text for _, text in chat.posts] == expected


async def test_a_channel_removed_meanwhile_gets_nothing(app, chat):
    chat.replies = [503]
    user = await _alert()
    await app.run_jobs()
    await NotificationPreference.filter(user_id=user.id).aupdate(
        {"discord_webhook_url": None}
    )
    await _retry_now()
    await app.run_jobs()
    assert chat.posts == []
    assert [job.status for job in await _jobs()] == ["done"]


async def test_sent_messages_are_deleted_and_waiting_ones_kept(app, chat):
    now, day = int(time.time()), 24 * 3600
    for key, status, age in (
        ("sent", "done", 3600),
        ("just sent", "done", 0),
        ("waiting", "pending", day),
        ("given up", "dead", day),
        ("long given up", "dead", 8 * day),
    ):
        await JobRow.acreate(
            id=key,
            queue="default",
            job_name=SendChatMessages.name,
            status=status,
            updated_at=now - age,
        )
    assert await purge_chat_messages() == 2
    left = {job.id for job in await _jobs()}
    assert left == {"just sent", "waiting", "given up"}
