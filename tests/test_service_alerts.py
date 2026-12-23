"""The admins are told by email what stopped, once, and that it is back."""

import asyncio
from datetime import UTC, datetime, timedelta

import pytest
from hinoki import mail
from tests.helpers import make_admin

from cvewatcher.apps.inventory.models import ServiceCheck
from cvewatcher.services import watch
from cvewatcher.services.teams import create_user

HOUR = timedelta(hours=1)


def _ago(**delta):
    return datetime.now(UTC) - timedelta(**delta)


@pytest.fixture
async def app(make_app):
    async with make_app(
        email=True, monitor_enabled=True, monitor_interval_minutes=60
    ) as started:
        with mail.use(started.mailer):
            for name in ("ann", "boss"):
                email = f"{name}@example.com"
                await create_user(username=name, email=email, email_verified=True)
            await make_admin("boss@example.com")
            await started.deliver_mail()
            await ServiceCheck.acreate(name="worker", ok_at=_ago())
            await ServiceCheck.acreate(name="monitoring", ok_at=_ago())
            yield started


async def _set(name, **values):
    await ServiceCheck.filter(name=name).aupdate(values)


async def _told(app):
    """Subjects of the emails the checks just sent; all of them to the admin."""
    before = len(app.mail)
    messages = (await app.deliver_mail())[before:]
    for message in messages:
        assert [str(getattr(r, "address", r)) for r in message.to] == [
            "boss@example.com"
        ]
    return [m.subject.removeprefix("[CVE Watcher] ") for m in messages]


async def test_a_stopped_worker_is_told_once_and_when_it_is_back(app):
    await watch.check()
    assert await _told(app) == []

    # The scan is late as well, but because of the worker.
    await _set("worker", ok_at=_ago(minutes=6))
    await _set("monitoring", ok_at=_ago(days=1), down_since=_ago(hours=5))
    await asyncio.gather(watch.check(), watch.check())
    await watch.check()
    assert await _told(app) == ["Not working: Background worker"]
    text = app.mail[-1].text
    assert "nothing scans or alerts" in text
    assert "https://cvw.example.com/dashboard" in text

    await _set("worker", ok_at=_ago())
    await _set("monitoring", ok_at=_ago())
    await watch.check()
    await watch.check()
    assert await _told(app) == ["Working again: Background worker"]

    await _set("worker", ok_at=_ago(minutes=6))
    await watch.check()
    assert await _told(app) == ["Not working: Background worker"]


async def test_a_worker_never_started_is_told(app):
    await ServiceCheck.filter(name="worker").adelete()
    await watch.check()
    await watch.check()
    assert await _told(app) == ["Not working: Background worker"]
    assert "Last worked: never" in app.mail[-1].text


async def test_the_periodic_scan_is_told_after_an_hour(app):
    await _set("monitoring", ok_at=_ago(hours=2), failed_at=_ago(minutes=61))
    await watch.check()
    assert await _told(app) == []
    await _set("monitoring", down_since=_ago(minutes=61))
    await watch.check()
    assert await _told(app) == ["Not working: Periodic scan"]


async def test_sources_are_told_together_when_they_fail_again_later(app):
    first = _ago(hours=3)
    for name in ("nvd", "osv"):
        await ServiceCheck.acreate(name=name, ok_at=first - HOUR, failed_at=first)
    await watch.check()
    await watch.check()
    assert await _told(app) == []  # not asked again: it may have been a moment

    for name in ("nvd", "osv"):
        await _set(name, failed_at=_ago())
    await watch.check()
    assert await _told(app) == ["Not working: NIST NVD, OSV.dev"]


async def test_a_source_that_answered_in_between_starts_over(app):
    await ServiceCheck.acreate(
        name="nvd", ok_at=_ago(hours=2), failed_at=_ago(), down_since=_ago(hours=9)
    )
    await watch.check()
    assert await _told(app) == []


async def test_a_scan_turned_off_is_not_an_outage_nor_back(app, monkeypatch):
    await _set("monitoring", alerted_at=_ago(hours=1), down_since=_ago(hours=2))
    monkeypatch.setattr(
        watch.status,
        "_monitoring",
        lambda row: watch.Status("Periodic scan", watch.State.OFF, "Off"),
    )
    await watch.check()
    assert await _told(app) == []
    row = await ServiceCheck.aget_or_none(name="monitoring")
    assert (row.alerted_at, row.down_since) == (None, None)


async def test_the_web_server_checks_and_survives_an_error(make_app, monkeypatch):
    checks = []

    async def check():
        checks.append(mail.current_mailer())
        raise RuntimeError("database down")

    monkeypatch.setattr(watch, "check", check)
    monkeypatch.setattr(watch, "FIRST_CHECK_SECONDS", 0)
    monkeypatch.setattr(watch, "CHECK_SECONDS", 0.01)
    async with make_app(email=True):
        async with asyncio.timeout(5):
            while len(checks) < 2:
                await asyncio.sleep(0.01)
    count = len(checks)
    await asyncio.sleep(0.05)
    assert len(checks) == count  # stopped with the server
