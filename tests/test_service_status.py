"""What the admins see of the services, and alerts that survive a mail server down."""

import asyncio
from datetime import UTC, datetime, timedelta

import pytest
from hinoki import mail
from hinoki.mailqueue_store.models import EmailOutboxRow
from tests.helpers import make_admin, new_asset
from tests.test_audit import _sign_in
from tests.test_instance_admins import _account

from cvewatcher.apps.inventory.models import ServiceCheck
from cvewatcher.services import status
from cvewatcher.services.alerts import deliver_alerts
from cvewatcher.services.nvd import NistNvdClient, NvdUnavailableError
from cvewatcher.services.status import Service, State


@pytest.fixture(autouse=True)
def _nothing_noted():
    status._noted.clear()
    yield
    status._noted.clear()


async def _states():
    return {s.name: s.state for s in await status.overview()}


async def test_only_admins_read_it(client):
    _, ann = await _sign_in(client, "ann")
    boss, token = await _sign_in(client, "boss")
    await make_admin(boss)
    assert (await client.get("/admin/status")).status == 401
    assert (await client.get("/admin/status", token=ann)).status == 403
    reply = await client.get("/admin/status", token=token)
    assert reply.status == 200
    assert [s["name"] for s in reply.body["services"]] == [
        "Background worker",
        "Periodic scan",
        "NIST NVD",
        "OSV.dev",
        "CISA KEV",
        "Email",
    ]


async def test_a_worker_that_stops_is_noticed(client):
    assert (await _states())["Background worker"] is State.PROBLEM
    status.note(Service.WORKER, ok=True)
    await asyncio.gather(status.save(), status.save())
    assert (await _states())["Background worker"] is State.OK
    old = datetime.now(UTC) - status.SILENT_AFTER - timedelta(seconds=1)
    await ServiceCheck.filter(name="worker").aupdate({"ok_at": old})
    assert (await _states())["Background worker"] is State.PROBLEM


async def test_a_source_that_fails_is_a_problem_until_it_answers(client, monkeypatch):
    nvd = NistNvdClient()

    async def down(params, url=None):
        raise NvdUnavailableError("down")

    async def up(params, url=None):
        return {}

    assert (await _states())["NIST NVD"] is State.UNKNOWN
    for answer, state in ((down, State.PROBLEM), (up, State.OK)):
        monkeypatch.setattr(nvd, "_ask", answer)
        try:
            await nvd._make_request({})
        except NvdUnavailableError:
            pass
        await status.save()
        assert (await _states())["NIST NVD"] is state


async def test_the_periodic_scan_is_off_late_failed_or_on_time(make_app):
    async with make_app(monitor_enabled=False):
        assert (await _states())["Periodic scan"] is State.OFF
    async with make_app(monitor_enabled=True, monitor_interval_minutes=60):
        assert (await _states())["Periodic scan"] is State.UNKNOWN
        now = datetime.now(UTC)
        row = await ServiceCheck.acreate(name="monitoring", ok_at=now)
        for values, state in (
            ({}, State.OK),
            ({"ok_at": now - timedelta(hours=4)}, State.PROBLEM),
            ({"ok_at": now, "failed_at": now + timedelta(seconds=1)}, State.PROBLEM),
        ):
            if values:
                await ServiceCheck.filter(name=row.name).aupdate(values)
            assert (await _states())["Periodic scan"] is state


@pytest.fixture
async def mailing(make_app):
    async with make_app(email=True) as app:
        with mail.use(app.mailer):
            yield app


async def test_an_alert_waits_for_the_mail_server(mailing, monkeypatch):
    app = mailing
    email, _ = await _account(app.client, "ann")
    asset = await new_asset(name="nginx", user_email=email)
    alert = {
        "alert": "new",
        "cve_id": "CVE-2024-1",
        "severity": "HIGH",
        "asset_name": "nginx",
        "team_id": str(asset.team_id),
    }

    send = app.mailer.asend

    async def refuse(message):
        raise mail.EmailError(mail.EmailErrorKind.CONNECT)

    monkeypatch.setattr(app.mailer, "asend", refuse)
    await deliver_alerts([alert])
    assert await app.deliver_mail() == []
    [row] = await EmailOutboxRow.all()
    assert (row.status, row.attempt) == ("pending", 1)
    assert (await status._email()).state is State.PROBLEM

    monkeypatch.setattr(app.mailer, "asend", send)
    await EmailOutboxRow.filter(id=row.id).aupdate({"available_at": 0})
    [message] = await app.deliver_mail()
    assert "CVE-2024-1" in message.text
    assert (await status._email()).state is State.OK


async def test_email_nobody_delivers_or_given_up_is_a_problem(mailing):
    await EmailOutboxRow.acreate(id="a", status="pending", available_at=1)
    assert "mail worker" in (await status._email()).detail
    await EmailOutboxRow.filter(id="a").aupdate({"status": "dead"})
    assert "not delivered" in (await status._email()).detail
