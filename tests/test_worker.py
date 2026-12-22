"""The worker process as it runs: what a job finds there."""

import asyncio

from cvewatcher import main, worker
from cvewatcher.apps.accounts.models import User
from cvewatcher.jobs import MailPurge
from cvewatcher.services.notifications import send_email


async def test_a_job_has_the_database_and_can_send_email(make_app, monkeypatch):
    done = asyncio.Event()
    found = {}

    async def work(self):
        try:
            found["users"] = await User.all().acount()
            found["sent"] = await send_email(["ann@example.com"], "Alert", "text")
        finally:
            done.set()

    monkeypatch.setattr(MailPurge, "work", work)
    async with make_app(email=True, audit_retention_days=0) as a:
        # Its own application, on the same database and with a memory mailer.
        monkeypatch.setattr(main, "app", a.app)
        args = worker._arguments(["--poll-interval", "0.05"])
        running = asyncio.create_task(worker.serve(args))
        try:
            await asyncio.wait_for(done.wait(), 10)
        finally:
            running.cancel()
            await asyncio.gather(running, return_exceptions=True)
    assert found == {"users": 0, "sent": True}
