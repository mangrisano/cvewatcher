"""Tell the instance admins by email that a service stopped, and that it is back.

Every process checks, web server included: a worker that stopped cannot say so.
The outage is claimed on the service's row, so whoever sees it first sends the only
email. An outage of the mail itself cannot be told this way.
"""

import asyncio
import logging
from datetime import UTC, datetime, timedelta

from hinoki import db

from cvewatcher.apps.accounts import emails
from cvewatcher.apps.accounts.models import User
from cvewatcher.apps.inventory.models import ServiceCheck
from cvewatcher.services import status
from cvewatcher.services.notifications import email_available
from cvewatcher.services.status import Service, State, Status

logger = logging.getLogger(__name__)

CHECK_SECONDS = 60
# When everything starts together, the worker needs the time to say it is there.
FIRST_CHECK_SECONDS = status.SILENT_AFTER.total_seconds()
# One failed request, or a scan late after a night off, is not worth an email.
LASTING = timedelta(hours=1)


async def run() -> None:
    await asyncio.sleep(FIRST_CHECK_SECONDS)
    while True:
        try:
            await check()
        except Exception as e:
            logger.warning("Could not check the services: %s", type(e).__name__)
        await asyncio.sleep(CHECK_SECONDS)


async def check() -> None:
    """Email the admins what stopped and what is back since the last check."""
    if not email_available():
        return
    admins = await User.filter(is_admin=True, email_verified=True)
    if not admins:
        return
    rows = await status.checks()
    now = datetime.now(UTC)
    stopped: list[Status] = []
    back: list[Status] = []
    async with db.atomic():
        for service, current in status.judge(rows).items():
            if current.state is State.PROBLEM:
                if await _to_tell(service, rows.get(service), now):
                    stopped.append(current)
            elif await _over(rows.get(service)) and current.state is State.OK:
                back.append(current)
            if service is Service.WORKER and current.state is State.PROBLEM:
                break  # the others wait for it: one cause, one email
        for services, working in ((stopped, False), (back, True)):
            if services:
                told = [(s.name, s.detail, s.last_ok_at) for s in services]
                for admin in admins:
                    await emails.send_services_notice(
                        admin.email, told, working=working
                    )


async def _to_tell(service: Service, row: ServiceCheck | None, now: datetime) -> bool:
    """Whether this process is the one to tell an outage, now."""
    if row is None:  # a worker never started
        await ServiceCheck.aupsert(
            name=service.value,
            conflict_target="name",
            update_fields=(),
            returning=False,
        )
    elif row.alerted_at is not None or not await _lasting(service, row, now):
        return False
    untold = ServiceCheck.filter(name=service.value, alerted_at__isnull=True)
    return bool(await untold.aupdate({"alerted_at": now}))


async def _lasting(service: Service, row: ServiceCheck, now: datetime) -> bool:
    if service is Service.WORKER:
        return True  # already silent for a while
    since = row.down_since
    # A source is asked only now and then: what counts is that it failed again.
    seen = now if service is Service.MONITORING else (row.failed_at or now)
    if since is None or (row.ok_at is not None and row.ok_at > since):
        await ServiceCheck.filter(name=row.name).aupdate({"down_since": seen})
        return False
    return seen - since >= LASTING


async def _over(row: ServiceCheck | None) -> bool:
    """Close the outage, if any; whether the admins are still to be told."""
    if row is None or (row.alerted_at is None and row.down_since is None):
        return False
    closed = {"alerted_at": None, "down_since": None}
    if row.alerted_at is None:
        await ServiceCheck.filter(name=row.name).aupdate(closed)
        return False
    told = ServiceCheck.filter(name=row.name, alerted_at__isnull=False)
    return bool(await told.aupdate(closed))
