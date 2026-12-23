"""Background work, run by ``hinoki worker`` from the ``hinoki_jobs`` table.

2.x ran these in the API process: APScheduler for the periodic cycles and
FastAPI background tasks for scans of new assets. Hinoki has persistent jobs
but no periodic trigger, so each cycle is a job that schedules its next run:

* the run for time slot ``n`` (``n = now // interval``) enqueues slot ``n + 1``
  with the idempotency key ``<job>:<n + 1>`` and a delay up to that slot;
* :func:`schedule_cycles` (a startup hook of every process) enqueues the
  current slot, so a fresh database or a chain broken by a dead job restarts.

The idempotency key keeps one pending run per slot whichever process enqueues
it first. A run that comes late (worker down) still runs once, then the chain
continues from the current slot.
"""

import logging
import time
from uuid import UUID

from hinoki import Schema
from hinoki.jobs import Job, JobContext

from cvewatcher.apps.accounts import emails
from cvewatcher.config import get_settings
from cvewatcher.services import audit, digest, scanning, status
from cvewatcher.services.alerts import (
    SendChatMessages,
    deliver_alerts,
    extract_alerts,
    purge_chat_messages,
)
from cvewatcher.services.monitoring import CVEMonitoringService
from cvewatcher.services.notifications import email_available

logger = logging.getLogger(__name__)


class AssetIds(Schema):
    # Text, not UUID: the job worker decodes payloads with validate_json, which
    # answers None for list[UUID] (Hinoki 0.1.0rc1) and the job ran with None.
    asset_ids: list[str]


class Slot(Schema):
    slot: int


class ScanAssets(Job[AssetIds]):
    """Scan freshly created or changed assets after the response is sent."""

    max_attempts = 1
    timeout = 1800.0

    async def arun(self, payload: AssetIds, ctx: JobContext) -> None:
        await scanning.scan_assets([UUID(i) for i in payload.asset_ids])


async def run_monitoring_cycle() -> list[dict]:
    """One monitoring pass over all assets, then the resulting alerts."""
    try:
        results = await CVEMonitoringService().monitor_all_assets()
        status.note(status.Service.MONITORING, ok="error" not in results)
        await status.save()
        found = extract_alerts(results)
        logger.info("Monitoring cycle complete: %d alert(s)", len(found))
        await deliver_alerts(found)
        return found
    except Exception as e:
        logger.error("Monitoring cycle failed: %s", e)
        return []


class _Cycle(Job[Slot]):
    """A periodic job: runs, then enqueues its next slot."""

    max_attempts = 1
    timeout = 3 * 3600.0

    @classmethod
    def enabled(cls) -> bool:
        raise NotImplementedError

    @classmethod
    def interval_seconds(cls) -> int:
        raise NotImplementedError

    async def work(self) -> None:
        raise NotImplementedError

    async def arun(self, payload: Slot, ctx: JobContext) -> None:
        if not self.enabled():
            logger.info("%s is disabled; the chain stops", type(self).__name__)
            return
        try:
            await self.work()
        finally:
            await type(self).schedule(payload.slot + 1)

    @classmethod
    async def schedule(cls, slot: int | None = None) -> None:
        """Enqueue the run of ``slot`` (default: the current one, at once)."""
        interval = cls.interval_seconds()
        now = time.time()
        current = int(now // interval)
        if slot is None or slot < current:
            slot = current
        delay = max(0.0, slot * interval - now)
        await cls.aenqueue(
            Slot(slot=slot), idempotency_key=f"{cls.name}:{slot}", delay=delay
        )


class MonitoringCycle(_Cycle):
    """Every MONITOR_INTERVAL_MINUTES: scan all assets, alert on what changed."""

    @classmethod
    def enabled(cls) -> bool:
        return get_settings().monitor_enabled

    @classmethod
    def interval_seconds(cls) -> int:
        return max(1, get_settings().monitor_interval_minutes) * 60

    async def work(self) -> None:
        await run_monitoring_cycle()


class DigestCycle(_Cycle):
    """Every DIGEST_INTERVAL_MINUTES: email each user their active findings."""

    @classmethod
    def enabled(cls) -> bool:
        return digest.digest_enabled()

    @classmethod
    def interval_seconds(cls) -> int:
        return max(1, get_settings().digest_interval_minutes) * 60

    async def work(self) -> None:
        await digest.run_digest_cycle()


class AuditPurge(_Cycle):
    """Daily: delete the audit events older than AUDIT_RETENTION_DAYS."""

    @classmethod
    def enabled(cls) -> bool:
        return get_settings().audit_retention_days > 0

    @classmethod
    def interval_seconds(cls) -> int:
        return 24 * 3600

    async def work(self) -> None:
        deleted = await audit.purge(get_settings().audit_retention_days)
        logger.info("Audit log: %d expired event(s) deleted", deleted)


class MailPurge(_Cycle):
    """Hourly: delete the emails delivered, whose text has codes and links."""

    @classmethod
    def enabled(cls) -> bool:
        return email_available()

    @classmethod
    def interval_seconds(cls) -> int:
        return 3600

    async def work(self) -> None:
        deleted = await emails.purge_delivered()
        logger.info("Outbox: %d delivered or failed email(s) deleted", deleted)


class ChatPurge(_Cycle):
    """Hourly: delete the chat messages sent, which name the users' assets."""

    @classmethod
    def enabled(cls) -> bool:
        return True

    @classmethod
    def interval_seconds(cls) -> int:
        return 3600

    async def work(self) -> None:
        deleted = await purge_chat_messages()
        logger.info("Chat: %d sent or failed message(s) deleted", deleted)


_CYCLES = (MonitoringCycle, DigestCycle, AuditPurge, MailPurge, ChatPurge)
JOBS = (ScanAssets, SendChatMessages, *_CYCLES)


async def schedule_cycles() -> None:
    """Start (or restart) the periodic chains that are enabled."""
    for cycle in _CYCLES:
        if cycle.enabled():
            await cycle.schedule()
            logger.info(
                "%s scheduled every %d minute(s)",
                cycle.__name__,
                cycle.interval_seconds() // 60,
            )


async def scan_later(asset_ids: list[UUID]) -> None:
    """Queue a scan of the assets, in the request's transaction."""
    if asset_ids and scanning.scan_new_assets_enabled():
        await ScanAssets.aenqueue(AssetIds(asset_ids=[str(i) for i in asset_ids]))
