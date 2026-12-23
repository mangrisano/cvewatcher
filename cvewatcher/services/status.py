"""Whether what runs without anybody looking works: for the instance admins.

What answers, or does not, is noted in memory (:func:`note`, from anywhere) and
written by :func:`save` after each scan and by the worker once a minute. Only
times are kept: nothing about whose asset was being scanned.
"""

import logging
import time
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import StrEnum

from hinoki.mailqueue_store.models import EmailOutboxRow

from cvewatcher.apps.inventory.models import ServiceCheck
from cvewatcher.config import get_settings
from cvewatcher.services.notifications import email_available

logger = logging.getLogger(__name__)

HEARTBEAT_SECONDS = 60
# A few heartbeats missed, or an email nobody took.
SILENT_AFTER = timedelta(minutes=5)
# On top of two intervals: the scan of many assets takes a while.
SCAN_MARGIN = timedelta(hours=1)


class Service(StrEnum):
    WORKER = "worker"
    MONITORING = "monitoring"
    NVD = "nvd"
    OSV = "osv"
    KEV = "kev"


class State(StrEnum):
    OK = "ok"
    PROBLEM = "problem"
    OFF = "off"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class Status:
    name: str
    state: State
    detail: str
    last_ok_at: datetime | None = None


_noted: dict[tuple[Service, str], datetime] = {}


def note(service: Service, *, ok: bool) -> None:
    _noted[service, "ok_at" if ok else "failed_at"] = datetime.now(UTC)


async def save() -> None:
    """Write what was noted; a failure is logged, never the caller's problem."""
    noted = dict(_noted)
    _noted.clear()
    try:
        for (service, column), at in noted.items():
            await ServiceCheck.aupsert(
                name=service.value,
                conflict_target="name",
                update_fields=(column,),
                returning=False,
                **{column: at},
            )
    except Exception as e:
        logger.warning("Could not save the services' status: %s", type(e).__name__)


async def overview() -> list[Status]:
    return [*judge(await checks()).values(), await _email()]


async def checks() -> dict[str, ServiceCheck]:
    return {row.name: row for row in await ServiceCheck.all()}


def judge(rows: dict[str, ServiceCheck]) -> dict[Service, Status]:
    return {
        Service.WORKER: _worker(rows.get(Service.WORKER)),
        Service.MONITORING: _monitoring(rows.get(Service.MONITORING)),
        Service.NVD: _source("NIST NVD", rows.get(Service.NVD)),
        Service.OSV: _source("OSV.dev", rows.get(Service.OSV)),
        Service.KEV: _source("CISA KEV", rows.get(Service.KEV)),
    }


def _worker(row: ServiceCheck | None) -> Status:
    name, seen = "Background worker", row.ok_at if row else None
    if seen is None:
        return Status(name, State.PROBLEM, "Never started: nothing scans or alerts")
    if datetime.now(UTC) - seen > SILENT_AFTER:
        return Status(name, State.PROBLEM, "Stopped: nothing scans or alerts", seen)
    return Status(name, State.OK, "Running", seen)


def _monitoring(row: ServiceCheck | None) -> Status:
    name, config = "Periodic scan", get_settings()
    done = row.ok_at if row else None
    if not config.monitor_enabled:
        return Status(name, State.OFF, "Off: set MONITOR_ENABLED=true", done)
    if _failing(row):
        return Status(name, State.PROBLEM, "The last scan failed", done)
    if done is None:
        return Status(name, State.UNKNOWN, "No scan has finished yet")
    late = 2 * timedelta(minutes=config.monitor_interval_minutes) + SCAN_MARGIN
    if datetime.now(UTC) - done > late:
        return Status(name, State.PROBLEM, "Late: no scan has finished lately", done)
    return Status(name, State.OK, "On time", done)


def _source(name: str, row: ServiceCheck | None) -> Status:
    if row is None:
        return Status(name, State.UNKNOWN, "Not asked yet")
    if _failing(row):
        detail = "Did not answer the last time: findings may be missing"
        return Status(name, State.PROBLEM, detail, row.ok_at)
    return Status(name, State.OK, "Answers", row.ok_at)


def _failing(row: ServiceCheck | None) -> bool:
    if row is None or row.failed_at is None:
        return False
    return row.ok_at is None or row.failed_at > row.ok_at


async def _email() -> Status:
    name = "Email"
    if not email_available():
        return Status(name, State.OFF, "Off: set NOTIFY_EMAIL_HOST and the others")
    if dead := await EmailOutboxRow.filter(status="dead").acount():
        return Status(name, State.PROBLEM, f"{dead} not delivered in the last 7 days")
    waiting = EmailOutboxRow.filter(status="pending")
    if retrying := await waiting.filter(attempt__gt=0).acount():
        detail = f"The mail server refuses or does not answer: {retrying} to retry"
        return Status(name, State.PROBLEM, detail)
    old = int((time.time() - SILENT_AFTER.total_seconds()) * 1000)
    if stuck := await waiting.filter(available_at__lt=old).acount():
        detail = f"{stuck} waiting: the mail worker is not running"
        return Status(name, State.PROBLEM, detail)
    return Status(name, State.OK, "Nothing waiting")
