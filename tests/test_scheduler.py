"""Tests for the periodic monitoring/digest cycles and alert extraction.

2.x ran the cycles with APScheduler in the API process. They are now
self-rescheduling jobs (``cvewatcher.jobs``) in the ``hinoki_jobs`` table: one
pending run per time slot (idempotency key ``<job>:<slot>``), each run
enqueueing the next slot.
"""

import time

import pytest

from cvewatcher import jobs
from cvewatcher.jobs import DigestCycle, MonitoringCycle, run_monitoring_cycle
from cvewatcher.services.alerts import extract_alerts

MONITORING_RESULTS = {
    "asset_results": [
        {
            "asset_name": "nginx",
            "asset_version": "1.20.0",
            "user_email": "u@example.com",
            "new_vulnerabilities": [
                {
                    "cve_id": "CVE-2024-1",
                    "severity": "HIGH",
                    "score": 7.5,
                    "cve_url": "https://example.com/CVE-2024-1",
                    "publish_date": None,
                }
            ],
        },
        {
            "asset_name": "openssl",
            "asset_version": "3.0",
            "user_email": "u@example.com",
            "new_vulnerabilities": [],
            "escalations": [
                {
                    "cve_id": "CVE-2023-9",
                    "severity": "CRITICAL",
                    "alert": "severity_raised",
                    "previous_severity": "UNKNOWN",
                    "status": "acknowledged",
                }
            ],
        },
    ]
}


def test_extract_alerts_flattens_new_findings_and_escalations():
    alerts = extract_alerts(MONITORING_RESULTS)
    assert [a["cve_id"] for a in alerts] == ["CVE-2024-1", "CVE-2023-9"]
    new, raised = alerts
    assert new["alert"] == "new"
    assert new["asset_name"] == "nginx"
    assert new["user_email"] == "u@example.com"
    assert new["status"] == "open"
    assert raised["alert"] == "severity_raised"
    assert raised["previous_severity"] == "UNKNOWN"
    assert raised["status"] == "acknowledged"
    assert raised["asset_name"] == "openssl"


async def test_run_monitoring_cycle_delivers_alerts(monkeypatch):
    class FakeService:
        async def monitor_all_assets(self):
            return MONITORING_RESULTS

    delivered = {}

    async def fake_deliver(alerts, notifiers):
        delivered["alerts"] = alerts
        delivered["notifiers"] = notifiers

    admin = object()
    monkeypatch.setattr(jobs, "CVEMonitoringService", FakeService)
    monkeypatch.setattr(jobs, "deliver_alerts", fake_deliver)
    # 2.x took the admin notifiers as an argument; they now come from settings.
    monkeypatch.setattr(jobs, "build_notifiers_from_env", lambda: [admin])

    alerts = await run_monitoring_cycle()

    assert len(alerts) == 2
    assert delivered == {"alerts": alerts, "notifiers": [admin]}


async def test_run_monitoring_cycle_handles_service_error(monkeypatch):
    class FakeService:
        async def monitor_all_assets(self):
            raise RuntimeError("nvd down")

    monkeypatch.setattr(jobs, "CVEMonitoringService", FakeService)
    monkeypatch.setattr(jobs, "build_notifiers_from_env", lambda: [])

    # 2.x also checked its DB session was closed; there is no session any more.
    assert await run_monitoring_cycle() == []


async def _cycle_jobs(a, cycle=None):
    rows = await a.database.afetch(
        "SELECT job_name, status, idempotency_key, available_at FROM hinoki_jobs"
        " ORDER BY available_at"
    )
    names = (
        {c.name for c in (cycle,)}
        if cycle
        else {
            MonitoringCycle.name,
            DigestCycle.name,
        }
    )
    return [row for row in rows if row["job_name"] in names]


async def test_cycles_are_not_scheduled_when_disabled(make_app):
    async with make_app(monitor_enabled=False, digest_enabled=False) as a:
        await jobs.schedule_cycles()
        assert await _cycle_jobs(a) == []


@pytest.mark.parametrize(
    "cycle, settings",
    [
        (MonitoringCycle, {"monitor_enabled": True, "monitor_interval_minutes": 60}),
        (DigestCycle, {"digest_enabled": True, "digest_interval_minutes": 60}),
    ],
)
async def test_startup_schedules_one_pending_run_per_slot(make_app, cycle, settings):
    async with make_app(email=True, **settings) as a:
        [row] = await _cycle_jobs(a, cycle)
        slot = int(time.time() // 3600)
        assert row["status"] == "pending"
        assert row["idempotency_key"] == f"{cycle.name}:{slot}"

        # Another process starting (or a second call) does not add a run.
        await jobs.schedule_cycles()
        await cycle.schedule()
        assert len(await _cycle_jobs(a, cycle)) == 1


async def test_a_run_enqueues_the_next_slot(make_app, monkeypatch):
    runs = []

    async def fake_cycle():
        runs.append(time.time())
        return []

    monkeypatch.setattr(jobs, "run_monitoring_cycle", fake_cycle)
    async with make_app(
        monitor_enabled=True, monitor_interval_minutes=60, audit_retention_days=0
    ) as a:
        slot = int(time.time() // 3600)
        # The current slot is due now; the next one waits for its time.
        assert await a.run_jobs() == 1
        assert len(runs) == 1

        rows = await _cycle_jobs(a, MonitoringCycle)
        pending = [row for row in rows if row["status"] == "pending"]
        assert [row["idempotency_key"] for row in pending] == [
            f"{MonitoringCycle.name}:{slot + 1}"
        ]
        assert pending[0]["available_at"] >= (slot + 1) * 3600 - 1
        assert await a.run_jobs() == 0


async def test_a_disabled_cycle_stops_its_chain(make_app, monkeypatch):
    runs = []

    async def fake_cycle():
        runs.append(1)
        return []

    monkeypatch.setattr(jobs, "run_monitoring_cycle", fake_cycle)
    async with make_app(
        monitor_enabled=True, monitor_interval_minutes=60, audit_retention_days=0
    ) as a:
        # Turned off after the run was queued: it does nothing and ends the chain.
        monkeypatch.setattr(MonitoringCycle, "enabled", classmethod(lambda cls: False))
        assert await a.run_jobs() == 1
        assert runs == []
        rows = await _cycle_jobs(a, MonitoringCycle)
        assert [row for row in rows if row["status"] == "pending"] == []
