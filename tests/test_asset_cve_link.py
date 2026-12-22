"""Integration tests for the asset<->CVE association (no tenant data leak)."""

from datetime import UTC, datetime
from uuid import uuid4

import pytest
from hinoki import db
from tests.helpers import new_asset, team_for

from cvewatcher.apps.inventory.models import AssetCve, Cve
from cvewatcher.config import get_settings
from cvewatcher.schemas import AssetResponse
from cvewatcher.services import findingsrepo, nvd, sources
from cvewatcher.services.monitoring import CVEMonitoringService
from cvewatcher.services.nvd import NvdUnavailableError

_EMAIL = "linktest@example.com"
_CVE = "CVE-2099-0001"


async def _record(asset_id, vuln):
    async with db.atomic():
        await findingsrepo.record(asset_id, vuln)


async def test_store_cve_links_asset_without_tenant_data(database):
    asset = await new_asset(name="nginx", version="1.24.0", user_email=_EMAIL)

    vuln = {
        "cve_id": _CVE,
        "summary": "test",
        "severity": "HIGH",
        "score": 7.5,
        "publish_date": None,
    }
    await _record(asset.id, vuln)

    # The shared CVE row carries no tenant data.
    cve = await Cve.aget_or_none(id=_CVE)
    assert cve is not None
    assert cve.affected_products in (None, [])

    # The association links the asset to the CVE.
    link = await AssetCve.aget_or_none(asset_id=asset.id, cve_id=_CVE)
    assert link is not None

    # The existing-ids lookup finds only linked candidates.
    found = set(await findingsrepo.links(asset.id, [_CVE, "CVE-2099-9999"]))
    assert found == {_CVE}

    # Storing the same finding again is idempotent (no duplicate link).
    await _record(asset.id, vuln)
    assert await AssetCve.filter(cve_id=_CVE).acount() == 1


async def test_existing_ids_are_scoped_per_asset(database):
    mine = await new_asset(name="nginx", version="1.24.0", user_email=_EMAIL)
    other = await new_asset(
        name="nginx", version="1.24.0", user_email="other@example.com"
    )

    vuln = {"cve_id": _CVE, "summary": "t", "severity": "LOW", "score": 1.0}
    await _record(mine.id, vuln)

    # The other asset is not linked, even for the same shared CVE.
    assert set(await findingsrepo.links(other.id, [_CVE])) == set()
    assert set(await findingsrepo.links(mine.id, [_CVE])) == {_CVE}


def test_nvd_concurrency_limit(monkeypatch):
    monkeypatch.delenv("CVEWATCHER_NVD_MAX_CONCURRENCY", raising=False)
    monkeypatch.delenv("NVD_MAX_CONCURRENCY", raising=False)
    get_settings.cache_clear()
    # No API key in the test env -> small default fan-out.
    assert sources.nvd_concurrency_limit(nvd.nist_client) == 3
    monkeypatch.setenv("CVEWATCHER_NVD_MAX_CONCURRENCY", "7")
    get_settings.cache_clear()
    assert sources.nvd_concurrency_limit(nvd.nist_client) == 7


async def test_set_and_attach_finding_status(database):
    asset = await new_asset(name="nginx", version="1.24.0", user_email=_EMAIL)
    svc = CVEMonitoringService()

    # Setting a status on a not-yet-persisted CVE creates a stub CVE + link.
    link = await findingsrepo.set_status(
        asset, _CVE, "false_positive", "not exploitable", by=_EMAIL
    )
    assert link.status == "false_positive"
    assert link.notes == "not exploitable"
    assert await Cve.aget_or_none(id=_CVE) is not None

    # The status is attached to findings (default 'open' when no link).
    findings = [{"cve_id": _CVE}, {"cve_id": "CVE-2099-9999"}]
    [view] = AssetResponse.from_models([asset])
    await svc._attach_triage_status(view, findings)
    assert findings[0]["status"] == "false_positive"
    assert findings[1]["status"] == "open"

    # Updating the status is idempotent on the same (asset, cve).
    await findingsrepo.set_status(asset, _CVE, "fixed", None, by=asset.user_email)
    link2 = await AssetCve.aget_or_none(asset_id=asset.id, cve_id=_CVE)
    assert link2.status == "fixed"
    assert link2.notes is None
    assert await AssetCve.filter(cve_id=_CVE).acount() == 1


def _asset_response(name="django"):
    return AssetResponse(
        id=uuid4(),
        name=name,
        user_email=_EMAIL,
        created_at=datetime.now(UTC),
    )


# The services below now read triage statuses from the context database even
# for an asset that was never stored (2.x passed db=None), hence ``database``.


async def test_severity_filter_tolerates_findings_without_severity(database):
    class FixedSource:
        async def search(self, asset, start, end, use_cache):
            return sources.SourceResult(
                [
                    {"cve_id": "GHSA-aaaa-bbbb-cccc", "severity": None},
                    {"cve_id": "CVE-2099-0002", "severity": "HIGH"},
                ]
            )

    svc = CVEMonitoringService(sources=[FixedSource()])

    out = await svc.find_vulnerabilities(_asset_response(), severity_filter="HIGH")
    assert [v["cve_id"] for v in out] == ["CVE-2099-0002"]


async def test_monitor_all_assets_survives_findings_without_severity(
    database, monkeypatch
):
    await new_asset(name="django", version="4.0", user_email=_EMAIL)
    svc = CVEMonitoringService()

    async def monitor(assets):
        return [{"new_vulnerabilities": [{"cve_id": "GHSA-x", "severity": None}]}]

    monkeypatch.setattr(svc, "monitor_assets", monitor)

    results = await svc.monitor_all_assets()
    assert "error" not in results
    assert results["summary"]["new_vulnerabilities"] == 1


async def test_findings_from_all_sources_are_merged(database):
    class FixedSource:
        def __init__(self, findings, unavailable=False):
            self.result = sources.SourceResult(findings, unavailable)

        async def search(self, asset, start, end, use_cache):
            return self.result

    svc = CVEMonitoringService(
        sources=[
            FixedSource([{"cve_id": "CVE-2099-0010", "severity": None}]),
            FixedSource(
                [
                    {"cve_id": "CVE-2099-0010", "severity": "HIGH", "score": 7.5},
                    {"cve_id": "GHSA-aaaa-bbbb-cccc", "severity": "LOW"},
                ]
            ),
        ],
    )
    out = await svc.find_vulnerabilities(_asset_response())

    # One entry per id; the scored duplicate wins the merge.
    assert {v["cve_id"]: v["severity"] for v in out} == {
        "CVE-2099-0010": "HIGH",
        "GHSA-aaaa-bbbb-cccc": "LOW",
    }


async def test_unavailable_source_with_no_findings_raises():
    class DownSource:
        async def search(self, asset, start, end, use_cache):
            return sources.SourceResult(unavailable=True)

    svc = CVEMonitoringService(sources=[DownSource()])
    with pytest.raises(NvdUnavailableError):
        await svc.find_vulnerabilities(_asset_response())


async def test_monitoring_report_reads_the_stored_findings(database):
    email = "report@example.com"
    assets = [
        await new_asset(name="nginx", version="1.24.0", user_email=email),
        await new_asset(name="openssl", version="3.0.0", user_email=email),
    ]

    class FixedSource:
        async def search(self, asset, start, end, use_cache):
            recent = "2099-01-01T00:00:00"
            shared = {"cve_id": "CVE-2099-0100", "severity": "LOW"}
            own = {
                "cve_id": f"CVE-2099-{asset.name}",
                "severity": "CRITICAL" if asset.name == "openssl" else "HIGH",
            }
            old = {"cve_id": "CVE-2000-0100", "severity": "HIGH"}
            return sources.SourceResult(
                [
                    {**own, "publish_date": recent},
                    {**shared, "publish_date": recent},
                    {**old, "publish_date": "2000-01-01T00:00:00"},
                ]
            )

    svc = CVEMonitoringService(sources=[FixedSource()])
    await svc.monitor_assets(assets)
    report = await svc.get_monitoring_report(await team_for(email), email, days=7)

    # One entry per CVE even when it affects several assets, highest first;
    # the CVE published outside the window is left out.
    assert [v["cve_id"] for v in report["recent_vulnerabilities"]] == [
        "CVE-2099-openssl",
        "CVE-2099-nginx",
        "CVE-2099-0100",
    ]
    assert report["vulnerability_summary"] == {
        "total_recent": 3,
        "critical": 1,
        "high": 1,
        "medium": 0,
        "low": 1,
    }
    assert report["total_assets"] == 2
