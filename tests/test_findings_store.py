"""Findings are stored by scans and read back from the database."""

import asyncio
from uuid import UUID

from tests.helpers import new_asset, team_for

from cvewatcher.apps.inventory.models import Asset, AssetCve
from cvewatcher.services import findingsrepo, monitoring, scanning
from cvewatcher.services.findingsquery import FindingFilters, query_findings
from cvewatcher.services.monitoring import CVEMonitoringService
from cvewatcher.services.sources import SourceResult
from cvewatcher.utils import ratelimit
from cvewatcher.utils.ratelimit import InMemoryRateLimiter

_OWNER = "store-owner@example.com"


class _Source:
    def __init__(self, findings, unavailable=False):
        self.findings = findings
        self.unavailable = unavailable

    async def search(self, asset, start, end, use_cache):
        return SourceResult([dict(f) for f in self.findings], self.unavailable)


class _Enricher:
    kev_catalog_loaded = True

    def __init__(self, kev=(), epss=None):
        self.kev = set(kev)
        self.epss = epss or {}

    async def enrich(self, findings):
        for finding in findings:
            finding["kev"] = finding["cve_id"] in self.kev
            finding["epss"] = self.epss.get(finding["cve_id"])
        return findings


def _finding(cve_id, severity="HIGH", score=7.5, published="2026-01-01T00:00:00Z"):
    return {
        "cve_id": cve_id,
        "severity": severity,
        "score": score,
        "summary": f"summary of {cve_id}",
        "publish_date": published,
        "relevance_reason": "test match",
    }


async def _asset(name="app", ecosystem=None):
    return await new_asset(
        name=name, version="1.0", ecosystem=ecosystem, user_email=_OWNER
    )


async def _scan(asset, source, enricher=None):
    service = CVEMonitoringService(sources=[source], enricher=enricher or _Enricher())
    return await service.monitor_asset(asset)


async def _ids(**filters):
    page = await query_findings(await team_for(_OWNER), FindingFilters(**filters))
    return [f["cve_id"] for f in page.findings]


async def test_scan_stores_everything_the_dashboard_shows(database):
    asset = await _asset()
    enricher = _Enricher(kev={"CVE-2098-0001"}, epss={"CVE-2098-0001": 0.42})
    await _scan(asset, _Source([_finding("CVE-2098-0001")]), enricher)

    (finding,) = (await query_findings(await team_for(_OWNER))).findings
    assert finding["asset_name"] == "app"
    assert finding["severity"] == "HIGH" and finding["score"] == 7.5
    assert finding["kev"] is True and finding["epss"] == 0.42
    assert finding["relevance_reason"] == "test match"
    assert finding["cve_url"].endswith("CVE-2098-0001")
    assert finding["publish_date"].startswith("2026-01-01")


async def test_rescan_refreshes_cve_data(database):
    asset = await _asset()
    await _scan(asset, _Source([_finding("CVE-2098-0002", "MEDIUM", 5.0)]))
    await _scan(asset, _Source([_finding("CVE-2098-0002", "CRITICAL", 9.8)]))

    (finding,) = (await query_findings(await team_for(_OWNER))).findings
    assert (finding["severity"], finding["score"]) == ("CRITICAL", 9.8)


async def test_findings_gone_from_a_complete_scan_disappear(database):
    asset = await _asset()
    source = _Source([_finding("CVE-2098-0003"), _finding("CVE-2098-0004")])
    await _scan(asset, source)
    await findingsrepo.set_status(
        asset, "CVE-2098-0004", "acknowledged", "note", by=asset.user_email
    )

    source.findings = []
    await _scan(asset, source)
    assert await _ids() == []
    # Both are kept, resolved and hidden (see test_finding_lifecycle.py).
    kept = await AssetCve.filter(asset_id=asset.id).order_by("cve_id")
    assert [link.cve_id for link in kept] == ["CVE-2098-0003", "CVE-2098-0004"]
    assert all(link.resolved_at is not None for link in kept)

    # If it comes back, its triage status is still there.
    source.findings = [_finding("CVE-2098-0004")]
    await _scan(asset, source)
    (finding,) = (await query_findings(await team_for(_OWNER))).findings
    assert finding["status"] == "acknowledged"


async def test_asset_deleted_during_its_scan_does_not_break_the_others(database):
    victim, keeper = await _asset("victim"), await _asset("keeper")
    victim_id = victim.id

    class DeletingSource:
        async def search(self, asset, start, end, use_cache):
            if asset.id == victim_id:
                await Asset.adelete(id=victim_id)
            return SourceResult([_finding("CVE-2098-0050")])

    service = CVEMonitoringService(sources=[DeletingSource()], enricher=_Enricher())
    results = await service.monitor_assets([victim, keeper])

    assert [r["status"] for r in results] == ["deleted", "success"]
    assert "new_vulnerabilities" not in results[0]
    assert await _ids() == ["CVE-2098-0050"]


async def test_incomplete_scan_keeps_findings_it_could_not_see(database):
    asset = await _asset()
    await _scan(asset, _Source([_finding("CVE-2098-0005"), _finding("CVE-2098-0006")]))

    # One source down: what it would have reported must not vanish.
    partial = _Source([_finding("CVE-2098-0005")], unavailable=True)
    await _scan(asset, partial)
    assert sorted(await _ids()) == ["CVE-2098-0005", "CVE-2098-0006"]


async def test_query_pages_filters_and_sorts_in_sql(database):
    asset = await _asset()
    findings = [
        _finding(f"CVE-2098-01{i:02d}", severity, score)
        for i, (severity, score) in enumerate(
            [("CRITICAL", 9.5), ("HIGH", 7.0), ("LOW", 2.0), ("MEDIUM", 5.0)] * 3
        )
    ]
    await _scan(asset, _Source(findings), _Enricher(kev={"CVE-2098-0102"}))

    # Default order: KEV first, then by severity.
    first = (await _ids())[:2]
    assert first[0] == "CVE-2098-0102"
    assert (await query_findings(await team_for(_OWNER))).findings[1][
        "severity"
    ] == "CRITICAL"

    pages = [
        [
            f["cve_id"]
            for f in (
                await query_findings(await team_for(_OWNER), limit=5, offset=o)
            ).findings
        ]
        for o in (0, 5, 10)
    ]
    assert sorted(sum(pages, [])) == sorted(f["cve_id"] for f in findings)

    page = await query_findings(
        await team_for(_OWNER), FindingFilters(severity="LOW"), limit=2
    )
    assert page.matched == 3 and len(page.findings) == 2
    # Counts ignore the filters: they describe all active findings.
    assert page.total == 12 and page.by_severity["LOW"] == 3 and page.kev == 1

    ascending = await query_findings(
        await team_for(_OWNER), FindingFilters(sort="score", descending=False)
    )
    scores = [f["score"] for f in ascending.findings]
    assert scores == sorted(scores)
    assert await _ids(search="0105") == ["CVE-2098-0105"]
    assert (await query_findings(await team_for(_OWNER), limit=0)).findings == []


async def test_findings_tell_apart_the_same_package_in_two_ecosystems(database):
    await _scan(
        await _asset("linux", "Debian:13"), _Source([_finding("CVE-2098-0250")])
    )
    await _scan(
        await _asset("linux", "Debian:12"), _Source([_finding("CVE-2098-0250")])
    )
    found = (await query_findings(await team_for(_OWNER))).findings
    assert sorted(f["asset_ecosystem"] for f in found) == ["Debian:12", "Debian:13"]
    searched = (
        await query_findings(await team_for(_OWNER), FindingFilters(search="debian:13"))
    ).findings
    assert [f["asset_ecosystem"] for f in searched] == ["Debian:13"]


async def test_search_treats_wildcards_literally(database):
    await _scan(await _asset(name="a_b 50%"), _Source([_finding("CVE-2098-0200")]))
    await _scan(await _asset(name="axb 500"), _Source([_finding("CVE-2098-0201")]))
    assert await _ids(search="a_b") == ["CVE-2098-0200"]
    assert await _ids(search="50%") == ["CVE-2098-0200"]


async def test_suppressed_findings_are_hidden_unless_asked(database):
    asset = await _asset()
    await _scan(asset, _Source([_finding("CVE-2098-0300")]))
    await findingsrepo.set_status(
        asset, "CVE-2098-0300", "false_positive", None, by=asset.user_email
    )
    assert await _ids() == []
    assert await _ids(include_suppressed=True) == ["CVE-2098-0300"]


async def _token(client, username):
    email = f"{username}@example.com"
    await client.post(
        "/auth/register",
        json={"username": username, "email": email, "password": "Password123"},
    )
    reply = await client.post(
        "/auth/login", json={"email": email, "password": "Password123"}
    )
    return reply.body["access_token"]


def _use_sources(monkeypatch, source, enricher=None):
    """What 2.x did with a dependency override: every service scans ``source``."""
    monkeypatch.setattr(monitoring, "default_sources", lambda: [source])
    monkeypatch.setattr(monitoring, "enrichment_service", enricher or _Enricher())


async def test_an_asset_says_whether_it_was_scanned_as_it_is_now(client, monkeypatch):
    token = await _token(client, "scanned")
    made = await client.post("/assets/", token=token, json={"name": "lib"})
    path = f"/assets/{made.body['id']}"

    async def scanned():
        return (await client.get(path, token=token)).body["last_scanned_at"]

    assert made.body["last_scanned_at"] is None
    _use_sources(monkeypatch, _Source([]))
    await client.get("/findings", query="refresh=true&limit=0", token=token)
    when = await scanned()
    assert when is not None

    await client.patch(path, token=token, json={"description": "x"})
    assert await scanned() == when
    await client.patch(path, token=token, json={"version": "2"})
    assert await scanned() is None


async def test_findings_api_pages_and_reports_scan_state(client, monkeypatch):
    token = await _token(client, "pager")
    await client.post("/assets/", token=token, json={"name": "lib", "version": "1"})

    before = (await client.get("/findings", token=token)).body
    assert before["unscanned_assets"] == 1 and before["last_scan"] is None

    source = _Source([_finding(f"CVE-2098-04{i:02d}") for i in range(30)])
    with monkeypatch.context() as patched:
        _use_sources(patched, source)
        await client.get("/findings", query="refresh=true&limit=0", token=token)

    body = (await client.get("/findings", query="limit=10&offset=20", token=token)).body
    assert body["total"] == body["matched"] == 30
    assert len(body["findings"]) == 10
    assert body["unscanned_assets"] == 0
    assert body["last_scan"].endswith(("+00:00", "Z"))
    assert (
        await client.get("/findings", query="sort=bogus", token=token)
    ).status == 422
    assert (await client.get("/findings", query="limit=501", token=token)).status == 422


async def test_new_assets_are_scanned_in_the_background(make_app, monkeypatch):
    # 2.x: a FastAPI background task. Now a ScanAssets job, run by the worker.
    scanned = []

    async def fake_scan(asset_ids):
        scanned.extend(asset_ids)

    monkeypatch.setattr(scanning, "scan_assets", fake_scan)
    async with make_app(scan_new_assets=True, audit_retention_days=0) as a:
        token = await _token(a.client, "bgscan")
        created = (
            await a.client.post("/assets/", token=token, json={"name": "bg"})
        ).body
        sbom = {
            "bomFormat": "CycloneDX",
            "components": [{"name": "a", "purl": "pkg:pypi/bg-a@1.0"}],
        }
        await a.client.post("/assets/import-sbom", token=token, json=sbom)
        assert scanned == []  # not in the request
        assert await a.run_jobs() == 3  # and ChatPurge, always on

    # Two jobs, one per request; the worker does not promise their order.
    assert created["id"] in {str(i) for i in scanned}
    assert len(scanned) == 2


async def test_overlapping_scans_of_one_asset_run_one_at_a_time(database):
    asset = await _asset()
    active = {"now": 0, "max": 0}

    class _Slow(_Source):
        async def search(self, asset, start, end, use_cache):
            active["now"] += 1
            active["max"] = max(active["max"], active["now"])
            await asyncio.sleep(0.05)
            active["now"] -= 1
            return await super().search(asset, start, end, use_cache)

    source = _Slow([_finding("CVE-2098-0500")])
    first = CVEMonitoringService(sources=[source], enricher=_Enricher())
    second = CVEMonitoringService(sources=[source], enricher=_Enricher())
    twin = await Asset.aget_or_none(id=asset.id)

    results = await asyncio.gather(
        first.monitor_asset(asset), second.monitor_asset(twin)
    )

    assert active["max"] == 1
    # The second scan sees the first one's finding: a single "new" alert.
    assert sum(len(r["new_vulnerabilities"]) for r in results) == 1


async def test_a_scan_that_cannot_be_stored_sends_no_alerts(database, monkeypatch):
    from cvewatcher.services.alerts import extract_alerts

    asset = await _asset()
    service = CVEMonitoringService(
        sources=[_Source([_finding("CVE-2098-0600")])], enricher=_Enricher()
    )

    async def broken_record(*args, **kwargs):
        raise RuntimeError("database is gone")

    monkeypatch.setattr(findingsrepo, "record", broken_record)

    result = await service.monitor_asset(asset)
    assert result["status"] == "error"
    assert extract_alerts({"asset_results": [result]}) == []


async def test_live_lookups_are_limited_per_user(client, monkeypatch):
    monkeypatch.setattr(
        ratelimit,
        "live_lookup_rate_limiter",
        InMemoryRateLimiter(max_attempts=1, window_seconds=3600),
    )
    _use_sources(monkeypatch, _Source([]))
    token = await _token(client, "quota")
    other = await _token(client, "quota2")

    first = await client.get("/findings", query="refresh=true", token=token)
    assert first.status == 200
    limited = await client.get("/findings", query="refresh=true", token=token)
    assert limited.status == 429 and int(limited.headers["retry-after"]) > 0
    searched = await client.get("/cves/search", query="product=x", token=token)
    assert searched.status == 429
    scan_all = await client.post("/assets/monitoring/scan-all", token=token)
    assert scan_all.status == 429
    # Reading stored findings is never limited, and the quota is per user.
    assert (await client.get("/findings", token=token)).status == 200
    other_reply = await client.get("/findings", query="refresh=true", token=other)
    assert other_reply.status == 200


async def test_asset_and_all_findings_endpoints_read_the_database(make_app):
    async with make_app() as a:
        client = a.client
        token = await _token(client, "dbreader")
        asset_id = (
            await client.post(
                "/assets/", token=token, json={"name": "reader-lib", "version": "1"}
            )
        ).body["id"]
        asset = await Asset.aget_or_none(id=UUID(asset_id))
        await _scan(asset, _Source([_finding("CVE-2098-0700", "CRITICAL", 9.1)]))

        body = (
            await client.get(f"/assets/{asset_id}/vulnerabilities", token=token)
        ).body
        assert [v["cve_id"] for v in body["vulnerabilities"]] == ["CVE-2098-0700"]
        only_low = (
            await client.get(
                f"/assets/{asset_id}/vulnerabilities", query="severity=LOW", token=token
            )
        ).body
        assert only_low["total_vulnerabilities"] == 0
        everything = (await client.get("/cves/vulnerabilities", token=token)).body
        assert [v["cve_id"] for v in everything] == ["CVE-2098-0700"]
        summary = (await client.get("/findings", query="limit=0", token=token)).body
        assert summary["total_assets"] == 1 and summary["total"] == 1
