from datetime import UTC, datetime, timedelta

from tests.helpers import new_asset, team_for

from cvewatcher.apps.inventory.models import Asset, AssetCve, Cve
from cvewatcher.services import findingsquery as fq

EMAIL = "ada@example.com"


async def _seed() -> Asset:
    asset = await new_asset(
        name="requests", version="2.19.0", ecosystem="PyPI", user_email=EMAIL
    )
    other = await new_asset(
        name="flask", version="1.0", ecosystem="PyPI", user_email=EMAIL
    )
    now = datetime.now(UTC)
    rows = [
        (
            "CVE-2018-18074",
            "HIGH",
            7.5,
            False,
            0.1,
            now - timedelta(days=400),
            asset,
            "open",
        ),
        (
            "CVE-2023-32681",
            "MEDIUM",
            6.1,
            True,
            0.5,
            now - timedelta(days=2),
            asset,
            "acknowledged",
        ),
        ("GHSA-x_%-1", None, None, False, None, None, other, "false_positive"),
        (
            "CVE-2024-0001",
            "critical",
            9.8,
            False,
            0.9,
            now - timedelta(days=1),
            other,
            None,
        ),
    ]
    for cve_id, sev, score, kev, epss, published, owner, status in rows:
        await Cve.acreate(
            id=cve_id,
            severity=sev,
            score=score,
            kev=kev,
            epss=epss,
            publish_date=published,
            summary=cve_id,
        )
        values = {"asset_id": owner.id, "cve_id": cve_id}
        if status:
            values["status"] = status
        await AssetCve.acreate(**values)
    return asset


async def test_counts_order_and_filters(database) -> None:
    asset = await _seed()
    page = await fq.query_findings(await team_for(EMAIL))
    assert page.total == 3  # false positive is suppressed
    assert page.kev == 1
    assert page.by_severity == {"HIGH": 1, "MEDIUM": 1, "CRITICAL": 1}
    assert page.by_status == {"open": 2, "acknowledged": 1}
    assert [f["cve_id"] for f in page.findings] == [
        "CVE-2023-32681",
        "CVE-2024-0001",
        "CVE-2018-18074",
    ]
    first = page.findings[0]
    assert first["asset_id"] == asset.id and first["kev"] is True
    assert first["publish_date"].endswith("+00:00")

    every = await fq.query_findings(
        await team_for(EMAIL),
        fq.FindingFilters(include_suppressed=True, severity="UNKNOWN"),
    )
    assert [f["cve_id"] for f in every.findings] == ["GHSA-x_%-1"]
    found = await fq.query_findings(
        await team_for(EMAIL), fq.FindingFilters(include_suppressed=True, search="x_%")
    )
    assert found.matched == 1
    assert (
        await fq.query_findings(await team_for(EMAIL), fq.FindingFilters(search="_"))
    ).matched == 0
    recent = await fq.query_findings(
        await team_for(EMAIL),
        fq.FindingFilters(days=30, sort="score", descending=False),
    )
    assert [f["cve_id"] for f in recent.findings] == ["CVE-2023-32681", "CVE-2024-0001"]
    mine = await fq.query_findings(
        await team_for(EMAIL),
        fq.FindingFilters(asset_id=str(asset.id)),
        limit=1,
        offset=1,
    )
    assert mine.matched == 2 and [f["cve_id"] for f in mine.findings] == [
        "CVE-2018-18074"
    ]
    skipped = await fq.query_findings(await team_for(EMAIL), offset=2)
    assert [f["cve_id"] for f in skipped.findings] == ["CVE-2018-18074"]
    assert (await fq.query_findings(await team_for(EMAIL), limit=0)).findings == []


async def test_scan_state(database) -> None:
    assert await fq.scan_state(await team_for(EMAIL)) == (None, 0, 0)
    asset = await _seed()
    when = datetime(2026, 1, 2, tzinfo=UTC)
    asset.last_scanned_at = when
    await asset.asave()
    last, unscanned, total = await fq.scan_state(await team_for(EMAIL))
    assert (last, unscanned, total) == (when, 1, 2)


async def test_exposure_by_asset(database) -> None:
    asset = await _seed()
    exposure = await fq.exposure_by_asset(await team_for(EMAIL))
    flask = next(a for a in await Asset.filter(user_email=EMAIL) if a.name == "flask")
    # Suppressed findings (the false positive) do not count.
    assert exposure == {
        asset.id: {
            "total": 2,
            "kev": 1,
            "worst": "HIGH",
            "by_severity": {"MEDIUM": 1, "HIGH": 1},
        },
        flask.id: {
            "total": 1,
            "kev": 0,
            "worst": "CRITICAL",
            "by_severity": {"CRITICAL": 1},
        },
    }
    assert await fq.exposure_by_asset(await team_for("nobody@example.com")) == {}
