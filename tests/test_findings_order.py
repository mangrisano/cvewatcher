"""The findings list orders, filters and counts the same on SQLite and PostgreSQL.

The two order NULLs differently (SQLite first, PostgreSQL last when
ascending), so missing values must still sort as they always did: last when
descending, first when ascending, and never by the database's choice.
"""

from datetime import UTC, datetime, timedelta

from tests.helpers import new_asset, team_for

from cvewatcher.apps.inventory.models import AssetCve, Cve
from cvewatcher.services.findingsquery import FindingFilters, query_findings

OWNER = "order@example.com"
NOW = datetime(2026, 6, 1, tzinfo=UTC)


async def _finding(asset, cve_id, *, severity=None, score=None, kev=None, epss=None,
                   published=None, status="open"):  # fmt: skip
    await Cve.acreate(
        id=cve_id,
        severity=severity,
        score=score,
        kev=kev,
        epss=epss,
        publish_date=published,
    )
    await AssetCve.acreate(asset_id=asset.id, cve_id=cve_id, status=status)


async def _order(**filters) -> list[str]:
    page = await query_findings(await team_for(OWNER), FindingFilters(**filters))
    return [f"{f['asset_name']}/{f['cve_id']}" for f in page.findings]


async def _seed():
    alpha = await new_asset(name="alpha", ecosystem="PyPI", user_email=OWNER)
    beta = await new_asset(name="Beta", ecosystem="npm", user_email=OWNER)
    await _finding(alpha, "CVE-O-1", severity="HIGH", score=7.0, kev=False, epss=0.2,
                   published=NOW - timedelta(days=3))  # fmt: skip
    await _finding(alpha, "CVE-O-2", severity="critical", score=None, kev=None,
                   epss=None, published=None)  # fmt: skip
    await _finding(beta, "CVE-O-3", severity="HIGH", score=8.0, kev=True, epss=None,
                   published=NOW - timedelta(days=1))  # fmt: skip
    await _finding(beta, "CVE-O-4", severity=None, score=2.0, kev=False, epss=0.9,
                   published=NOW - timedelta(days=2))  # fmt: skip
    await _finding(beta, "CVE-O-5", severity="HIGH", score=7.0, kev=None, epss=0.2,
                   published=None, status="acknowledged")  # fmt: skip
    return alpha, beta


async def test_default_order_kev_severity_epss_then_newest(database):
    await _seed()
    assert await _order() == [
        "Beta/CVE-O-3",  # in KEV
        "alpha/CVE-O-2",  # critical (stored lowercase)
        "alpha/CVE-O-1",  # HIGH, EPSS 0.2, published 3 days ago
        "Beta/CVE-O-5",  # HIGH, EPSS 0.2, no publication date: after
        "Beta/CVE-O-4",  # unknown severity
    ]


async def test_missing_values_sort_last_descending_and_first_ascending(database):
    await _seed()
    by_score = await _order(sort="score")
    assert by_score[0] == "Beta/CVE-O-3" and by_score[-1] == "alpha/CVE-O-2"
    assert (await _order(sort="score", descending=False))[0] == "alpha/CVE-O-2"

    by_epss = await _order(sort="epss")
    assert by_epss[0] == "Beta/CVE-O-4"
    # The two without EPSS come last, in the default order between them.
    assert by_epss[-2:] == ["Beta/CVE-O-3", "alpha/CVE-O-2"]
    assert (await _order(sort="epss", descending=False))[:2] == [
        "Beta/CVE-O-3",
        "alpha/CVE-O-2",
    ]

    # Unknown KEV ranks with "not in KEV".
    assert (await _order(sort="kev"))[0] == "Beta/CVE-O-3"
    assert (await _order(sort="kev", descending=False))[-1] == "Beta/CVE-O-3"


async def test_asset_names_sort_regardless_of_case(database):
    await _seed()
    names = [
        row.split("/")[0] for row in await _order(sort="asset_name", descending=False)
    ]
    assert names == ["alpha", "alpha", "Beta", "Beta", "Beta"]


async def test_sort_by_status_and_cve_id(database):
    await _seed()
    assert (await _order(sort="status"))[0] == "Beta/CVE-O-3"
    assert (await _order(sort="status", descending=False))[0] == "Beta/CVE-O-5"
    assert await _order(sort="cve_id", descending=False) == [
        "alpha/CVE-O-1",
        "alpha/CVE-O-2",
        "Beta/CVE-O-3",
        "Beta/CVE-O-4",
        "Beta/CVE-O-5",
    ]


async def test_filters_and_counts(database):
    await _seed()
    page = await query_findings(
        await team_for(OWNER), FindingFilters(include_suppressed=True)
    )
    assert page.total == 5 and page.kev == 1
    assert page.by_severity == {"HIGH": 3, "CRITICAL": 1, "UNKNOWN": 1}
    assert page.by_status == {"open": 4, "acknowledged": 1}

    assert await _order(severity="CRITICAL") == ["alpha/CVE-O-2"]
    assert await _order(severity="UNKNOWN") == ["Beta/CVE-O-4"]
    assert await _order(status="acknowledged") == ["Beta/CVE-O-5"]
    # Search: CVE id, asset name or ecosystem, any case, wildcards literal.
    assert await _order(search="o-4") == ["Beta/CVE-O-4"]
    assert len(await _order(search="BETA")) == 3
    assert len(await _order(search="pypi")) == 2
    assert await _order(search="%") == []


async def test_counts_ignore_the_filters_but_matched_does_not(database):
    await _seed()
    page = await query_findings(
        await team_for(OWNER), FindingFilters(severity="HIGH"), limit=1
    )
    assert (page.total, page.matched, len(page.findings)) == (5, 3, 1)
