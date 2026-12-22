"""Which version fixes a finding: picked from OSV and NVD, stored, shown."""

import csv
import io
from types import SimpleNamespace

import pytest
from tests.helpers import new_asset, team_for
from tests.test_findings_store import (
    _OWNER,
    _asset,
    _finding,
    _scan,
    _Source,
)

from cvewatcher.apps.inventory.models import AssetCve
from cvewatcher.services import osv
from cvewatcher.services.findingsquery import query_findings
from cvewatcher.services.fixes import nvd_fixes, osv_fixes, upgrades
from cvewatcher.services.osv import OsvClient
from cvewatcher.services.sources import NvdSource


def _affected(ecosystem, name, *events, kind="ECOSYSTEM"):
    return {
        "package": {"ecosystem": ecosystem, "name": name},
        "ranges": [{"type": kind, "events": list(events)}],
    }


# GHSA-2gwj-7jmv-h26r: one fix per supported branch.
_DJANGO = {
    "affected": [
        _affected("PyPI", "django", {"introduced": "2.2"}, {"fixed": "2.2.28"}),
        _affected("PyPI", "django", {"introduced": "4.0"}, {"fixed": "4.0.4"}),
        _affected("PyPI", "django", {"introduced": "3.2"}, {"fixed": "3.2.13"}),
    ]
}
# GHSA-p6mc-m468-83gw: sibling packages with fixes of their own.
_LODASH = {
    "affected": [
        _affected("npm", "lodash", {"introduced": "3.7.0"}, {"fixed": "4.17.19"}),
        _affected("npm", "lodash-es", {"introduced": "3.7.0"}, {"fixed": "4.17.20"}),
        _affected("npm", "lodash.pick", {"introduced": "0"}, {"last_affected": "4.4"}),
        _affected("RubyGems", "lodash", {"introduced": "0"}, {"fixed": "9.9.9"}),
    ]
}
# DEBIAN-CVE-2023-2975: one fix per distribution release.
_OPENSSL = {
    "affected": [
        _affected("Debian:12", "openssl", {"fixed": "3.0.10-1~deb12u1"}),
        _affected("Debian:13", "openssl", {"fixed": "3.0.10-1"}),
    ]
}


@pytest.mark.parametrize(
    ("installed", "expected"),
    [
        ("3.2.0", ["3.2.13", "4.0.4"]),
        ("4.0.1", ["4.0.4"]),
        (None, ["2.2.28", "3.2.13", "4.0.4"]),
        # Not comparable: every fix, rather than a wrong selection.
        ("custom build", ["2.2.28", "3.2.13", "4.0.4"]),
    ],
)
def test_the_nearest_upgrade_comes_first(installed, expected):
    assert osv_fixes(_DJANGO, "PyPI", "Django", installed) == expected


def test_only_the_assets_own_package_counts():
    assert osv_fixes(_LODASH, "npm", "lodash", "4.17.15") == ["4.17.19"]
    assert osv_fixes(_LODASH, "npm", "lodash-es", "4.17.15") == ["4.17.20"]
    # last_affected names no fixed version, and separators matter on npm.
    assert osv_fixes(_LODASH, "npm", "lodash.pick", "4.0.0") == []
    assert osv_fixes(_LODASH, "npm", "lodash_es", "4.0.0") == []


def test_pypi_names_ignore_their_separators():
    vuln = {"affected": [_affected("PyPI", "ruamel-yaml", {"fixed": "0.18"})]}
    assert osv_fixes(vuln, "PyPI", "Ruamel.YAML", "0.17") == ["0.18"]


def test_a_distribution_release_gets_its_own_fix():
    assert osv_fixes(_OPENSSL, "Debian:12", "openssl", "3.0.9-1") == [
        "3.0.10-1~deb12u1"
    ]
    assert osv_fixes(_OPENSSL, "Debian:13", "openssl", "3.0.9-1") == ["3.0.10-1"]


def test_commits_and_malformed_records_give_no_version():
    commits = {"affected": [_affected("PyPI", "x", {"fixed": "a1b2"}, kind="GIT")]}
    assert osv_fixes(commits, "PyPI", "x", "1") == []
    for vuln in ({}, {"affected": None}, {"affected": [{}]}):
        assert osv_fixes(vuln, "PyPI", "x", "1") == []


def test_third_party_text_is_bounded():
    assert upgrades(["1.2", "1.2", " ", "0", "9" * 65], "1.0") == ["1.2"]
    assert len(upgrades([f"2.{n}" for n in range(50)], "1.0")) == 10


def test_nvd_gives_a_fix_only_where_the_range_excludes_it():
    products = [
        {"version_end": "1.25.2", "version_end_including": None},
        {"version_end": None, "version_end_including": "1.20.0"},
    ]
    assert nvd_fixes(products, "1.24.0") == ["1.25.2"]


async def test_the_osv_search_adds_the_fixes(monkeypatch):
    class Answer:
        def raise_for_status(self):
            return None

        def json(self):
            return {"vulns": [{"id": "GHSA-1", "aliases": ["CVE-2022-1"], **_DJANGO}]}

    async def post(*args, **kwargs):
        return Answer()

    monkeypatch.setattr(osv, "_http_post", post)
    (finding,) = await OsvClient().search("PyPI", "django", "3.2.0")
    assert finding["fixed_versions"] == ["3.2.13", "4.0.4"]


async def test_the_nvd_search_reads_only_the_assets_product():
    cve = SimpleNamespace(
        cve_id="CVE-2024-1",
        summary="s",
        severity="HIGH",
        score=7.5,
        publish_date=None,
        modified_date=None,
        affected_products=[
            {"cpe": "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*", "version_end": "1.25.2"},
            {"cpe": "cpe:2.3:a:other:proxy:*:*:*:*:*:*:*:*", "version_end": "9.0"},
        ],
    )

    class Client:
        api_key = None

        async def search_cves(self, **kwargs):
            return [cve]

    asset = SimpleNamespace(
        name="nginx",
        version="1.24.0",
        ecosystem=None,
        cpe="cpe:2.3:a:f5:nginx:1.24.0:*:*:*:*:*:*:*",
    )
    result = await NvdSource(Client()).search(asset, None, None, True)
    assert result.findings[0]["fixed_versions"] == ["1.25.2"]


async def _stored(asset, cve_id):
    link = await AssetCve.aget_or_none(asset_id=asset.id, cve_id=cve_id)
    assert link is not None
    return link.fixed_versions


async def test_a_scan_stores_and_refreshes_the_fixes(database):
    asset = await _asset()
    cve = "CVE-2094-0001"
    source = _Source([_finding(cve)])
    await _scan(asset, source)
    assert await _stored(asset, cve) is None
    assert (await query_findings(await team_for(_OWNER))).findings[0][
        "fixed_versions"
    ] == []

    source.findings = [{**_finding(cve), "fixed_versions": ["1.1", "2.0"]}]
    await _scan(asset, source)
    assert await _stored(asset, cve) == ["1.1", "2.0"]
    page = await query_findings(await team_for(_OWNER))
    assert page.findings[0]["fixed_versions"] == ["1.1", "2.0"]

    # Withdrawn by the advisory: a complete scan says so.
    source.findings = [_finding(cve)]
    await _scan(asset, source)
    assert await _stored(asset, cve) is None


async def test_a_source_that_does_not_answer_erases_no_fix(database):
    asset = await _asset()
    cve = "CVE-2094-0010"
    source = _Source([{**_finding(cve), "fixed_versions": ["1.1"]}])
    await _scan(asset, source)
    source.findings, source.unavailable = [_finding(cve)], True
    await _scan(asset, source)
    assert await _stored(asset, cve) == ["1.1"]


async def test_the_richest_duplicate_takes_the_fix_another_source_names(database):
    from tests.test_findings_store import _Enricher

    from cvewatcher.services.monitoring import CVEMonitoringService

    asset = await _asset()
    cve = "CVE-2094-0020"
    poor = {**_finding(cve, None, None), "fixed_versions": ["1.1"]}
    rich = {**_finding(cve), "fixed_versions": []}
    service = CVEMonitoringService([_Source([rich]), _Source([poor])], _Enricher())
    await service.monitor_asset(asset)
    assert await _stored(asset, cve) == ["1.1"]


async def test_the_api_and_the_exports_show_the_fixes(client):
    email = "fixer@example.com"
    account = {"email": email, "password": "Password123"}
    await client.post("/auth/register", json={"username": "fixer", **account})
    token = (await client.post("/auth/login", json=account)).body["access_token"]
    asset = await new_asset(name="app", version="1.0", user_email=email)
    found = {**_finding("CVE-2094-0030"), "fixed_versions": ["1.1", "2.0"]}
    await _scan(asset, _Source([found]))

    listed = (await client.get("/findings", token=token)).body["findings"]
    assert listed[0]["fixed_versions"] == ["1.1", "2.0"]
    path = f"/assets/{asset.id}/vulnerabilities"
    own = (await client.get(path, token=token)).body["vulnerabilities"]
    assert own[0]["fixed_versions"] == ["1.1", "2.0"]

    reply = await client.get("/findings/export", query="format=csv", token=token)
    text = reply.body if isinstance(reply.body, str) else reply.body.decode()
    (row,) = csv.DictReader(io.StringIO(text))
    assert row["fixed_versions"] == "1.1; 2.0"
