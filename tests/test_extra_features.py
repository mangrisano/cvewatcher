"""Tests for the OSV client, Prometheus metrics and the email digest formatter."""

from types import SimpleNamespace

import pytest
from hinoki.http.clients import ClientConnectError, ClientStatusError
from tests.helpers import new_asset

from cvewatcher.apps.inventory.models import AssetCve, Cve, Project, ProjectAsset
from cvewatcher.services import matching, osv
from cvewatcher.services.digest import _format_digest
from cvewatcher.services.metrics import render_metrics
from cvewatcher.services.osv import OsvClient, OsvError, normalize_ecosystem
from cvewatcher.services.sources import OsvSource


def _as_async(fn):
    async def wrapper(*args, **kwargs):
        return fn(*args, **kwargs)

    return wrapper


def _reply(payload):
    """The part of a Hinoki ClientResponse that OsvClient reads."""
    return SimpleNamespace(raise_for_status=lambda: None, json=lambda: payload)


def test_osv_to_finding_prefers_cve_alias():
    vuln = {
        "id": "GHSA-xxxx",
        "aliases": ["CVE-2024-1234", "GHSA-xxxx"],
        "summary": "flaw",
        "published": "2024-01-01T00:00:00Z",
        "database_specific": {"severity": "MODERATE"},
    }
    finding = OsvClient._to_findings(vuln)[0]
    assert finding["cve_id"] == "CVE-2024-1234"
    assert finding["severity"] == "MEDIUM"  # MODERATE normalised
    assert "cve.org" in finding["cve_url"]


def test_osv_to_finding_falls_back_to_osv_id():
    vuln = {"id": "GHSA-yyyy", "summary": "flaw", "aliases": []}
    finding = OsvClient._to_findings(vuln)[0]
    assert finding["cve_id"] == "GHSA-yyyy"
    assert "osv.dev" in finding["cve_url"]


def test_osv_to_finding_derives_score_and_band_from_cvss_vector():
    vuln = {
        "id": "GHSA-zzzz",
        "aliases": [],
        "summary": "flaw",
        "severity": [
            {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:N/A:N"}
        ],
    }
    finding = OsvClient._to_findings(vuln)[0]
    assert finding["score"] == 5.3
    assert finding["severity"] == "MEDIUM"  # derived from score, no GHSA band


def test_osv_to_finding_keeps_ghsa_band_but_scores_from_vector():
    vuln = {
        "id": "GHSA-aaaa",
        "aliases": ["CVE-2024-9999"],
        "database_specific": {"severity": "HIGH"},
        "severity": [
            {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}
        ],
    }
    finding = OsvClient._to_findings(vuln)[0]
    assert finding["severity"] == "HIGH"
    assert finding["score"] == 7.5


def test_osv_to_finding_rejects_unknown_severity_text():
    vuln = {
        "id": "GHSA-bbbb",
        "aliases": [],
        "database_specific": {"severity": "<img src=x onerror=alert(1)>"},
        "severity": [
            {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}
        ],
    }
    assert OsvClient._to_findings(vuln)[0]["severity"] == "HIGH"  # band from score
    del vuln["severity"]
    assert OsvClient._to_findings(vuln)[0]["severity"] is None


def test_finding_richness_lets_scored_duplicate_win_merge():
    poor = {"cve_id": "CVE-1", "severity": None, "score": None}
    rich = {"cve_id": "CVE-1", "severity": "HIGH", "score": 7.5}
    ordered = sorted([rich, poor], key=matching.finding_richness)
    # Richest sorts last, so the dict-based dedup keeps it.
    assert ordered[-1] is rich
    merged = {v["cve_id"]: v for v in ordered}
    assert merged["CVE-1"]["score"] == 7.5


async def test_osv_search_parses_and_raises_on_failure(monkeypatch):
    def fake_post(url, json=None, timeout=None):
        return _reply({"vulns": [{"id": "GHSA-1", "aliases": []}]})

    monkeypatch.setattr(osv, "_http_post", _as_async(fake_post))
    [finding] = OsvClient._to_findings({"id": "GHSA-1", "aliases": []})
    assert (await OsvClient().search("PyPI", "django", "4.0")) == [
        {**finding, "fixed_versions": []}
    ]

    def boom(*a, **k):
        raise ClientConnectError("down")

    monkeypatch.setattr(osv, "_http_post", _as_async(boom))
    with pytest.raises(OsvError):
        (await OsvClient().search("PyPI", "django"))


async def test_osv_search_raises_when_osv_rejects_the_query(monkeypatch):
    def rejected(url, json=None, timeout=None):
        def raise_for_status():
            raise ClientStatusError(400, url)

        return SimpleNamespace(raise_for_status=raise_for_status)

    monkeypatch.setattr(osv, "_http_post", _as_async(rejected))
    with pytest.raises(OsvError):
        (await OsvClient().search("Debain:13", "linux"))


async def test_osv_source_reports_a_failed_query_as_unavailable():
    class DownOsvClient:
        async def search(self, ecosystem, name, version):
            raise OsvError("down")

    asset = SimpleNamespace(name="linux", version="6.12.110-1", ecosystem="Debian:13")
    result = await OsvSource(DownOsvClient()).search(asset, None, None, True)
    assert result.findings == []
    assert result.unavailable


@pytest.mark.parametrize(
    "value, expected",
    [
        ("PyPI", "PyPI"),
        ("pypi", "PyPI"),
        ("debian:13", "Debian:13"),
        (" Ubuntu:24.04:LTS ", "Ubuntu:24.04:LTS"),
        ("red hat:enterprise_linux:9", "Red Hat:enterprise_linux:9"),
        ("crates.io", "crates.io"),
    ],
)
def test_normalize_ecosystem_uses_osv_spelling(value, expected):
    assert normalize_ecosystem(value) == expected


@pytest.mark.parametrize("value", ["Debain:13", "arch", ":13", "pip"])
def test_normalize_ecosystem_rejects_unknown_names(value):
    with pytest.raises(ValueError, match="Unknown ecosystem"):
        normalize_ecosystem(value)


async def test_osv_search_follows_page_tokens(monkeypatch):
    pages = {
        None: {"vulns": [{"id": "A"}], "next_page_token": "t1"},
        "t1": {"vulns": [{"id": "B"}], "next_page_token": "t2"},
        "t2": {"vulns": [{"id": "C"}]},
    }
    tokens = []

    def fake_post(url, json=None, timeout=None):
        token = json.get("page_token")
        tokens.append(token)
        return _reply(pages[token])

    monkeypatch.setattr(osv, "_http_post", _as_async(fake_post))
    found = await OsvClient().search("Debian:13", "linux", "6.12.110-1")
    assert [f["cve_id"] for f in found] == ["A", "B", "C"]
    assert tokens == [None, "t1", "t2"]


async def test_osv_search_stops_at_max_pages(monkeypatch):
    calls = []

    def endless(url, json=None, timeout=None):
        calls.append(1)
        return _reply({"vulns": [{"id": f"X-{len(calls)}"}], "next_page_token": "t"})

    monkeypatch.setattr(osv, "_http_post", _as_async(endless))
    found = await OsvClient().search("Debian:13", "linux")
    assert len(calls) == osv.MAX_PAGES
    assert len(found) == osv.MAX_PAGES


def test_osv_to_finding_reads_cve_from_debian_upstream():
    vuln = {"id": "DEBIAN-CVE-2026-80521", "upstream": ["CVE-2026-80521"]}
    finding = OsvClient._to_findings(vuln)[0]
    assert finding["cve_id"] == "CVE-2026-80521"
    assert finding["cve_url"].endswith("CVE-2026-80521")
    assert "DEBIAN-CVE-2026-80521" in finding["relevance_reason"]


def test_osv_record_covering_several_cves_yields_one_finding_each():
    vuln = {
        "id": "RHSA-2022:6224",
        "summary": "openssl security update",
        "database_specific": {"severity": "HIGH"},
        "upstream": ["CVE-2022-1292", "CVE-2022-2068", "CVE-2022-1292"],
    }
    findings = OsvClient._to_findings(vuln)
    assert [f["cve_id"] for f in findings] == ["CVE-2022-1292", "CVE-2022-2068"]
    assert {f["severity"] for f in findings} == {"HIGH"}
    assert all("RHSA-2022:6224" in f["relevance_reason"] for f in findings)
    assert findings[1]["cve_url"].endswith("CVE-2022-2068")


def test_format_digest():
    # One row per finding, built from the link and its asset and CVE.
    row = {
        "cve_id": "CVE-2024-1",
        "severity": "HIGH",
        "name": "nginx",
        "version": "1.24.0",
        "status": "open",
    }
    out = _format_digest([row])
    assert "CVE-2024-1" in out
    assert "nginx v1.24.0" in out
    assert "status: open" in out


async def test_render_metrics_exposes_gauges(database):
    email = "metrics@example.com"
    ids = ["CVE-MET-1", "CVE-MET-2"]
    asset = await new_asset(name="nginx", version="1.0", user_email=email)
    await Cve.acreate(id=ids[0], severity="HIGH")
    await Cve.acreate(id=ids[1], severity="LOW")
    await AssetCve.acreate(asset_id=asset.id, cve_id=ids[0], status="open")
    await AssetCve.acreate(asset_id=asset.id, cve_id=ids[1], status="fixed")

    out = await render_metrics()
    assert "# TYPE cvewatcher_assets_total gauge" in out
    assert "cvewatcher_findings_total" in out
    assert 'severity="HIGH"' in out
    assert 'status="fixed"' in out


async def test_digest_lists_each_users_active_findings(database, monkeypatch):
    from datetime import UTC, datetime

    from cvewatcher.services import digest

    sent = []

    async def fake_send(recipients, subject, body):
        sent.append((recipients, subject, sorted(body.splitlines())))
        return True

    monkeypatch.setattr(digest, "digest_enabled", lambda: True)
    monkeypatch.setattr(digest, "queue_email", fake_send)
    mine = await new_asset(name="nginx", version="1.2", user_email="d1@example.com")
    project = await Project.acreate(team_id=mine.team_id, name="portal")
    await ProjectAsset.acreate(project_id=project.id, asset_id=mine.id)
    other = await new_asset(name="redis", user_email="d2@example.com")
    quiet = await new_asset(name="idle", user_email="d3@example.com")
    for cve_id in ("CVE-DIG-1", "CVE-DIG-2", "CVE-DIG-3", "CVE-DIG-4"):
        await Cve.acreate(id=cve_id, severity="HIGH" if cve_id != "CVE-DIG-2" else None)
    await AssetCve.acreate(asset_id=mine.id, cve_id="CVE-DIG-1", status="open")
    await AssetCve.acreate(asset_id=mine.id, cve_id="CVE-DIG-2", status="acknowledged")
    # Suppressed and resolved findings are left out.
    await AssetCve.acreate(asset_id=mine.id, cve_id="CVE-DIG-3", status="fixed")
    await AssetCve.acreate(
        asset_id=mine.id,
        cve_id="CVE-DIG-4",
        status="open",
        resolved_at=datetime.now(UTC),
    )
    await AssetCve.acreate(asset_id=other.id, cve_id="CVE-DIG-1", status="open")
    await AssetCve.acreate(
        asset_id=quiet.id, cve_id="CVE-DIG-3", status="false_positive"
    )

    assert await digest.run_digest_cycle() == 2
    by_user = {recipients[0]: (subject, body) for recipients, subject, body in sent}
    assert set(by_user) == {"d1@example.com", "d2@example.com"}
    assert by_user["d1@example.com"] == (
        "CVE Watcher digest: 2 active finding(s)",
        [
            "CVE-DIG-1 [HIGH] nginx v1.2 (used by portal) — status: open",
            "CVE-DIG-2 [UNKNOWN] nginx v1.2 (used by portal) — status: acknowledged",
        ],
    )
    assert by_user["d2@example.com"][1] == ["CVE-DIG-1 [HIGH] redis — status: open"]


async def test_metrics_count_current_findings_of_every_user(database):
    from datetime import UTC, datetime

    first = await new_asset(name="a", user_email="m1@example.com")
    second = await new_asset(name="b", user_email="m2@example.com")
    for cve_id, severity in [("CVE-MET-10", "HIGH"), ("CVE-MET-11", None)]:
        await Cve.acreate(id=cve_id, severity=severity)
    await AssetCve.acreate(asset_id=first.id, cve_id="CVE-MET-10", status="open")
    await AssetCve.acreate(asset_id=second.id, cve_id="CVE-MET-10", status="fixed")
    await AssetCve.acreate(asset_id=second.id, cve_id="CVE-MET-11", status="open")
    # Resolved: no longer current, so not counted.
    await AssetCve.acreate(
        asset_id=first.id,
        cve_id="CVE-MET-11",
        status="open",
        resolved_at=datetime.now(UTC),
    )

    lines = set((await render_metrics()).splitlines())
    assert "cvewatcher_assets_total 2" in lines
    assert "cvewatcher_findings_total 3" in lines
    assert 'cvewatcher_findings_by_severity{severity="HIGH"} 2' in lines
    assert 'cvewatcher_findings_by_severity{severity="UNKNOWN"} 1' in lines
    assert 'cvewatcher_findings_by_status{status="open"} 2' in lines
    assert 'cvewatcher_findings_by_status{status="fixed"} 1' in lines


async def test_osv_source_applies_the_publication_window():
    from datetime import UTC, datetime

    class FakeOsvClient:
        async def search(self, ecosystem, name, version):
            return [
                {"cve_id": "OLD", "publish_date": "2019-03-01T00:00:00Z"},
                {"cve_id": "RECENT", "publish_date": "2026-09-20T08:30:00.123456789Z"},
                {"cve_id": "NAIVE", "publish_date": "2026-09-21T00:00:00"},
                {"cve_id": "UNDATED", "publish_date": None},
            ]

    source = OsvSource(FakeOsvClient())
    asset = SimpleNamespace(name="django", version="3.2", ecosystem="PyPI")
    start = datetime(2026, 9, 1, tzinfo=UTC)
    end = datetime(2026, 9, 29, tzinfo=UTC)

    windowed = await source.search(asset, start, end, True)
    assert [f["cve_id"] for f in windowed.findings] == ["RECENT", "NAIVE"]

    # No window (days=0 = all time): nothing is dropped, undated included.
    everything = await source.search(asset, None, None, True)
    assert len(everything.findings) == 4
