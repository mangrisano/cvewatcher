"""A finding's life: found, resolved when it is gone, reopened if it comes back.

Findings are never deleted by a scan: one a complete scan no longer sees gets
``resolved_at``, so how long it stayed open (``first_seen`` to ``resolved_at``)
can be measured.
"""

from uuid import UUID

from tests.helpers import team_for
from tests.test_findings_store import (
    _OWNER,
    _asset,
    _Enricher,
    _finding,
    _scan,
    _Source,
)

from cvewatcher.apps.inventory.models import Asset, AssetCve
from cvewatcher.services import findingsrepo
from cvewatcher.services.findingsquery import query_findings


async def _link(asset, cve_id) -> AssetCve:
    link = await AssetCve.aget_or_none(asset_id=asset.id, cve_id=cve_id)
    assert link is not None
    return link


async def _visible() -> list[str]:
    page = await query_findings(await team_for(_OWNER))
    return sorted(f["cve_id"] for f in page.findings)


async def test_a_finding_gone_from_a_complete_scan_is_resolved_not_deleted(database):
    asset = await _asset()
    source = _Source([_finding("CVE-2097-0001"), _finding("CVE-2097-0002")])
    await _scan(asset, source)
    first_seen = (await _link(asset, "CVE-2097-0001")).first_seen

    source.findings = [_finding("CVE-2097-0002")]
    await _scan(asset, source)

    assert await _visible() == ["CVE-2097-0002"]
    gone = await _link(asset, "CVE-2097-0001")
    refreshed = await Asset.aget_or_none(id=asset.id)
    assert gone.resolved_at is not None
    assert gone.resolved_at == refreshed.last_scanned_at
    assert gone.first_seen == first_seen
    assert (await _link(asset, "CVE-2097-0002")).resolved_at is None


async def test_a_resolved_finding_that_comes_back_is_reopened_and_new(database):
    asset = await _asset()
    source = _Source([_finding("CVE-2097-0010")])
    await _scan(asset, source)
    first_seen = (await _link(asset, "CVE-2097-0010")).first_seen
    source.findings = []
    await _scan(asset, source)

    source.findings = [_finding("CVE-2097-0010")]
    result = await _scan(asset, source)

    reopened = await _link(asset, "CVE-2097-0010")
    assert reopened.resolved_at is None
    assert reopened.first_seen == first_seen
    assert await _visible() == ["CVE-2097-0010"]
    # As when it was deleted and found again: alerted as a new vulnerability.
    assert [v["cve_id"] for v in result["new_vulnerabilities"]] == ["CVE-2097-0010"]


async def test_a_triaged_finding_that_comes_back_keeps_its_status_and_no_alert(
    database,
):
    asset = await _asset()
    source = _Source([_finding("CVE-2097-0020")])
    await _scan(asset, source)
    await findingsrepo.set_status(
        asset, "CVE-2097-0020", "accepted_risk", "ok", by=asset.user_email
    )
    source.findings = []
    await _scan(asset, source)
    assert (await _link(asset, "CVE-2097-0020")).resolved_at is not None

    source.findings = [_finding("CVE-2097-0020")]
    result = await _scan(asset, source)

    link = await _link(asset, "CVE-2097-0020")
    assert (link.status, link.notes, link.resolved_at) == ("accepted_risk", "ok", None)
    assert result["new_vulnerabilities"] == []


async def test_an_incomplete_scan_resolves_nothing(database):
    asset = await _asset()
    await _scan(asset, _Source([_finding("CVE-2097-0030")]))
    await _scan(asset, _Source([], unavailable=True))
    assert (await _link(asset, "CVE-2097-0030")).resolved_at is None
    assert await _visible() == ["CVE-2097-0030"]


async def test_a_resolved_finding_stays_resolved_at_its_first_resolution(database):
    asset = await _asset()
    source = _Source([_finding("CVE-2097-0040")])
    await _scan(asset, source)
    source.findings = []
    await _scan(asset, source)
    resolved_at = (await _link(asset, "CVE-2097-0040")).resolved_at

    await _scan(asset, source)
    assert (await _link(asset, "CVE-2097-0040")).resolved_at == resolved_at


async def test_resolving_untriaged_findings_keeps_the_triaged_ones(database):
    asset = await _asset()
    await _scan(asset, _Source([_finding("CVE-2097-0050"), _finding("CVE-2097-0051")]))
    await findingsrepo.set_status(
        asset, "CVE-2097-0051", "acknowledged", by=asset.user_email
    )

    await findingsrepo.resolve_untriaged(asset, by=asset.user_email)

    assert (await _link(asset, "CVE-2097-0050")).resolved_at is not None
    assert (await _link(asset, "CVE-2097-0051")).resolved_at is None
    assert await _visible() == ["CVE-2097-0051"]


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


async def test_a_new_version_resolves_the_old_versions_untriaged_findings(client):
    token = await _token(client, "upgrader")
    asset_id = (
        await client.post("/assets/", token=token, json={"name": "lib", "version": "1"})
    ).body["id"]
    asset = await Asset.aget_or_none(id=UUID(asset_id))
    await _scan(asset, _Source([_finding("CVE-2097-0060")]), _Enricher())

    reply = await client.patch(
        f"/assets/{asset_id}", token=token, json={"version": "2"}
    )
    assert reply.status == 200

    link = await _link(asset, "CVE-2097-0060")
    assert link.resolved_at is not None
    body = (await client.get("/findings", token=token)).body
    assert body["total"] == 0


async def test_stored_cves_leave_out_resolved_findings(client):
    token = await _token(client, "cvelister")
    asset_id = (
        await client.post("/assets/", token=token, json={"name": "lib", "version": "1"})
    ).body["id"]
    asset = await Asset.aget_or_none(id=UUID(asset_id))
    source = _Source([_finding("CVE-2097-0070"), _finding("CVE-2097-0071")])
    await _scan(asset, source)
    source.findings = [_finding("CVE-2097-0071")]
    await _scan(asset, source)

    listed = (await client.get("/cves/recent", token=token)).body
    assert [c["cve_id"] for c in listed] == ["CVE-2097-0071"]
