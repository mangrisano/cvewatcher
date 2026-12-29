"""Projects: an import replaces what a project uses, and archives what nobody does."""

import csv
import io
import json
from datetime import UTC, datetime, timedelta
from urllib.parse import urlencode
from uuid import UUID

import pytest
from tests.test_findings_store import _finding, _scan, _Source
from tests.test_sbom import _cyclonedx, _login

from cvewatcher.apps.audit.models import AuditEvent
from cvewatcher.apps.inventory.models import (
    Asset,
    AssetCve,
    Cve,
    Project,
    ProjectAsset,
    ProjectPastAsset,
)
from cvewatcher.services import projectstats, scanning
from cvewatcher.services.sbom import MAX_COMPONENTS

_CVE = "CVE-2093-0001"
_OLD = "pkg:pypi/openssl@3.0.1"
_NEW = "pkg:pypi/openssl@3.0.8"
_FLASK = "pkg:pypi/flask@3.0.0"


async def _import(client, token, project, *purls):
    reply = await client.post(
        "/assets/import-sbom",
        query=urlencode({"project": project}) if project is not None else "",
        body=json.dumps(_cyclonedx(*purls)).encode(),
        headers={"content-type": "application/json"},
        token=token,
    )
    assert reply.status == 200, reply.body
    return reply.body


async def _assets(client, token, *, archived=False):
    query = f"limit=100&archived={str(archived).lower()}"
    rows = (await client.get("/assets/", query=query, token=token)).body
    return {
        f"{a['name']}@{a['version']}": {
            **a,
            "used_by": [p["name"] for p in a["projects"]],
        }
        for a in rows
    }


async def _projects(client, token):
    rows = (await client.get("/projects", token=token)).body["projects"]
    return {p["name"]: p for p in rows}


async def _with_finding(client, token, label, status="open"):
    asset = (await _assets(client, token))[label]
    if await Cve.aget_or_none(id=_CVE) is None:
        await Cve.acreate(id=_CVE, severity="HIGH")
    await AssetCve.acreate(asset_id=UUID(asset["id"]), cve_id=_CVE, status=status)
    return asset


@pytest.fixture
async def token(client):
    return await _login(client, "projects")


async def test_a_package_in_two_projects_is_one_asset(client, token):
    first = await _import(client, token, "portal", _OLD, _FLASK)
    second = await _import(client, token, "signing", _OLD)

    assert first["created"] == 2
    assert first["imported_into"]["name"] == "portal"
    assert second["created"] == 0
    assert second["skipped_existing"] == ["openssl@3.0.1"]
    assets = await _assets(client, token)
    assert assets["openssl@3.0.1"]["used_by"] == ["portal", "signing"]
    assert assets["flask@3.0.0"]["used_by"] == ["portal"]
    projects = await _projects(client, token)
    assert {n: p["assets"] for n, p in projects.items()} == {"portal": 2, "signing": 1}
    assert projects["portal"]["last_import_at"] is not None


async def test_an_import_archives_what_the_project_no_longer_uses(client, token):
    await _import(client, token, "portal", _OLD, _FLASK)
    old = await _with_finding(client, token, "openssl@3.0.1")

    again = await _import(client, token, "portal", _NEW, _FLASK)

    assert again["created"] == 1
    assert again["removed"] == again["archived"] == ["openssl@3.0.1"]
    assert set(await _assets(client, token)) == {"openssl@3.0.8", "flask@3.0.0"}
    assert set(await _assets(client, token, archived=True)) == {"openssl@3.0.1"}
    summary = (await client.get("/findings", token=token)).body
    assert (summary["total"], summary["total_assets"]) == (0, 2)
    # Its history stays, with why it was resolved.
    path = f"/findings/{old['id']}/{_CVE}/history"
    history = (await client.get(path, token=token)).body
    assert history["resolved_at"] is not None
    assert history["events"][0]["details"] == {"reason": "asset_archived"}


async def test_a_package_another_project_uses_is_not_archived(client, token):
    await _import(client, token, "portal", _OLD)
    await _import(client, token, "signing", _OLD)
    await _with_finding(client, token, "openssl@3.0.1")

    reply = await _import(client, token, "portal", _NEW)

    assert reply["removed"] == ["openssl@3.0.1"]
    assert reply["archived"] == []
    assets = await _assets(client, token)
    assert assets["openssl@3.0.1"]["used_by"] == ["signing"]
    assert (await client.get("/findings", token=token)).body["total"] == 1


async def test_an_asset_added_by_hand_is_never_archived(client, token):
    body = {"name": "openssl", "version": "3.0.1", "ecosystem": "PyPI"}
    await client.post("/assets/", json=body, token=token)
    await _import(client, token, "portal", _OLD)

    reply = await _import(client, token, "portal", _NEW)

    assert reply["removed"] == ["openssl@3.0.1"]
    assert reply["archived"] == []
    assert (await _assets(client, token))["openssl@3.0.1"]["used_by"] == []


async def test_an_import_without_a_project_touches_no_project(client, token):
    await _import(client, token, "portal", _OLD)
    reply = await _import(client, token, None, _NEW)
    assert reply["imported_into"] is None
    assert reply["removed"] == []
    assets = await _assets(client, token)
    assert assets["openssl@3.0.8"]["used_by"] == []
    assert assets["openssl@3.0.1"]["used_by"] == ["portal"]


@pytest.mark.parametrize("by_hand", [False, True])
async def test_a_package_used_again_is_the_same_asset(client, token, by_hand):
    await _import(client, token, "portal", _OLD)
    old = await _with_finding(client, token, "openssl@3.0.1", "accepted_risk")
    await _import(client, token, "portal", _NEW)

    if by_hand:
        body = {"name": "openssl", "version": "3.0.1", "ecosystem": "PyPI"}
        reply = await client.post("/assets/", json=body, token=token)
        assert reply.status == 200, reply.body
        assert reply.body["id"] == old["id"]
    else:
        reply = await _import(client, token, "portal", _OLD, _NEW)
        assert reply["restored"] == ["openssl@3.0.1"]
        assert reply["created"] == 0

    back = (await _assets(client, token))["openssl@3.0.1"]
    assert (back["id"], back["archived_at"]) == (old["id"], None)
    assert not await _assets(client, token, archived=True)
    # Scanned again, a decision already taken stands and is not news.
    asset = await Asset.aget_or_none(id=UUID(old["id"]))
    result = await _scan(asset, _Source([_finding(_CVE)]))
    assert result["new_vulnerabilities"] == []
    link = await AssetCve.aget_or_none(asset_id=asset.id, cve_id=_CVE)
    assert (link.status, link.resolved_at) == ("accepted_risk", None)


async def test_an_archived_asset_is_neither_scanned_nor_changed(
    client, token, monkeypatch
):
    await _import(client, token, "portal", _OLD)
    before = await Asset.aget_or_none(name="openssl")
    await _import(client, token, "portal", _NEW)

    path = f"/assets/{before.id}"
    assert (await client.get(path, token=token)).body["archived_at"] is not None
    for reply in (
        await client.get(f"{path}/monitor", token=token),
        await client.patch(path, json={"name": "x"}, token=token),
        await client.patch(
            f"{path}/vulnerabilities/{_CVE}", json={"status": "fixed"}, token=token
        ),
    ):
        assert reply.status == 409, reply.body

    # Archived while its scan was running: what it found is dropped.
    result = await _scan(before, _Source([_finding(_CVE)]))
    assert result["status"] == "deleted"
    assert not await AssetCve.filter(asset_id=before.id).aexists()

    scanned = []

    async def spy(service, assets):
        scanned.extend(assets)
        return []

    monkeypatch.setattr(scanning, "scan_and_alert", spy)
    await scanning.scan_assets([before.id])
    assert scanned == []


@pytest.mark.parametrize("purls", [(), ("pkg:deb/debian/curl@7.88",)])
async def test_an_sbom_without_packages_does_not_empty_a_project(client, token, purls):
    await _import(client, token, "portal", _OLD)
    reply = await client.post(
        "/assets/import-sbom",
        query="project=portal",
        body=json.dumps(_cyclonedx(*purls)).encode(),
        headers={"content-type": "application/json"},
        token=token,
    )
    assert reply.status == 400
    assert (await _projects(client, token))["portal"]["assets"] == 1


async def test_a_project_name_ignores_case_and_outer_spaces(client, token):
    await _import(client, token, "Portal", _OLD)
    await _import(client, token, " portal ", _NEW)
    assert list(await _projects(client, token)) == ["Portal"]

    taken = await client.post("/projects", json={"name": "PORTAL"}, token=token)
    assert taken.status == 409
    for name in ("", "   ", "x" * 101, "a\nb"):
        reply = await client.post("/projects", json={"name": name}, token=token)
        assert reply.status == 422, name


async def test_renaming_a_project(client, token):
    await _import(client, token, "portal", _OLD)
    await client.post("/projects", json={"name": "signing"}, token=token)
    path = f"/projects/{(await _projects(client, token))['portal']['id']}"

    taken = await client.patch(path, json={"name": "Signing"}, token=token)
    assert taken.status == 409
    renamed = await client.patch(path, json={"name": "Portal"}, token=token)
    assert (renamed.body["name"], renamed.body["assets"]) == ("Portal", 1)


async def test_deleting_a_project_archives_only_what_it_alone_used(client, token):
    await _import(client, token, "portal", _OLD, _FLASK)
    await _import(client, token, "signing", _FLASK)
    path = f"/projects/{(await _projects(client, token))['portal']['id']}"

    reply = await client.delete(path, token=token)

    assert reply.body == {"archived": 1}
    assert set(await _assets(client, token)) == {"flask@3.0.0"}
    assert list(await _projects(client, token)) == ["signing"]


async def test_deleting_an_asset_takes_it_out_of_its_projects(client, token):
    await _import(client, token, "portal", _OLD, _FLASK)
    asset = (await _assets(client, token))["openssl@3.0.1"]
    assert (await client.delete(f"/assets/{asset['id']}", token=token)).status == 204
    assert (await _projects(client, token))["portal"]["assets"] == 1


async def test_two_teams_may_use_the_same_name(client, token):
    other = await _login(client, "otherteam")
    await _import(client, token, "portal", _OLD)
    await _import(client, other, "portal", _FLASK)
    assert set(await _assets(client, token)) == {"openssl@3.0.1"}
    assert set(await _assets(client, other)) == {"flask@3.0.0"}
    assert await Project.all().acount() == 2


async def test_what_happened_is_in_the_history(client, token):
    await _import(client, token, "portal", _OLD)
    await _import(client, token, "portal", _NEW)
    events = await AuditEvent.filter(action="project.imported").order_by("occurred_at")
    assert [e.details for e in events] == [
        {"name": "portal", "added": 1, "removed": 0, "archived": 0},
        {"name": "portal", "added": 1, "removed": 1, "archived": 1},
    ]
    days = (await client.get("/changes", token=token)).body["days"]
    actions = {c["action"] for day in days for c in day["changes"]}
    assert {"project.created", "project.imported", "asset.archived"} <= actions


async def test_the_largest_sbom_can_be_replaced(client, token):
    first = [f"pkg:pypi/a{i}@1.0" for i in range(MAX_COMPONENTS)]
    second = [f"pkg:pypi/b{i}@1.0" for i in range(MAX_COMPONENTS)]
    await _import(client, token, "portal", *first)
    reply = await _import(client, token, "portal", *second)
    assert reply["created"] == len(reply["archived"]) == MAX_COMPONENTS
    assert await ProjectAsset.all().acount() == MAX_COMPONENTS


async def _project_id(client, token, name):
    return (await _projects(client, token))[name]["id"]


async def test_a_project_shows_what_affects_it(client, token):
    await _import(client, token, "portal", _OLD, _FLASK)
    await _import(client, token, "signing", _FLASK)
    await _with_finding(client, token, "openssl@3.0.1")
    flask = (await _assets(client, token))["flask@3.0.0"]
    await Cve.acreate(id="CVE-2093-0002", severity="CRITICAL", kev=True)
    await Cve.acreate(id="CVE-2093-0003", severity="LOW")
    for cve_id, status in (("CVE-2093-0002", "open"), ("CVE-2093-0003", "fixed")):
        await AssetCve.acreate(asset_id=UUID(flask["id"]), cve_id=cve_id, status=status)

    projects = await _projects(client, token)
    shown = {
        name: (p["vulnerabilities"], p["kev"], p["by_severity"])
        for name, p in projects.items()
    }
    assert shown == {
        "portal": (2, 1, {"HIGH": 1, "CRITICAL": 1}),
        "signing": (1, 1, {"CRITICAL": 1}),
    }
    portal = projects["portal"]["id"]
    one = (await client.get(f"/projects/{portal}", token=token)).body
    assert (one["vulnerabilities"], one["assets"]) == (2, 2)
    assert one["resolutions"]["total"] == {"count": 0, "median_days": None}


async def test_findings_and_assets_of_one_project(client, token):
    await _import(client, token, "portal", _OLD, _FLASK)
    await _import(client, token, "signing", _FLASK)
    await _import(client, token, "empty", "pkg:pypi/six@1.0")
    await _with_finding(client, token, "openssl@3.0.1")
    ids = {name: p["id"] for name, p in (await _projects(client, token)).items()}

    found = {}
    for name, project_id in ids.items():
        query = f"project_id={project_id}"
        page = (await client.get("/findings", query=query, token=token)).body
        assets = (await client.get("/assets/", query=query, token=token)).body
        found[name] = (page["total"], page["matched"], len(assets))
    assert found == {"portal": (1, 1, 2), "signing": (0, 0, 1), "empty": (0, 0, 1)}

    (finding,) = (await client.get("/findings", token=token)).body["findings"]
    assert finding["projects"] == [{"id": ids["portal"], "name": "portal"}]
    query = f"project_id={ids['portal']}&format="
    text = (await client.get("/findings/export", query=query + "csv", token=token)).body
    text = text if isinstance(text, str) else text.decode()
    (row,) = csv.DictReader(io.StringIO(text))
    assert row["projects"] == "portal"
    exported = await client.get("/findings/export", query=query + "json", token=token)
    assert exported.body[0]["projects"] == finding["projects"]


async def test_another_teams_project_filters_nothing(client, token):
    other = await _login(client, "otherteam")
    await _import(client, token, "portal", _OLD)
    query = f"project_id={await _project_id(client, token, 'portal')}"
    for path in ("/findings", "/findings/export", "/assets/"):
        assert (await client.get(path, query=query, token=other)).status == 404, path


async def test_restoring_an_archived_asset(client, token):
    await _import(client, token, "portal", _OLD)
    old = (await _assets(client, token))["openssl@3.0.1"]
    path = f"/assets/{old['id']}/restore"
    assert (await client.post(path, token=token)).status == 409
    await _import(client, token, "portal", _NEW)

    reply = await client.post(path, token=token)

    assert (reply.status, reply.body["archived_at"]) == (200, None)
    assert (await _assets(client, token))["openssl@3.0.1"]["used_by"] == []
    # Restored by somebody, not by a project: no import archives it again.
    await _import(client, token, "portal", _OLD, _NEW)
    reply = await _import(client, token, "portal", _NEW)
    assert reply["archived"] == []


async def test_how_long_vulnerabilities_took_to_be_resolved(client, token):
    now = datetime.now(UTC)
    ago = lambda days: now - timedelta(days=days)  # noqa: E731
    await _import(client, token, "portal", _OLD, _FLASK)
    assets = await _assets(client, token)
    openssl, flask = (
        UUID(assets[name]["id"]) for name in ("openssl@3.0.1", "flask@3.0.0")
    )
    project_id = UUID(await _project_id(client, token, "portal"))
    await ProjectAsset.filter(project_id=project_id).aupdate({"added_at": ago(100)})
    findings = (
        # asset, severity, status, first seen, resolved
        (openssl, "CRITICAL", "open", ago(10), None),
        # Known before the project used the package: counted from then.
        (openssl, "HIGH", "accepted_risk", ago(300), None),
        (flask, "HIGH", "open", ago(50), ago(20)),
        (flask, "LOW", "false_positive", ago(50), ago(20)),
        (flask, "LOW", "open", ago(50), None),
        # Resolved before the project used the package.
        (flask, "LOW", "open", ago(300), ago(200)),
    )
    for n, (asset, severity, status, seen, resolved) in enumerate(findings):
        cve_id = f"CVE-2093-01{n:02}"
        await Cve.acreate(id=cve_id, severity=severity)
        await AssetCve.acreate(
            asset_id=asset,
            cve_id=cve_id,
            status=status,
            first_seen=seen,
            resolved_at=resolved,
        )

    await _import(client, token, "portal", _NEW, _FLASK)

    found = (await client.get(f"/projects/{project_id}", token=token)).body
    assert found["resolutions"] == {
        "days": 365,
        "total": {"count": 3, "median_days": 30.0},
        "package_dropped": {"count": 2, "median_days": 55.0},
        "not_found": {"count": 1, "median_days": 30.0},
        "by_severity": {
            "CRITICAL": {"count": 1, "median_days": 10.0},
            "HIGH": {"count": 2, "median_days": 65.0},
        },
    }
    # Older ones are left out.
    assert len(await projectstats.resolved(project_id, days=15)) == 2


async def test_a_project_that_drops_a_shared_package_has_resolved_it(client, token):
    await _import(client, token, "portal", _OLD)
    await _import(client, token, "signing", _OLD)
    await _with_finding(client, token, "openssl@3.0.1")
    await _import(client, token, "portal", _NEW)

    counts = {
        name: len(await projectstats.resolved(UUID(p["id"])))
        for name, p in (await _projects(client, token)).items()
    }
    assert counts == {"portal": 1, "signing": 0}
    # Used again, then dropped again: two times.
    await _import(client, token, "portal", _OLD)
    await _import(client, token, "portal", _NEW)
    assert await ProjectPastAsset.all().acount() == 3
