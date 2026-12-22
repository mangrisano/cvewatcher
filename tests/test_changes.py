"""What changed lately (GET /changes), counted from the audit log."""

from datetime import UTC, datetime, timedelta
from zoneinfo import ZoneInfo

from tests.helpers import new_asset, team_for
from tests.test_audit import _sign_in
from tests.test_findings_store import _finding, _scan, _Source

from cvewatcher.apps.audit.models import AuditEvent
from cvewatcher.services.audit import Action
from cvewatcher.services.changes import Kind, recent_changes

OWNER = "owner@example.com"
UTC_ZONE = ZoneInfo("UTC")


async def _event(action, *, at=None, email=OWNER, asset="app 1.0", **values):
    return await AuditEvent.acreate(
        user_email=email,
        team_id=await team_for(email),
        actor="user",
        action=action.value,
        asset_name=asset,
        occurred_at=at or datetime.now(UTC),
        **values,
    )


async def _today(client, token):
    reply = await client.get("/changes", token=token)
    assert reply.status == 200, reply.body
    days = reply.body["days"]
    return days[0]["changes"] if days else []


async def test_a_scan_is_one_line_with_its_criticals(client):
    email, token = await _sign_in(client, "one")
    assert await _today(client, token) == []
    asset = await new_asset(name="lib", version="1.0", user_email=email)
    source = _Source(
        [
            _finding(f"CVE-2096-{i:04d}", "CRITICAL" if i < 2 else "LOW")
            for i in range(9)
        ]
    )
    await _scan(asset, source)
    (line,) = await _today(client, token)
    assert (line["action"], line["count"], line["critical"]) == (
        "finding.detected",
        9,
        2,
    )
    assert (line["asset_id"], line["asset_name"]) == (str(asset.id), "lib 1.0")

    source.findings = source.findings[:5]
    await _scan(asset, source)
    resolved = (await _today(client, token))[0]
    assert (resolved["action"], resolved["count"]) == ("finding.resolved", 4)


async def test_a_triage_decision_says_what_was_decided(client):
    email, token = await _sign_in(client, "two")
    asset = await new_asset(name="lib", version="1.0", user_email=email)
    await _scan(asset, _Source([_finding("CVE-2096-0001")]))
    await client.patch(
        f"/assets/{asset.id}/vulnerabilities/CVE-2096-0001",
        token=token,
        json={"status": "accepted_risk", "notes": "SEC-1"},
    )
    line = (await _today(client, token))[0]
    assert line["cve_id"] == "CVE-2096-0001"
    assert line["details"] == {"from": "open", "to": "accepted_risk", "notes": "SEC-1"}


async def test_many_lines_of_one_kind_become_one(database):
    for i in range(3):
        await _event(Action.ASSET_CREATED, asset=f"a{i}")
        await _event(Action.FINDING_STATUS_CHANGED, cve_id=f"CVE-2096-{i:04d}")
    (day,), _ = await recent_changes(await team_for(OWNER), days=1, tz=UTC_ZONE)
    assert len(day.changes) == 6

    ids = [(await new_asset(name=n, user_email=OWNER)).id for n in "wxyz"]
    for i, asset_id in enumerate(ids):
        for _ in range(i + 1):
            await _event(
                Action.FINDING_DETECTED,
                asset=f"d{i}",
                asset_id=asset_id,
                details={"severity": "CRITICAL"},
            )
    await _event(Action.FINDING_STATUS_CHANGED, cve_id="CVE-2096-0009")
    (day,), _ = await recent_changes(await team_for(OWNER), days=1, tz=UTC_ZONE)
    merged = {c.action: c for c in day.changes if c.count > 1}
    detected = merged["finding.detected"]
    assert (detected.count, detected.assets, detected.critical) == (10, 4, 10)
    assert detected.asset_id is None and detected.asset_name is None
    assert merged["finding.status_changed"].count == 4


async def test_days_follow_the_time_zone_and_the_limit(database):
    tokyo = ZoneInfo("Asia/Tokyo")
    midnight = datetime.now(tokyo).replace(hour=0, minute=0, second=0, microsecond=0)
    await _event(Action.ASSET_CREATED, at=midnight.astimezone(UTC))
    before = (midnight - timedelta(seconds=1)).astimezone(UTC)
    await _event(Action.ASSET_DELETED, at=before)
    await _event(
        Action.ASSET_UPDATED, at=(midnight - timedelta(days=9)).astimezone(UTC)
    )
    days, older = await recent_changes(await team_for(OWNER), days=7, tz=tokyo)
    assert [(d.date, [c.action for c in d.changes]) for d in days] == [
        (midnight.date(), ["asset.created"]),
        (midnight.date() - timedelta(days=1), ["asset.deleted"]),
    ]
    # The next page starts at the older change, past the empty days between.
    assert older == midnight.date() - timedelta(days=8)
    days, older = await recent_changes(
        await team_for(OWNER), days=7, tz=tokyo, before=older
    )
    assert [c.action for d in days for c in d.changes] == ["asset.updated"]
    assert older is None


async def test_one_kind_of_change_at_a_time(database):
    await _event(Action.ASSET_CREATED)
    await _event(Action.FINDING_RESOLVED, cve_id="CVE-2096-0001")
    await _event(Action.FINDING_NOTES_CHANGED, cve_id="CVE-2096-0001")
    await _event(Action.LOGIN, asset=None)
    for kind, expected in {
        Kind.ASSETS: "asset.created",
        Kind.VULNERABILITIES: "finding.resolved",
        Kind.TRIAGE: "finding.notes_changed",
    }.items():
        (day,), _ = await recent_changes(
            await team_for(OWNER), days=1, tz=UTC_ZONE, kind=kind
        )
        assert [c.action for c in day.changes] == [expected]


async def test_only_your_changes_and_no_sign_ins(client):
    _, token = await _sign_in(client, "three")
    await client.post("/assets/", json={"name": "nginx"}, token=token)
    _, other = await _sign_in(client, "four")
    assert await _today(client, other) == []
    assert [c["action"] for c in await _today(client, token)] == ["asset.created"]
    assert (await client.get("/changes")).status == 401


async def test_changes_of_a_deleted_asset_say_so(client):
    _, token = await _sign_in(client, "five")
    made = await client.post("/assets/", json={"name": "nginx"}, token=token)
    await client.delete(f"/assets/{made.body['id']}", token=token)
    lines = await _today(client, token)
    assert len(lines) == 2
    for line in lines:
        assert (line["asset_name"], line["asset_deleted"]) == ("nginx", True)


async def test_an_unknown_time_zone_is_refused(client):
    _, token = await _sign_in(client, "six")
    for zone in ("Mars/Base", "../etc/passwd", "Europe"):
        reply = await client.get("/changes", query=f"tz={zone}", token=token)
        assert reply.status == 422, zone
    assert (await client.get("/changes", query="days=32", token=token)).status == 422
