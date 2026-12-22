"""The audit log: what is recorded, who can read it, how long it is kept."""

from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import pytest
from hinoki import db
from tests.test_findings_store import _asset, _Enricher, _finding, _scan, _Source

from cvewatcher.apps.audit.models import AuditEvent
from cvewatcher.apps.inventory.models import Asset
from cvewatcher.jobs import AuditPurge
from cvewatcher.services import audit, findingsrepo
from cvewatcher.services.audit import Action, Category

PASSWORD = "Password123"


async def _sign_in(client, username):
    email = f"{username}@example.com"
    await client.post(
        "/auth/register",
        json={"username": username, "email": email, "password": PASSWORD},
    )
    reply = await client.post(
        "/auth/login", json={"email": email, "password": PASSWORD}
    )
    assert reply.status == 200, reply.body
    return email, reply.body["access_token"]


async def _log(client, token, query=""):
    reply = await client.get("/audit", query=query, token=token)
    assert reply.status == 200, reply.body
    return reply.body


async def _actions(client, token, query=""):
    return [e["action"] for e in (await _log(client, token, query))["events"]]


async def _stored(cve_id=None) -> list[AuditEvent]:
    events = AuditEvent.all() if cve_id is None else AuditEvent.filter(cve_id=cve_id)
    return list(await events.order_by("occurred_at"))


async def test_signing_up_in_and_out_is_recorded_newest_first(client):
    email, token = await _sign_in(client, "auditor")
    log = await _log(client, token)
    assert [e["action"] for e in log["events"]] == ["auth.login", "account.created"]
    assert log["total"] == 2
    login = log["events"][0]
    assert (login["user_email"], login["actor"]) == (email, "user")
    assert login["details"] == {"method": "password"}
    assert login["ip"]

    await client.post("/auth/logout", token=token)
    assert (await _stored())[-1].action == "auth.logout"


async def test_a_failed_sign_in_is_kept_though_the_answer_is_an_error(client):
    email, token = await _sign_in(client, "target")
    for address in (email, "nobody@example.com"):
        reply = await client.post(
            "/auth/login", json={"email": address, "password": "wrong-Password1"}
        )
        assert reply.status == 401

    failed = [e for e in await _stored() if e.action == "auth.login_failed"]
    # An unknown address has no account to show the event to: not stored.
    assert [(e.user_email, e.actor) for e in failed] == [(email, "anonymous")]


async def test_a_password_change_is_recorded_without_the_password(client):
    _, token = await _sign_in(client, "changer")
    reply = await client.post(
        "/user/password",
        token=token,
        json={"current_password": PASSWORD, "new_password": "Another-Pass123"},
    )
    event = (await _log(client, reply.body["access_token"]))["events"][0]
    assert (event["action"], event["details"]) == ("auth.password_changed", None)


async def test_notification_settings_record_the_fields_never_the_values(client):
    _, token = await _sign_in(client, "settings")
    secret = "https://hooks.slack.com/services/T0/B0/very-secret"
    reply = await client.put(
        "/user/notifications",
        token=token,
        json={"slack_webhook_url": secret, "min_severity": "LOW"},
    )
    assert reply.status == 200, reply.body
    (event,) = (await _log(client, token, "action=settings.notifications_changed"))[
        "events"
    ]
    assert event["details"] == {"fields": ["min_severity", "slack_webhook_url"]}


async def test_an_assets_life_is_recorded(client):
    _, token = await _sign_in(client, "owner")
    asset_id = (
        await client.post("/assets/", token=token, json={"name": "lib", "version": "1"})
    ).body["id"]
    await client.patch(
        f"/assets/{asset_id}", token=token, json={"name": "lib", "version": "2"}
    )
    # The same values again change nothing, so there is nothing to record.
    await client.patch(f"/assets/{asset_id}", token=token, json={"version": "2"})
    await client.delete(f"/assets/{asset_id}", token=token)

    events = (await _log(client, token, f"asset_id={asset_id}"))["events"]
    assert [(e["action"], e["asset_name"]) for e in events] == [
        ("asset.deleted", "lib 2"),
        ("asset.updated", "lib 2"),
        ("asset.created", "lib 1"),
    ]
    assert events[1]["details"] == {"changes": {"version": {"from": "1", "to": "2"}}}


async def test_a_findings_history_tells_scans_from_people(client):
    email, token = await _sign_in(client, "triager")
    asset = await Asset.acreate(name="app", version="1.0", user_email=email)
    cve = "CVE-2096-0001"
    source = _Source([_finding(cve, severity="MEDIUM")])
    await _scan(asset, source)
    await client.patch(
        f"/assets/{asset.id}/vulnerabilities/{cve}",
        token=token,
        json={"status": "acknowledged", "notes": "TICKET-1"},
    )
    source.findings = [_finding(cve, severity="CRITICAL")]
    await _scan(asset, source)
    source.findings = []
    await _scan(asset, source)
    source.findings = [_finding(cve, severity="CRITICAL")]
    await _scan(asset, source)

    reply = await client.get(f"/findings/{asset.id}/{cve}/history", token=token)
    assert reply.status == 200, reply.body
    history = reply.body
    assert history["first_seen"] and history["resolved_at"] is None
    assert [(e["action"], e["actor"]) for e in reversed(history["events"])] == [
        ("finding.detected", "system"),
        ("finding.status_changed", "user"),
        ("finding.escalated", "system"),
        ("finding.resolved", "system"),
        ("finding.reopened", "system"),
    ]
    by_action = {e["action"]: e["details"] for e in history["events"]}
    assert by_action["finding.detected"] == {"severity": "MEDIUM"}
    assert by_action["finding.status_changed"] == {
        "from": "open",
        "to": "acknowledged",
        "notes": "TICKET-1",
    }
    assert by_action["finding.escalated"]["previous_severity"] == "MEDIUM"


async def test_a_scan_that_finds_the_same_records_nothing(database):
    asset = await _asset()
    source = _Source([_finding("CVE-2096-0010")])
    await _scan(asset, source, _Enricher())
    await _scan(asset, source, _Enricher())
    assert [e.action for e in await _stored()] == ["finding.detected"]


async def test_only_what_changes_in_the_triage_is_recorded(database):
    asset = await _asset()
    cve = "CVE-2096-0020"
    await findingsrepo.set_status(asset, cve, "open")
    await findingsrepo.set_status(asset, cve, "open", "a note")
    await findingsrepo.set_status(asset, cve, "fixed", "a note")
    await findingsrepo.set_status(asset, cve, "fixed", None)
    assert [(e.action, e.details) for e in await _stored(cve)] == [
        ("finding.notes_changed", {"notes": "a note"}),
        ("finding.status_changed", {"from": "open", "to": "fixed"}),
        ("finding.notes_changed", {"notes": None}),
    ]


async def test_a_change_rolled_back_leaves_no_event(database):
    asset = await _asset()
    with pytest.raises(RuntimeError):
        async with db.atomic():
            await findingsrepo.set_status(asset, "CVE-2096-0030", "fixed")
            raise RuntimeError
    assert await _stored() == []


async def test_a_large_scan_is_recorded_whole(database):
    asset = await _asset()
    changes = [
        (audit.Action.FINDING_DETECTED, f"CVE-2095-{n:05}", None) for n in range(1201)
    ]
    await audit.record_findings(asset, changes, actor=audit.Actor.SYSTEM)
    assert await AuditEvent.all().acount() == 1201


async def test_users_see_their_events_and_admins_everyones(make_app):
    async with make_app(admin_emails="boss@example.com") as app:
        client = app.client
        ann, ann_token = await _sign_in(client, "ann")
        bob, bob_token = await _sign_in(client, "bob")
        boss, boss_token = await _sign_in(client, "boss")

        for query in ("", f"user={ann}"):
            log = await _log(client, ann_token, query)
            assert {e["user_email"] for e in log["events"]} == {ann}
        denied = await client.get("/audit", query=f"user={bob}", token=ann_token)
        assert denied.status == 403
        assert (await client.get("/audit")).status == 401

        everyone = await _log(client, boss_token)
        assert {e["user_email"] for e in everyone["events"]} == {ann, bob, boss}
        only_bob = await _log(client, boss_token, f"user={bob}")
        assert {e["user_email"] for e in only_bob["events"]} == {bob}


async def test_the_log_is_filtered_by_category(client):
    _, token = await _sign_in(client, "cat")
    await client.post("/assets/", json={"name": "nginx"}, token=token)
    assert await _actions(client, token, "category=asset") == ["asset.created"]
    # Sign-ins belong to the account, though their actions start with "auth".
    assert await _actions(client, token, "category=account") == [
        "auth.login",
        "account.created",
    ]
    assert await _actions(client, token, "category=finding") == []
    unknown = await client.get("/audit", query="category=nope", token=token)
    assert unknown.status == 422


def test_every_action_has_one_category():
    listed = [action for category in Category for action in category.actions]
    assert sorted(listed) == sorted(action.value for action in Action)


async def test_the_profile_says_who_is_an_admin(make_app):
    async with make_app(admin_emails="boss@example.com") as app:
        for name, expected in (("boss", True), ("ann", False)):
            _, token = await _sign_in(app.client, name)
            profile = await app.client.get("/user", token=token)
            assert profile.body["admin"] is expected


async def test_a_findings_history_is_its_owners_only(client):
    owner, _ = await _sign_in(client, "holder")
    _, other_token = await _sign_in(client, "stranger")
    asset = await Asset.acreate(name="app", version="1.0", user_email=owner)
    await _scan(asset, _Source([_finding("CVE-2096-0040")]))
    path = f"/findings/{asset.id}/CVE-2096-0040/history"
    assert (await client.get(path, token=other_token)).status == 404
    assert (await client.get(path)).status == 401


async def test_the_history_of_an_unknown_finding_is_404(client):
    email, token = await _sign_in(client, "curious")
    asset = await Asset.acreate(name="app", version="1.0", user_email=email)
    for asset_id, cve, status in (
        (asset.id, "CVE-2096-9999", 404),
        (uuid4(), "CVE-2096-9999", 404),
        (asset.id, "bad id", 422),
    ):
        path = f"/findings/{asset_id}/{cve.replace(' ', '%20')}/history"
        assert (await client.get(path, token=token)).status == status


async def test_the_log_is_filtered_by_time_and_paged(client):
    email, token = await _sign_in(client, "pager")
    old = datetime(2026, 1, 1, tzinfo=UTC)
    for day in range(5):
        await AuditEvent.acreate(
            occurred_at=old + timedelta(days=day),
            user_email=email,
            actor="user",
            action="auth.login",
        )
    window = "since=2026-01-02T00:00:00Z&until=2026-01-04T00:00:00Z"
    assert (await _log(client, token, window))["total"] == 2
    # A time without an offset is ambiguous: refused.
    naive = await client.get("/audit", query="since=2026-01-02T00:00:00", token=token)
    assert naive.status == 422
    first = await _log(client, token, "limit=3")
    second = await _log(client, token, "limit=3&offset=3")
    ids = [e["id"] for e in first["events"] + second["events"]]
    assert first["total"] == 7 and len(set(ids)) == 6
    assert (await client.get("/audit", query="limit=1000", token=token)).status == 422
    assert (await client.get("/audit", query="action=nope", token=token)).status == 422


async def test_deleting_an_account_deletes_its_events_only(client):
    gone, token = await _sign_in(client, "leaver")
    stays, _ = await _sign_in(client, "stayer")
    await client.post("/user/delete", json={"password": PASSWORD}, token=token)
    assert {e.user_email for e in await _stored()} == {stays}


async def _aged(days: int) -> UUID:
    event = await AuditEvent.acreate(
        occurred_at=datetime.now(UTC) - timedelta(days=days),
        user_email="old@example.com",
        actor="user",
        action="auth.login",
    )
    return event.id


async def test_the_daily_job_deletes_expired_events(make_app):
    async with make_app() as app:
        await _aged(366)
        kept = await _aged(364)
        await app.run_jobs()
        assert [e.id for e in await _stored()] == [kept]


async def test_a_retention_of_zero_keeps_everything(make_app):
    async with make_app(audit_retention_days=0) as app:
        assert not AuditPurge.enabled()
        await _aged(5000)
        await app.run_jobs()
        assert await AuditEvent.all().acount() == 1
