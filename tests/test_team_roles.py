"""Shared teams: what each role may do, invitations, and who did what."""

import asyncio
import re
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import pytest
from tests.test_audit import PASSWORD, _sign_in
from tests.test_findings_store import _Enricher, _finding, _scan, _Source

from cvewatcher.api import teams as team_routes
from cvewatcher.apps.accounts.models import Invitation, Membership, Team, User
from cvewatcher.apps.audit.models import AuditEvent
from cvewatcher.apps.inventory.models import Asset
from cvewatcher.security import hash_password
from cvewatcher.services import alerts, audit, digest
from cvewatcher.services import teams as service
from cvewatcher.services.permissions import Permission, Role
from cvewatcher.services.teams import create_user

_CVE = "CVE-2095-0001"


@pytest.fixture(autouse=True)
def _no_carried_over_limits():
    # In memory, and every test runs once per database.
    team_routes.invitation_rate_limiter._attempts.clear()


async def _user_id(email):
    return (await User.aget_or_none(email=email)).id


async def _new_team(client, token, name="Platform"):
    reply = await client.post("/teams", json={"name": name}, token=token)
    assert reply.status == 201, reply.body
    return UUID(reply.body["id"])


async def _join(client, team_id, username, role):
    """A new account that is already a member with this role; its email and token."""
    email, token = await _sign_in(client, username)
    await Membership.acreate(team_id=team_id, user_id=await _user_id(email), role=role)
    return email, token


def _in(team_id):
    return {"x-team": str(team_id)}


async def _team_with_everyone(client):
    _, owner = await _sign_in(client, "owner")
    team_id = await _new_team(client, owner)
    tokens = {"owner": owner}
    for role in ("admin", "editor", "viewer"):
        _, tokens[role] = await _join(client, team_id, role, role)
    _, tokens["stranger"] = await _sign_in(client, "stranger")
    return team_id, tokens


async def test_each_role_can_do_what_it_says_and_no_more(client):
    team_id, tokens = await _team_with_everyone(client)
    in_team = _in(team_id)
    asset = (
        await client.post(
            "/assets/", json={"name": "app"}, token=tokens["owner"], headers=in_team
        )
    ).body
    path = f"/assets/{asset['id']}"
    team = f"/teams/{team_id}"
    # (method, path, body, who is allowed)
    everyone = {"owner", "admin", "editor", "viewer"}
    editors = everyone - {"viewer"}
    managers = {"owner", "admin"}
    cases = [
        ("get", "/assets/", None, everyone),
        ("get", path, None, everyone),
        ("get", "/findings", None, everyone),
        ("get", "/changes", None, everyone),
        ("patch", path, {"description": "x"}, editors),
        ("patch", f"{path}/vulnerabilities/{_CVE}", {"status": "fixed"}, editors),
        (
            "post",
            "/findings/status",
            {
                "status": "open",
                "findings": [{"asset_id": asset["id"], "cve_id": _CVE}],
            },
            editors,
        ),
        ("get", f"{team}/members", None, everyone),
        ("get", f"{team}/invitations", None, managers),
        ("post", f"{team}/invitations", {"email": "new@example.com"}, managers),
        ("get", f"{team}/tokens", None, managers),
        ("get", f"{team}/notifications", None, managers),
        ("put", f"{team}/notifications", {"min_severity": "LOW"}, managers),
        ("patch", team, {"name": "Renamed"}, managers),
    ]
    for method, url, body, allowed in cases:
        for who, token in tokens.items():
            values = {} if body is None else {"json": body}
            reply = await getattr(client, method)(
                url, token=token, headers=in_team, **values
            )
            case = (who, method, url, reply.status, reply.body)
            if who in allowed:
                assert reply.status < 300, case
            else:
                assert reply.status == (404 if who == "stranger" else 403), case

    for who in ("viewer", "editor", "admin", "stranger"):
        reply = await client.delete(team, token=tokens[who])
        assert reply.status == (404 if who == "stranger" else 403)
    assert (await client.delete(team, token=tokens["owner"])).status == 204
    assert await Asset.all().acount() == 0


async def test_a_viewer_cannot_start_a_scan(client):
    team_id, tokens = await _team_with_everyone(client)
    for method, url in (
        ("get", "/findings?refresh=true"),
        ("post", "/assets/monitoring/scan-all"),
        ("get", f"/assets/{uuid4()}/monitor"),
    ):
        url, _, query = url.partition("?")
        values = {"query": query} if query else {}
        reply = await getattr(client, method)(
            url, token=tokens["viewer"], headers=_in(team_id), **values
        )
        assert reply.status == 403, url


async def test_teams_do_not_mix(client):
    ann, token = await _sign_in(client, "ann")
    team_id = await _new_team(client, token)
    await client.post("/assets/", json={"name": "mine"}, token=token)
    # The same package may be in both.
    for name in ("mine", "shared"):
        reply = await client.post(
            "/assets/", json={"name": name}, token=token, headers=_in(team_id)
        )
        assert reply.status == 200, reply.body
    personal = (await client.get("/assets/", token=token)).body
    shared = (await client.get("/assets/", token=token, headers=_in(team_id))).body
    assert [a["name"] for a in personal] == ["mine"]
    assert sorted(a["name"] for a in shared) == ["mine", "shared"]
    # An asset is found only through its own team.
    path = f"/assets/{shared[0]['id']}"
    assert (await client.get(path, token=token)).status == 404

    listed = (await client.get("/teams", token=token)).body["teams"]
    assert [(t["name"], t["personal"], t["role"]) for t in listed] == [
        ("Personal", True, "owner"),
        ("Platform", False, "owner"),
    ]
    assert Permission.DELETE_TEAM.value in listed[1]["permissions"]
    assert ann


@pytest.mark.parametrize("header", ["not-an-id", str(uuid4())])
async def test_an_unknown_team_is_not_found(client, header):
    _, token = await _sign_in(client, "lost")
    reply = await client.get("/assets/", token=token, headers={"x-team": header})
    assert (reply.status, reply.body) == (404, {"detail": "Team not found"})


async def _token(client, session, team_id, *permissions):
    return await client.post(
        "/user/tokens",
        json={"name": "ci", "team_id": str(team_id), "permissions": permissions},
        token=session,
    )


async def test_an_api_token_works_in_its_team_only(client):
    _, session = await _sign_in(client, "robot")
    team_id = await _new_team(client, session)
    await client.post("/assets/", json={"name": "mine"}, token=session)
    reply = await _token(client, session, team_id, "findings:read", "assets:write")
    assert reply.status == 201, reply.body
    token, info = reply.body["token"], reply.body["info"]
    assert (info["team_id"], info["team_name"]) == (str(team_id), "Platform")
    # No header needed: a token knows its team.
    await client.post("/assets/", json={"name": "ours"}, token=token)
    for headers in ({}, _in(team_id)):
        found = await client.get("/assets/", token=token, headers=headers)
        assert [a["name"] for a in found.body] == ["ours"]
    personal = _in(await _user_id("robot@example.com"))
    reply = await client.get("/assets/", token=token, headers=personal)
    assert reply.status == 403
    # Nor does it manage teams.
    assert (await client.get("/teams", token=token)).status == 401


async def test_a_token_never_does_more_than_its_creator(client):
    team_id, tokens = await _team_with_everyone(client)
    assert (
        await _token(client, tokens["viewer"], team_id, "assets:write")
    ).status == 403
    assert (
        await _token(client, tokens["stranger"], team_id, "findings:read")
    ).status == 404

    reply = await _token(
        client, tokens["editor"], team_id, "findings:read", "assets:write"
    )
    token = reply.body["token"]
    editor = await _user_id("editor@example.com")
    member = f"/teams/{team_id}/members/{editor}"
    asset = {"json": {"name": "app"}, "token": token}
    assert (await client.post("/assets/", **asset)).status == 200
    # Demoted: the token still reads, and no longer writes.
    await client.patch(member, json={"role": "viewer"}, token=tokens["owner"])
    assert (await client.post("/assets/", **asset)).status == 403
    assert (await client.get("/assets/", token=token)).status == 200
    # Removed: it is revoked, so joining again does not bring it back.
    await client.delete(member, token=tokens["owner"])
    assert (await client.get("/assets/", token=token)).status == 401
    await Membership.acreate(team_id=team_id, user_id=editor, role="editor")
    assert (await client.get("/assets/", token=token)).status == 401


async def test_leaving_or_being_removed_closes_the_door_at_once(client):
    team_id, tokens = await _team_with_everyone(client)
    viewer = await _user_id("viewer@example.com")
    editor = await _user_id("editor@example.com")
    members = f"/teams/{team_id}/members"
    # An editor removes nobody, but may leave.
    reply = await client.delete(f"{members}/{viewer}", token=tokens["editor"])
    assert reply.status == 403
    for user, who in ((editor, "editor"), (viewer, "admin")):
        reply = await client.delete(f"{members}/{user}", token=tokens[who])
        assert reply.status == 204, reply.body
    for who in ("editor", "viewer"):
        reply = await client.get("/assets/", token=tokens[who], headers=_in(team_id))
        assert reply.status == 404


async def test_only_owners_touch_owners(client):
    team_id, tokens = await _team_with_everyone(client)
    members = f"/teams/{team_id}/members"
    owner = await _user_id("owner@example.com")
    admin = await _user_id("admin@example.com")
    as_admin = {"token": tokens["admin"]}
    refused = [
        await client.patch(f"{members}/{owner}", json={"role": "viewer"}, **as_admin),
        await client.patch(f"{members}/{admin}", json={"role": "owner"}, **as_admin),
        await client.delete(f"{members}/{owner}", **as_admin),
        await client.post(
            f"/teams/{team_id}/invitations",
            json={"email": "x@example.com", "role": "owner"},
            **as_admin,
        ),
    ]
    assert [reply.status for reply in refused] == [403] * 4


async def test_a_team_always_has_an_owner(client):
    team_id, tokens = await _team_with_everyone(client)
    members = f"/teams/{team_id}/members"
    owner = await _user_id("owner@example.com")
    admin = await _user_id("admin@example.com")
    as_owner = {"token": tokens["owner"]}
    me = f"{members}/{owner}"
    refused = [
        await client.patch(me, json={"role": "admin"}, **as_owner),
        await client.delete(me, **as_owner),
        await client.post("/user/delete", json={"password": PASSWORD}, **as_owner),
    ]
    assert [reply.status for reply in refused] == [409] * 3
    assert "Platform" in refused[2].body["detail"]
    # Refused as a whole: the account and its personal team are still there.
    assert (await client.get("/assets/", **as_owner)).status == 200

    reply = await client.patch(f"{members}/{admin}", json={"role": "owner"}, **as_owner)
    assert reply.status == 200, reply.body
    assert (await client.delete(me, **as_owner)).status == 204


async def test_two_owners_leaving_at_once_cannot_both_leave(client):
    team_id, tokens = await _team_with_everyone(client)
    admin = await _user_id("admin@example.com")
    owner = await _user_id("owner@example.com")
    await Membership.filter(team_id=team_id, user_id=admin).aupdate({"role": "owner"})
    replies = await asyncio.gather(
        *(
            client.delete(f"/teams/{team_id}/members/{user}", token=tokens[who])
            for user, who in ((owner, "owner"), (admin, "admin"))
        )
    )
    assert sorted(reply.status for reply in replies) == [204, 409]


async def test_the_personal_team_is_never_shared(client):
    email, token = await _sign_in(client, "solo")
    team = f"/teams/{await _user_id(email)}"
    refused = [
        await client.post(
            f"{team}/invitations", json={"email": "x@example.com"}, token=token
        ),
        await client.patch(team, json={"name": "Mine"}, token=token),
        await client.delete(team, token=token),
        await client.delete(f"{team}/members/{await _user_id(email)}", token=token),
    ]
    assert [reply.status for reply in refused] == [400] * 4


async def test_deleting_an_account_keeps_the_shared_history_without_its_email(client):
    team_id, tokens = await _team_with_everyone(client)
    reply = await client.post(
        "/assets/", json={"name": "app"}, token=tokens["editor"], headers=_in(team_id)
    )
    assert reply.body["user_email"] == "editor@example.com"
    # A shared team it is alone in goes with it.
    await _new_team(client, tokens["editor"], "Alone")
    reply = await client.post(
        "/user/delete", json={"password": PASSWORD}, token=tokens["editor"]
    )
    assert reply.status == 200, reply.body

    assert await Team.filter(name="Alone").acount() == 0
    (asset,) = await Asset.all()
    assert asset.user_email == audit.DELETED_ACCOUNT
    assert await AuditEvent.filter(user_email="editor@example.com").acount() == 0
    (created,) = await AuditEvent.filter(action="asset.created")
    assert created.user_email == audit.DELETED_ACCOUNT


async def test_the_history_says_who_did_what_and_only_to_the_team(client):
    team_id, tokens = await _team_with_everyone(client)
    in_team = _in(team_id)
    asset_id = (
        await client.post(
            "/assets/",
            json={"name": "app", "version": "1"},
            token=tokens["owner"],
            headers=in_team,
        )
    ).body["id"]
    asset = await Asset.aget_or_none(id=UUID(asset_id))
    await _scan(asset, _Source([_finding(_CVE)]), _Enricher())
    await client.patch(
        f"/assets/{asset_id}/vulnerabilities/{_CVE}",
        json={"status": "accepted_risk"},
        token=tokens["editor"],
        headers=in_team,
    )

    log = await client.get(
        "/audit", query=f"asset_id={asset_id}", token=tokens["viewer"], headers=in_team
    )
    assert [(e["action"], e["actor"], e["user_email"]) for e in log.body["events"]] == [
        ("finding.status_changed", "user", "editor@example.com"),
        ("finding.detected", "system", "owner@example.com"),
        ("asset.created", "user", "owner@example.com"),
    ]
    changes = await client.get("/changes", token=tokens["viewer"], headers=in_team)
    (day,) = changes.body["days"]
    assert {c["action"]: c["by"] for c in day["changes"]} == {
        "finding.status_changed": "editor@example.com",
        "finding.detected": None,
        "asset.created": "owner@example.com",
        "team.created": "owner@example.com",
    }
    # Other people's sign-ins are not the team's business, nor is this a stranger's.
    log = await client.get("/audit", token=tokens["viewer"], headers=in_team)
    signs = {e["user_email"] for e in log.body["events"] if "auth." in e["action"]}
    assert signs == {"viewer@example.com"}
    log = await client.get("/audit", token=tokens["stranger"])
    assert {e["user_email"] for e in log.body["events"]} == {"stranger@example.com"}


async def test_alerts_and_the_digest_reach_every_member(client, monkeypatch):
    team_id, tokens = await _team_with_everyone(client)
    await client.post(
        "/assets/", json={"name": "app"}, token=tokens["owner"], headers=_in(team_id)
    )
    (asset,) = await Asset.all()
    result = await _scan(asset, _Source([_finding(_CVE, severity="CRITICAL")]))
    told = []

    def channels(email, prefs, with_email):
        told.append(email)
        return {}

    monkeypatch.setattr(alerts, "personal_notifiers", channels)
    await alerts.deliver_alerts(alerts.extract_alerts({"asset_results": [result]}))
    everyone = {f"{who}@example.com" for who in ("owner", "admin", "editor", "viewer")}
    assert set(told) == everyone and len(told) == 4

    sent = {}

    async def fake_send(recipients, subject, body):
        sent[recipients[0]] = body
        return True

    monkeypatch.setattr(digest, "digest_enabled", lambda: True)
    monkeypatch.setattr(digest, "queue_email", fake_send)
    assert await digest.run_digest_cycle() == 4
    assert set(sent) == everyone
    assert sent["viewer@example.com"].endswith("(team Platform)")


async def test_the_teams_own_channels_get_its_alerts_only(client, monkeypatch):
    team_id, tokens = await _team_with_everyone(client)
    url = f"/teams/{team_id}/notifications"
    hook = "https://hooks.slack.com/services/T0/B0/team-secret"
    reply = await client.put(
        url, json={"slack_webhook_url": hook}, token=tokens["admin"]
    )
    assert (reply.body["slack_configured"], reply.body["email"]) == (True, None)
    assert b"team-secret" not in reply.raw

    sent = []

    async def notify(self, findings):
        sent.append((self.chat.webhook_url, [f["cve_id"] for f in findings]))
        return True

    monkeypatch.setattr(alerts.QueuedChat, "notify", notify)
    alert = {"alert": "new", "severity": "HIGH", "status": "open"}
    await alerts.deliver_alerts(
        [
            {**alert, "cve_id": _CVE, "team_id": str(team_id)},
            {**alert, "cve_id": "CVE-LOW", "severity": "LOW", "team_id": str(team_id)},
            {**alert, "cve_id": "CVE-ELSEWHERE", "team_id": str(uuid4())},
        ]
    )
    assert sent == [(hook, [_CVE])]
    (event,) = await AuditEvent.filter(action="team.notifications_changed")
    assert event.details == {"fields": ["slack_webhook_url"]}


async def test_admins_see_and_revoke_the_teams_tokens(client):
    team_id, tokens = await _team_with_everyone(client)
    made = await _token(client, tokens["owner"], team_id, "findings:read")
    # One for the personal team is nobody else's business.
    personal = await _user_id("owner@example.com")
    await _token(client, tokens["owner"], personal, "findings:read")
    url = f"/teams/{team_id}/tokens"
    reply = await client.get(url, token=tokens["admin"])
    (listed,) = reply.body["tokens"]
    assert (listed["name"], listed["user_email"]) == ("ci", "owner@example.com")
    assert made.body["token"].encode() not in reply.raw
    path = f"{url}/{listed['id']}"
    assert (await client.delete(path, token=tokens["editor"])).status == 403
    assert (await client.delete(path, token=tokens["admin"])).status == 204
    assert (await client.get("/assets/", token=made.body["token"])).status == 401


async def test_the_teams_own_events_are_in_its_history(client):
    team_id, tokens = await _team_with_everyone(client)
    owner = {"token": tokens["owner"], "headers": _in(team_id)}
    changes = await client.get("/changes", query="kind=team", **owner)
    (day,) = changes.body["days"]
    assert [(c["action"], c["by"]) for c in day["changes"]] == [
        ("team.created", "owner@example.com")
    ]
    log = await client.get("/audit", query="team_only=true", **owner)
    assert [e["action"] for e in log.body["events"]] == ["team.created"]


# ---------------------------------------------------------------------------
# Invitations


async def _invite(client, token, team_id, email, role="editor"):
    reply = await client.post(
        f"/teams/{team_id}/invitations",
        json={"email": email, "role": role},
        token=token,
    )
    assert reply.status == 201, reply.body
    return reply.body


async def _emailed_token(app):
    message = (await app.deliver_mail())[-1]
    return message, re.search(r"#invite=(\S+)", message.text)[1]


async def test_without_email_the_link_is_given_to_who_invites(client):
    _, owner = await _sign_in(client, "host")
    team_id = await _new_team(client, owner)
    created = await _invite(client, owner, team_id, "Guest@Example.com")
    assert created["info"]["email"] == "guest@example.com"
    path, _, token = created["link"].partition("#invite=")
    assert path == "/dashboard" and token

    body = {"token": token}
    shown = await client.post("/auth/invitation", json=body)
    assert shown.body == {
        "team_id": str(team_id),
        "team_name": "Platform",
        "email": "guest@example.com",
        "role": "editor",
        "can_sign_up": True,
        "has_account": None,
    }
    _, other = await _sign_in(client, "other")
    reply = await client.post("/invitations/accept", json=body, token=other)
    assert reply.status == 403
    _, guest = await _sign_in(client, "guest")
    reply = await client.post("/invitations/accept", json=body, token=guest)
    assert (reply.status, reply.body["role"]) == (200, "editor")
    assert (
        await client.get("/assets/", token=guest, headers=_in(team_id))
    ).status == 200
    # Once only.
    reply = await client.post("/invitations/accept", json=body, token=guest)
    assert reply.status == 400
    invited = await client.post(
        f"/teams/{team_id}/invitations",
        json={"email": "guest@example.com"},
        token=owner,
    )
    assert invited.status == 400


async def test_an_invitation_expires_is_replaced_and_revoked(client):
    _, owner = await _sign_in(client, "host")
    _, guest = await _sign_in(client, "guest")
    team_id = await _new_team(client, owner)

    async def accept(created):
        token = created["link"].partition("#invite=")[2]
        reply = await client.post(
            "/invitations/accept", json={"token": token}, token=guest
        )
        return reply.status

    first = await _invite(client, owner, team_id, "guest@example.com")
    second = await _invite(client, owner, team_id, "guest@example.com", "viewer")
    assert await accept(first) == 400
    url = f"/teams/{team_id}/invitations"
    (listed,) = (await client.get(url, token=owner)).body["invitations"]
    assert (listed["id"], listed["role"]) == (second["info"]["id"], "viewer")

    left = datetime.fromisoformat(listed["expires_at"]) - datetime.now(UTC)
    assert timedelta(days=6, hours=23) < left <= timedelta(days=7)
    await Invitation.filter(team_id=team_id).aupdate({"expires_at": datetime.now(UTC)})
    assert await accept(second) == 400
    assert (await client.get(url, token=owner)).body["invitations"] == []

    third = await _invite(client, owner, team_id, "guest@example.com")
    reply = await client.delete(f"{url}/{third['info']['id']}", token=owner)
    assert reply.status == 204
    assert await accept(third) == 400


async def test_an_emailed_invitation_signs_up_even_when_registration_is_closed(
    make_app,
):
    async with make_app(
        email=True, registration_enabled=False, admin_emails="boss@example.com"
    ) as app:
        client = app.client
        # Named by the settings: the one who can sign up on a closed instance.
        await client.post(
            "/auth/register",
            json={
                "username": "boss",
                "email": "boss@example.com",
                "password": PASSWORD,
            },
        )
        await User.filter(username="boss").aupdate({"email_verified": True})
        reply = await client.post(
            "/auth/login", json={"email": "boss@example.com", "password": PASSWORD}
        )
        owner = reply.body["access_token"]
        team_id = await _new_team(client, owner)
        assert (await _invite(client, owner, team_id, "hire@example.com"))[
            "link"
        ] is None
        message, token = await _emailed_token(app)
        assert message.to == ("hire@example.com",)
        assert "boss@example.com" in message.text and "7 days" in message.text

        async def register(**values):
            body = {
                "username": "hire",
                "email": "hire@example.com",
                "password": PASSWORD,
                **values,
            }
            return await client.post("/auth/register", json=body)

        shown = await client.post("/auth/invitation", json={"token": token})
        assert (shown.body["can_sign_up"], shown.body["has_account"]) == (True, False)
        assert (await register()).status == 403
        assert (await register(invitation="wrong")).status == 400
        # The link opens the door to its own address only.
        reply = await register(invitation=token, email="else@example.com")
        assert reply.status == 400
        reply = await register(invitation=token)
        assert reply.status == 200, reply.body
        assert reply.body["verification_required"] is False
        role = await service.role_in(team_id, await _user_id("hire@example.com"))
        assert role is Role.EDITOR


async def test_a_link_handed_over_does_not_open_a_closed_registration(make_app):
    """Whoever invites holds it, and could sign up as somebody else."""
    async with make_app(registration_enabled=False) as app:
        await create_user(
            username="boss",
            email="boss@example.com",
            password_hash=await hash_password(PASSWORD),
        )
        _, owner = await _sign_in(app.client, "boss")
        team_id = await _new_team(app.client, owner)
        created = await _invite(app.client, owner, team_id, "victim@example.com")
        reply = await app.client.post(
            "/auth/register",
            json={
                "username": "victim",
                "email": "victim@example.com",
                "password": PASSWORD,
                "invitation": created["link"].partition("#invite=")[2],
            },
        )
        assert reply.status == 403
        token = {"token": created["link"].partition("#invite=")[2]}
        shown = await app.client.post("/auth/invitation", json=token)
        assert shown.body["can_sign_up"] is False


@pytest.mark.parametrize("name", ["", "  ", "a\nSubject: b", "x" * 101])
async def test_team_names_are_one_line(client, name):
    _, token = await _sign_in(client, "namer")
    assert (await client.post("/teams", json={"name": name}, token=token)).status == 422
