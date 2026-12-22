"""Who runs the instance, and the team the dashboard opens."""

import asyncio
from uuid import UUID, uuid4

from tests.test_audit import PASSWORD, _sign_in

from cvewatcher.apps.accounts.models import User
from cvewatcher.apps.audit.models import AuditEvent


async def _id(email):
    return (await User.aget_or_none(email=email)).id


async def _set(client, token, email, admin):
    path = f"/admin/users/{await _id(email)}"
    return await client.patch(path, json={"admin": admin}, token=token)


async def _is_admin(client, token):
    return (await client.get("/user", token=token)).body["admin"]


async def test_the_first_account_is_an_admin_and_makes_others(client):
    ann, ann_token = await _sign_in(client, "ann")
    bob, bob_token = await _sign_in(client, "bob")
    assert await _is_admin(client, ann_token)
    assert not await _is_admin(client, bob_token)
    assert (await client.get("/admin/users")).status == 401
    assert (await client.get("/admin/users", token=bob_token)).status == 403
    assert (await _set(client, bob_token, bob, True)).status == 403

    assert (await _set(client, ann_token, bob, True)).body["admin"]
    # At once, in the session bob already has.
    listed = await client.get("/admin/users", token=bob_token)
    assert [(u["email"], u["admin"]) for u in listed.body["users"]] == [
        (ann, True),
        (bob, True),
    ]
    assert (await _set(client, bob_token, ann, False)).status == 200
    assert (await client.get("/admin/users", token=ann_token)).status == 403

    events = await AuditEvent.filter(
        action__in=["account.admin_granted", "account.admin_revoked"]
    ).order_by("occurred_at")
    assert [(e.action, e.user_email, e.details) for e in events] == [
        ("account.admin_granted", ann, {"email": bob}),
        ("account.admin_revoked", bob, {"email": ann}),
    ]


async def test_one_admin_is_always_left(client):
    ann, token = await _sign_in(client, "ann")
    bob, bob_token = await _sign_in(client, "bob")
    assert (await _set(client, token, ann, False)).status == 409
    gone = {"json": {"password": PASSWORD}, "token": token}
    assert (await client.post("/user/delete", **gone)).status == 409
    assert await _is_admin(client, token)

    await _set(client, token, bob, True)
    # Each removes the other at the same time: only one can.
    replies = await asyncio.gather(
        _set(client, token, bob, False), _set(client, bob_token, ann, False)
    )
    assert sorted(r.status for r in replies) == [200, 403]
    assert await User.filter(is_admin=True).acount() == 1


async def test_the_only_account_can_be_deleted(client):
    _, token = await _sign_in(client, "ann")
    reply = await client.post("/user/delete", json={"password": PASSWORD}, token=token)
    assert reply.status == 200, reply.body


async def test_an_admin_set_on_the_server_is_not_changed_here(make_app):
    async with make_app(admin_emails="boss@example.com") as app:
        client = app.client
        ann, token = await _sign_in(client, "ann")
        boss, boss_token = await _sign_in(client, "boss")
        assert await _is_admin(client, boss_token)
        listed = await client.get("/admin/users", token=token)
        assert [u["admin_set_by_server"] for u in listed.body["users"]] == [False, True]
        assert (await _set(client, token, boss, False)).status == 409
        # It counts as the one that must be left.
        assert (await _set(client, token, ann, False)).status == 200


async def test_an_admin_opens_no_team_they_are_not_in(client):
    _, admin = await _sign_in(client, "ann")
    _, owner = await _sign_in(client, "bob")
    made = await client.post("/teams", json={"name": "Platform"}, token=owner)
    team = made.body["id"]
    reply = await client.get("/assets/", token=admin, headers={"x-team": team})
    assert reply.status == 404
    assert (await client.get(f"/teams/{team}/members", token=admin)).status == 404


async def test_an_unknown_account_is_not_found(client):
    _, token = await _sign_in(client, "ann")
    path = f"/admin/users/{uuid4()}"
    assert (await client.patch(path, json={"admin": True}, token=token)).status == 404


async def test_the_last_team_is_kept_in_the_account(client):
    email, token = await _sign_in(client, "ann")
    _, other = await _sign_in(client, "bob")

    async def last(who=token):
        return (await client.get("/teams", token=who)).body["last_team_id"]

    async def remember(team, who=token):
        body = {"team_id": str(team)}
        return (await client.put("/user/last-team", json=body, token=who)).status

    assert await last() is None
    made = await client.post("/teams", json={"name": "Platform"}, token=token)
    team = UUID(made.body["id"])
    assert await remember(team) == 204
    assert await last() == str(team)
    _, again = await _sign_in(client, "ann")
    assert await last(again) == str(team)

    assert await remember(team, other) == 404
    assert await last(other) is None
    # Gone since: the dashboard asks again.
    assert (await client.delete(f"/teams/{team}", token=token)).status == 204
    assert await last() is None
