"""Who runs the instance, and the team the dashboard opens."""

import asyncio
import logging
import re
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import pytest
from tests.helpers import fresh_code, make_admin, turn_on_two_factor
from tests.test_audit import PASSWORD, _sign_in

from cvewatcher.api import admin as admin_routes
from cvewatcher.api.confirm import password_rate_limiter
from cvewatcher.apps.accounts.models import AdminCode, User
from cvewatcher.apps.audit.models import AuditEvent
from cvewatcher.security import hash_password
from cvewatcher.services import admins
from cvewatcher.services.teams import create_user

NAMED = "ann@example.com"


async def _account(client, name, **values):
    """An account whose address is confirmed, signed in."""
    email = f"{name}@example.com"
    await create_user(
        **{
            "username": name,
            "email": email,
            "password_hash": await hash_password(PASSWORD),
            "email_verified": True,
        }
        | values
    )
    reply = await client.post(
        "/auth/login", json={"email": email, "password": PASSWORD}
    )
    assert reply.status == 200, reply.body
    return email, reply.body["access_token"]


async def _admin(client, name):
    email, token = await _account(client, name)
    await make_admin(email)
    return email, token


async def _code(app, token, email):
    reply = await app.client.post("/user/admin/code", token=token)
    assert reply.status == 200, reply.body
    sent = [m for m in await app.deliver_mail() if "confirmation code" in m.subject]
    assert sent[-1].to == (email,)
    return re.match(r"\d{8}\b", sent[-1].text)[0]


async def _claim(client, token, code, **values):
    body = {"code": code, "password": PASSWORD} | values
    return await client.post("/user/admin", json=body, token=token)


async def _add(client, token, email, code, password=PASSWORD):
    body = {"email": email, "code": code, "password": password}
    return await client.post("/admin/admins", json=body, token=token)


async def _remove(client, token, email, code):
    user = await User.aget_or_none(email=email)
    body = {"code": code, "password": PASSWORD}
    path = f"/admin/admins/{user.id}/remove"
    return await client.post(path, json=body, token=token)


async def _admins():
    return {u.email for u in await User.all() if admins.is_admin(u)}


@pytest.fixture
async def app(make_app):
    async with make_app(email=True, admin_emails=f"{NAMED}, late@example.com") as a:
        yield a


# --- The first admin: named by the settings, proved by a code ----------------


async def test_a_code_emailed_to_the_named_address_makes_the_admin(app):
    client = app.client
    ann, token = await _account(client, "ann")
    profile = (await client.get("/user", token=token)).body
    # Being named is not enough.
    assert (profile["admin"], profile["may_become_admin"]) == (False, True)
    assert (await client.get("/admin/admins", token=token)).status == 403

    code = await _code(app, token, ann)
    assert (await _claim(client, token, code)).status == 200
    profile = (await client.get("/user", token=token)).body
    assert (profile["admin"], profile["may_become_admin"]) == (True, False)
    # Nor is that, until the second step is on.
    assert profile["two_factor"] is False
    assert (await client.get("/admin/admins", token=token)).status == 403
    await turn_on_two_factor(ann)
    assert (await client.get("/admin/admins", token=token)).status == 200
    assert await AdminCode.all().acount() == 0
    events = await AuditEvent.filter(action="account.admin_granted")
    assert [(e.user_email, e.details) for e in events] == [(ann, {"email": ann})]


async def test_nobody_else_can_ask_for_a_code(app):
    client = app.client
    _, first = await _account(client, "first")
    for path, body in (
        ("/user/admin/code", {}),
        ("/user/admin", {"code": "00000000", "password": PASSWORD}),
    ):
        assert (await client.post(path, json=body, token=first)).status == 403
        assert (await client.post(path, json=body)).status == 401
    assert await _admins() == set()


async def test_a_code_works_for_its_account_only(app):
    client = app.client
    ann, ann_token = await _account(client, "ann")
    _, late_token = await _account(client, "late")
    code = await _code(app, ann_token, ann)
    await _code(app, late_token, "late@example.com")
    assert (await _claim(client, late_token, code)).status == 400
    assert await _admins() == set()


async def test_a_code_needs_the_password_too(app):
    # A stolen session, and the mailbox: still not enough.
    client = app.client
    ann, token = await _account(client, "ann")
    code = await _code(app, token, ann)
    password_rate_limiter.reset(ann)
    for password in ("Wrong1234", None):
        assert (await _claim(client, token, code, password=password)).status == 400
    password_rate_limiter.reset(ann)
    assert await _admins() == set()


async def test_guessing_kills_the_code(app):
    client = app.client
    ann, token = await _account(client, "ann")
    code = await _code(app, token, ann)
    wrong = f"{(int(code) + 1) % 10**8:08d}"
    # At the same time, too: every attempt counts.
    tries = await asyncio.gather(*[_claim(client, token, wrong) for _ in range(5)])
    assert {r.status for r in tries} == {400}
    assert (await _claim(client, token, code)).status == 400
    assert await _admins() == set()


async def test_a_code_expires_and_a_new_one_replaces_it(app):
    client = app.client
    ann, token = await _account(client, "ann")
    old = await _code(app, token, ann)
    new = await _code(app, token, ann)
    if old != new:
        assert (await _claim(client, token, old)).status == 400
    past = datetime.now(UTC) - timedelta(seconds=1)
    await AdminCode.filter(user_id__isnull=False).aupdate({"expires_at": past})
    assert (await _claim(client, token, new)).status == 400
    assert await _admins() == set()


async def test_codes_are_limited_and_need_email(app, make_app):
    client = app.client
    _, token = await _account(client, "ann")
    replies = [await client.post("/user/admin/code", token=token) for _ in range(6)]
    assert [r.status for r in replies] == [200] * 5 + [429]
    async with make_app(admin_emails=NAMED) as without:
        user = await User.aget_or_none(email=NAMED)
        admin_routes.code_rate_limiter.reset(str(user.id))
        reply = await without.client.post("/user/admin/code", token=token)
        assert reply.status == 403


async def test_a_single_sign_on_account_uses_the_code_alone(app):
    client = app.client
    ann, token = await _account(client, "ann")
    await User.filter(email=ann).aupdate({"password_hash": None})
    code = await _code(app, token, ann)
    assert (await _claim(client, token, code, password=None)).status == 200


async def test_the_named_address_signs_up_on_a_closed_instance(make_app):
    async with make_app(
        email=True, registration_enabled=False, admin_emails=NAMED
    ) as app:
        client = app.client

        async def waiting():
            body = (await client.get("/auth/registration-status")).body
            return body["open"], body["admin_sign_up"]

        async def register(name):
            body = {"username": name, "password": PASSWORD}
            body["email"] = f"{name}@example.com"
            return await client.post("/auth/register", json=body)

        assert await waiting() == (False, True)
        assert (await register("thief")).status == 403
        reply = await register("ann")
        assert reply.body["verification_required"]
        assert await waiting() == (False, False)
        # Neither signing up nor, later, confirming the address gives the role.
        await User.filter(email=NAMED).aupdate({"email_verified": True})
        assert await _admins() == set()


async def test_logs_have_no_secret_and_nothing_about_the_users(app, caplog):
    caplog.set_level(logging.DEBUG)
    client = app.client
    ann, token = await _account(client, "ann")
    code = await _code(app, token, ann)
    await _claim(client, token, "00000001")
    assert (await _claim(client, token, code)).status == 200
    asset = {"name": "secretsoftware", "version": "9.8.7"}
    await client.post("/assets/", json=asset, token=token)
    await client.post("/auth/login", json={"email": ann, "password": "Wrong1234"})
    # What the application writes, not what the test's own tools do.
    ours = [r for r in caplog.records if r.name.startswith("cvewatcher")]
    text = "\n".join(r.getMessage() for r in ours)
    for private in (code, "00000001", PASSWORD, "Wrong1234", ann, token, asset["name"]):
        assert private not in text


# --- The others: an admin, their password and their app ----------------------


async def test_an_admin_adds_and_removes_others(app):
    client = app.client
    boss, boss_token = await _admin(client, "boss")
    bob, bob_token = await _account(client, "bob")
    assert (await client.get("/admin/admins")).status == 401
    assert (await client.get("/admin/admins", token=bob_token)).status == 403
    assert (await _add(client, bob_token, bob, "00000000")).status == 403

    # Nobody else's account is listed.
    listed = await client.get("/admin/admins", token=boss_token)
    assert [u["email"] for u in listed.body["admins"]] == [boss]

    code = await fresh_code(boss)
    assert (await _add(client, boss_token, bob, code)).status == 200
    assert (await _add(client, boss_token, bob, code)).status == 400  # spent
    assert await _admins() == {boss, bob}
    # At once, in the session bob already has.
    await turn_on_two_factor(bob)
    code = await fresh_code(bob)
    assert (await _remove(client, bob_token, boss, code)).status == 200
    assert (await client.get("/admin/admins", token=boss_token)).status == 403

    notices = [m for m in await app.deliver_mail() if " an instance admin" in m.subject]
    # Told apart: whom it is about, who did it, and by whom.
    assert {(m.to[0], m.subject.removeprefix("[CVE Watcher] ")) for m in notices} == {
        (boss, f"{bob} is now an instance admin"),
        (bob, "You are now an instance admin"),
        (bob, f"{boss} is no longer an instance admin"),
        (boss, "You are no longer an instance admin"),
    }
    assert len(notices) == 4
    by = {m.to[0]: m.text for m in notices if "now an" in m.subject}
    assert "by your choice" in by[boss] and f"made by {boss}" in by[bob]
    events = await AuditEvent.filter(
        action__in=["account.admin_granted", "account.admin_revoked"]
    ).order_by("occurred_at")
    assert [(e.action, e.user_email, e.details) for e in events] == [
        ("account.admin_granted", boss, {"email": bob}),
        ("account.admin_revoked", bob, {"email": boss}),
    ]


async def test_only_an_existing_confirmed_account_is_added(app):
    client = app.client
    boss, token = await _admin(client, "boss")
    pending = "pending@example.com"
    await create_user(username="pending", email=pending, email_verified=False)
    code = await fresh_code(boss)
    unknown = await _add(client, token, "nobody@example.com", code)
    unconfirmed = await _add(client, token, pending, code)
    assert unknown.status == unconfirmed.status == 404
    assert unknown.body == unconfirmed.body
    # Without the password it says nothing about who has an account.
    password_rate_limiter.reset(boss)
    for email in (pending, "nobody@example.com"):
        assert (await _add(client, token, email, code, "Wrong1234")).status == 400
    password_rate_limiter.reset(boss)
    assert await _admins() == {boss}


async def test_one_admin_is_always_left(app):
    client = app.client
    boss, token = await _admin(client, "boss")
    bob, bob_token = await _account(client, "bob")
    code = await fresh_code(boss)
    assert (await _remove(client, token, boss, code)).status == 409
    gone = {"json": {"password": PASSWORD}, "token": token}
    assert (await client.post("/user/delete", **gone)).status == 409

    await make_admin(bob)
    codes = await fresh_code(boss), await fresh_code(bob)
    # Each removes the other at the same time: only one can.
    replies = await asyncio.gather(
        _remove(client, token, bob, codes[0]),
        _remove(client, bob_token, boss, codes[1]),
    )
    assert sorted(r.status for r in replies) == [200, 403]
    assert len(await _admins()) == 1


async def test_the_only_account_can_be_deleted(client):
    _, token = await _admin(client, "boss")
    reply = await client.post("/user/delete", json={"password": PASSWORD}, token=token)
    assert reply.status == 200, reply.body


# --- What an admin is not -----------------------------------------------------


async def test_an_admin_opens_no_team_they_are_not_in(client):
    _, admin = await _admin(client, "boss")
    _, owner = await _account(client, "bob")
    made = await client.post("/teams", json={"name": "Platform"}, token=owner)
    team = made.body["id"]
    reply = await client.get("/assets/", token=admin, headers={"x-team": team})
    assert reply.status == 404
    assert (await client.get(f"/teams/{team}/members", token=admin)).status == 404


async def test_removing_who_is_not_an_admin_is_not_found(app):
    boss, token = await _admin(app.client, "boss")
    for user_id in (uuid4(), (await create_user(username="x", email="x@x.it")).id):
        code = await fresh_code(boss)
        body = {"code": code, "password": PASSWORD}
        path = f"/admin/admins/{user_id}/remove"
        reply = await app.client.post(path, json=body, token=token)
        assert reply.status == 404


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
