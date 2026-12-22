"""Deleting your own account, with everything that belongs to it."""

from tests.helpers import new_asset

from cvewatcher.api import user as user_routes
from cvewatcher.apps.accounts.models import NotificationPreference, User
from cvewatcher.apps.inventory.models import Asset, AssetCve, Cve

PASSWORD = "Password123"


async def _register_and_login(client, username):
    email = f"{username}@example.com"
    await client.post(
        "/auth/register",
        json={"username": username, "email": email, "password": PASSWORD},
    )
    # With email on, sign-ups wait for confirmation; no-op otherwise.
    await User.aupdate_where({"email": email}, {"email_verified": True})
    reply = await client.post(
        "/auth/login", json={"email": email, "password": PASSWORD}
    )
    assert reply.status == 200, reply.body
    return email, reply.body["access_token"]


async def _delete(client, token, password=PASSWORD):
    # 3.0: DELETE /user became POST /user/delete (Hinoki reads no DELETE body).
    return await client.post("/user/delete", json={"password": password}, token=token)


async def test_deleting_the_account_removes_its_data_and_sessions(make_app):
    async with make_app() as a:
        client = a.client
        # The first account of all is an instance admin: not the one tested.
        await _register_and_login(client, "first")
        email, token = await _register_and_login(client, "delme")
        other_email, other_token = await _register_and_login(client, "keepme")
        cve_id = "CVE-DEL-0001"
        mine = await new_asset(name="nginx", version="1.0", user_email=email)
        theirs = await new_asset(name="nginx", version="1.0", user_email=other_email)
        await Cve.acreate(id=cve_id, severity="HIGH")
        await AssetCve.acreate(asset_id=mine.id, cve_id=cve_id, status="open")
        await AssetCve.acreate(asset_id=theirs.id, cve_id=cve_id, status="open")
        user = await User.aget_or_none(email=email)
        assert user is not None
        await NotificationPreference.acreate(user_id=user.id)

        assert (await _delete(client, token)).status == 200

        assert await User.filter(email=email).acount() == 0
        assert await Asset.filter(user_email=email).acount() == 0
        assert await AssetCve.filter(asset_id=mine.id).acount() == 0
        assert await NotificationPreference.aget_or_none(user_id=user.id) is None
        # Other people's data and the shared CVE catalogue stay.
        assert await AssetCve.filter(asset_id=theirs.id).acount() == 1
        assert await Cve.aget_or_none(id=cve_id) is not None

        assert (await client.get("/user", token=token)).status == 401
        assert (await client.get("/user", token=other_token)).status == 200
        login = await client.post(
            "/auth/login", json={"email": email, "password": PASSWORD}
        )
        assert login.status == 401


async def test_the_password_is_required_to_delete(make_app):
    user_routes._password_rate_limiter.reset("delwrong@example.com")
    async with make_app() as a:
        _, token = await _register_and_login(a.client, "delwrong")
        assert (await _delete(a.client, token, password="Wrong12345")).status == 400
        assert (await a.client.get("/user", token=token)).status == 200
    user_routes._password_rate_limiter.reset("delwrong@example.com")


async def test_the_owner_is_told_by_email(make_app):
    async with make_app(email=True) as a:
        _, token = await _register_and_login(a.client, "delmail")
        before = len(await a.deliver_mail())
        assert (await _delete(a.client, token)).status == 200
        sent = (await a.deliver_mail())[before:]
        assert [m.to for m in sent] == [("delmail@example.com",)]
        assert sent[0].subject == "[CVE Watcher] Your account was deleted"
