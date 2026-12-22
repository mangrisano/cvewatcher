"""Every account has a personal team that owns its assets."""

from tests.helpers import new_asset
from tests.test_audit import PASSWORD, _sign_in

from cvewatcher.apps.accounts.models import Membership, Team, User
from cvewatcher.apps.inventory.models import Asset


async def test_signing_up_creates_the_personal_team(client):
    email, _ = await _sign_in(client, "newcomer")
    user = await User.aget_or_none(email=email)
    (team,) = await Team.all()
    (member,) = await Membership.all()
    assert (team.id, team.personal) == (user.id, True)
    assert (member.team_id, member.user_id, member.role) == (team.id, user.id, "owner")


async def test_the_team_decides_who_sees_an_asset_not_the_email(client):
    ann, ann_token = await _sign_in(client, "ann")
    _, bob_token = await _sign_in(client, "bob")
    asset = await new_asset(name="app", user_email=ann)
    # Who added it is only a note: it opens nothing.
    await Asset.filter(id=asset.id).aupdate({"user_email": "bob@example.com"})
    path = f"/assets/{asset.id}"
    assert (await client.get(path, token=ann_token)).status == 200
    assert (await client.get(path, token=bob_token)).status == 404
    assert (await client.get("/assets/", token=bob_token)).body == []


async def test_deleting_the_account_deletes_its_team_and_assets_only(client):
    # The first account of all is an instance admin: not the ones tested.
    await _sign_in(client, "first")
    ann, token = await _sign_in(client, "ann")
    bob, _ = await _sign_in(client, "bob")
    await new_asset(name="gone", user_email=ann)
    await new_asset(name="kept", user_email=bob)
    reply = await client.post("/user/delete", json={"password": PASSWORD}, token=token)
    assert reply.status == 200, reply.body
    assert [a.name for a in await Asset.all()] == ["kept"]
    assert await Team.all().acount() == await Membership.all().acount() == 2
