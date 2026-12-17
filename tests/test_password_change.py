"""Changing the password from the app, and signing out the other sessions."""

from cvewatcher.api import user as user_routes
from cvewatcher.apps.accounts.models import User
from cvewatcher.security import user_tokens

PASSWORD = "Password123"
NEW_PASSWORD = "NewPassword456"


async def _register_and_login(client, username):
    email = f"{username}@example.com"
    await client.post(
        "/auth/register",
        json={"username": username, "email": email, "password": PASSWORD},
    )
    reply = await client.post(
        "/auth/login", json={"email": email, "password": PASSWORD}
    )
    assert reply.status == 200, reply.body
    return reply.body


async def _change(client, token, current=PASSWORD, new=NEW_PASSWORD):
    return await client.post(
        "/user/password",
        json={"current_password": current, "new_password": new},
        token=token,
    )


async def test_changing_the_password_signs_out_the_other_sessions(client):
    other = await _register_and_login(client, "pwone")
    this = (
        await client.post(
            "/auth/login", json={"email": "pwone@example.com", "password": PASSWORD}
        )
    ).body

    response = await _change(client, this["access_token"])
    assert response.status == 200
    fresh = response.body

    # Every session issued before the change is gone, this one's old pair too.
    for old in (other, this):
        assert (await client.get("/user", token=old["access_token"])).status == 401
        refreshed = await client.post(
            "/auth/refresh", json={"refresh_token": old["refresh_token"]}
        )
        assert refreshed.status == 401

    # The pair returned by the change keeps the current session signed in.
    assert (await client.get("/user", token=fresh["access_token"])).status == 200
    rotated = await client.post(
        "/auth/refresh", json={"refresh_token": fresh["refresh_token"]}
    )
    assert rotated.status == 200

    login = await client.post(
        "/auth/login", json={"email": "pwone@example.com", "password": PASSWORD}
    )
    assert login.status == 401
    login = await client.post(
        "/auth/login", json={"email": "pwone@example.com", "password": NEW_PASSWORD}
    )
    assert login.status == 200


async def test_a_wrong_current_password_is_rejected_without_signing_out(client):
    user_routes._password_rate_limiter.reset("pwtwo@example.com")
    session = await _register_and_login(client, "pwtwo")
    response = await _change(client, session["access_token"], current="Wrong12345")
    # 400, not 401: the client must not treat it as an expired session.
    assert response.status == 400
    assert (await client.get("/user", token=session["access_token"])).status == 200
    user_routes._password_rate_limiter.reset("pwtwo@example.com")


async def test_guessing_the_current_password_is_rate_limited(client):
    user_routes._password_rate_limiter.reset("pwthree@example.com")
    session = await _register_and_login(client, "pwthree")
    for _ in range(5):
        wrong = await _change(client, session["access_token"], current="Wrong12345")
        assert wrong.status == 400
    response = await _change(client, session["access_token"])
    assert response.status == 429
    assert "retry-after" in response.headers
    user_routes._password_rate_limiter.reset("pwthree@example.com")


async def test_the_new_password_must_follow_the_rules_and_differ(client):
    session = await _register_and_login(client, "pwfour")
    assert (await _change(client, session["access_token"], new="short")).status == 422
    same = await _change(client, session["access_token"], new=PASSWORD)
    assert same.status == 400


async def test_the_owner_is_told_by_email_when_smtp_is_configured(make_app):
    async with make_app(email=True) as a:
        await a.client.post(
            "/auth/register",
            json={
                "username": "pwfive",
                "email": "pwfive@example.com",
                "password": PASSWORD,
            },
        )
        # With email on, sign-ups wait for confirmation; this test is about the notice.
        await User.aupdate_where(
            {"email": "pwfive@example.com"}, {"email_verified": True}
        )
        login = await a.client.post(
            "/auth/login", json={"email": "pwfive@example.com", "password": PASSWORD}
        )
        assert login.status == 200, login.body
        before = len(await a.deliver_mail())
        assert (await _change(a.client, login.body["access_token"])).status == 200
        sent = (await a.deliver_mail())[before:]
        assert [m.to for m in sent] == [("pwfive@example.com",)]
        assert sent[0].subject == "[CVE Watcher] Your password was changed"


async def test_tokens_without_a_session_version_still_work_until_a_change(client):
    # Sessions opened before this release carry no "ver" claim.
    await _register_and_login(client, "pwsix")
    legacy = user_tokens.issue(
        {"sub": "pwsix@example.com", "jti": "legacy-pwsix", "type": "access"},
        ttl=1800,
    )
    assert (await client.get("/user", token=legacy)).status == 200


async def test_tokens_of_a_deleted_account_are_rejected(make_app):
    async with make_app() as a:
        session = await _register_and_login(a.client, "pwseven")
        await User.adelete(email="pwseven@example.com")
        assert (
            await a.client.get("/user", token=session["access_token"])
        ).status == 401
