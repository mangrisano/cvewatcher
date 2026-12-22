"""REQUIRE_TWO_FACTOR: nothing works before two-step sign-in is on; the reset."""

import base64
import re

import pytest
from hinoki.routing import ROUTE_ATTR
from tests.helpers import app_code, fresh_code, make_admin, turn_on_two_factor
from tests.test_audit import PASSWORD, _sign_in
from tests.test_instance_admins import _account

from cvewatcher.apps.accounts.models import User
from cvewatcher.apps.audit.models import AuditEvent
from cvewatcher.routes import groups
from cvewatcher.security import TWO_FACTOR_REQUIRED

# What leads to two-step sign-in, or out of the account.
_OPEN = {
    ("get", "/user"),
    ("get", "/user/two-factor"),
    ("post", "/user/two-factor"),
    ("post", "/user/two-factor/confirm"),
    ("post", "/user/two-factor/recovery-codes"),
    ("post", "/user/two-factor/disable"),
    ("post", "/user/delete"),
    ("post", "/auth/logout"),
}
_ID = "00000000-0000-4000-8000-000000000000"


@pytest.fixture
async def strict(make_app):
    async with make_app(require_two_factor=True) as app:
        yield app.client


async def _private_routes(client):
    """Those that refuse who has not signed in."""
    found = set()
    for group in groups:
        for handler in group.handlers:
            route = getattr(handler, ROUTE_ATTR)
            method, path = route.method.lower(), route.path
            filled = re.sub(r"{\w+}", _ID, path)
            if (await getattr(client, method)(filled)).status == 401:
                found.add((method, path))
    return found


async def test_every_private_route_is_closed_until_it_is_on(strict):
    email, token = await _sign_in(strict, "ann")
    private = await _private_routes(strict)
    assert private >= _OPEN and len(private) > 40
    for method, path in sorted(private - _OPEN):
        filled = re.sub(r"{\w+}", _ID, path)
        reply = await getattr(strict, method)(filled, token=token)
        assert reply.status == 403, (method, path, reply.body)
        assert reply.body["detail"] == TWO_FACTOR_REQUIRED
    await turn_on_two_factor(email)
    assert (await strict.get("/assets/", token=token)).status == 200


async def test_the_way_in(strict):
    _, token = await _sign_in(strict, "ann")
    profile = (await strict.get("/user", token=token)).body
    assert (profile["two_factor"], profile["two_factor_required"]) == (False, True)
    body = {"password": PASSWORD}
    setup = await strict.post("/user/two-factor", json=body, token=token)
    secret = base64.b32decode(setup.body["secret"])
    body = {"code": app_code(secret)}
    done = await strict.post("/user/two-factor/confirm", json=body, token=token)
    token = done.body["access_token"]
    assert (await strict.get("/teams", token=token)).status == 200
    body = {"password": PASSWORD, "code": done.body["recovery_codes"][0]}
    off = await strict.post("/user/two-factor/disable", json=body, token=token)
    assert off.status == 409


async def test_who_does_not_want_it_can_leave(strict):
    email, token = await _sign_in(strict, "ann")
    body = {"password": PASSWORD}
    assert (await strict.post("/user/delete", json=body, token=token)).status == 200
    assert await User.aget_or_none(email=email) is None


async def test_api_tokens_keep_working(make_app):
    async with make_app() as app:
        _, session = await _sign_in(app.client, "ann")
        body = {"name": "ci", "permissions": ["findings:read"], "expires_in_days": 1}
        made = await app.client.post("/user/tokens", json=body, token=session)
        assert made.status in (200, 201), made.body
    async with make_app(require_two_factor=True) as app:
        token = made.body["token"]
        assert (await app.client.get("/assets/", token=token)).status == 200
        assert (await app.client.get("/assets/", token=session)).status == 403


# --- The phone and the recovery codes are lost --------------------------------


async def _reset(client, token, email, code, password=PASSWORD):
    body = {"email": email, "code": code, "password": password}
    return await client.post("/admin/two-factor/reset", json=body, token=token)


async def test_an_admin_resets_who_lost_the_phone(make_app):
    async with make_app(email=True, require_two_factor=True) as app:
        client = app.client
        boss, admin = await _account(client, "boss")
        await make_admin(boss)
        ann, session = await _account(client, "ann")
        await turn_on_two_factor(ann)

        assert (await _reset(client, session, ann, "1")).status == 403
        assert (await _reset(client, admin, ann, "000000")).status == 400
        reply = await _reset(client, admin, ann, await fresh_code(boss))
        assert reply.status == 200
        # Signed out everywhere; the password is asked for, and nothing else opens.
        assert (await client.get("/user", token=session)).status == 401
        login = {"email": ann, "password": PASSWORD}
        again = await client.post("/auth/login", json=login)
        assert again.status == 200
        token = again.body["access_token"]
        assert (await client.get("/assets/", token=token)).status == 403

        [notice] = [m for m in await app.deliver_mail() if "was reset" in m.subject]
        assert notice.to == (ann,)
        [event] = await AuditEvent.filter(action="auth.two_factor_reset")
        assert event.user_email == ann and boss not in str(event.details)

        # The same answer for who has no account.
        unknown = await _reset(client, admin, "x@example.com", await fresh_code(boss))
        assert (unknown.status, unknown.body) == (200, reply.body)


async def test_an_admin_is_not_reset(client):
    boss, admin = await _sign_in(client, "boss")
    bob, _ = await _sign_in(client, "bob")
    for email in (boss, bob):
        await make_admin(email)
    assert (await _reset(client, admin, bob, await fresh_code(boss))).status == 409
    user = await User.aget_or_none(email=bob)
    assert user.session_version == 0
