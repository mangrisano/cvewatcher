"""Two-step sign-in: the authenticator app, recovery codes, what it protects."""

import asyncio
import base64
import logging
import re
from datetime import UTC, datetime, timedelta

import pytest
from tests.helpers import app_code, fresh_code, make_admin, turn_on_two_factor
from tests.test_audit import PASSWORD, _sign_in
from tests.test_instance_admins import _account

from cvewatcher.api.confirm import password_rate_limiter
from cvewatcher.apps.accounts.models import RecoveryCode, TwoFactor, User
from cvewatcher.apps.audit.models import AuditEvent
from cvewatcher.security import sign_short_lived
from cvewatcher.services import twofactor


async def _login(client, email, code=None, password=PASSWORD):
    body = {"email": email, "password": password}
    if code is not None:
        body["second_factor"] = code
    return await client.post("/auth/login", json=body)


async def _begin(client, token, **values):
    body = {"password": PASSWORD} | values
    return await client.post("/user/two-factor", json=body, token=token)


async def _confirm(client, token, code):
    path = "/user/two-factor/confirm"
    return await client.post(path, json={"code": code}, token=token)


async def _prove(client, token, action, code, password=PASSWORD):
    body = {"password": password, "code": code}
    return await client.post(f"/user/two-factor/{action}", json=body, token=token)


async def _status(client, token):
    return (await client.get("/user/two-factor", token=token)).body


@pytest.fixture
async def ann(client):
    """Somebody with an app: address, session, secret."""
    email, token = await _sign_in(client, "ann")
    return email, token, await turn_on_two_factor(email)


# --- Turning it on -------------------------------------------------------------


async def test_it_is_set_up_with_the_password_and_a_code_of_the_app(client):
    email, token = await _sign_in(client, "ann")
    _, elsewhere = await _sign_in(client, "ann")
    assert (await client.get("/user", token=token)).body["two_factor"] is False
    assert (await _begin(client, token, password="Wrong1234")).status == 400
    password_rate_limiter.reset(email)

    setup = (await _begin(client, token)).body
    assert setup["qr"].startswith("data:image/svg+xml")
    secret = base64.b32decode(setup["secret"])
    assert (await _confirm(client, token, "000000")).status == 400
    # Not on yet: a setup left halfway locks nobody out.
    assert (await _login(client, email)).status == 200

    done = await _confirm(client, token, app_code(secret))
    assert done.status == 200, done.body
    assert len(set(done.body["recovery_codes"])) == twofactor.RECOVERY_CODES
    # The other sessions, opened with the password alone, are over.
    assert (await client.get("/user", token=elsewhere)).status == 401
    token = done.body["access_token"]
    assert await _status(client, token) == {"enabled": True, "recovery_codes_left": 10}
    assert (await client.get("/user", token=token)).body["two_factor"] is True
    # The code that confirmed is spent.
    assert (await _login(client, email, app_code(secret))).status == 401


async def test_nothing_is_stored_readable(client):
    email, token = await _sign_in(client, "ann")
    setup = (await _begin(client, token)).body
    raw = base64.b32decode(setup["secret"])
    codes = (await _confirm(client, token, app_code(raw))).body["recovery_codes"]
    row = (await TwoFactor.all())[0]
    stored = repr(row) + repr(list(await RecoveryCode.all()))
    for secret in (setup["secret"], raw.hex(), *codes):
        assert secret not in stored
    # A secret copied to somebody else's row does not open there.
    other, _ = await _sign_in(client, "bob")
    await turn_on_two_factor(other)
    bob = await User.aget_or_none(email=other)
    await TwoFactor.filter(user_id=bob.id).aupdate({"secret": row.secret})
    assert (await _login(client, other, app_code(raw))).status == 401


async def test_a_setup_expires(client):
    _, token = await _sign_in(client, "ann")
    secret = base64.b32decode((await _begin(client, token)).body["secret"])
    past = datetime.now(UTC) - timedelta(seconds=1)
    await TwoFactor.filter(last_step=0).aupdate({"pending_until": past})
    assert (await _confirm(client, token, app_code(secret))).status == 400


async def _sso_sign_in(client, email, code=None):
    user = await User.aget_or_none(email=email)
    claims = {"sub": email, "ver": user.session_version}
    link = sign_short_lived(claims, "oidc_handoff", 60)
    body = {"code": link, "second_factor": code}
    return await client.post("/auth/oidc/exchange", json=body)


async def test_an_account_without_a_password_sets_it_up_right_after_signing_in(client):
    email, _ = await _sign_in(client, "ann")
    await User.filter(email=email).aupdate({"password_hash": None})
    session = (await _sso_sign_in(client, email)).body
    refresh = {"refresh_token": session["refresh_token"]}
    old = (await client.post("/auth/refresh", json=refresh)).body["access_token"]
    # A session of a while ago, maybe stolen, cannot lock its owner out.
    assert (await _begin(client, old, password=None)).status == 403
    setup = await _begin(client, session["access_token"], password=None)
    secret = base64.b32decode(setup.body["secret"])
    done = await _confirm(client, session["access_token"], app_code(secret))
    token = done.body["access_token"]
    assert (await _sso_sign_in(client, email)).status == 428
    # From then on the app is what proves it is them.
    assert (await _begin(client, token, password=None)).status == 400
    code = done.body["recovery_codes"][0]
    assert (await _prove(client, token, "disable", code, None)).status == 200


# --- Signing in ------------------------------------------------------------------


async def test_the_password_alone_is_not_enough(client, ann):
    email, _, secret = ann
    asked = await _login(client, email)
    assert asked.status == 428
    assert "access_token" not in asked.body
    # With the wrong password nothing tells that there is a second step.
    assert (await _login(client, email, password="Wrong1234")).status == 401
    assert (await _login(client, email, "000000")).status == 401
    assert (await _login(client, email, app_code(secret))).status == 200
    events = await AuditEvent.filter(user_email=email).order_by("occurred_at")
    details = [e.details for e in events if (e.details or {}).get("second_factor")]
    assert [d["second_factor"] for d in details] == ["wrong", "app"]


async def test_a_code_works_once_even_at_the_same_time(client, ann):
    email, _, secret = ann
    code = app_code(secret)
    replies = await asyncio.gather(*[_login(client, email, code) for _ in range(3)])
    assert sorted(r.status for r in replies) == [200, 401, 401]
    # Nor does an older one, still within its time.
    assert (await _login(client, email, app_code(secret, -1))).status == 401
    assert (await _login(client, email, app_code(secret, 1))).status == 200


async def test_a_recovery_code_works_once(client, ann):
    email, token, _ = ann
    code = await fresh_code(email)
    assert (await _login(client, email, code.upper().replace("-", " "))).status == 200
    assert (await _login(client, email, code)).status == 401
    assert (await _status(client, token))["recovery_codes_left"] == 9


async def test_guessing_is_stopped(client, ann):
    email, _, secret = ann
    tries = await asyncio.gather(*[_login(client, email, "000000") for _ in range(8)])
    assert sorted(r.status for r in tries) == [401] * 5 + [429] * 3
    # Not even the right one, until the window ends.
    assert (await _login(client, email, app_code(secret))).status == 429
    past = datetime.now(UTC) - twofactor.ATTEMPTS_WINDOW - timedelta(seconds=1)
    await TwoFactor.filter(attempts=5).aupdate({"attempts_since": past})
    assert (await _login(client, email, app_code(secret))).status == 200


async def test_the_mailbox_does_not_replace_the_app(make_app):
    async with make_app(email=True, public_url="https://cvw.example.com") as app:
        client = app.client
        email, _ = await _account(client, "ann")
        secret = await turn_on_two_factor(email)
        await client.post("/auth/forgot-password", json={"email": email})
        text = "".join(m.text for m in await app.deliver_mail())
        token = re.search(r"#reset=([\w-]+)", text)[1]
        body = {"token": token, "new_password": "Another123"}
        assert (await client.post("/auth/reset-password", json=body)).status == 200
        assert (await _login(client, email, password="Another123")).status == 428
        code = app_code(secret)
        assert (await _login(client, email, code, "Another123")).status == 200


async def test_single_sign_on_asks_for_it_too(client, ann):
    email, _, secret = ann
    user = await User.aget_or_none(email=email)
    link = sign_short_lived(
        {"sub": email, "ver": user.session_version}, "oidc_handoff", 60
    )

    async def exchange(code=None):
        body = {"code": link, "second_factor": code}
        return await client.post("/auth/oidc/exchange", json=body)

    assert (await exchange()).status == 428
    assert (await exchange("000000")).status == 401
    assert (await exchange(app_code(secret))).status == 200
    assert (await exchange(await fresh_code(email))).status == 400


# --- Changing it -------------------------------------------------------------------


async def test_changing_the_phone_takes_a_code_of_the_old_one(client, ann):
    email, token, old = ann
    assert (await _begin(client, token)).status == 400
    reply = await _begin(client, token, code=app_code(old))
    new = base64.b32decode(reply.body["secret"])
    # Until confirmed, the old one is the one in use.
    assert (await _login(client, email, app_code(old, 1))).status == 200
    assert (await _confirm(client, token, app_code(new))).status == 200
    assert (await _login(client, email, app_code(old, 1))).status == 401
    assert (await _login(client, email, app_code(new, 1))).status == 200


async def test_new_recovery_codes_replace_the_old(client, ann):
    email, token, secret = ann
    old = await fresh_code(email)
    assert (await _prove(client, token, "recovery-codes", "000000")).status == 400
    reply = await _prove(client, token, "recovery-codes", app_code(secret))
    assert (await _login(client, email, old)).status == 401
    assert (await _login(client, email, reply.body["recovery_codes"][0])).status == 200


async def test_turning_it_off_takes_both(client, ann):
    email, token, secret = ann
    code = app_code(secret)
    assert (await _prove(client, token, "disable", code, "Wrong1234")).status == 400
    assert (await _prove(client, token, "disable", "000000")).status == 400
    password_rate_limiter.reset(email)
    assert (await _prove(client, token, "disable", code)).status == 200
    assert (await _login(client, email)).status == 200
    assert await RecoveryCode.all().acount() == 0


async def test_an_admin_cannot_turn_it_off(client):
    email, token = await _sign_in(client, "boss")
    await make_admin(email)
    code = await fresh_code(email)
    assert (await _prove(client, token, "disable", code)).status == 409
    assert (await _status(client, token))["enabled"] is True


async def test_each_change_is_emailed_and_recorded(make_app):
    async with make_app(email=True) as app:
        client = app.client
        email, token = await _account(client, "ann")
        secret = base64.b32decode((await _begin(client, token)).body["secret"])
        done = (await _confirm(client, token, app_code(secret))).body
        code = done["recovery_codes"][0]
        await _prove(client, done["access_token"], "disable", code)
        subjects = [m.subject for m in await app.deliver_mail()]
        for state in ("on", "off"):
            assert f"[CVE Watcher] Two-step sign-in is {state}" in subjects
        actions = {e.action for e in await AuditEvent.filter(user_email=email)}
        assert {"auth.two_factor_enabled", "auth.two_factor_disabled"} <= actions


async def test_logs_have_no_secret(client, caplog):
    caplog.set_level(logging.DEBUG)
    email, token = await _sign_in(client, "ann")
    setup = (await _begin(client, token)).body
    code = app_code(base64.b32decode(setup["secret"]))
    codes = (await _confirm(client, token, code)).body["recovery_codes"]
    await _login(client, email, "123123")
    await _login(client, email, codes[0])
    ours = [r for r in caplog.records if r.name.startswith("cvewatcher")]
    text = "\n".join(r.getMessage() for r in ours)
    for private in (setup["secret"], code, "123123", *codes, email):
        assert private not in text
