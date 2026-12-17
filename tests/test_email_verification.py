"""Sign-up confirmation: new accounts stay inactive until their emailed link is opened."""

import pytest

from cvewatcher.apps.accounts.models import User
from cvewatcher.config import get_settings
from cvewatcher.utils.ratelimit import (
    login_rate_limiter,
    reset_email_rate_limiter,
    reset_ip_rate_limiter,
)

PASSWORD = "Password123"
# What ``client_ip`` reads behind hinoki.testing.ASGIClient (2.x: "testclient").
CLIENT_IP = "unknown"
VERIFY_SUBJECT = "[CVE Watcher] Confirm your email address"
RESET_SUBJECT = "[CVE Watcher] Reset your password"
NAMES = ("vfresend", "nobody-vf", "vfdone", "vfreset", "vfwrong")


def _reset_limiters():
    reset_ip_rate_limiter.reset(CLIENT_IP)
    # Every test runs once per backend: per-address counters must not carry over.
    for name in NAMES:
        reset_email_rate_limiter.reset(f"{name}@example.com")
        login_rate_limiter.reset(f"{name}@example.com:{CLIENT_IP}")


@pytest.fixture
async def email_on(make_app):
    """Email enabled (memory mailer, PUBLIC_URL=https://cvw.example.com)."""
    _reset_limiters()
    async with make_app(email=True, public_url="https://cvw.example.com") as a:
        yield a
    _reset_limiters()


async def _links(app, subject=VERIFY_SUBJECT, fragment="#verify="):
    """The (email, token) pairs of the matching emails sent so far."""
    return [
        (m.to[0], m.text.split(fragment)[1].split()[0])
        for m in await app.deliver_mail()
        if m.subject == subject
    ]


async def _register(client, username, password=PASSWORD):
    return await client.post(
        "/auth/register",
        json={
            "username": username,
            "email": f"{username}@example.com",
            "password": password,
        },
    )


async def _login(client, username, password=PASSWORD):
    return await client.post(
        "/auth/login",
        json={"email": f"{username}@example.com", "password": password},
    )


async def _verify(client, token):
    return await client.post("/auth/verify-email", json={"token": token})


async def test_without_email_new_accounts_are_active_at_once(client):
    response = await _register(client, "vfnomail")
    assert response.body["verification_required"] is False
    assert (await _login(client, "vfnomail")).status == 200


async def test_a_new_account_signs_in_only_after_confirming(email_on):
    client = email_on.client
    response = await _register(client, "vfflow")
    assert response.body["verification_required"] is True
    [(email, token)] = await _links(email_on)
    assert email == "vfflow@example.com"

    assert (await _login(client, "vfflow")).status == 403
    assert (await _verify(client, token)).status == 200
    assert (await _login(client, "vfflow")).status == 200
    # Single use.
    assert (await _verify(client, token)).status == 400


async def test_a_wrong_password_never_reveals_a_pending_account(email_on):
    await _register(email_on.client, "vfwrong")
    assert (await _login(email_on.client, "vfwrong", "Wrong12345")).status == 401


async def test_resending_replaces_the_link_and_stays_generic(email_on):
    client = email_on.client
    await _register(client, "vfresend")
    # Delivered one at a time: the mail queue does not keep the order of two
    # messages queued in the same instant.
    [(_, first)] = await _links(email_on)
    resent = await client.post(
        "/auth/resend-verification", json={"email": "vfresend@example.com"}
    )
    unknown = await client.post(
        "/auth/resend-verification", json={"email": "nobody-vf@example.com"}
    )
    assert resent.status == unknown.status == 200
    assert resent.body == unknown.body
    [second] = {t for _, t in await _links(email_on)} - {first}
    assert (await _verify(client, first)).status == 400
    assert (await _verify(client, second)).status == 200


async def test_confirmed_accounts_get_no_new_link(email_on):
    client = email_on.client
    await _register(client, "vfdone")
    [(_, token)] = await _links(email_on)
    await _verify(client, token)
    await client.post("/auth/resend-verification", json={"email": "vfdone@example.com"})
    assert len(await _links(email_on)) == 1


async def test_a_password_reset_also_confirms_the_address(email_on):
    client = email_on.client
    await _register(client, "vfreset")
    await client.post("/auth/forgot-password", json={"email": "vfreset@example.com"})
    [(_, reset_token)] = await _links(email_on, RESET_SUBJECT, "#reset=")
    await client.post(
        "/auth/reset-password",
        json={"token": reset_token, "new_password": "NewPassword456"},
    )
    assert (await _login(client, "vfreset", "NewPassword456")).status == 200


async def test_pending_accounts_can_sign_in_once_email_is_turned_off(email_on):
    client = email_on.client
    await _register(client, "vfoff")
    assert (await _login(client, "vfoff")).status == 403
    # Nothing could deliver the link any more, so the check steps aside.
    # (Drops the app's settings: the environment has no PUBLIC_URL.)
    get_settings.cache_clear()
    assert (await _login(client, "vfoff")).status == 200


async def test_existing_accounts_count_as_confirmed(make_app):
    async with make_app() as a:
        await _register(a.client, "vfold")
        user = await User.aget_or_none(email="vfold@example.com")
        assert user is not None
        assert user.email_verified is True
