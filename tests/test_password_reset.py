"""Forgot password: reset links sent by email."""

import hashlib
from datetime import UTC, datetime, timedelta

import pytest

from cvewatcher.apps.accounts.models import PasswordResetToken, User
from cvewatcher.config import get_settings
from cvewatcher.utils.ratelimit import reset_email_rate_limiter, reset_ip_rate_limiter

PASSWORD = "Password123"
NEW_PASSWORD = "NewPassword456"
# What ``client_ip`` reads behind hinoki.testing.ASGIClient (2.x: "testclient").
CLIENT_IP = "unknown"
RESET_SUBJECT = "[CVE Watcher] Reset your password"
EMAILS = [
    f"{name}@example.com"
    for name in (
        "rsknown",
        "nobody-here",
        "rsflow",
        "rstwice",
        "rsexpired",
        "rshash",
        "rsweak",
        "rsflood",
        "rslink",
    )
]


def _reset_limiters():
    reset_ip_rate_limiter.reset(CLIENT_IP)
    # Every test runs once per backend: the per-address counters must not carry over.
    for email in EMAILS:
        reset_email_rate_limiter.reset(email)


@pytest.fixture
async def reset_on(make_app):
    """Reset enabled (memory mailer, PUBLIC_URL with a trailing slash as in 2.x)."""
    _reset_limiters()
    async with make_app(email=True, public_url="https://cvw.example.com/") as a:
        yield a
    _reset_limiters()


async def _reset_links(app):
    """The (email, token) pairs of the reset emails sent so far."""
    return [
        (m.to[0], m.text.split("#reset=")[1].split()[0])
        for m in await app.deliver_mail()
        if m.subject == RESET_SUBJECT
    ]


async def _register_and_login(client, username):
    email = f"{username}@example.com"
    await client.post(
        "/auth/register",
        json={"username": username, "email": email, "password": PASSWORD},
    )
    # With email on, sign-ups wait for confirmation; these tests are about resets.
    await User.aupdate_where({"email": email}, {"email_verified": True})
    reply = await client.post(
        "/auth/login", json={"email": email, "password": PASSWORD}
    )
    return reply.body


async def _forgot(client, email):
    return await client.post("/auth/forgot-password", json={"email": email})


async def _reset(client, token, password=NEW_PASSWORD):
    return await client.post(
        "/auth/reset-password", json={"token": token, "new_password": password}
    )


async def test_status_says_whether_reset_is_available(reset_on):
    client = reset_on.client
    assert (await client.get("/auth/registration-status")).body[
        "password_reset"
    ] is True
    # Drops the app's settings: the environment has no PUBLIC_URL.
    get_settings.cache_clear()
    assert (await client.get("/auth/registration-status")).body[
        "password_reset"
    ] is False


async def test_forgot_password_is_unavailable_without_public_url(make_app):
    async with make_app(email=True, public_url=None) as a:
        assert (await _forgot(a.client, "anyone@example.com")).status == 503


async def test_an_unknown_email_gets_the_same_answer_and_no_email(reset_on):
    client = reset_on.client
    await _register_and_login(client, "rsknown")
    known = await _forgot(client, "rsknown@example.com")
    unknown = await _forgot(client, "nobody-here@example.com")
    assert known.status == unknown.status == 200
    assert known.body == unknown.body
    assert [email for email, _ in await _reset_links(reset_on)] == [
        "rsknown@example.com"
    ]


async def test_a_reset_link_sets_the_password_and_signs_out_everywhere(reset_on):
    client = reset_on.client
    session = await _register_and_login(client, "rsflow")
    assert (await _forgot(client, "RSFlow@example.com")).status == 200
    [(email, token)] = await _reset_links(reset_on)
    assert email == "rsflow@example.com"

    assert (await _reset(client, token)).status == 200
    assert (await client.get("/user", token=session["access_token"])).status == 401
    login = await client.post(
        "/auth/login", json={"email": "rsflow@example.com", "password": NEW_PASSWORD}
    )
    assert login.status == 200
    # Single use.
    assert (await _reset(client, token, "Another789X")).status == 400


async def test_a_new_request_voids_the_older_link(reset_on):
    client = reset_on.client
    await _register_and_login(client, "rstwice")
    # Delivered one at a time: the mail queue does not keep the order of two
    # messages queued in the same instant.
    await _forgot(client, "rstwice@example.com")
    [(_, first)] = await _reset_links(reset_on)
    await _forgot(client, "rstwice@example.com")
    [second] = {t for _, t in await _reset_links(reset_on)} - {first}
    assert (await _reset(client, first)).status == 400
    assert (await _reset(client, second)).status == 200


async def test_an_expired_link_is_rejected(reset_on):
    client = reset_on.client
    await _register_and_login(client, "rsexpired")
    await _forgot(client, "rsexpired@example.com")
    [(_, token)] = await _reset_links(reset_on)
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    assert await PasswordResetToken.aget_or_none(token_hash=token_hash) is not None
    await PasswordResetToken.aupdate_where(
        {"token_hash": token_hash},
        {"expires_at": datetime.now(UTC) - timedelta(minutes=1)},
    )
    assert (await _reset(client, token)).status == 400


async def test_only_a_hash_of_the_token_is_stored(reset_on):
    client = reset_on.client
    await _register_and_login(client, "rshash")
    await _forgot(client, "rshash@example.com")
    [(_, token)] = await _reset_links(reset_on)
    hashes = {row.token_hash for row in await PasswordResetToken.filter()}
    assert token not in hashes
    assert hashlib.sha256(token.encode()).hexdigest() in hashes


async def test_a_weak_password_does_not_spend_the_link(reset_on):
    client = reset_on.client
    await _register_and_login(client, "rsweak")
    await _forgot(client, "rsweak@example.com")
    [(_, token)] = await _reset_links(reset_on)
    assert (await _reset(client, token, "weak")).status == 422
    assert (await _reset(client, token)).status == 200


async def test_reset_requests_for_one_address_are_rate_limited(reset_on):
    client = reset_on.client
    for _ in range(3):
        assert (await _forgot(client, "rsflood@example.com")).status == 200
    response = await _forgot(client, "rsflood@example.com")
    assert response.status == 429
    assert "retry-after" in response.headers


async def test_the_emailed_link_uses_public_url_and_a_fragment(reset_on):
    # 2.x called send_reset_email directly; here the link goes through the outbox.
    client = reset_on.client
    await _register_and_login(client, "rslink")
    await _forgot(client, "rslink@example.com")
    [message] = [m for m in await reset_on.deliver_mail() if m.subject == RESET_SUBJECT]
    token = message.text.split("#reset=")[1].split()[0]
    assert f"https://cvw.example.com/dashboard#reset={token}" in message.text
    assert "https://cvw.example.com//" not in message.text
