"""Tests for the token blocklist backends and the logout/revocation flow."""

import shutil
import socket
import subprocess
import time
from datetime import UTC, datetime, timedelta

import pytest
from hinoki.cache import CacheUnavailable

from cvewatcher.apps.accounts.models import RevokedToken
from cvewatcher.config import get_settings
from cvewatcher.services import blocklist
from cvewatcher.services.blocklist import (
    is_token_revoked,
    purge_expired_tokens,
    revoke_token,
)

REDIS_SERVER = shutil.which("redis-server") or "/opt/homebrew/bin/redis-server"


class FakeRedis:
    def __init__(self):
        self.store: dict[str, object] = {}
        self.ttls: dict[str, float] = {}

    async def aset(self, key, value, *, ttl):
        self.store[key] = value
        self.ttls[key] = ttl

    async def aexists(self, key):
        return key in self.store


class DownRedis:
    async def aset(self, *args, **kwargs):
        raise CacheUnavailable()

    aexists = aset


async def _register_and_login(client, username: str) -> dict:
    email = f"{username}@example.com"
    await client.post(
        "/auth/register",
        json={"username": username, "email": email, "password": "Password123"},
    )
    login = await client.post(
        "/auth/login", json={"email": email, "password": "Password123"}
    )
    assert login.status == 200, login.body
    return login.body


async def test_db_backend_revoke_and_check(database):
    future = datetime.now(UTC) + timedelta(minutes=30)
    assert await is_token_revoked("jti-db-1") is False
    await revoke_token("jti-db-1", future)
    assert await is_token_revoked("jti-db-1") is True


async def test_db_backend_ignores_empty_jti(database):
    await revoke_token(None, datetime.now(UTC))
    assert await is_token_revoked(None) is False
    assert await RevokedToken.all().acount() == 0


async def test_purge_expired_tokens(database):
    past = datetime.now(UTC) - timedelta(minutes=1)
    await revoke_token("jti-expired", past)
    removed = await purge_expired_tokens()
    assert removed >= 1
    assert await is_token_revoked("jti-expired") is False


async def test_redis_backend_used_when_available(monkeypatch):
    fake = FakeRedis()
    monkeypatch.setattr(blocklist, "_get_redis", lambda: fake)

    expires = datetime.now(UTC) + timedelta(minutes=5)
    assert await is_token_revoked("jti-redis") is False
    await revoke_token("jti-redis", expires)
    assert await is_token_revoked("jti-redis") is True
    assert "blocklist:jti-redis" in fake.store


async def test_logout_revokes_access_token(client):
    token = (await _register_and_login(client, "erin"))["access_token"]

    assert (await client.get("/user", token=token)).status == 200

    assert (await client.post("/auth/logout", token=token)).status == 200

    # The same token must now be rejected.
    assert (await client.get("/user", token=token)).status == 401


async def test_logout_revokes_refresh_token(client):
    login = await _register_and_login(client, "frank")
    access = login["access_token"]
    refresh = login["refresh_token"]

    out = await client.post(
        "/auth/logout", token=access, json={"refresh_token": refresh}
    )
    assert out.status == 200

    # The revoked refresh token can no longer mint new access tokens.
    response = await client.post("/auth/refresh", json={"refresh_token": refresh})
    assert response.status == 401


async def test_redis_outage_fails_closed(monkeypatch):
    monkeypatch.setattr(blocklist, "_get_redis", lambda: DownRedis())
    expires = datetime.now(UTC) + timedelta(minutes=5)

    with pytest.raises(blocklist.BlocklistUnavailableError):
        await is_token_revoked("jti-any")
    with pytest.raises(blocklist.BlocklistUnavailableError):
        await revoke_token("jti-any", expires)


async def test_redis_outage_returns_503_on_protected_endpoints(client, monkeypatch):
    from cvewatcher.security import user_tokens

    # Any token: the blocklist is consulted before the user is looked up.
    monkeypatch.setattr(blocklist, "_get_redis", lambda: DownRedis())
    token = user_tokens.issue({"sub": "r@x.it", "type": "access", "jti": "jti-503"})

    response = await client.get("/user", token=token)
    assert response.status == 503
    assert response.headers["retry-after"] == "30"


async def test_revoking_prunes_expired_rows(database):
    past = datetime.now(UTC) - timedelta(minutes=1)
    future = datetime.now(UTC) + timedelta(minutes=30)
    await RevokedToken.acreate(jti="jti-stale", expires_at=past)

    await revoke_token("jti-live", future)

    assert await is_token_revoked("jti-stale") is False
    assert await is_token_revoked("jti-live") is True
    # Pruned, not just reported as not revoked.
    assert not await RevokedToken.filter(jti="jti-stale").aexists()


async def test_concurrent_revoke_is_not_an_error(database, monkeypatch):
    # 2.x faked an IntegrityError on commit. Here another request inserts the
    # same jti after revoke_token checked for it and before it inserts.
    insert = RevokedToken.acreate

    async def lost_race(**values):
        await insert(**values)  # the other request wins the race
        return await insert(**values)

    monkeypatch.setattr(RevokedToken, "acreate", lost_race)

    future = datetime.now(UTC) + timedelta(minutes=30)
    await revoke_token("jti-race", future)
    monkeypatch.undo()
    assert await is_token_revoked("jti-race") is True


async def test_refresh_rotates_the_refresh_token(client):
    first = (await _register_and_login(client, "gina2"))["refresh_token"]

    rotated = await client.post("/auth/refresh", json={"refresh_token": first})
    assert rotated.status == 200
    second = rotated.body["refresh_token"]
    assert second != first
    profile = await client.get("/user", token=rotated.body["access_token"])
    assert profile.status == 200

    # The used token is single-use; the new one keeps working.
    reused = await client.post("/auth/refresh", json={"refresh_token": first})
    assert reused.status == 401
    again = await client.post("/auth/refresh", json={"refresh_token": second})
    assert again.status == 200


# ---------------------------------------------------------------------------
# Not in 2.x: the Redis backend against a real server (Hinoki's RedisCache).


@pytest.fixture
def redis_url(monkeypatch):
    if not shutil.which(REDIS_SERVER):
        pytest.skip("redis-server is not installed")
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    server = subprocess.Popen(
        [
            REDIS_SERVER,
            "--port",
            str(port),
            "--bind",
            "127.0.0.1",
            "--save",
            "",
            "--appendonly",
            "no",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        deadline = time.monotonic() + 10
        while True:
            try:
                socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
                break
            except OSError:
                if time.monotonic() > deadline:
                    raise
                time.sleep(0.05)
        url = f"redis://127.0.0.1:{port}/0"
        monkeypatch.setenv("CVEWATCHER_REDIS_URL", url)
        get_settings.cache_clear()
        yield url
    finally:
        server.terminate()
        server.wait(timeout=10)


async def test_redis_backend_against_a_real_server(redis_url):
    future = datetime.now(UTC) + timedelta(minutes=5)
    assert await is_token_revoked("jti-live-redis") is False
    await revoke_token("jti-live-redis", future)
    assert await is_token_revoked("jti-live-redis") is True
    assert await is_token_revoked("jti-other") is False
    # Redis expires keys itself: nothing to purge.
    assert await purge_expired_tokens() == 0
