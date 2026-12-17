"""Unit tests for the JWT/password helpers (cvewatcher.security)."""

import hashlib
import os
import secrets
import subprocess
import sys
import time

import pytest
from hinoki.crypto import Unauthorized

from cvewatcher.api import auth as auth_routes
from cvewatcher.apps.accounts.models import User
from cvewatcher.security import (
    UserTokens,
    hash_password,
    issue_tokens,
    password_needs_rehash,
    user_tokens,
    verified_claims,
    verify_password,
)


def _legacy_hash(password: str) -> str:
    salt = secrets.token_bytes(32)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 100_000)
    return f"{salt.hex()}:{digest.hex()}"


def _tokens(email: str = "user@example.com") -> dict:
    return issue_tokens(User(username="u", email=email, session_version=0))


async def test_password_hash_roundtrip():
    # Design change: Argon2id replaced PBKDF2-SHA256 (600k rounds) of 2.x.
    hashed = await hash_password("Sup3rSecret!")
    assert hashed.startswith("$argon2id$")
    assert await verify_password("Sup3rSecret!", hashed)
    assert not await verify_password("wrong", hashed)
    assert not password_needs_rehash(hashed)


async def test_legacy_password_hashes_still_verify_and_need_rehash():
    legacy = _legacy_hash("Sup3rSecret!")
    assert await verify_password("Sup3rSecret!", legacy)
    assert not await verify_password("wrong", legacy)
    assert password_needs_rehash(legacy)
    assert not await verify_password("x", "garbage")


async def test_login_upgrades_a_legacy_password_hash(make_app):
    async with make_app() as app:
        await User.acreate(
            username="legacyhash",
            email="legacyhash@example.com",
            password_hash=_legacy_hash("Password123"),
        )
        response = await app.client.post(
            "/auth/login",
            json={"email": "legacyhash@example.com", "password": "Password123"},
        )
        assert response.status == 200, response.body
        stored = await User.aget_or_none(username="legacyhash")
        # 2.x rehashed to pbkdf2_sha256$600000$...; the port to Argon2id.
        assert stored.password_hash.startswith("$argon2id$")
        assert await verify_password("Password123", str(stored.password_hash))


async def test_login_with_unknown_email_still_hashes_the_password(client, monkeypatch):
    calls = []

    async def spend(password):
        calls.append(password)

    monkeypatch.setattr(auth_routes, "spend_password_check", spend)
    response = await client.post(
        "/auth/login", json={"email": "nobody-here@example.com", "password": "abc"}
    )
    assert response.status == 401
    assert calls == ["abc"]


async def test_access_token_roundtrip():
    token = _tokens()["access_token"]
    claims = await verified_claims(token)
    assert claims["sub"] == "user@example.com"
    assert claims["type"] == "access"


async def test_expired_token_is_rejected():
    class Past(UserTokens):
        def now(self) -> int:
            return int(time.time()) - 3600

    token = Past().issue(
        {"sub": "user@example.com", "type": "access", "jti": "x"}, ttl=60
    )
    # The bearer layer answers 401 for a token resolve_token refuses.
    assert await user_tokens.resolve_token(token) is None
    assert await verified_claims(token) is None


async def test_tampered_token_is_rejected():
    token = _tokens()["access_token"]
    assert await user_tokens.resolve_token(token + "tampered") is None
    assert await verified_claims(token + "tampered") is None


async def test_refresh_token_rejects_access_token(client):
    # 2.x: verify_refresh_token(access) raised 401; the port checks the type in
    # the /auth/refresh action.
    access = _tokens()["access_token"]
    response = await client.post("/auth/refresh", json={"refresh_token": access})
    assert response.status == 401


async def test_refresh_token_roundtrip():
    token = _tokens()["refresh_token"]
    claims = await verified_claims(token)
    assert claims["type"] == "refresh"


async def test_access_token_rejects_refresh_token():
    refresh = _tokens()["refresh_token"]
    with pytest.raises(Unauthorized) as exc:
        await user_tokens.resolve_token(refresh)
    assert exc.value.status == 401


async def test_refresh_token_cannot_call_the_api(client):
    refresh = _tokens()["refresh_token"]
    response = await client.get("/assets/", token=refresh)
    assert response.status == 401


async def test_login_treats_a_policy_breaking_password_as_wrong(client):
    await client.post(
        "/auth/register",
        json={
            "username": "shortpw",
            "email": "shortpw@example.com",
            "password": "Password123",
        },
    )
    response = await client.post(
        "/auth/login", json={"email": "shortpw@example.com", "password": "abcd"}
    )
    assert response.status == 401
    assert response.body == {"detail": "Invalid credentials"}


def test_short_jwt_secret_is_rejected_at_startup():
    env = {**os.environ, "CVEWATCHER_JWT_SECRET_KEY": "too-short"}
    result = subprocess.run(
        [sys.executable, "-c", "import cvewatcher.main"],
        env=env,
        capture_output=True,
        text=True,
    )
    assert result.returncode != 0
    assert "at least 32 bytes" in result.stderr
