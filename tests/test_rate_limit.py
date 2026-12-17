"""Tests for login rate limiting and password policy."""

import pytest
from hinoki.errors import ValidationError
from hinoki.schema import Invalid

from cvewatcher.api import auth as auth_routes
from cvewatcher.schemas import UserRegistrationRequest, check_password_strength
from cvewatcher.utils import ratelimit
from cvewatcher.utils.ratelimit import InMemoryRateLimiter, login_rate_limiter

# What ``client_ip`` reads behind hinoki.testing.ASGIClient (2.x: "testclient").
CLIENT_IP = "unknown"


def _registration(password):
    return {"username": "policy", "email": "policy@example.com", "password": password}


# 2.x validate_password_strength returned the password and raised ValueError;
# the port's check_password_strength returns None and raises hinoki's Invalid,
# which the request schemas turn into a ValidationError (422).
def test_password_policy_accepts_strong_password():
    assert check_password_strength("Password123") is None
    validated = UserRegistrationRequest.validate(_registration("Password123"))
    assert validated.password == "Password123"


@pytest.mark.parametrize(
    "password",
    [
        "short",  # too short
        "alllowercase1",  # no uppercase
        "ALLUPPERCASE1",  # no lowercase
        "NoDigitsHere",  # no digit
    ],
)
def test_password_policy_rejects_weak_passwords(password):
    with pytest.raises(Invalid):
        check_password_strength(password)
    with pytest.raises(ValidationError):
        UserRegistrationRequest.validate(_registration(password))


def test_rate_limiter_blocks_after_max_attempts(monkeypatch):
    fake_time = {"now": 1000.0}
    monkeypatch.setattr(ratelimit.time, "monotonic", lambda: fake_time["now"])

    limiter = InMemoryRateLimiter(max_attempts=3, window_seconds=60)
    key = "user@example.com:1.2.3.4"

    for _ in range(3):
        assert limiter.retry_after(key) == 0
        limiter.record_failure(key)

    assert limiter.retry_after(key) > 0


def test_rate_limiter_window_expires(monkeypatch):
    fake_time = {"now": 1000.0}
    monkeypatch.setattr(ratelimit.time, "monotonic", lambda: fake_time["now"])

    limiter = InMemoryRateLimiter(max_attempts=2, window_seconds=60)
    key = "user@example.com:1.2.3.4"

    limiter.record_failure(key)
    limiter.record_failure(key)
    assert limiter.retry_after(key) > 0

    # Advance past the window: old attempts are pruned.
    fake_time["now"] += 61
    assert limiter.retry_after(key) == 0


def test_rate_limiter_reset_clears_attempts():
    limiter = InMemoryRateLimiter(max_attempts=1, window_seconds=60)
    key = "user@example.com:1.2.3.4"
    limiter.record_failure(key)
    assert limiter.retry_after(key) > 0
    limiter.reset(key)
    assert limiter.retry_after(key) == 0


async def test_login_is_rate_limited_after_repeated_failures(client):
    email = "ratelimited@example.com"
    login_rate_limiter.reset(f"{email}:{CLIENT_IP}")
    await client.post(
        "/auth/register",
        json={"username": "ratelimited", "email": email, "password": "Password123"},
    )

    # Exhaust the allowed attempts with wrong passwords.
    last_status = None
    for _ in range(login_rate_limiter.max_attempts + 1):
        last_status = (
            await client.post(
                "/auth/login",
                json={"email": email, "password": "WrongPass123"},
            )
        ).status

    assert last_status == 429

    # Cleanup shared limiter state for other tests.
    login_rate_limiter.reset(f"{email}:{CLIENT_IP}")


def test_rate_limiter_lookups_do_not_grow_memory():
    limiter = InMemoryRateLimiter()
    for i in range(1000):
        limiter.retry_after(f"user{i}@example.com:1.2.3.4")
    assert len(limiter._attempts) == 0


def test_rate_limiter_sweeps_expired_keys(monkeypatch):
    fake_time = {"now": 1000.0}
    monkeypatch.setattr(ratelimit.time, "monotonic", lambda: fake_time["now"])
    monkeypatch.setattr(InMemoryRateLimiter, "SWEEP_EVERY", 10)

    limiter = InMemoryRateLimiter(max_attempts=5, window_seconds=60)
    for i in range(9):
        limiter.record_failure(f"old{i}")
    fake_time["now"] += 61
    limiter.record_failure("fresh")

    assert set(limiter._attempts) == {"fresh"}


async def test_login_is_rate_limited_per_ip_across_accounts(client, monkeypatch):
    limiter = InMemoryRateLimiter(max_attempts=3, window_seconds=60)
    monkeypatch.setattr(auth_routes, "login_ip_rate_limiter", limiter)
    for i in range(4):
        login_rate_limiter.reset(f"spray{i}@example.com:{CLIENT_IP}")

    statuses = [
        (
            await client.post(
                "/auth/login",
                json={"email": f"spray{i}@example.com", "password": "WrongPass123"},
            )
        ).status
        for i in range(4)
    ]

    assert statuses == [401, 401, 401, 429]
    for i in range(4):
        login_rate_limiter.reset(f"spray{i}@example.com:{CLIENT_IP}")
