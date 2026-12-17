"""Token revocation list (denylist) with a pluggable backend.

Logout adds a token's ``jti`` here so it can no longer be used, even though
JWTs are otherwise stateless.

Backends:
- **Redis** when ``REDIS_URL`` is set, through Hinoki's ``RedisCache``: keys
  carry a TTL equal to the token lifetime, so expired entries clean themselves
  up and state is shared across workers/instances. If Redis is unreachable the check fails closed
  (:class:`BlocklistUnavailableError`, served as 503) instead of silently
  falling back to a per-process view that would accept revoked tokens.
- **Database** otherwise: rows store the token expiry; expired rows are pruned
  on every revocation (or explicitly with :func:`purge_expired_tokens`).
"""

import asyncio
import logging
from datetime import UTC, datetime

from hinoki import db
from hinoki.cache import CacheError, RedisCache
from hinoki.db import numbered_placeholders
from hinoki.orm import current_database

from cvewatcher.apps.accounts.models import RevokedToken
from cvewatcher.config import get_settings

logger = logging.getLogger(__name__)

# One client per event loop: a RedisCache pool belongs to the loop that first
# used it (a worker has one; each test has its own).
_redis: tuple[asyncio.AbstractEventLoop, str, RedisCache] | None = None


class BlocklistUnavailableError(Exception):
    """The configured revocation backend cannot be reached."""


def _get_redis() -> RedisCache | None:
    global _redis
    secret = get_settings().redis_url
    if not secret:
        return None
    url = secret.reveal()
    loop = asyncio.get_running_loop()
    if _redis is None or _redis[0] is not loop or _redis[1] != url:
        # Connects lazily and reconnects on its own after an outage.
        _redis = (loop, url, RedisCache(url))
        logger.info("Token blocklist using Redis backend")
    return _redis[2]


async def _redis_call(operation, *args, **kwargs):
    try:
        return await operation(*args, **kwargs)
    except CacheError as e:
        logger.error("Redis blocklist unavailable: %s", e)
        raise BlocklistUnavailableError("Token revocation backend unavailable") from e


def _redis_key(jti: str) -> str:
    return f"blocklist:{jti}"


async def revoke_token(jti: str | None, expires_at: datetime) -> None:
    if not jti:
        return

    client = _get_redis()
    if client is not None:
        ttl = int((expires_at - datetime.now(UTC)).total_seconds())
        await _redis_call(client.aset, _redis_key(jti), "1", ttl=max(ttl, 1))
        return

    async with db.atomic():
        await RevokedToken.filter(expires_at__lt=datetime.now(UTC)).adelete()
    # A concurrent request may revoke the same token first: keep its row.
    # ON CONFLICT is atomic on SQLite and PostgreSQL; check-then-insert is not.
    database = current_database()
    await database.aexecute(
        numbered_placeholders(
            database.dialect,
            "INSERT INTO revoked_tokens (jti, expires_at) VALUES (?, ?) "
            "ON CONFLICT (jti) DO NOTHING",
        ),
        jti,
        expires_at,
    )


async def is_token_revoked(jti: str | None) -> bool:
    if not jti:
        return False

    client = _get_redis()
    if client is not None:
        return bool(await _redis_call(client.aexists, _redis_key(jti)))

    return await RevokedToken.filter(jti=jti).aexists()


async def purge_expired_tokens() -> int:
    """Remove expired entries from the database backend.

    No-op for Redis, which expires keys automatically via TTL.
    """
    if _get_redis() is not None:
        return 0
    return await RevokedToken.filter(expires_at__lt=datetime.now(UTC)).adelete()
