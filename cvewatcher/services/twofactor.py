"""The second factor of an account: an authenticator app, and recovery codes.

A TOTP code (RFC 6238: SHA-1, 6 digits, 30 seconds) is checked by Hinoki's core.
What decides is in the database, so every process answers alike: the newest time
step accepted, which makes a code work once, and the count of attempts.

Nothing here lets the mailbox stand in for the app: resetting the password leaves
the second factor on.
"""

import base64
import hashlib
import secrets
import time
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from urllib.parse import quote

import segno
from hinoki import core
from hinoki.orm import F

from cvewatcher.apps.accounts.models import RecoveryCode, TwoFactor, User
from cvewatcher.utils.crypto import decrypt, encrypt

STEP_SECONDS = 30
WINDOW = 1  # steps accepted either side of now
SETUP_TTL = timedelta(minutes=15)
MAX_ATTEMPTS = 5
ATTEMPTS_WINDOW = timedelta(minutes=15)
RECOVERY_CODES = 10
_ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789"  # no 0/o, 1/i/l
_ISSUER = "CVE Watcher"


class TooManyAttempts(Exception):
    """No code is looked at until the window ends."""


@dataclass(frozen=True)
class Setup:
    secret: str  # base32, to type by hand
    qr: str  # an image, as a data URI


def _seal(user: User, secret: bytes) -> str:
    # Bound to its user: copied to another row, it does not open.
    return encrypt(f"{user.id}:{secret.hex()}")


def _open(user: User, sealed: str) -> bytes | None:
    owner, _, secret = (decrypt(sealed) or "").partition(":")
    return bytes.fromhex(secret) if owner == str(user.id) else None


def _step() -> int:
    return int(time.time()) // STEP_SECONDS


def _match(user: User, sealed: str, code: str) -> int | None:
    secret = _open(user, sealed)
    if secret is None:
        return None
    return core.totp_match(secret, _step(), WINDOW, code)


def _plain(code: str) -> str:
    return "".join(code.lower().split()).replace("-", "")


def _hash(user: User, code: str) -> str:
    return hashlib.sha256(f"recovery:{user.id}:{code}".encode()).hexdigest()


async def enabled(user: User) -> bool:
    return await TwoFactor.filter(user_id=user.id, secret__isnull=False).aexists()


async def recovery_codes_left(user: User) -> int:
    return await RecoveryCode.filter(user_id=user.id).acount()


async def begin(user: User) -> Setup:
    """A new secret, in use only once :func:`confirm` gets a code made with it.

    In the caller's transaction, who has checked it is the user asking.
    """
    raw = secrets.token_bytes(20)
    values = {
        "pending_secret": _seal(user, raw),
        "pending_until": datetime.now(UTC) + SETUP_TTL,
    }
    if not await TwoFactor.filter(user_id=user.id).aupdate(values):
        await TwoFactor.acreate(user_id=user.id, **values)
    text = base64.b32encode(raw).decode()
    label = quote(f"{_ISSUER}:{user.email}", safe="")
    uri = f"otpauth://totp/{label}?secret={text}&issuer={quote(_ISSUER, safe='')}"
    qr = segno.make(uri, error="m", micro=False)
    return Setup(text, qr.svg_data_uri(scale=5, border=3, light="white"))


async def confirm(user: User, code: str) -> bool:
    """Turn the pending secret on. In the caller's transaction."""
    row = await TwoFactor.aget_or_none(user_id=user.id)
    if row is None or row.pending_secret is None or row.pending_until is None:
        return False
    if row.pending_until < datetime.now(UTC):
        return False
    step = _match(user, row.pending_secret, _plain(code))
    if step is None:
        return False
    await TwoFactor.filter(id=row.id).aupdate(
        {
            "secret": row.pending_secret,
            "pending_secret": None,
            "pending_until": None,
            "last_step": step,
            "attempts": 0,
        }
    )
    return True


async def new_recovery_codes(user: User) -> list[str]:
    """Ten codes that work once each; the ones before stop working."""
    await RecoveryCode.filter(user_id=user.id).adelete()
    codes = [
        "".join(secrets.choice(_ALPHABET) for _ in range(16))
        for _ in range(RECOVERY_CODES)
    ]
    for code in codes:
        await RecoveryCode.acreate(code_hash=_hash(user, code), user_id=user.id)
    return ["-".join(c[i : i + 4] for i in range(0, 16, 4)) for c in codes]


async def disable(user: User) -> None:
    await TwoFactor.filter(user_id=user.id).adelete()
    await RecoveryCode.filter(user_id=user.id).adelete()


async def _count_attempt(row: TwoFactor) -> None:
    now = datetime.now(UTC)
    await TwoFactor.filter(id=row.id, attempts_since__lt=now - ATTEMPTS_WINDOW).aupdate(
        {"attempts": 0, "attempts_since": now}
    )
    # Before looking at the code, so attempts at the same time all count.
    if not await TwoFactor.filter(id=row.id, attempts__lt=MAX_ATTEMPTS).aupdate(
        {"attempts": F("attempts") + 1}
    ):
        raise TooManyAttempts


async def spend(user: User, code: str) -> str | None:
    """How ``code`` proves it is the user ("app" or "recovery"), else None.

    Each code works once. Outside a transaction: an attempt must stay counted
    whatever becomes of the request.
    """
    row = await TwoFactor.aget_or_none(user_id=user.id)
    if row is None or row.secret is None:
        return None
    await _count_attempt(row)
    text = _plain(code)
    method = None
    if (step := _match(user, row.secret, text)) is not None:
        used = await TwoFactor.filter(id=row.id, last_step__lt=step).aupdate(
            {"last_step": step}
        )
        method = "app" if used else None
    elif await RecoveryCode.filter(
        user_id=user.id, code_hash=_hash(user, text)
    ).adelete():
        method = "recovery"
    if method:
        await TwoFactor.filter(id=row.id).aupdate({"attempts": 0})
    return method
