"""Emailed account links (password reset, sign-up confirmation) and notices.

Messages go through Hinoki's email outbox (``hinoki.mailqueue``): the row is
written in the request's transaction, so a link is mailed only if the token it
carries was committed, and ``hinoki mail worker`` delivers it with retries. In
2.x they were FastAPI background tasks, lost on a restart.
"""

import hashlib
import secrets
from datetime import UTC, datetime, timedelta

from hinoki import mail
from hinoki.mailqueue import EmailQueue

from cvewatcher.apps.accounts.models import (
    EmailVerificationToken,
    PasswordResetToken,
    User,
)
from cvewatcher.config import get_settings
from cvewatcher.services import invitations
from cvewatcher.services.notifications import email_available, email_settings

RESET_TOKEN_TTL = timedelta(minutes=30)
VERIFY_TOKEN_TTL = timedelta(hours=24)

TokenModel = type[PasswordResetToken] | type[EmailVerificationToken]


def email_links_available() -> bool:
    """Emailed links need an SMTP relay and a trusted base URL for the link."""
    return email_available() and get_settings().base_url is not None


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


async def _issue(model: TokenModel, user: User, ttl: timedelta) -> str:
    """A new single-use token for ``user``; older links of the user stop working.

    Run it inside the request's transaction.
    """
    now = datetime.now(UTC)
    await model.filter(user_id=user.id).adelete()
    await model.filter(expires_at__lte=now).adelete()
    token = secrets.token_urlsafe(32)
    await model.acreate(token_hash=_hash(token), user_id=user.id, expires_at=now + ttl)
    return token


async def _consume(model: TokenModel, token: str) -> User | None:
    """The user a valid token belongs to, spending it (in the caller's transaction)."""
    token_hash = _hash(token)
    row = await model.aget_or_none(token_hash=token_hash)
    if row is None:
        return None
    # A conditional delete claims the token, so two concurrent uses can't both win.
    claimed = await model.filter(
        token_hash=token_hash, expires_at__gt=datetime.now(UTC)
    ).adelete()
    if not claimed:
        await model.filter(token_hash=token_hash).adelete()
        return None
    await model.filter(user_id=row.user_id).adelete()
    return await User.aget_or_none(id=row.user_id)


async def issue_reset_token(user: User) -> str:
    return await _issue(PasswordResetToken, user, RESET_TOKEN_TTL)


async def consume_reset_token(token: str) -> User | None:
    return await _consume(PasswordResetToken, token)


async def issue_verification_token(user: User) -> str:
    return await _issue(EmailVerificationToken, user, VERIFY_TOKEN_TTL)


async def consume_verification_token(token: str) -> User | None:
    return await _consume(EmailVerificationToken, token)


def _link(fragment: str) -> str:
    # The token goes in the fragment, which browsers never send to the server.
    return f"{get_settings().base_url or ''}/dashboard#{fragment}"


def invitation_link(token: str) -> str:
    """Without a public URL, the path only."""
    return _link(f"invite={token}")


async def _enqueue(email: str, subject: str, text: str, key: str) -> None:
    """Queue one message in the active transaction (no-op without SMTP)."""
    config = email_settings()
    if config is None and not email_available():
        return
    queue = EmailQueue(config)
    sender = None if config is not None else get_settings().notify_email_from
    await queue.aenqueue(
        mail.Message(to=(email,), subject=subject, text=text, sender=sender),
        idempotency_key=key,
    )


async def send_reset_email(email: str, token: str) -> None:
    minutes = int(RESET_TOKEN_TTL.total_seconds() // 60)
    await _enqueue(
        email,
        "[CVE Watcher] Reset your password",
        "Someone asked to reset the password of your CVE Watcher account "
        f"({email}).\n\nTo choose a new password, open this link within "
        f"{minutes} minutes:\n\n{_link(f'reset={token}')}\n\nIf you did not ask "
        "for this, ignore this email: your password stays the same.",
        f"reset:{_hash(token)[:40]}",
    )


async def send_verification_email(email: str, token: str) -> None:
    hours = int(VERIFY_TOKEN_TTL.total_seconds() // 3600)
    await _enqueue(
        email,
        "[CVE Watcher] Confirm your email address",
        f"Welcome to CVE Watcher! To activate your account ({email}), open "
        f"this link within {hours} hours:\n\n{_link(f'verify={token}')}\n\n"
        "If you did not sign up, ignore this email: the account stays inactive.",
        f"verify:{_hash(token)[:40]}",
    )


async def send_invitation_email(
    email: str, token: str, *, team: str, role: str, invited_by: str
) -> None:
    await _enqueue(
        email,
        f"[CVE Watcher] Invitation to the team {team}",
        f'{invited_by} invited you to the team "{team}" on CVE Watcher, as '
        f"{role}.\n\nTo accept, open this link within {invitations.TTL.days} days "
        f"and sign in, or sign up, as {email}:\n\n{invitation_link(token)}\n\n"
        "If you do not know who sent it, ignore this email: nothing happens.",
        f"invite:{_hash(token)[:40]}",
    )


async def send_account_deleted_notice(email: str) -> None:
    await _enqueue(
        email,
        "[CVE Watcher] Your account was deleted",
        f"Your CVE Watcher account ({email}) and the assets and findings of its "
        "personal team have been deleted, as requested. If you did not do this, tell your "
        "administrator.",
        f"deleted:{secrets.token_hex(16)}",
    )


async def send_password_changed_notice(email: str) -> None:
    when = datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")
    await _enqueue(
        email,
        "[CVE Watcher] Your password was changed",
        f"The password of your CVE Watcher account ({email}) was changed on "
        f"{when}.\nEvery other session has been signed out.\n\n"
        "If you did not do this, reset your password now and tell your "
        "administrator.",
        f"password:{secrets.token_hex(16)}",
    )


async def send_two_factor_notice(email: str, *, enabled: bool) -> None:
    state = "on" if enabled else "off"
    await _enqueue(
        email,
        f"[CVE Watcher] Two-step sign-in is {state}",
        f"Two-step sign-in is now {state} for your CVE Watcher account ({email}).\n\n"
        "If this was not you, someone knows your password: change it, and tell "
        "whoever runs the server.",
        f"two-factor:{secrets.token_hex(16)}",
    )


async def send_two_factor_reset_notice(email: str) -> None:
    await _enqueue(
        email,
        "[CVE Watcher] Two-step sign-in was reset",
        f"An admin of the server turned off two-step sign-in for {email}, as asked "
        "by who lost their phone. You are signed out everywhere: sign in with your "
        "password and set it up again.\n\nIf you did not ask for it, do that now, "
        "change your password, and tell whoever runs the server.",
        f"two-factor-reset:{secrets.token_hex(16)}",
    )


async def send_admin_code(email: str, code: str, *, minutes: int) -> None:
    await _enqueue(
        email,
        "[CVE Watcher] Your confirmation code",
        f"{code}\n\nThis code makes {email} an instance admin of CVE Watcher. "
        f"It works once, within {minutes} minutes. Do not give it to anyone.\n\nIf you did not ask for it, someone is using "
        "your account: change your password.",
        f"admin-code:{secrets.token_hex(16)}",
    )


async def send_admin_changed_notice(
    email: str, account: str, *, admin: bool, by: str
) -> None:
    if email == account:
        who, what = "You", "are now" if admin else "are no longer"
    else:
        who, what = account, "is now" if admin else "is no longer"
    change = f"{who} {what} an instance admin"
    if email == by:
        text = f"{change} of CVE Watcher, by your choice."
        text += "\n\nIf it was not you, someone is using your account: "
    else:
        text = f"{change} of CVE Watcher. The change was made by {by}."
        text += "\n\nIf you do not know why, ask them. If something is wrong, "
    if email == account and not admin:
        text += "change your password and tell another admin."
    else:
        text += (
            "open Administration in the dashboard, remove the admins you do not "
            "recognise and change your password."
        )
    await _enqueue(
        email, f"[CVE Watcher] {change}", text, f"admin:{secrets.token_hex(16)}"
    )


async def send_services_notice(
    email: str, services: list[tuple[str, str, datetime | None]], *, working: bool
) -> None:
    """``services``: name, what is wrong, and when it last worked."""
    names = ", ".join(name for name, _, _ in services)
    if working:
        subject = f"Working again: {names}"
        text = f"Working again on your CVE Watcher server: {names}."
    else:
        subject = f"Not working: {names}"
        lines = [
            f"- {name}. {detail}. Last worked: "
            + (f"{last:%Y-%m-%d %H:%M} UTC" if last else "never")
            for name, detail, last in services
        ]
        text = (
            "Something stopped working on your CVE Watcher server:\n\n"
            + "\n".join(lines)
            + "\n\nYou will get another email when it works again, and none until then."
        )
    if base := get_settings().base_url:
        text += f"\n\nService status is in Administration: {base}/dashboard"
    text += "\n\nYou receive this because you are an instance admin."
    await _enqueue(
        email, f"[CVE Watcher] {subject}", text, f"services:{secrets.token_hex(16)}"
    )


async def purge_delivered() -> int:
    """Delete the emails delivered, and those given up on after a week.

    Their text has codes, links and addresses. The minutes left to a delivered
    one keep its row from going while the mail worker is still closing it.
    """
    queue = EmailQueue()
    sent = await queue.apurge(timedelta(minutes=10))
    return sent + await queue.apurge(timedelta(days=7), statuses=("dead",))
