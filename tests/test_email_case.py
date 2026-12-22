"""Emails are stored lowercased, so accounts are found with a plain ORM lookup.

2.x matched emails case-insensitively in SQL (``LOWER(email) = ?``). 3.x
stores them lowercased: the models refuse anything else, and migrations
accounts 0002 and inventory 0003 lowercase what 2.x stored.
"""

from pathlib import Path
from uuid import uuid4

import pytest
from hinoki.errors import ModelValidationError
from hinoki.orm import current_database
from hinoki.orm.migrations import statements

from cvewatcher.apps.accounts.models import Team, User
from cvewatcher.apps.inventory.models import Asset
from cvewatcher.services.oidc.accounts import user_by_email

ROOT = Path(__file__).resolve().parent.parent / "cvewatcher" / "apps"


async def test_an_account_is_found_whatever_the_case_typed(database):
    await User.acreate(username="ada", email="ada@example.com", password_hash=None)
    found = await user_by_email("Ada@Example.COM")
    assert found is not None and found.email == "ada@example.com"
    assert await user_by_email("bob@example.com") is None


async def test_the_models_refuse_an_email_with_capitals(database):
    with pytest.raises(ModelValidationError):
        await User.acreate(username="eve", email="Eve@example.com", password_hash=None)
    with pytest.raises(ModelValidationError):
        await Asset.acreate(team_id=uuid4(), name="lib", user_email="Eve@example.com")
    assert not await User.filter(username="eve").aexists()


async def test_signing_up_with_capitals_stores_the_email_lowercased(client):
    reply = await client.post(
        "/auth/register",
        json={
            "username": "mixed",
            "email": "Mixed@Example.com",
            "password": "Password123",
        },
    )
    assert reply.status == 200, reply.body
    login = await client.post(
        "/auth/login", json={"email": "MIXED@example.com", "password": "Password123"}
    )
    assert login.status == 200, login.body
    assert await User.filter(email="mixed@example.com").aexists()


async def _run(migration: str) -> None:
    database = current_database()
    for statement in statements((ROOT / migration).read_text()):
        await database.aexecute(statement)


async def test_the_migrations_lowercase_what_2x_stored(database):
    database_ = current_database()
    # Rows as 2.x could leave them, written around the models' validators.
    user_id, asset_id = uuid4(), uuid4()
    marks = "$1, $2, $3" if database_.dialect == "postgres" else "?1, ?2, ?3"
    last = "$4" if database_.dialect == "postgres" else "?4"
    await database_.aexecute(
        "INSERT INTO users (id, username, email, session_version, email_verified)"
        f" VALUES ({marks}, 0, TRUE)",
        user_id,
        "legacy",
        "Legacy.User@Example.com",
    )
    await Team.acreate(id=user_id, name="Personal", personal=True)
    await database_.aexecute(
        "INSERT INTO assets (id, team_id, name, sort_name, user_email)"
        f" VALUES ({marks}, 'lib', {last})",
        asset_id,
        user_id,
        "lib",
        "Legacy.User@Example.com",
    )

    await _run("accounts/migrations/0002-lowercase-emails.sql")
    await _run("inventory/migrations/0003-lowercase-asset-owners.sql")

    user = await User.aget_or_none(id=user_id)
    asset = await Asset.aget_or_none(id=asset_id)
    assert user is not None and user.email == "legacy.user@example.com"
    assert asset is not None and asset.user_email == "legacy.user@example.com"
