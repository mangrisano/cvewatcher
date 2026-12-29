"""Upgrading to teams: every asset, finding and event keeps its owner."""

import os
import secrets
import shutil
import subprocess
import sys
from uuid import uuid4

import pytest
from hinoki.db import Database
from tests.conftest import PG_SERVER, ROOT, TEST_ENV, _pg_admin, _pg_url

# What the release before teams had; the migrations after these add them.
_TEAM_MIGRATIONS = (
    "accounts/migrations/0004-teams",
    "accounts/migrations/0005-invitations",
    "accounts/migrations/0006-token-permissions",
    "accounts/migrations/0007-team-notifications",
    "accounts/migrations/0008-instance-admins",
    "inventory/migrations/0006-asset-teams",
    "inventory/migrations/0009-projects",
    "inventory/migrations/0010-project-history",
    "audit/migrations/0002-event-teams",
)


def _apply(root, url):
    result = subprocess.run(
        [sys.executable, "-m", "cvewatcher.migrate"],
        cwd=root,
        env={
            **os.environ,
            **TEST_ENV,
            "CVEWATCHER_DATABASE__URL": url,
            "PYTHONPATH": str(root),
        },
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stdout + result.stderr


@pytest.fixture(params=["sqlite", "postgres"])
async def empty_url(request, tmp_path):
    if request.param == "sqlite":
        yield f"sqlite://{tmp_path / 'old.sqlite3'}"
        return
    if not PG_SERVER:
        pytest.skip("HINOKI_TEST_DATABASE_URL is not set")
    name = f"cvewatcher_test_{secrets.token_hex(6)}"
    await _pg_admin(f'CREATE DATABASE "{name}"')
    yield _pg_url(name)
    await _pg_admin(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')


async def test_existing_data_moves_to_personal_teams(empty_url, tmp_path):
    before = tmp_path / "before"
    before.mkdir()
    shutil.copy(ROOT / "hinoki.toml", before)
    shutil.copytree(ROOT / "cvewatcher", before / "cvewatcher")
    for name in _TEAM_MIGRATIONS:
        apps = before / "cvewatcher/apps"
        for path in apps.glob(f"{name}.*"):
            path.unlink()
    _apply(before, empty_url)

    ann, bob, asset, other, orphan = (str(uuid4()) for _ in range(5))
    db = await Database.connect(empty_url, max_size=1)
    try:
        for user, name, day in ((ann, "ann", 2), (bob, "bob", 1)):
            await db.aexecute(
                "INSERT INTO users (id, username, email, session_version, "
                f"email_verified, created_at) VALUES ('{user}', '{name}', "
                f"'{name}@example.com', 0, TRUE, '2026-01-0{day} 00:00:00+00:00')"
            )
        for scope in ("read", "write"):
            await db.aexecute(
                "INSERT INTO api_tokens (id, user_id, name, token_hash, hint, scope, "
                f"created_at, expires_at) VALUES ('{uuid4()}', '{ann}', '{scope}', "
                f"'{scope}', 'abcd', '{scope}', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)"
            )
        await db.aexecute("INSERT INTO cves (id) VALUES ('CVE-2026-1')")
        sbom = "'Imported from SBOM: shop'"
        owners = ((asset, "ann"), (other, "bob"), (orphan, "gone"))
        for row, name in owners:
            await db.aexecute(
                "INSERT INTO assets (id, name, user_email, sort_name, description) "
                f"VALUES ('{row}', 'nginx', '{name}@example.com', 'nginx', "
                f"{sbom if name == 'ann' else 'NULL'})"
            )
            await db.aexecute(
                "INSERT INTO asset_cves (id, asset_id, cve_id, status, notes) VALUES "
                f"('{uuid4()}', '{row}', 'CVE-2026-1', 'accepted_risk', '{name}')"
            )
        for action, about in (("finding.detected", f"'{asset}'"), ("auth.login", None)):
            await db.aexecute(
                "INSERT INTO audit_events (id, occurred_at, user_email, actor, "
                f"action, asset_id) VALUES ('{uuid4()}', CURRENT_TIMESTAMP, "
                f"'ann@example.com', 'user', '{action}', {about or 'NULL'})"
            )
    finally:
        db.close()

    _apply(ROOT, empty_url)

    db = await Database.connect(empty_url, max_size=1)
    try:

        async def rows(sql):
            found = await db.afetch(sql)
            return sorted(tuple(str(v) for v in dict(r).values()) for r in found)

        assert await rows("SELECT id, team_id FROM assets") == sorted(
            [(asset, ann), (other, bob)]
        )
        # Only what an SBOM brought in may be archived by a later import.
        assert await rows(
            "SELECT id FROM assets WHERE NOT standalone AND archived_at IS NULL"
        ) == [(asset,)]
        # The oldest account runs the instance.
        assert await rows("SELECT username FROM users WHERE is_admin") == [("bob",)]
        # The findings survive the change of their asset's table.
        assert await rows("SELECT asset_id, status, notes FROM asset_cves") == sorted(
            [(asset, "accepted_risk", "ann"), (other, "accepted_risk", "bob")]
        )
        assert await rows("SELECT name, team_id, permissions FROM api_tokens") == [
            ("read", ann, "sbom:check findings:read"),
            (
                "write",
                ann,
                "sbom:check findings:read findings:triage assets:write scan:run",
            ),
        ]
        assert await rows("SELECT team_id, user_id, role FROM memberships") == sorted(
            [(ann, ann, "owner"), (bob, bob, "owner")]
        )
        assert await rows("SELECT action, team_id FROM audit_events") == [
            ("auth.login", "None"),
            ("finding.detected", ann),
        ]
    finally:
        db.close()
