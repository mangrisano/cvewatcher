"""``python -m cvewatcher.migrate`` names the reason a migration failed."""

from pathlib import Path

import pytest
from hinoki.errors import MigrationError

from cvewatcher import migrate


class _DatabaseError(Exception):
    def __init__(self, sqlstate: str | None) -> None:
        super().__init__("database error")
        self.sqlstate = sqlstate


def _failing(sqlstate: str | None):
    async def apply_one(database, path, *, namespace=""):
        raise MigrationError(f"{path.stem} failed and was rolled back") from (
            _DatabaseError(sqlstate)
        )

    return apply_one


async def _message(monkeypatch, sqlstate: str | None) -> str:
    monkeypatch.setattr(migrate, "_apply_one", _failing(sqlstate))
    with pytest.raises(MigrationError) as raised:
        await migrate._apply_one_with_cause(None, Path("0001-initial.sql"))
    return str(raised.value)


async def test_the_upgrade_guard_is_explained(monkeypatch):
    message = await _message(monkeypatch, "CVW01")
    assert message.startswith("0001-initial failed and was rolled back: ")
    assert "older than 2.14" in message


async def test_other_errors_name_their_sqlstate(monkeypatch):
    message = await _message(monkeypatch, "42P07")
    assert message.endswith("SQLSTATE 42P07; the database server's log has the text")


async def test_errors_without_a_sqlstate_are_left_alone(monkeypatch):
    assert (
        await _message(monkeypatch, None) == "0001-initial failed and was rolled back"
    )


async def test_a_successful_migration_passes_through(monkeypatch):
    async def applied(database, path, *, namespace=""):
        return True

    monkeypatch.setattr(migrate, "_apply_one", applied)
    assert await migrate._apply_one_with_cause(None, Path("0001-initial.sql")) is True
