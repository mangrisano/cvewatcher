"""``hinoki migrations``, saying why a migration failed.

Hinoki keeps only the SQLSTATE of a database error (its text could leak data),
so its CLI prints just "0001-initial failed and was rolled back". This runs the
same command and adds the reason: the 2.x upgrade guard raises its own SQLSTATE
(CVW01, in ``accounts/migrations/0001-initial.postgres.sql``); any other error
is named by its SQLSTATE, and the database server's log has its text.

    python -m cvewatcher.migrate            # = hinoki migrations apply
    python -m cvewatcher.migrate status     # any other `hinoki migrations` command
"""

import sys
from pathlib import Path

from hinoki.__main__ import main
from hinoki.db import Database
from hinoki.errors import MigrationError
from hinoki.orm import migrator

_apply_one = migrator.apply_one

REASONS = {
    "CVW01": "this is a CVE Watcher 2.x database older than 2.14; upgrade it to "
    "2.14.x and start that version once (it applies the 2.x migrations), then "
    "run this again",
}


async def _apply_one_with_cause(
    database: Database, path: Path, *, namespace: str = ""
) -> bool:
    try:
        return await _apply_one(database, path, namespace=namespace)
    except MigrationError as error:
        sqlstate = getattr(error.__cause__, "sqlstate", None)
        if sqlstate is None:
            raise
        reason = REASONS.get(
            sqlstate, f"SQLSTATE {sqlstate}; the database server's log has the text"
        )
        raise MigrationError(f"{error}: {reason}") from error.__cause__


def run(argv: list[str]) -> int:
    migrator.apply_one = _apply_one_with_cause
    return main(["migrations", *(argv or ["apply"])])


if __name__ == "__main__":
    sys.exit(run(sys.argv[1:]))
