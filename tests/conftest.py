"""Shared fixtures: settings for an offline run and one migrated SQLite file per test.

The migrations are applied once per session, by the same ``hinoki migrations
apply`` that production runs, to a template file; each test gets a copy.

With ``HINOKI_TEST_DATABASE_URL`` pointing at a disposable PostgreSQL server
(role with CREATEDB), every ``database`` test also runs there: a migrated
template database is built once and each test gets ``CREATE DATABASE ...
TEMPLATE`` of it. (``hinoki.testing.disposable_postgres`` takes one migrations
directory, not a project's apps in order, so it is not used.)
"""

import asyncio
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

ROOT = Path(__file__).resolve().parents[1]
_TEMPLATE_DIR = Path(tempfile.mkdtemp(prefix="cvewatcher-tests-"))
TEMPLATE = _TEMPLATE_DIR / "template.sqlite3"

TEST_ENV = {
    # Never read the developer's .env (real SMTP, NVD key, ...).
    "CVW_DOTENV": str(_TEMPLATE_DIR / "no.env"),
    "CVEWATCHER_JWT_SECRET_KEY": "test-secret-key-that-is-at-least-32-bytes",
    "CVEWATCHER_DATABASE__URL": f"sqlite://{TEMPLATE}",
    # Keep the suite offline: enrichment (CISA KEV / FIRST.org EPSS) is opt-in here.
    "CVEWATCHER_ENRICH_ENABLED": "false",
    # Creating assets must not start real scans against NVD / OSV.dev.
    "CVEWATCHER_SCAN_NEW_ASSETS": "false",
    "CVEWATCHER_REGISTRATION_ENABLED": "true",
    "CVEWATCHER_REGISTER_MAX_ATTEMPTS": "1000",
    "CVEWATCHER_LOGIN_IP_MAX_ATTEMPTS": "1000",
}
os.environ.update(TEST_ENV)

import pytest  # noqa: E402
from hinoki.db import Database  # noqa: E402
from hinoki.orm import use_database  # noqa: E402
from hinoki.testing import ASGIClient  # noqa: E402

from cvewatcher.config import get_settings  # noqa: E402
from cvewatcher.settings import load_settings  # noqa: E402

PG_SERVER = os.environ.get("HINOKI_TEST_DATABASE_URL", "")
_PG_TEMPLATE = f"cvewatcher_template_{secrets.token_hex(4)}"


def _migrate(url: str) -> None:
    hinoki = Path(sys.executable).with_name("hinoki")
    result = subprocess.run(
        [str(hinoki), "migrations", "apply"],
        cwd=ROOT,
        env={**os.environ, **TEST_ENV, "CVEWATCHER_DATABASE__URL": url},
        capture_output=True,
        text=True,
    )
    if result.returncode:
        raise RuntimeError(f"migrations failed:\n{result.stdout}{result.stderr}")


def _pg_url(name: str) -> str:
    return urlunsplit(urlsplit(PG_SERVER)._replace(path=f"/{name}"))


async def _pg_admin(*statements: str) -> None:
    admin = await Database.connect(PG_SERVER, max_size=1)
    try:
        for statement in statements:
            await admin.aexecute(statement)
    finally:
        admin.close()


_migrate(f"sqlite://{TEMPLATE}")
if PG_SERVER:
    asyncio.run(_pg_admin(f'CREATE DATABASE "{_PG_TEMPLATE}"'))
    _migrate(_pg_url(_PG_TEMPLATE))


def pytest_sessionfinish(session, exitstatus):
    shutil.rmtree(_TEMPLATE_DIR, ignore_errors=True)
    if PG_SERVER:
        asyncio.run(_pg_admin(f'DROP DATABASE IF EXISTS "{_PG_TEMPLATE}" WITH (FORCE)'))


@pytest.fixture(autouse=True)
def _fresh_settings() -> Iterator[None]:
    # Settings are cached; re-read them so env set by a test (monkeypatch) applies.
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture(params=["sqlite", "postgres"])
async def database_url(
    request: pytest.FixtureRequest, tmp_path: Path
) -> AsyncIterator[str]:
    """A private copy of the migrated template database."""
    if request.param == "sqlite":
        target = tmp_path / "test.sqlite3"
        shutil.copyfile(TEMPLATE, target)
        yield f"sqlite://{target}"
        return
    if not PG_SERVER:
        pytest.skip("HINOKI_TEST_DATABASE_URL is not set")
    name = f"cvewatcher_test_{secrets.token_hex(6)}"
    await _pg_admin(f'CREATE DATABASE "{name}" TEMPLATE "{_PG_TEMPLATE}"')
    try:
        yield _pg_url(name)
    finally:
        await _pg_admin(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')


@pytest.fixture
async def database(database_url: str) -> AsyncIterator[Database]:
    """The test's database, made the ORM's default for the test body."""
    db = await Database.connect(database_url, max_size=1)
    try:
        with use_database(db):
            yield db
    finally:
        db.close()


class App:
    """A started application, its client and its database, plus helpers.

    ``mail`` lists what the memory mailer sent: notifications sent at once, and
    queued account emails once :meth:`deliver_mail` ran the mail worker.
    """

    def __init__(self, app, client: ASGIClient, database: Database) -> None:
        self.app = app
        self.client = client
        self.database = database

    @property
    def mailer(self):
        from hinoki import mail

        module = next(m for m in self.app.modules if isinstance(m, mail.EmailModule))
        return module.mailer

    @property
    def mail(self) -> list:
        return [sent.message for sent in self.mailer.outbox]

    async def deliver_mail(self) -> list:
        """Run the email outbox until it is empty; every message sent so far."""
        from hinoki.mailqueue import EmailQueue, EmailQueueWorker

        worker = EmailQueueWorker(
            EmailQueue(database=self.database), self.mailer, send_timeout=10
        )
        while await worker.run_once():
            pass
        return self.mail

    async def run_jobs(self) -> int:
        """Run the queued jobs that are due, until none is left; how many ran."""
        from hinoki.jobs import DatabaseJobBackend, JobRegistry, JobWorker

        from cvewatcher.jobs import JOBS

        registry = JobRegistry()
        registry.register(*JOBS)
        worker = JobWorker(DatabaseJobBackend(database=self.database), registry)
        ran = 0
        with use_database(self.database):
            while await worker.run_once():
                ran += 1
        return ran


MAIL_OVERRIDES = {
    "public_url": "https://cvw.example.com",
    "notify_email_from": "cvewatcher@example.com",
}


@pytest.fixture
def make_app(database_url: str):
    """``async with make_app(email=True, public_url=...) as app:`` for one test."""

    @asynccontextmanager
    async def build(*, email: bool = False, **overrides: object) -> AsyncIterator[App]:
        from hinoki import settings as hinoki_settings

        from cvewatcher.main import create_app

        values = {**(MAIL_OVERRIDES if email else {}), **overrides}
        settings = load_settings(
            overrides={"database": {"url": database_url}, **values}
        )
        memory = (
            hinoki_settings.EmailSettings(
                backend=hinoki_settings.EmailBackend.MEMORY,
                default_sender="cvewatcher@example.com",
            )
            if email
            else None
        )
        app = create_app(settings, email=memory)
        database = await Database.connect(database_url, max_size=1)
        try:
            async with ASGIClient(app) as test_client:
                with use_database(database):
                    yield App(app, test_client, database)
        finally:
            database.close()

    return build


@pytest.fixture
async def client(make_app) -> AsyncIterator[ASGIClient]:
    """The whole application on the test's own database."""
    async with make_app() as started:
        yield started.client


@pytest.fixture
async def mail_app(make_app) -> AsyncIterator[App]:
    """The application with email on (memory mailer) and a public URL."""
    async with make_app(email=True) as started:
        yield started
