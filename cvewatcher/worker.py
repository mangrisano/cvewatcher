"""``python -m cvewatcher.worker``: run the background jobs.

The same loop as ``hinoki worker``, which cannot start in Hinoki 0.1.0rc1: it
looks the job backend up with ``isinstance`` against ``JobBackend``, a Protocol
that is not runtime-checkable, and exits with "Instance and class checks can
only be used with @runtime_checkable protocols". Here the backend is named
outright: the database one, which is what ``JobsModule`` uses by default.
Go back to ``hinoki worker`` once Hinoki fixes the lookup.
"""

from __future__ import annotations

import argparse
import asyncio
import sys

from hinoki.db import Database
from hinoki.jobs import DatabaseJobBackend, JobRegistry, JobWorker
from hinoki.modules import ModuleContext
from hinoki.runtime.executor import SyncExecutor
from hinoki.runtime.lifespan import Lifespan
from hinoki.runtime.services import bound_services


def _arguments(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="python -m cvewatcher.worker",
        description="Run cvewatcher's background jobs (scans, monitoring, digest).",
    )
    parser.add_argument("--queues", default="default")
    parser.add_argument("--concurrency", type=int, default=8)
    # Hinoki polls every 0.25 s; the jobs here run every few hours, so an idle
    # worker checks the queue every 2 s and spares the database 8 times the queries.
    parser.add_argument("--poll-interval", type=float, default=2.0)
    parser.add_argument("--shutdown-timeout", type=float, default=15.0)
    return parser.parse_args(argv)


async def _heartbeat() -> None:
    """Tell the admins' page, every minute, that the jobs have who runs them."""
    from cvewatcher.services import status

    while True:
        status.note(status.Service.WORKER, ok=True)
        await status.save()
        await asyncio.sleep(status.HEARTBEAT_SECONDS)


async def serve(args: argparse.Namespace) -> None:
    from cvewatcher.main import app

    queues = tuple(q.strip() for q in args.queues.split(",") if q.strip())
    if not queues or args.concurrency < 1:
        raise ValueError("name at least one queue and a concurrency of 1 or more")
    executor = SyncExecutor(workers=args.concurrency)
    executor.start()
    ctx = ModuleContext()
    lifespan = Lifespan(
        app.modules,
        ctx,
        executor,
        app.runtime,
        on_startup=app.on_startup,
        on_shutdown=app.on_shutdown,
    )
    await lifespan.startup()
    try:
        database = ctx.get(Database)
        # The database and the mailer, as each request has them: without the
        # latter no job could send an email.
        with bound_services(ctx, executor.run, app.events):
            worker = JobWorker(
                DatabaseJobBackend(database=database),
                ctx.find(JobRegistry) or JobRegistry(),
                queues=queues,
                concurrency=args.concurrency,
                poll_interval=args.poll_interval,
                shutdown_timeout=args.shutdown_timeout,
                lookup=ctx.get,
                executor=executor,
            )
            heartbeat = asyncio.create_task(_heartbeat())
            try:
                await worker.run()
            finally:
                heartbeat.cancel()
    finally:
        await lifespan.shutdown()
        executor.close()


def main(argv: list[str] | None = None) -> int:
    try:
        asyncio.run(serve(_arguments(argv)))
    except (KeyboardInterrupt, SystemExit):
        return 0
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
