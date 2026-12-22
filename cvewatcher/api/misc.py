"""Health probe and Prometheus metrics."""

import asyncio
import logging

from hinoki import Public, RouteGroup, db, http

from cvewatcher import __version__
from cvewatcher.api.common import http_error
from cvewatcher.apps.accounts.models import User
from cvewatcher.schemas import HealthResponse
from cvewatcher.services.metrics import render_metrics

logger = logging.getLogger(__name__)

misc = RouteGroup(tags=("misc",))

# Shorter than the usual probe timeout (5 s), so a database that hangs is
# answered with a 503 and not with silence.
DATABASE_CHECK_SECONDS = 3.0


@misc.get("/health", access=Public("load balancers and container health checks"))
async def health_check() -> HealthResponse:
    """``ok`` when the server answers and can read its database, else a 503."""
    try:
        async with asyncio.timeout(DATABASE_CHECK_SECONDS):
            await User.all().aexists()
    except (db.DatabaseError, TimeoutError) as exc:
        logger.warning("Health check: the database does not answer: %r", exc)
        raise http_error(503, "Database unavailable") from None
    return HealthResponse(status="ok", version=__version__)


@misc.get(
    "/metrics",
    access=Public("aggregate counts only, no per-user labels: a scrape target"),
)
async def metrics() -> http.Response:
    return http.Response(
        200,
        await render_metrics(),
        content_type="text/plain; version=0.0.4; charset=utf-8",
    )
