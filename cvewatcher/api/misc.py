"""Health probe and Prometheus metrics."""

from hinoki import Public, RouteGroup, http

from cvewatcher import __version__
from cvewatcher.schemas import HealthResponse
from cvewatcher.services.metrics import render_metrics

misc = RouteGroup(tags=("misc",))


@misc.get("/health", access=Public("load balancers and container health checks"))
async def health_check() -> HealthResponse:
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
