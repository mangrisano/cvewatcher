"""The landing page and the single-page dashboard."""

from pathlib import Path

from hinoki import Public, RouteGroup, http

pages = RouteGroup()

_STATIC = Path(__file__).resolve().parent.parent / "static"
_LANDING = (
    Path(__file__).resolve().parent.parent / "pages" / "landing.html"
).read_text(encoding="utf-8")


@pages.get("/", tags=("landing",), access=Public("the public landing page"))
async def landing_page() -> http.HTML:
    """Landing page for CVE Watcher SaaS"""
    return http.HTML(_LANDING)


@pages.get(
    "/dashboard",
    tags=("dashboard",),
    access=Public("the dashboard shell; its data needs a token"),
)
async def dashboard_page() -> http.File:
    return http.File(_STATIC / "index.html", content_type="text/html; charset=utf-8")
