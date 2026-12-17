"""FastAPI's slash redirects, which 2.x clients may rely on.

FastAPI answered ``/assets`` with ``307 -> /assets/`` and ``/findings/`` with
``307 -> /findings``; Hinoki matches paths exactly and answers ``404``. For each
route this adds the other spelling as a route that redirects to it, keeping the
method (307) and the query string.
"""

import inspect
from collections.abc import Callable, Iterable
from typing import Any
from urllib.parse import urlencode

from hinoki import Public, RouteGroup, db, http
from hinoki.routing import ROUTE_ATTR

REASON = "redirects to the other spelling of a route, which applies its own access"


def _toggle(path: str) -> str:
    return path[:-1] if path.endswith("/") else path + "/"


def _redirect(params: list[str]) -> Callable[..., Any]:
    """A new handler (Hinoki registers a function once) answering 307."""

    async def redirect(request: http.Request, **_: str) -> http.Response:
        location = _toggle(request.path)
        query = urlencode([(k, v) for k in request.GET for v in request.GET.getlist(k)])
        if query:
            location = f"{location}?{query}"
        return http.Response(307, headers={"location": location})

    # Hinoki binds path parameters by name: declare them, as strings.
    keyword = inspect.Parameter.KEYWORD_ONLY
    redirect.__signature__ = inspect.Signature(  # type: ignore[attr-defined]
        [
            inspect.Parameter(
                "request",
                inspect.Parameter.POSITIONAL_OR_KEYWORD,
                annotation=http.Request,
            ),
            *(inspect.Parameter(p, keyword, annotation=str) for p in params),
        ],
        return_annotation=http.Response,
    )
    redirect.__annotations__ = {
        "request": http.Request,
        **dict.fromkeys(params, str),
        "return": http.Response,
    }
    return redirect


def slash_redirects(groups: Iterable[RouteGroup]) -> RouteGroup:
    """Redirect routes for every route of ``groups`` whose other spelling is free."""
    declared: dict[str, set[str]] = {}
    for group in groups:
        for handler in group.handlers:
            route = getattr(handler, ROUTE_ATTR)
            declared.setdefault(route.path, set()).add(route.method)
    redirects = RouteGroup(include_in_schema=False)
    for path, methods in sorted(declared.items()):
        if path == "/":
            continue
        other = _toggle(path)
        if other in declared:
            continue
        params = [s[1:-1] for s in path.split("/") if s.startswith("{")]
        for method in sorted(methods):
            getattr(redirects, method.lower())(
                other,
                access=Public(REASON),
                atomic=db.NoTransaction("answers a redirect, touches no data"),
            )(_redirect(params))
    return redirects
