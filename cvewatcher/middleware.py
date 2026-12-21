"""Headers 2.x added to every answer that Hinoki's security policy does not own.

Hinoki already sends ``X-Content-Type-Options``, ``X-Frame-Options`` and
``Referrer-Policy`` (set to 2.x's values in ``settings.load_settings``).
"""

from copy import copy

from hinoki.http import Middleware, MiddlewareRequest, Next, Response

CSP = "; ".join(
    [
        "default-src 'self'",
        "script-src 'self'",
        "style-src 'self' 'unsafe-inline'",
        "img-src 'self' data:",
        "connect-src 'self'",
        "object-src 'none'",
        "base-uri 'none'",
        "form-action 'self'",
        "frame-ancestors 'none'",
    ]
)
# The API docs: Hinoki sends them with a CSP of their own, which this one
# must not replace.
CSP_EXEMPT = {"/docs", "/docs/oauth2-redirect", "/redoc"}


class BrowserHeaders(Middleware):
    async def __call__(self, request: MiddlewareRequest, call_next: Next) -> Response:
        response = await call_next()
        headers = _headers(response)
        if request.path not in CSP_EXEMPT and "content-security-policy" not in headers:
            response = response.with_header("Content-Security-Policy", CSP)
        # A cached page from an older release can load against a newer server
        # and break silently (e.g. inline handlers the CSP now blocks).
        is_html = headers.get("content-type", "").startswith("text/html")
        if is_html and "cache-control" not in headers:
            response = response.with_header("Cache-Control", "no-cache")
        elif (
            not is_html
            and request.path.startswith("/static/")
            and "cache-control" in headers
        ):
            # Hinoki's Static asks for revalidation on every file; the assets are
            # versioned (?v=N in index.html), so like 2.x leave their caching to
            # the browser.
            response = _without_header(response, b"cache-control")
        return response


def _without_header(response: Response, name: bytes) -> Response:
    """A copy without ``name``; ``copy`` keeps a streamed file's body source."""
    duplicate = copy(response)
    duplicate.headers = [
        (key, value)
        for key, value in response.headers
        if (key if isinstance(key, bytes) else key.encode("latin-1")).lower() != name
    ]
    return duplicate


def _headers(response: Response) -> dict[str, str]:
    """The answer's headers by lowercase name (Hinoki keeps them as bytes)."""
    found: dict[str, str] = {}
    for name, value in response.headers:
        key = name.decode("latin-1") if isinstance(name, bytes) else name
        text = value.decode("latin-1") if isinstance(value, bytes) else value
        found[key.lower()] = text
    return found


middleware = [BrowserHeaders()]
