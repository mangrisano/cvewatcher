"""Outbound HTTP clients, one class per remote service.

Building a client opens nothing; ``ClientsModule`` (installed by ``main``)
closes them when a worker stops. Each service module calls its client through a
small ``_http_*`` function, which is also where tests substitute a fake.
"""

from hinoki.http.clients import HTTPClient, Retry, Timeouts

USER_AGENT = "CVEWatcher/3 (Hinoki)"


class NvdHttp(HTTPClient):
    """services.nvd.nist.gov. NvdClient retries rate limits itself."""


class OsvHttp(HTTPClient):
    """api.osv.dev."""


class EnrichmentHttp(HTTPClient):
    """CISA KEV and FIRST.org EPSS feeds."""


class WebhookHttp(HTTPClient):
    """Chat webhooks (Slack, Teams, Discord, Telegram, generic).

    Users enter these URLs, so the default refusal of private and loopback
    addresses (SSRF protection) stays on.
    """


class OidcHttp(HTTPClient):
    """OpenID Connect providers: discovery, token endpoint and JWKS.

    A provider may live on the same private network (Keycloak in Docker), and
    its URLs come from the operator's configuration, not from users.
    """


_HEADERS = {"User-Agent": USER_AGENT}

nvd_http = NvdHttp(
    headers=_HEADERS, timeouts=Timeouts(connect=10.0, read=30.0, total=45.0)
)
osv_http = OsvHttp(
    headers=_HEADERS,
    timeouts=Timeouts(connect=10.0, read=30.0, total=45.0),
    retry=Retry(attempts=2, methods=("GET", "POST")),
)
enrichment_http = EnrichmentHttp(
    headers=_HEADERS,
    timeouts=Timeouts(connect=10.0, read=30.0, total=60.0),
    max_response_bytes=64 * 1024 * 1024,
)
webhook_http = WebhookHttp(
    headers=_HEADERS, timeouts=Timeouts(connect=5.0, read=10.0, total=15.0)
)
oidc_http = OidcHttp(
    timeouts=Timeouts(connect=5.0, read=10.0, total=10.0),
    allow_private_addresses=True,
)

ALL_CLIENTS: tuple[HTTPClient, ...] = (
    nvd_http,
    osv_http,
    enrichment_http,
    webhook_http,
    oidc_http,
)
