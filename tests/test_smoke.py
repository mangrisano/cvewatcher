"""The broad HTTP surface, ported from CVE Watcher 2.x's ``tests/test_smoke.py``."""

import asyncio
import re
import threading
import tomllib
from pathlib import Path
from urllib.parse import quote
from uuid import UUID

import pytest
from hinoki.errors import ValidationError

from cvewatcher import __version__
from cvewatcher.config import get_settings
from cvewatcher.schemas import AssetCreate


async def _register(client, username, email, password="Password123"):
    return await client.post(
        "/auth/register",
        json={"username": username, "email": email, "password": password},
    )


async def _login(client, username, email):
    """Register (if possible) and sign in; the access token."""
    await _register(client, username, email)
    reply = await client.post(
        "/auth/login", json={"email": email, "password": "Password123"}
    )
    assert reply.status == 200, reply.body
    return reply.body["access_token"]


async def test_health(client):
    response = await client.get("/health")
    assert response.status == 200
    assert response.body == {"status": "ok", "version": __version__}


async def test_health_answers_503_when_the_database_fails(client, monkeypatch):
    from hinoki import db
    from hinoki.orm import QuerySet

    async def broken(self):
        raise db.DatabaseError("connection refused")

    monkeypatch.setattr(QuerySet, "aexists", broken)
    response = await client.get("/health")
    assert (response.status, response.body) == (
        503,
        {"detail": "Database unavailable"},
    )


async def test_health_does_not_wait_for_a_database_that_hangs(client, monkeypatch):
    from hinoki.orm import QuerySet

    from cvewatcher.api import misc

    async def hangs(self):
        await asyncio.Event().wait()

    monkeypatch.setattr(QuerySet, "aexists", hangs)
    monkeypatch.setattr(misc, "DATABASE_CHECK_SECONDS", 0.05)
    response = await asyncio.wait_for(client.get("/health"), timeout=2)
    assert response.status == 503


def test_version_matches_pyproject():
    project = tomllib.loads(
        (Path(__file__).parent.parent / "pyproject.toml").read_text()
    )
    assert project["project"]["version"] == __version__


async def test_security_headers(client):
    for path in ("/", "/dashboard", "/static/index.html", "/health"):
        headers = (await client.get(path)).headers
        assert headers["x-content-type-options"] == "nosniff"
        assert headers["x-frame-options"] == "DENY"
        assert "script-src 'self';" in headers["content-security-policy"]


async def test_dashboard_has_no_inline_event_handlers(client):
    # The CSP blocks inline handlers, so they would silently stop working.
    html = (await client.get("/dashboard")).raw.decode()
    assert not re.search(r"\son[a-z]+\s*=", html)


async def test_html_pages_are_always_revalidated(client):
    for path in ("/", "/dashboard", "/static/index.html"):
        assert (await client.get(path)).headers["cache-control"] == "no-cache"
    # Versioned assets and API responses keep their normal caching.
    assert "cache-control" not in (await client.get("/static/js/app.js")).headers
    assert "cache-control" not in (await client.get("/health")).headers


async def test_register_login_and_profile(client):
    response = await _register(client, "alice", "alice@example.com")
    assert response.status == 200

    response = await client.post(
        "/auth/login",
        json={"email": "alice@example.com", "password": "Password123"},
    )
    assert response.status == 200
    body = response.body
    assert body["token_type"] == "bearer"
    token = body["access_token"]

    response = await client.get("/user", token=token)
    assert response.status == 200
    assert response.body["email"] == "alice@example.com"


async def test_register_rejects_short_password(client):
    response = await _register(client, "shorty", "shorty@example.com", "short")
    assert response.status == 422


async def test_registration_gating(client, monkeypatch):
    # Ensure at least one user exists so the bootstrap allowance is consumed.
    await _register(client, "gate_seed", "gate_seed@example.com")
    monkeypatch.setenv("CVEWATCHER_REGISTRATION_ENABLED", "false")
    get_settings.cache_clear()
    assert (await client.get("/auth/registration-status")).body["open"] is False
    response = await _register(client, "denied", "denied@example.com")
    assert response.status == 403


async def test_login_with_wrong_password(client):
    await _register(client, "bob", "bob@example.com")
    response = await client.post(
        "/auth/login",
        json={"email": "bob@example.com", "password": "wrongpassword"},
    )
    assert response.status == 401


async def test_asset_crud_flow(client):
    token = await _login(client, "carol", "carol@example.com")

    response = await client.post(
        "/assets/", token=token, json={"name": "nginx", "version": "1.20.0"}
    )
    assert response.status == 200
    asset_id = response.body["id"]

    # Creating the same asset twice is rejected.
    response = await client.post(
        "/assets/", token=token, json={"name": "nginx", "version": "1.20.0"}
    )
    assert response.status == 400

    response = await client.get("/assets/", token=token)
    assert response.status == 200
    assert any(asset["id"] == asset_id for asset in response.body)

    response = await client.patch(
        f"/assets/{asset_id}",
        token=token,
        json={"name": "nginx", "version": "1.21.0", "description": "web server"},
    )
    assert response.status == 200
    assert response.body["version"] == "1.21.0"

    response = await client.delete(f"/assets/{asset_id}", token=token)
    assert response.status == 204


async def test_assets_require_authentication(client):
    response = await client.get("/assets/")
    assert response.status in (401, 403)


async def test_asset_vulnerabilities_are_served_while_nvd_is_down(client, monkeypatch):
    from cvewatcher.services import nvd
    from cvewatcher.services.nvd import NvdUnavailableError

    token = await _login(client, "erin", "erin@example.com")
    asset_id = (
        await client.post("/assets/", token=token, json={"name": "openssl"})
    ).body["id"]

    async def boom(*args, **kwargs):
        raise NvdUnavailableError("NVD down")

    monkeypatch.setattr(nvd.nist_client, "search_cves", boom)
    monkeypatch.setattr(nvd.nist_client, "find_cpe_names", boom)

    response = await client.get(f"/assets/{asset_id}/vulnerabilities", token=token)
    assert response.status == 200
    assert response.body["vulnerabilities"] == []


async def test_asset_list_pagination(client):
    token = await _login(client, "dave", "dave@example.com")

    for i in range(3):
        response = await client.post(
            "/assets/", token=token, json={"name": f"pkg{i}", "version": "1.0.0"}
        )
        assert response.status == 200

    # limit caps the number of returned assets
    page = await client.get("/assets/", query="limit=2&offset=0", token=token)
    assert page.status == 200
    assert len(page.body) == 2

    # offset skips the first ones
    page2 = await client.get("/assets/", query="limit=2&offset=2", token=token)
    assert page2.status == 200
    assert len(page2.body) == 1

    # invalid pagination params are rejected
    assert (await client.get("/assets/", query="limit=0", token=token)).status == 422
    assert (await client.get("/assets/", query="offset=-1", token=token)).status == 422


# test_init_schema_follows_the_engine_when_database_url_is_unset: dropped, the
# schema is now created by ``hinoki migrations apply`` (app.database.init_schema
# and create_tables are gone).


async def test_asset_ecosystem_is_validated_and_normalised(client):
    token = await _login(client, "ecoeve", "ecoeve@example.com")
    typo = await client.post(
        "/assets/", token=token, json={"name": "linux", "ecosystem": "Debain:13"}
    )
    assert typo.status == 422
    assert "Unknown ecosystem" in typo.raw.decode()

    created = await client.post(
        "/assets/", token=token, json={"name": "linux", "ecosystem": "debian:13"}
    )
    assert created.status == 200
    assert created.body["ecosystem"] == "Debian:13"

    url = f"/assets/{created.body['id']}"
    assert (
        await client.patch(url, token=token, json={"ecosystem": "pip"})
    ).status == 422
    cleared = await client.patch(url, token=token, json={"ecosystem": ""})
    assert cleared.status == 200
    assert cleared.body["ecosystem"] is None


# 2.x's ``app.models.validate_version`` is now a check on the asset schemas
# (``cvewatcher.schemas.check_version`` plus a strip normalizer): exercised
# through AssetCreate, which is what validate_version served.


@pytest.mark.parametrize(
    "version",
    ["6.12..110-1", "6.12.111.-1", "1.0-.1", "1.0--1", ".1.0", "1.0.", "1.0-", "1. 0"],
)
def test_malformed_versions_are_rejected(version):
    with pytest.raises(ValidationError) as caught:
        AssetCreate.validate({"name": "linux", "version": version})
    assert any("looks malformed" in d.message for d in caught.value.details)


@pytest.mark.parametrize(
    "version",
    [
        "6.12.110-1",
        "6.11~rc4-1~exp1",
        "6.1.38-2~bpo11+1",
        "2.4.0+~cs1.2.3-1",
        "1:2.3-1",
        "v1.8.0",
        "1.8.0_292",
        "1.0.0-rc.1+build.5",
        " 2.31.0 ",
    ],
)
def test_real_versions_are_accepted(version):
    assert AssetCreate.validate({"name": "linux", "version": version}).version == (
        version.strip()
    )


async def test_asset_with_malformed_version_is_rejected(client):
    token = await _login(client, "verhal", "verhal@example.com")
    body = {"name": "linux", "version": "6.12..110-1", "ecosystem": "Debian:13"}
    response = await client.post("/assets/", token=token, json=body)
    assert response.status == 422
    assert "looks malformed ('..')" in response.raw.decode()

    body["version"] = "6.12.110-1"
    created = await client.post("/assets/", token=token, json=body)
    assert created.status == 200
    url = f"/assets/{created.body['id']}"
    assert (
        await client.patch(url, token=token, json={"version": "6.12.111.-1"})
    ).status == 422


async def test_same_package_can_be_followed_in_two_ecosystems(client):
    token = await _login(client, "ecogil", "ecogil@example.com")

    async def create(ecosystem):
        body = {"name": "linux", "version": "6.12.110-1", "ecosystem": ecosystem}
        return await client.post("/assets/", token=token, json=body)

    trixie = await create("Debian:13")
    assert trixie.status == 200
    assert (await create("Debian:12")).status == 200
    duplicate = await create("Debian:13")
    assert duplicate.status == 400
    assert "in 'Debian:13' already exists" in duplicate.body["detail"]

    moved = await client.patch(
        f"/assets/{trixie.body['id']}",
        token=token,
        json={"ecosystem": "Debian:12"},
    )
    assert moved.status == 400


async def test_ecosystems_endpoint_lists_osv_names(client):
    assert (await client.get("/assets/ecosystems")).status == 401
    token = await _login(client, "ecofay", "ecofay@example.com")
    names = (await client.get("/assets/ecosystems", token=token)).body
    assert {"Debian", "Ubuntu", "Alpine", "PyPI", "npm"} <= set(names)


async def test_days_beyond_the_nvd_window_are_rejected(client):
    token = await _login(client, "gina", "gina@example.com")
    assert (await client.get("/findings", query="days=365", token=token)).status == 422
    assert (
        await client.get("/findings/export", query="days=121", token=token)
    ).status == 422
    assert (
        await client.get("/assets/monitoring/report", query="days=0", token=token)
    ).status == 422


async def test_finding_status_rejects_malformed_ids(client):
    token = await _login(client, "hank", "hank@example.com")
    asset_id = (
        await client.post(
            "/assets/", token=token, json={"name": "django", "version": "4.0"}
        )
    ).body["id"]
    url = f"/assets/{asset_id}/vulnerabilities"
    body = {"status": "fixed"}

    for bad in ("<img src=x>", "CVE-2024-" + "1" * 60, "not-an-id"):
        # As httpx did for 2.x's TestClient: the id is percent-encoded.
        reply = await client.patch(
            f"{url}/{quote(bad, safe='')}", token=token, json=body
        )
        assert reply.status == 422, (bad, reply.body)
    for good in ("CVE-2024-12345", "GHSA-jfh8-c2jp-5v3q", "PYSEC-2021-123"):
        reply = await client.patch(f"{url}/{good}", token=token, json=body)
        assert reply.status == 200, (good, reply.body)


async def test_asset_patch_is_partial(client):
    token = await _login(client, "ivan", "ivan@example.com")
    asset = (
        await client.post(
            "/assets/",
            token=token,
            json={
                "name": "nginx",
                "version": "1.24.0",
                "cpe": "cpe:2.3:a:f5:nginx:1.24.0",
                "description": "edge proxy",
            },
        )
    ).body
    await client.post(
        "/assets/", token=token, json={"name": "nginx", "version": "1.25.0"}
    )
    url = f"/assets/{asset['id']}"

    updated = (
        await client.patch(url, token=token, json={"description": "gateway"})
    ).body
    assert updated["description"] == "gateway"
    assert updated["version"] == "1.24.0"
    assert updated["cpe"] == "cpe:2.3:a:f5:nginx:1.24.0"

    cleared = (await client.patch(url, token=token, json={"cpe": ""})).body
    assert cleared["cpe"] is None

    assert (await client.patch(url, token=token, json={"name": None})).status == 422
    assert (await client.patch(url, token=token, json={"name": " "})).status == 422
    duplicate = await client.patch(url, token=token, json={"version": "1.25.0"})
    assert duplicate.status == 400


async def test_changing_asset_identity_resolves_only_untriaged_findings(make_app):
    from cvewatcher.apps.inventory.models import AssetCve, Cve

    async with make_app() as app:
        client = app.client
        token = await _login(client, "judy", "judy@example.com")
        asset_id = (
            await client.post(
                "/assets/", token=token, json={"name": "nginx", "version": "1.20.0"}
            )
        ).body["id"]
        ids = {"CVE-2099-1001": "open", "CVE-2099-1002": "false_positive"}

        for cve_id, status in ids.items():
            await Cve.acreate(id=cve_id)
            await AssetCve.acreate(
                asset_id=UUID(asset_id), cve_id=cve_id, status=status
            )

        async def linked():
            """The current (unresolved) links; resolved ones are kept apart."""
            rows = await AssetCve.filter(
                asset_id=UUID(asset_id), resolved_at__isnull=True
            )
            return {row.cve_id: row.status for row in rows}

        url = f"/assets/{asset_id}"
        await client.patch(url, token=token, json={"description": "edge"})
        assert await linked() == ids

        await client.patch(url, token=token, json={"version": "1.20.0"})
        assert await linked() == ids

        await client.patch(url, token=token, json={"version": "1.26.0"})
        assert await linked() == {"CVE-2099-1002": "false_positive"}
        # The untriaged one is kept, resolved, not deleted.
        assert await AssetCve.filter(asset_id=UUID(asset_id)).acount() == 2


async def test_waiting_on_nvd_does_not_block_other_requests(client, monkeypatch):
    from cvewatcher.services.cvestore import cve_service

    nvd_released = asyncio.Event()

    async def slow_nvd(*args, **kwargs):
        await nvd_released.wait()
        return []

    monkeypatch.setattr(cve_service.nist_client, "search_cves_for_product", slow_nvd)
    token = await _login(client, "kappa", "k@x.it")

    search = asyncio.create_task(
        client.get("/cves/search", query="product=nginx", token=token)
    )
    health = await asyncio.wait_for(client.get("/health"), timeout=2)
    nvd_released.set()
    assert (health.status, (await search).status) == (200, 200)


async def test_password_hashing_does_not_block_other_requests(client, monkeypatch):
    # 2.x replaced the route's (sync) decoy check; the CPU-bound part is now the
    # hasher's sync verify, which must run off the event loop.
    from cvewatcher import security

    hashing = threading.Event()
    health_done = threading.Event()
    served_meanwhile = []
    await security.spend_password_check("warm-up")  # hash the decoy first

    def slow_verify(password, stored):
        hashing.set()
        served_meanwhile.append(health_done.wait(timeout=3))
        return False

    monkeypatch.setattr(security.hasher, "verify", slow_verify)

    login = asyncio.create_task(
        client.post(
            "/auth/login", json={"email": "nobody@x.it", "password": "Password123"}
        )
    )
    await asyncio.to_thread(hashing.wait, 3)
    health = await client.get("/health")
    health_done.set()
    # On the event loop, the hash would hold /health until it gave up waiting.
    assert (health.status, (await login).status) == (200, 401)
    assert served_meanwhile == [True]


async def test_a_slow_export_does_not_block_other_requests(client, monkeypatch):
    # 2.x ran the sync query in a thread; the port's query is async (awaits the
    # database), so the slow query here waits without holding the loop.
    from cvewatcher.api import findings as findings_routes

    token = await _login(client, "exporter", "exporter@example.com")
    querying = threading.Event()
    health_done = threading.Event()
    served_meanwhile = []
    real_query = findings_routes.query_findings

    async def slow_query(*args, **kwargs):
        querying.set()
        served_meanwhile.append(await asyncio.to_thread(health_done.wait, 3))
        return await real_query(*args, **kwargs)

    monkeypatch.setattr(findings_routes, "query_findings", slow_query)

    export = asyncio.create_task(
        client.get("/findings/export", query="format=csv", token=token)
    )
    await asyncio.to_thread(querying.wait, 3)
    health = await client.get("/health")
    health_done.set()
    assert (health.status, (await export).status) == (200, 200)
    assert served_meanwhile == [True]


async def test_findings_are_served_while_nvd_is_down(client, monkeypatch):
    from cvewatcher.services import nvd
    from cvewatcher.services.nvd import NvdUnavailableError

    token = await _login(client, "kate", "kate@example.com")
    await client.post("/assets/", token=token, json={"name": "openssl"})

    async def boom(*args, **kwargs):
        raise NvdUnavailableError("NVD down")

    monkeypatch.setattr(nvd.nist_client, "search_cves", boom)
    monkeypatch.setattr(nvd.nist_client, "find_cpe_names", boom)

    # Findings come from the database: a failed rescan still returns them.
    for path, query in (
        ("/findings", ""),
        ("/findings", "refresh=true"),
        ("/findings/export", ""),
    ):
        reply = await client.get(path, query=query, token=token)
        assert reply.status == 200, (path, query, reply.body)


async def test_assets_of_other_users_are_not_reachable(client):
    owner = await _login(client, "liam", "liam@example.com")
    intruder = await _login(client, "mona", "mona@example.com")
    asset_id = (
        await client.post(
            "/assets/", token=owner, json={"name": "redis", "version": "7.2"}
        )
    ).body["id"]
    url = f"/assets/{asset_id}"

    assert (await client.get(url, token=intruder)).status == 404
    assert (await client.patch(url, token=intruder, json={"name": "x"})).status == 404
    assert (
        await client.patch(
            f"{url}/vulnerabilities/CVE-2024-1234",
            token=intruder,
            json={"status": "fixed"},
        )
    ).status == 404
    assert (await client.delete(url, token=intruder)).status == 404
    assert (await client.get(url, token=owner)).body["name"] == "redis"


async def test_routes_take_the_monitoring_service_from_dependencies(
    client, monkeypatch
):
    # 2.x overrode the get_monitoring_service dependency; the port builds the
    # service in the route, so the class the route uses is replaced instead.
    from cvewatcher.api import findings as findings_routes
    from cvewatcher.services.monitoring import CVEMonitoringService
    from cvewatcher.services.sources import SourceResult

    class FixedSource:
        async def search(self, asset, start, end, use_cache):
            return SourceResult([{"cve_id": "CVE-2099-4242", "severity": "HIGH"}])

    token = await _login(client, "nina", "nina@example.com")
    await client.post("/assets/", token=token, json={"name": "anything"})

    monkeypatch.setattr(
        findings_routes,
        "CVEMonitoringService",
        lambda: CVEMonitoringService(sources=[FixedSource()]),
    )
    response = await client.get("/findings", query="refresh=true", token=token)

    assert response.status == 200, response.body
    assert [f["cve_id"] for f in response.body["findings"]] == ["CVE-2099-4242"]


async def test_recent_cves_only_show_the_callers_findings(make_app):
    from cvewatcher.apps.inventory.models import AssetCve, Cve

    async with make_app() as app:
        client = app.client
        mine = await _login(client, "olga", "olga@example.com")
        theirs = await _login(client, "pete", "pete@example.com")
        ids = {}
        for token, cve_id in ((mine, "CVE-2099-7001"), (theirs, "CVE-2099-7002")):
            ids[cve_id] = (
                await client.post(
                    "/assets/", token=token, json={"name": f"pkg-{cve_id}"}
                )
            ).body["id"]

        for cve_id, asset_id in ids.items():
            await Cve.acreate(id=cve_id)
            await AssetCve.acreate(asset_id=UUID(asset_id), cve_id=cve_id)

        reply = await client.get("/cves/recent", token=mine)
        assert reply.status == 200, reply.body
        seen = [c["cve_id"] for c in reply.body]
        assert "CVE-2099-7001" in seen
        assert "CVE-2099-7002" not in seen


async def test_fetch_recent_is_admin_only(client, monkeypatch):
    from cvewatcher.services.cvestore import cve_service

    async def fake_fetch(days):
        return 3

    # 2.x overrode the get_cve_service dependency; the route uses this instance.
    monkeypatch.setattr(cve_service, "fetch_and_store_recent_cves", fake_fetch)
    # The first account of all is an instance admin: not the ones tested.
    await _login(client, "first", "first@example.com")
    token = await _login(client, "quinn", "quinn@example.com")

    monkeypatch.setenv("CVEWATCHER_ADMIN_EMAILS", "root@example.com")
    get_settings.cache_clear()
    denied = await client.get("/cves/fetch-recent", token=token)

    monkeypatch.setenv("CVEWATCHER_ADMIN_EMAILS", "root@example.com, Quinn@Example.com")
    get_settings.cache_clear()
    allowed = await client.get("/cves/fetch-recent", token=token)

    assert denied.status == 403
    assert allowed.status == 200, allowed.body
    assert allowed.body["stored_count"] == 3


async def test_email_case_variants_cannot_register_or_become_admin(client, monkeypatch):
    from cvewatcher.services.cvestore import cve_service

    async def fake_fetch(days):
        return 0

    await _login(client, "rootadmin", "rootadmin@example.com")
    response = await _register(client, "impostor", "RootAdmin@example.com")
    assert response.status == 400

    # Logging in with another casing is the same account, not a new identity.
    monkeypatch.setenv("CVEWATCHER_ADMIN_EMAILS", "RootAdmin@Example.com")
    get_settings.cache_clear()
    token = await _login(client, "rootadmin", "ROOTADMIN@example.com")
    monkeypatch.setattr(cve_service, "fetch_and_store_recent_cves", fake_fetch)
    assert (await client.get("/cves/fetch-recent", token=token)).status == 200
    assert (await client.get("/user", token=token)).body["email"] == (
        "rootadmin@example.com"
    )


async def test_logout_cannot_revoke_another_users_refresh_token(client):
    await _login(client, "rita", "rita@example.com")
    victim = (
        await client.post(
            "/auth/login",
            json={"email": "rita@example.com", "password": "Password123"},
        )
    ).body["refresh_token"]
    attacker = await _login(client, "sam", "sam@example.com")

    await client.post("/auth/logout", token=attacker, json={"refresh_token": victim})

    assert (
        await client.post("/auth/refresh", json={"refresh_token": victim})
    ).status == 200


async def test_the_other_slash_spelling_redirects_like_fastapi(client):
    # 2.x (FastAPI) redirected between /x and /x/; clients may call either.
    response = await client.get("/findings/", query="limit=5&severity=HIGH")
    assert response.status == 307
    assert response.headers["location"] == "/findings?limit=5&severity=HIGH"
    response = await client.post("/assets", json={"name": "x"})
    assert (response.status, response.headers["location"]) == (307, "/assets/")
    response = await client.delete("/assets/some-id/")
    assert (response.status, response.headers["location"]) == (307, "/assets/some-id")
    # Unknown paths still answer 404.
    assert (await client.get("/nope/")).status == 404
