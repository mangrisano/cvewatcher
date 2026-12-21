"""First end-to-end checks of the port; the 2.x suite follows in its own files."""

import re


async def _register(client, email="ada@example.com", password="Passw0rd!"):
    reply = await client.post(
        "/auth/register",
        json={"username": email.split("@")[0], "email": email, "password": password},
    )
    assert reply.status == 200, reply.body
    reply = await client.post(
        "/auth/login", json={"email": email, "password": password}
    )
    assert reply.status == 200, reply.body
    return reply.body


async def test_health_and_pages(client):
    reply = await client.get("/health")
    assert (reply.status, reply.body) == (200, {"status": "ok"})
    landing = await client.get("/")
    assert landing.status == 200
    assert "script-src 'self';" in landing.headers["content-security-policy"]
    assert landing.headers["x-frame-options"] == "DENY"
    dashboard = await client.get("/dashboard")
    assert dashboard.status == 200
    assert "default-src 'self'" in dashboard.headers["content-security-policy"]
    assert dashboard.headers["cache-control"] == "no-cache"
    assert (await client.get("/static/css/app.css")).status == 200


async def test_sign_up_assets_and_findings(client):
    tokens = await _register(client)
    token = tokens["access_token"]
    assert (await client.get("/user")).status == 401
    profile = await client.get("/user", token=token)
    assert profile.status == 200, profile.body
    assert profile.body["email"] == "ada@example.com"

    created = await client.post(
        "/assets/",
        json={"name": "requests", "version": " 2.19.0 ", "ecosystem": "pypi"},
        token=token,
    )
    assert created.status == 200, created.body
    asset_id = created.body["id"]
    assert created.body["ecosystem"] == "PyPI"
    listed = await client.get("/assets/", token=token)
    assert [a["id"] for a in listed.body] == [asset_id]
    dup = await client.post(
        "/assets/",
        json={"name": "requests", "version": "2.19.0", "ecosystem": "PyPI"},
        token=token,
    )
    assert dup.status == 400, dup.body
    assert dup.body == {
        "detail": "Asset 'requests' version '2.19.0' in 'PyPI' already exists"
    }

    status = await client.patch(
        f"/assets/{asset_id}/vulnerabilities/CVE-2018-18074",
        json={"status": "acknowledged", "notes": "seen"},
        token=token,
    )
    assert status.status == 200, status.body
    summary = await client.get("/findings", token=token)
    assert summary.status == 200, summary.body
    assert summary.body["by_status"] == {"acknowledged": 1}
    export = await client.get("/findings/export", query="format=csv", token=token)
    assert export.status == 200 and "CVE-2018-18074" in export.raw.decode()
    metrics = await client.get("/metrics")
    assert "cvewatcher_findings_total 1" in metrics.raw.decode()

    refreshed = await client.post(
        "/auth/refresh", json={"refresh_token": tokens["refresh_token"]}
    )
    assert refreshed.status == 200, refreshed.body
    again = await client.post(
        "/auth/refresh", json={"refresh_token": tokens["refresh_token"]}
    )
    assert (again.status, again.body) == (
        401,
        {"detail": "Refresh token has been revoked"},
    )

    out = await client.post("/auth/logout", token=token)
    assert out.status == 200, out.body
    revoked = await client.get("/user", token=token)
    assert (revoked.status, revoked.body) == (401, {"detail": "Token has been revoked"})

    gone = await client.delete(
        f"/assets/{asset_id}", token=refreshed.body["access_token"]
    )
    assert gone.status == 204


async def test_sign_up_confirmation_mail_goes_through_the_outbox(mail_app):
    client = mail_app.client
    reply = await client.post(
        "/auth/register",
        json={"username": "ada", "email": "Ada@Example.com", "password": "Passw0rd!"},
    )
    assert reply.status == 200, reply.body
    assert reply.body["verification_required"] is True
    blocked = await client.post(
        "/auth/login", json={"email": "ada@example.com", "password": "Passw0rd!"}
    )
    assert blocked.status == 403
    assert mail_app.mail == []  # queued, not sent by the request
    [message] = await mail_app.deliver_mail()
    assert message.subject == "[CVE Watcher] Confirm your email address"
    token = message.text.split("#verify=")[1].split()[0]
    confirmed = await client.post("/auth/verify-email", json={"token": token})
    assert confirmed.status == 200, confirmed.body
    login = await client.post(
        "/auth/login", json={"email": "ada@example.com", "password": "Passw0rd!"}
    )
    assert login.status == 200, login.body


async def test_the_landing_loads_nothing_from_elsewhere(client):
    """Its CSS, icons and script are the app's own: the CSP would block a CDN."""
    page = (await client.get("/")).raw.decode()
    assert "https://cdn" not in page and "cdnjs" not in page
    # script-src 'self' blocks inline scripts and inline event handlers.
    assert "<script>" not in page
    assert not re.search(r"\son[a-z]+=", page)
    for asset in ("/static/css/landing.css", "/static/js/landing.js"):
        assert (await client.get(asset)).status == 200
