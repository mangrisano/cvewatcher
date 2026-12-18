"""Findings of one asset: ``/findings?asset_id=`` and ``/assets/exposure``."""

_CVES = ["CVE-2018-18074", "CVE-2023-32681"]


async def _user(client, name):
    email, password = f"{name}@example.com", "Passw0rd!"
    reply = await client.post(
        "/auth/register",
        json={"username": name, "email": email, "password": password},
    )
    assert reply.status == 200, reply.body
    reply = await client.post(
        "/auth/login", json={"email": email, "password": password}
    )
    assert reply.status == 200, reply.body
    return reply.body["access_token"]


async def _asset_with(client, token, name, cve_id):
    created = await client.post(
        "/assets/",
        json={"name": name, "version": "1.0", "ecosystem": "PyPI"},
        token=token,
    )
    assert created.status == 200, created.body
    asset_id = created.body["id"]
    reply = await client.patch(
        f"/assets/{asset_id}/vulnerabilities/{cve_id}",
        json={"status": "acknowledged"},
        token=token,
    )
    assert reply.status == 200, reply.body
    return asset_id


async def test_findings_of_one_asset(client):
    token = await _user(client, "grace")
    first = await _asset_with(client, token, "requests", _CVES[0])
    await _asset_with(client, token, "flask", _CVES[1])

    reply = await client.get("/findings", query=f"asset_id={first}", token=token)

    assert reply.status == 200, reply.body
    assert [f["cve_id"] for f in reply.body["findings"]] == [_CVES[0]]
    assert (reply.body["matched"], reply.body["total"]) == (1, 1)


async def test_another_users_asset_shows_nothing(client):
    token = await _user(client, "grace")
    theirs = await _asset_with(client, await _user(client, "alan"), "flask", _CVES[1])

    reply = await client.get("/findings", query=f"asset_id={theirs}", token=token)

    assert reply.status == 200, reply.body
    assert (reply.body["matched"], reply.body["findings"]) == (0, [])


async def test_a_bad_asset_id_is_refused(client):
    token = await _user(client, "grace")
    reply = await client.get("/findings", query="asset_id=nope", token=token)
    assert reply.status == 422, reply.body


async def test_exposure_counts_each_asset(client):
    token = await _user(client, "grace")
    first = await _asset_with(client, token, "requests", _CVES[0])
    await _asset_with(client, await _user(client, "alan"), "flask", _CVES[1])

    reply = await client.get("/assets/exposure", token=token)

    assert reply.status == 200, reply.body
    assert reply.body == {
        "assets": [{"asset_id": first, "total": 1, "kev": 0, "worst": "UNKNOWN"}]
    }
