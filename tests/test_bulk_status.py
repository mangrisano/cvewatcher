"""POST /findings/status: one status for many findings, all or nothing."""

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


async def _asset(client, token, name="requests"):
    created = await client.post(
        "/assets/",
        json={"name": name, "version": "2.19.0", "ecosystem": "PyPI"},
        token=token,
    )
    assert created.status == 200, created.body
    return created.body["id"]


async def _statuses(client, token):
    reply = await client.get("/findings", query="include_suppressed=true", token=token)
    assert reply.status == 200, reply.body
    return {
        f["cve_id"]: (f["status"], f["notes"])
        for f in reply.body["findings"]
        if f["cve_id"] in _CVES
    }


async def test_sets_the_status_of_every_finding_and_keeps_notes(client):
    token = await _user(client, "grace")
    asset_id = await _asset(client, token)
    reply = await client.patch(
        f"/assets/{asset_id}/vulnerabilities/{_CVES[0]}",
        json={"status": "acknowledged", "notes": "seen"},
        token=token,
    )
    assert reply.status == 200, reply.body

    reply = await client.post(
        "/findings/status",
        json={
            "status": "fixed",
            "findings": [{"asset_id": asset_id, "cve_id": c} for c in _CVES],
        },
        token=token,
    )

    assert reply.status == 200, reply.body
    assert sorted(u["cve_id"] for u in reply.body["updated"]) == _CVES
    assert await _statuses(client, token) == {
        _CVES[0]: ("fixed", "seen"),
        _CVES[1]: ("fixed", None),
    }


async def test_another_users_asset_changes_nothing(client):
    token = await _user(client, "grace")
    mine = await _asset(client, token)
    theirs = await _asset(client, await _user(client, "alan"))

    reply = await client.post(
        "/findings/status",
        json={
            "status": "fixed",
            "findings": [
                {"asset_id": mine, "cve_id": _CVES[0]},
                {"asset_id": theirs, "cve_id": _CVES[1]},
            ],
        },
        token=token,
    )

    assert reply.status == 404, reply.body
    assert await _statuses(client, token) == {}


async def test_refuses_a_bad_finding_id(client):
    token = await _user(client, "grace")
    asset_id = await _asset(client, token)
    reply = await client.post(
        "/findings/status",
        json={
            "status": "fixed",
            "findings": [{"asset_id": asset_id, "cve_id": "not a cve"}],
        },
        token=token,
    )
    assert reply.status == 422, reply.body


async def test_refuses_an_empty_list(client):
    token = await _user(client, "grace")
    reply = await client.post(
        "/findings/status", json={"status": "fixed", "findings": []}, token=token
    )
    assert reply.status == 422, reply.body
