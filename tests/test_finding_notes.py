"""Triage notes: returned with each finding, and kept by a status-only change."""

_CVE = "CVE-2018-18074"


async def _asset(client):
    email, password = "grace@example.com", "Passw0rd!"
    reply = await client.post(
        "/auth/register",
        json={"username": "grace", "email": email, "password": password},
    )
    assert reply.status == 200, reply.body
    reply = await client.post(
        "/auth/login", json={"email": email, "password": password}
    )
    assert reply.status == 200, reply.body
    token = reply.body["access_token"]
    created = await client.post(
        "/assets/",
        json={"name": "requests", "version": "2.19.0", "ecosystem": "PyPI"},
        token=token,
    )
    assert created.status == 200, created.body
    return token, created.body["id"]


async def _patch(client, token, asset_id, body):
    reply = await client.patch(
        f"/assets/{asset_id}/vulnerabilities/{_CVE}", json=body, token=token
    )
    assert reply.status == 200, reply.body
    return reply.body


async def _listed(client, token):
    reply = await client.get("/findings", token=token)
    assert reply.status == 200, reply.body
    [finding] = [f for f in reply.body["findings"] if f["cve_id"] == _CVE]
    return finding


async def test_findings_carry_their_notes(client):
    token, asset_id = await _asset(client)
    await _patch(client, token, asset_id, {"status": "acknowledged", "notes": "seen"})
    assert (await _listed(client, token))["notes"] == "seen"


async def test_a_status_change_without_notes_keeps_them(client):
    token, asset_id = await _asset(client)
    await _patch(client, token, asset_id, {"status": "acknowledged", "notes": "seen"})
    changed = await _patch(client, token, asset_id, {"status": "fixed"})
    assert changed["notes"] == "seen"
    # "fixed" is a suppressed status: ask for those too.
    reply = await client.get("/findings", query="include_suppressed=true", token=token)
    [finding] = [f for f in reply.body["findings"] if f["cve_id"] == _CVE]
    assert (finding["status"], finding["notes"]) == ("fixed", "seen")


async def test_null_notes_clear_them(client):
    token, asset_id = await _asset(client)
    await _patch(client, token, asset_id, {"status": "acknowledged", "notes": "seen"})
    cleared = await _patch(
        client, token, asset_id, {"status": "acknowledged", "notes": None}
    )
    assert cleared["notes"] is None
    assert (await _listed(client, token))["notes"] is None
