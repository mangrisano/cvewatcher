"""API tokens: created by a session, limited to the data API and their permissions."""

import re
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from tests.test_audit import PASSWORD, _sign_in

from cvewatcher.apps.accounts.models import ApiToken
from cvewatcher.services import apitokens

READ = ["sbom:check", "findings:read"]
WRITE = [*READ, "findings:triage", "assets:write", "scan:run"]


async def _create(client, session, **values):
    body = {"name": "ci", "permissions": READ, **values}
    reply = await client.post("/user/tokens", json=body, token=session)
    assert reply.status == 201, reply.body
    return reply.body["token"], reply.body["info"]


async def test_a_token_is_shown_once_and_stored_hashed(client):
    _, session = await _sign_in(client, "maker")
    token, info = await _create(client, session, name="  GitHub  ")
    assert token.startswith("cvw_") and len(token) > 40
    assert (info["name"], info["permissions"], info["last_used_at"]) == (
        "GitHub",
        READ,
        None,
    )
    assert info["hint"] == token[-4:]
    days = datetime.fromisoformat(info["expires_at"]) - datetime.now(UTC)
    assert timedelta(days=89) < days <= timedelta(days=90)

    (row,) = await ApiToken.all()
    assert token not in (row.token_hash, row.hint) and len(row.token_hash) == 64
    listed = await client.get("/user/tokens", token=session)
    assert listed.body == {"tokens": [info]}
    assert token.encode() not in listed.raw


async def test_a_read_token_reads_and_changes_nothing(client):
    _, session = await _sign_in(client, "reader")
    made = await client.post("/assets/", json={"name": "nginx"}, token=session)
    asset = made.body["id"]
    token, _ = await _create(client, session)

    for path in ("/assets/", f"/assets/{asset}", "/findings", "/changes", "/audit"):
        assert (await client.get(path, token=token)).status == 200, path
    refused = [
        await client.post("/assets/", json={"name": "x"}, token=token),
        await client.patch(f"/assets/{asset}", json={"name": "x"}, token=token),
        await client.delete(f"/assets/{asset}", token=token),
        await client.post("/assets/monitoring/scan-all", token=token),
        # These two read with GET but start a scan.
        await client.get(f"/assets/{asset}/monitor", token=token),
        await client.get("/findings", query="refresh=true", token=token),
    ]
    assert [reply.status for reply in refused] == [403] * 6
    assert len((await client.get("/assets/", token=session)).body) == 1


async def test_a_write_token_changes_its_owners_assets_only(client):
    _, session = await _sign_in(client, "writer")
    _, other = await _sign_in(client, "stranger")
    theirs = await client.post("/assets/", json={"name": "secret"}, token=other)
    token, _ = await _create(client, session, permissions=WRITE)
    mine = await client.post("/assets/", json={"name": "mine"}, token=token)
    assert mine.status == 200
    assert [a["name"] for a in (await client.get("/assets/", token=token)).body] == [
        "mine"
    ]
    reply = await client.delete(f"/assets/{theirs.body['id']}", token=token)
    assert reply.status == 404


@pytest.mark.parametrize("given", WRITE)
async def test_each_permission_opens_its_own_actions_only(client, given):
    _, session = await _sign_in(client, "picky")
    made = await client.post("/assets/", json={"name": "nginx"}, token=session)
    path = f"/assets/{made.body['id']}"
    token, _ = await _create(client, session, permissions=[given])
    needs = {
        # An empty SBOM is refused (400) only after the permission is checked.
        "sbom:check": ("post", "/check/sbom", {}),
        "findings:read": ("get", "/findings", None),
        "findings:triage": (
            "patch",
            f"{path}/vulnerabilities/CVE-2095-0009",
            {"status": "fixed"},
        ),
        "assets:write": ("patch", path, {"description": "x"}),
        # No such asset, so no scan starts.
        "scan:run": ("get", f"/assets/{uuid4()}/monitor", None),
    }
    for needed, (method, url, body) in needs.items():
        values = {} if body is None else {"json": body}
        reply = await getattr(client, method)(url, token=token, **values)
        assert (reply.status != 403) == (needed == given), (needed, reply.status)
        assert reply.status != 401


async def test_a_token_cannot_touch_the_account(client):
    _, session = await _sign_in(client, "careful")
    token, info = await _create(client, session, permissions=WRITE)
    replies = [
        await client.get("/user", token=token),
        await client.get("/user/tokens", token=token),
        await client.post("/user/tokens", json={"name": "more"}, token=token),
        await client.delete(f"/user/tokens/{info['id']}", token=token),
        await client.get("/user/notifications", token=token),
        await client.post(
            "/user/password",
            json={"current_password": PASSWORD, "new_password": "Another123"},
            token=token,
        ),
        await client.post("/user/delete", json={"password": PASSWORD}, token=token),
        await client.post("/auth/logout", token=token),
    ]
    assert [reply.status for reply in replies] == [401] * len(replies)


async def test_an_admins_token_has_no_admin_rights(make_app):
    async with make_app(admin_emails="boss@example.com") as app:
        _, session = await _sign_in(app.client, "boss")
        await _sign_in(app.client, "ann")
        token, _ = await _create(app.client, session, permissions=WRITE)
        log = await app.client.get("/audit", token=token)
        assert {e["user_email"] for e in log.body["events"]} == {"boss@example.com"}
        reply = await app.client.get(
            "/audit", query="user=ann@example.com", token=token
        )
        assert reply.status == 403
        reply = await app.client.get("/cves/fetch-recent", token=token)
        assert reply.status in (401, 403)


async def test_expired_revoked_and_made_up_tokens_are_refused(client):
    _, session = await _sign_in(client, "expirer")
    expired, info = await _create(client, session)
    past = datetime.now(UTC) - timedelta(seconds=1)
    await ApiToken.filter(token_hash=apitokens._hash(expired)).aupdate(
        {"expires_at": past}
    )
    revoked, gone = await _create(client, session)
    path = f"/user/tokens/{gone['id']}"
    assert (await client.delete(path, token=session)).status == 204
    assert (await client.delete(path, token=session)).status == 404
    for token in (expired, revoked, "cvw_", "cvw_nonsense"):
        assert (await client.get("/assets/", token=token)).status == 401
    # Still listed, so its owner knows why the build broke.
    listed = (await client.get("/user/tokens", token=session)).body["tokens"]
    assert [t["id"] for t in listed] == [info["id"]]


async def test_only_the_owner_revokes_a_token(client):
    _, session = await _sign_in(client, "owner1")
    _, other = await _sign_in(client, "other1")
    token, info = await _create(client, session)
    reply = await client.delete(f"/user/tokens/{info['id']}", token=other)
    assert reply.status == 404
    assert (await client.get("/assets/", token=token)).status == 200


async def test_the_last_use_is_noted_but_not_at_every_request(client):
    _, session = await _sign_in(client, "user1")
    token, _ = await _create(client, session)
    await client.get("/assets/", token=token)
    (first,) = await ApiToken.all()
    assert first.last_used_at is not None
    await client.get("/assets/", token=token)
    (again,) = await ApiToken.all()
    assert again.last_used_at == first.last_used_at


async def test_tokens_are_in_the_audit_log_without_their_text(client):
    _, session = await _sign_in(client, "logged")
    token, info = await _create(client, session, name="ci")
    await client.delete(f"/user/tokens/{info['id']}", token=session)
    log = await client.get("/audit", query="category=account", token=session)
    assert [(e["action"], e["details"]) for e in log.body["events"][:2]] == [
        ("auth.token_revoked", {"name": "ci"}),
        ("auth.token_created", {"name": "ci", "team": "Personal", "permissions": READ}),
    ]
    assert token.encode() not in log.raw


async def test_a_password_reset_revokes_tokens_a_change_keeps_them(mail_app):
    from cvewatcher.apps.accounts import emails
    from cvewatcher.apps.accounts.models import User

    client = mail_app.client
    email, _ = "resetter@example.com", None
    await client.post(
        "/auth/register",
        json={"username": "resetter", "email": email, "password": PASSWORD},
    )
    await User.filter(email=email).aupdate({"email_verified": True})
    signed = await client.post(
        "/auth/login", json={"email": email, "password": PASSWORD}
    )
    session = signed.body["access_token"]
    token, _ = await _create(client, session)
    changed = await client.post(
        "/user/password",
        json={"current_password": PASSWORD, "new_password": "Another123"},
        token=session,
    )
    assert changed.status == 200
    assert (await client.get("/assets/", token=token)).status == 200

    link = await emails.issue_reset_token(await User.aget_or_none(email=email))
    reset = await client.post(
        "/auth/reset-password", json={"token": link, "new_password": "Third12345"}
    )
    assert reset.status == 200, reset.body
    assert (await client.get("/assets/", token=token)).status == 401


async def test_deleting_the_account_deletes_its_tokens(client):
    _, session = await _sign_in(client, "leaver")
    token, _ = await _create(client, session)
    await client.post("/user/delete", json={"password": PASSWORD}, token=session)
    assert await ApiToken.all().acount() == 0
    assert (await client.get("/assets/", token=token)).status == 401


@pytest.mark.parametrize(
    "values",
    [
        {"name": ""},
        {"name": "   "},
        {"name": "x" * 101},
        {"permissions": []},
        {"permissions": ["admin"]},
        {"permissions": ["team:members"]},
        {"permissions": None},
        {"expires_in_days": 0},
        {"expires_in_days": 366},
    ],
)
async def test_invalid_requests_are_refused(client, values):
    _, session = await _sign_in(client, "invalid")
    reply = await client.post(
        "/user/tokens",
        json={"name": "ci", "permissions": READ, **values},
        token=session,
    )
    assert reply.status == 422


async def test_there_is_a_limit_of_tokens(client, monkeypatch):
    monkeypatch.setattr(apitokens, "MAX_TOKENS", 1)
    _, session = await _sign_in(client, "hoarder")
    await _create(client, session)
    reply = await client.post(
        "/user/tokens", json={"name": "two", "permissions": READ}, token=session
    )
    assert reply.status == 400


async def test_no_action_that_writes_is_open_to_a_read_token(client):
    """Whatever is added later too: every POST, PUT, PATCH and DELETE refuses."""
    _, session = await _sign_in(client, "sweeper")
    token, _ = await _create(client, session)
    # Signing in and the like take no token.
    public = {"/auth/" + name for name in _PUBLIC_AUTH}
    schema = (await client.get("/openapi.json")).body
    refused = 0
    for path, actions in schema["paths"].items():
        for method in {"post", "put", "patch", "delete"} & actions.keys():
            if path in public | _READ_ONLY_POSTS:
                continue
            url = re.sub(r"\{\w+\}", str(uuid4()), path)
            values = {} if method == "delete" else {"json": {}}
            reply = await getattr(client, method)(url, token=token, **values)
            assert reply.status in (401, 403), (method, path, reply.status)
            refused += 1
    assert refused >= 12


# They take a document and answer about it: nothing is stored.
_READ_ONLY_POSTS = {"/check/sbom"}

_PUBLIC_AUTH = (
    "register",
    "login",
    "refresh",
    "forgot-password",
    "reset-password",
    "verify-email",
    "resend-verification",
    "oidc/exchange",
    "invitation",
)
