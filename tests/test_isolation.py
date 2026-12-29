"""Nobody reaches another team's data by its id, on any route.

The routes come from the application: a new one is tested without being listed
here, and one with an id of a new kind, or that needs a body, fails until it is.
"""

import re
from dataclasses import dataclass
from uuid import UUID, uuid4

import pytest
from hinoki.routing import ROUTE_ATTR
from tests.helpers import make_admin
from tests.test_audit import PASSWORD, _sign_in

from cvewatcher.apps.accounts.models import (
    ApiToken,
    Invitation,
    Membership,
    RecoveryCode,
    Team,
    TeamNotification,
    User,
)
from cvewatcher.apps.audit.models import AuditEvent
from cvewatcher.apps.inventory.models import (
    Asset,
    AssetCve,
    Cve,
    Project,
    ProjectAsset,
    ProjectPastAsset,
)
from cvewatcher.routes import groups

_CVE = "CVE-2094-0001"
# In every text of the victim's: must never be in an answer to someone else.
_SECRET = "victimdata"

ROUTES = sorted(
    {
        (route.method.lower(), route.path)
        for group in groups
        for route in (getattr(handler, ROUTE_ATTR) for handler in group.handlers)
    }
)
WITH_ID = [route for route in ROUTES if "{" in route[1]]
READS = [
    path
    for method, path in ROUTES
    if method == "get"
    and "{" not in path
    and path not in ("/", "/dashboard")
    # Nothing of anybody's; they call the providers, or NVD.
    and not path.startswith("/auth/")
    and path not in ("/cves/search", "/cves/fetch-recent")
]

# What each changing route needs to get as far as looking for the id.
_BODIES = {
    ("post", "/admin/admins/{user_id}/remove"): {"code": "1", "password": PASSWORD},
    ("patch", "/assets/{asset_id}"): {"name": "stolen"},
    ("patch", "/assets/{asset_id}/vulnerabilities/{cve_id}"): {"status": "fixed"},
    ("patch", "/projects/{project_id}"): {"name": "stolen"},
    ("patch", "/teams/{team_id}"): {"name": "stolen"},
    ("patch", "/teams/{team_id}/members/{user_id}"): {"role": "viewer"},
    ("post", "/teams/{team_id}/invitations"): {
        "email": "friend@example.com",
        "role": "viewer",
    },
    ("put", "/teams/{team_id}/notifications"): {"min_severity": "LOW"},
}


@dataclass
class Victim:
    token: str
    ids: dict[str, str]


async def _user_id(email):
    return (await User.aget_or_none(email=email)).id


async def _victim(client, email, token, team_id) -> Victim:
    """A team with one of everything that has an id."""
    headers = {"x-team": str(team_id)}
    asset = await client.post(
        "/assets/", json={"name": f"{_SECRET}-asset"}, token=token, headers=headers
    )
    asset_id = UUID(asset.body["id"])
    await Cve.acreate(id=_CVE, severity="HIGH", summary=f"{_SECRET} summary")
    await AssetCve.acreate(asset_id=asset_id, cve_id=_CVE, notes=f"{_SECRET} notes")
    project = await client.post(
        "/projects", json={"name": f"{_SECRET}-project"}, token=token, headers=headers
    )
    assert project.status == 201, project.body
    await ProjectAsset.acreate(project_id=UUID(project.body["id"]), asset_id=asset_id)
    api_token = await client.post(
        "/user/tokens",
        json={
            "name": f"{_SECRET}-token",
            "team_id": str(team_id),
            "permissions": ["findings:read"],
            "expires_in_days": 30,
        },
        token=token,
    )
    assert api_token.status == 201, api_token.body
    invitation = await client.post(
        f"/teams/{team_id}/invitations",
        json={"email": f"{_SECRET}@example.com", "role": "viewer"},
        token=token,
    )
    assert invitation.status == 201, invitation.body
    return Victim(
        token,
        {
            "asset_id": str(asset_id),
            "cve_id": _CVE,
            "project_id": project.body["id"],
            "team_id": str(team_id),
            "user_id": str(await _user_id(email)),
            "invitation_id": invitation.body["info"]["id"],
            "token_id": api_token.body["info"]["id"],
        },
    )


async def _new_team(client, token, name):
    reply = await client.post("/teams", json={"name": name}, token=token)
    return UUID(reply.body["id"])


async def _state():
    """Every row somebody owns; events too, so a refused attempt leaves no trace."""
    models = (
        Asset,
        AssetCve,
        Project,
        ProjectAsset,
        ProjectPastAsset,
        Team,
        Membership,
        Invitation,
        TeamNotification,
        User,
        RecoveryCode,
    )
    rows = {m.__name__: sorted(map(repr, await m.all())) for m in models}
    # Not their last use, which reading with them changes.
    rows["tokens"] = sorted(str(t.id) for t in await ApiToken.all())
    rows["events"] = [str(await AuditEvent.all().acount())]
    return rows


def _fill(path, ids):
    return re.sub(r"{(\w+)}", lambda m: ids[m[1]], path)


@pytest.fixture
async def world(client):
    """The victim, and each way somebody else may ask: token and headers."""
    root, admin = await _sign_in(client, "root")
    await make_admin(root)
    email, token = await _sign_in(client, f"{_SECRET}-owner")
    victim = await _victim(
        client, email, token, await _new_team(client, token, f"{_SECRET}-team")
    )
    stranger_email, stranger = await _sign_in(client, "stranger")
    own_team = await _new_team(client, stranger, "Mine")
    api_token = await client.post(
        "/user/tokens",
        json={
            "name": "mine",
            "team_id": str(own_team),
            "permissions": [
                "sbom:check",
                "findings:read",
                "findings:triage",
                "assets:write",
                "scan:run",
            ],
            "expires_in_days": 30,
        },
        token=stranger,
    )
    victims_team = {"x-team": victim.ids["team_id"]}
    askers = {
        "a stranger": (stranger, {}),
        "a stranger, from their team": (stranger, {"x-team": str(own_team)}),
        "a stranger, naming the victim's team": (stranger, victims_team),
        "a stranger's API token": (api_token.body["token"], {}),
        "a stranger's API token, naming it": (api_token.body["token"], victims_team),
        "an instance admin": (admin, {}),
        "an instance admin, naming it": (admin, victims_team),
    }
    own = {"team_id": str(own_team), "user_id": str(await _user_id(stranger_email))}
    return victim, askers, own


async def _ask(client, method, path, token, headers, body=None):
    extra = {} if method in ("get", "delete") else {"json": body or {}}
    return await getattr(client, method)(path, token=token, headers=headers, **extra)


async def test_an_id_of_another_team_is_like_one_that_does_not_exist(client, world):
    victim, askers, _ = world
    before = await _state()
    unknown = {k: str(uuid4()) for k in victim.ids} | {"cve_id": "CVE-2094-9999"}
    for method, path in WITH_ID:
        for who, (token, headers) in askers.items():
            if path.startswith("/admin/") and "admin" in who:
                continue  # theirs to change
            body = _BODIES.get((method, path))
            real, made_up = [
                await _ask(client, method, _fill(path, ids), token, headers, body)
                for ids in (victim.ids, unknown)
            ]
            case = (method, path, who, real.status, real.body)
            # 401: an API token where only a session is accepted.
            session_only = path.startswith(("/teams", "/user", "/admin"))
            if "API token" in who and session_only:
                refused = 401
            elif path.startswith("/admin/") or who.endswith("token, naming it"):
                refused = 403  # whatever the id, or the team named
            else:
                refused = 404
            assert real.status == refused, case
            assert (real.status, real.body) == (made_up.status, made_up.body), case
    assert await _state() == before


async def test_what_belongs_to_a_team_is_not_reached_through_another(client, world):
    """Their own team in the path, which they manage, and somebody else's id after."""
    victim, askers, own = world
    token, _ = askers["a stranger"]
    before = await _state()
    nested = [r for r in WITH_ID if r[1].startswith("/teams/") and r[1].count("{") > 1]
    assert len(nested) >= 4
    for method, path in nested:
        ids = {**victim.ids, "team_id": own["team_id"]}
        body = _BODIES.get((method, path))
        reply = await _ask(client, method, _fill(path, ids), token, {}, body)
        assert reply.status == 404, (method, path, reply.body)
    assert await _state() == before


async def test_ids_in_the_body_are_checked_too(client, world):
    victim, askers, _ = world
    token, _ = askers["a stranger"]
    before = await _state()
    finding = {"asset_id": victim.ids["asset_id"], "cve_id": _CVE}
    cases = [
        ("post", "/findings/status", {"status": "fixed", "findings": [finding]}),
        ("put", "/user/last-team", {"team_id": victim.ids["team_id"]}),
        (
            "post",
            "/user/tokens",
            {
                "name": "x",
                "team_id": victim.ids["team_id"],
                "permissions": ["findings:read"],
                "expires_in_days": 1,
            },
        ),
    ]
    for method, path, body in cases:
        reply = await _ask(client, method, path, token, {}, body)
        assert reply.status == 404, (path, reply.body)
    assert await _state() == before


async def test_no_list_shows_another_teams_data(client, world):
    victim, askers, _ = world
    ids = {k: v for k, v in victim.ids.items() if k != "cve_id"}
    own_view = await client.get(
        "/findings", token=victim.token, headers={"x-team": ids["team_id"]}
    )
    assert _SECRET in repr(own_view.body)  # the marker does show, to its owner
    queries = ["", f"asset_id={ids['asset_id']}", f"asset_id={ids['asset_id']}&days=0"]
    seen = 0
    for path in READS:
        for who, (token, headers) in askers.items():
            for query in queries:
                reply = await client.get(
                    path, query=query, token=token, headers=headers
                )
                seen += reply.status == 200
                text = repr(reply.body)
                leaked = [v for v in (_SECRET, *ids.values()) if v in text]
                assert not leaked, (path, who, query, leaked)
    assert seen > 50
    for token, headers in askers.values():
        query = f"user={_SECRET}-owner@example.com"
        asked = await client.get("/audit", query=query, token=token, headers=headers)
        assert asked.status != 200 or asked.body["total"] == 0


async def test_the_teams_of_one_person_are_kept_apart(client, world):
    """A member of both still has to ask the right one."""
    victim, _, _ = world
    other = await _new_team(client, victim.token, "Other")
    path = f"/assets/{victim.ids['asset_id']}"
    right = {"x-team": victim.ids["team_id"]}
    assert (await client.get(path, token=victim.token, headers=right)).status == 200
    for headers in ({}, {"x-team": str(other)}):
        for method in ("get", "delete"):
            reply = await _ask(client, method, path, victim.token, headers)
            assert reply.status == 404
