"""Every action of the application, as ``hinoki.toml`` names it."""

from pathlib import Path

from hinoki import Includable, http

from cvewatcher.api.admin import claim, instance
from cvewatcher.api.assets import assets
from cvewatcher.api.audit import audit_log
from cvewatcher.api.auth import auth
from cvewatcher.api.check import check
from cvewatcher.api.cves import cves
from cvewatcher.api.findings import findings
from cvewatcher.api.misc import misc
from cvewatcher.api.oidc import oidc
from cvewatcher.api.pages import pages
from cvewatcher.api.projects import projects
from cvewatcher.api.slashes import slash_redirects
from cvewatcher.api.teams import teams
from cvewatcher.api.tokens import tokens
from cvewatcher.api.twofactor import two_factor
from cvewatcher.api.user import user

static = http.Static("/static", Path(__file__).parent / "static")

groups = [
    pages,
    auth,
    oidc,
    misc,
    user,
    two_factor,
    tokens,
    teams,
    assets,
    projects,
    check,
    cves,
    findings,
    audit_log,
    claim,
    instance,
]

routes: list[Includable] = [*groups, slash_redirects(groups), static]
