"""The CI check: is this SBOM free of vulnerabilities above a severity?"""

from hinoki import Caller, RouteGroup, db, http
from hinoki.porting import fastapi

from cvewatcher.api.common import count_live_lookup, http_error, sbom_from
from cvewatcher.apps.accounts.models import User
from cvewatcher.schemas import SbomCheckResponse, SbomVulnerability
from cvewatcher.security import data_read
from cvewatcher.services.osv import OsvError
from cvewatcher.services.sbomcheck import FailOn, check_packages

check = RouteGroup(tags=("CI",), access=data_read)


class CheckQuery(fastapi.Schema):
    fail_on: FailOn = FailOn.HIGH


@check.post(
    "/check/sbom",
    atomic=db.NoTransaction("waits for OSV.dev; nothing is written"),
)
async def check_sbom(
    request: http.Request, query: http.Query[CheckQuery], caller: Caller[User]
) -> SbomCheckResponse:
    """Look up every package of the SBOM on OSV.dev; stores nothing.

    ``200`` whatever is found: read ``passed``. ``503`` when OSV.dev does not
    answer, so an outage is never taken for a clean build.
    """
    sbom = sbom_from(request)
    if not any(package.version for package in sbom.packages):
        raise http_error(400, "The SBOM lists no package that can be checked")
    user_email = caller.user.email
    count_live_lookup(user_email)
    try:
        result = await check_packages(user_email, sbom.packages, query.fail_on)
    except OsvError:
        raise http_error(503, "OSV.dev did not answer: the SBOM was not checked")
    return SbomCheckResponse(
        passed=result.passed,
        fail_on=query.fail_on.value,
        project=sbom.project,
        checked=result.checked,
        by_severity=result.by_severity,
        dismissed=result.dismissed,
        vulnerabilities=[SbomVulnerability(**v) for v in result.vulnerabilities],
        unversioned=result.unversioned,
        unsupported=sbom.unsupported,
    )
