"""The application: ``hinoki serve`` serves ``app``; ``hinoki worker`` runs its jobs.

Routes, middleware and rules come from ``hinoki.toml``.
"""

import logging

from hinoki import Hinoki, errors
from hinoki.http.clients import ClientsModule
from hinoki.jobs import JobsModule
from hinoki.mail import EmailModule
from hinoki.modules import Module, ModuleContext
from hinoki.porting import fastapi
from hinoki.settings import EmailSettings

from cvewatcher import __version__
from cvewatcher.clients import ALL_CLIENTS
from cvewatcher.config import use_settings
from cvewatcher.jobs import JOBS, schedule_cycles
from cvewatcher.services import watch
from cvewatcher.services.blocklist import BlocklistUnavailableError
from cvewatcher.services.notifications import email_settings
from cvewatcher.services.nvd import NvdUnavailableError
from cvewatcher.services.oidc.registry import check_configuration
from cvewatcher.settings import CveWatcherSettings, load_settings

logger = logging.getLogger(__name__)


def blocklist_unavailable(error: BlocklistUnavailableError) -> errors.APIError:
    return errors.APIError(
        "Authentication temporarily unavailable",
        status=503,
        code="blocklist_unavailable",
        headers={"Retry-After": "30"},
    )


def nvd_unavailable(error: NvdUnavailableError) -> errors.APIError:
    return errors.APIError(
        f"NVD service is currently unavailable. Please retry later. ({error})",
        status=503,
        code="nvd_unavailable",
    )


def modules(email: EmailSettings | None = None) -> list[Module]:
    """The worker resources; email only when an SMTP relay is configured."""
    installed: list[Module] = [ClientsModule(*ALL_CLIENTS), JobsModule(jobs=JOBS)]
    email = email if email is not None else email_settings()
    if email is not None:
        installed.append(EmailModule(email))
    return installed


async def _started(ctx: ModuleContext) -> None:
    logger.info("Starting CVE Watcher %s", __version__)
    await schedule_cycles()
    # In the web server too: a worker that stopped cannot tell anybody.
    ctx.tasks.start_soon(watch.run(), name="service-watch")


def create_app(
    settings: CveWatcherSettings | None = None, *, email: EmailSettings | None = None
) -> Hinoki:
    """The application; ``email`` replaces the SMTP relay (tests: memory)."""
    settings = settings if settings is not None else load_settings()
    use_settings(settings)
    # A wrong OIDC_PROVIDERS__* variable stops startup, as it did in 2.x.
    check_configuration()
    application = Hinoki(
        settings=settings,
        title="CVE Watcher",
        version=__version__,
        modules=modules(email),
        on_startup=[_started],
        openapi_url="/openapi.json",
        docs_url="/docs",
        redoc_url="/redoc",
        profile=fastapi.PROFILE,
    )
    application.errors.handle(BlocklistUnavailableError)(blocklist_unavailable)
    application.errors.handle(NvdUnavailableError)(nvd_unavailable)
    return application


app = create_app()
